#!/usr/bin/python3 -I
"""Actualizaciones reversibles del menú y el panel ya instalados en Linux."""
import argparse
import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time

BASE = Path("/var/backups/nexo-deploy")
LOCK = Path("/run/lock/nexo-dns.lock")
GUARD = Path("/usr/local/sbin/nexo-upgrade")
# Gestor idéntico en los árboles oficiales v4.9.0 y v4.9.1.
PRIOR_GUARD = "4bea3defc18a2c04bb85c1e3379f8d73514fc22036828fbc85a5146b3bb2a375"
SERVICE = "dns-nexus-panel.service"
UNIT = "nexo-upgrade-boot.service"
SYSTEM = Path("/etc/systemd/system")
MENU = Path("/usr/local/bin/menu")
WEB = Path("/usr/local/share/nexo-dns")
FILES = {"nexo-dns.sh": MENU, "dashboard.py": WEB / "dashboard.py"}
for asset in ("Pi-hole-LICENSE.txt", "logo.svg", "pihole.svg", "unbound.svg"):
    FILES["assets/" + asset] = WEB / "assets" / asset
MARK = "# Gestionado por Nexo DNS como comando de menú.".encode()
LIMIT = 8 * 1024 * 1024
PENDING = ("armed", "deployed", "recovering")
BOOT_SERVICE = """[Unit]
Description=Recover interrupted DNS-NEXUS application updates
After=local-fs.target
RequiresMountsFor=/var/backups/nexo-deploy /usr/local
Before=dns-nexus-panel.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/nexo-upgrade boot
RemainAfterExit=yes
TimeoutStartSec=5min
"""
DEPENDENCY = """[Unit]
Requires=nexo-upgrade-boot.service
After=nexo-upgrade-boot.service
"""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, timeout=60):
    return subprocess.run(args, check=True, timeout=timeout, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE).stdout.strip()


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def trusted(directory):
    for path in (directory, *directory.parents):
        st = path.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
                f"Directorio inseguro: {path}")


def inspect(path):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
            and not st.st_mode & 0o7022 and st.st_size <= LIMIT, f"Archivo inseguro: {path}")
    return dict(sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                mode=stat.S_IMODE(st.st_mode), gid=st.st_gid,
                attrs={k: os.getxattr(path, k).hex() for k in os.listxattr(path)})


def check_menu(path):
    require(path.read_bytes().splitlines()[1:2] == [MARK], "Menú ajeno a Nexo")
    # Bash lee el script en bloques al pasar la ruta. Por stdin, la lectura
    # byte a byte puede consumir el plazo de reversión en ARM emulado.
    run("/bin/bash", "-n", "--", path)


def snapshot():
    trusted(MENU.parent)
    trusted(WEB / "assets")
    alias = MENU.with_name("menú")
    require(alias.is_symlink() and alias.lstat().st_uid == 0
            and os.readlink(alias) == MENU.name, "Enlace menú inesperado")
    result = {name: inspect(path) for name, path in FILES.items()}
    check_menu(MENU)
    return result


@contextlib.contextmanager
def lock(path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+"):
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def sync_dir(directory):
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def put(path, data=None, source=None, mode=0o600):
    """Reemplazo atómico. Persistir contenido y entrada antes de avanzar el estado."""
    with tempfile.TemporaryDirectory(dir=path.parent) as work:
        staged = Path(work) / "stage"
        if source is None:
            staged.write_bytes(data)
            staged.chmod(mode)
        else:
            run("cp", "-a", "--", source, staged)
            require(inspect(staged) == inspect(source), f"Copia incompleta: {path}")
        with staged.open("rb") as stream:
            os.fsync(stream.fileno())
        os.replace(staged, path)
        sync_dir(path.parent)


def install():
    """Instalación inicial explícita. Nunca pisar herramientas o unidades preexistentes."""
    snapshot()
    dropin = SYSTEM / (SERVICE + ".d")
    trusted(GUARD.parent)
    trusted(SYSTEM)
    dropin.mkdir(mode=0o755, exist_ok=True)
    trusted(dropin)
    entries = [(GUARD, Path(__file__).read_bytes(), 0o755),
               (SYSTEM / UNIT, BOOT_SERVICE.encode(), 0o644),
               (dropin / "10-nexo-upgrade.conf", DEPENDENCY.encode(), 0o644)]
    for path, data, mode in entries:
        if os.path.lexists(path):
            require(inspect(path)["mode"] == mode and path.read_bytes() == data,
                    f"Revisar archivo existente: {path}")
    for path, data, mode in entries:
        if not path.exists():
            put(path, data, mode=mode)
    run("systemctl", "daemon-reload")
    run("systemctl", "start", UNIT, timeout=310)
    preflight()


def update_guard():
    """Sustituye exclusivamente la versión anterior conocida, fuera de apply."""
    require(pending() is None, "Hay una actualización pendiente")
    candidate = Path(__file__)
    trusted(candidate.parent)
    trusted(GUARD.parent)
    target = inspect(candidate)["sha256"]
    old = inspect(GUARD)
    require(old["mode"] == 0o755, "Permisos inesperados del gestor")
    if old["sha256"] == target:
        return
    require(old["sha256"] == PRIOR_GUARD, "Gestor desconocido o con cambios locales")
    preflight()
    health()
    backup = BASE / ("guard-" + PRIOR_GUARD + ".py")
    if not os.path.lexists(backup):
        put(backup, source=GUARD)
    require(inspect(backup) == old and inspect(GUARD) == old, "Revisar copia del gestor")
    try:
        put(GUARD, data=candidate.read_bytes(), mode=0o755)
        installed = inspect(GUARD)
        require(installed["sha256"] == target and installed["mode"] == 0o755,
                "Gestor instalado incorrecto")
        run(GUARD, "--help")
    except (OSError, ValueError, subprocess.SubprocessError):
        put(GUARD, source=backup)
        require(inspect(GUARD) == old, "Revisar restauración del gestor")
        raise


def preflight():
    run("systemctl", "is-active", UNIT)
    run("systemctl", "is-enabled", SERVICE)
    for prop in ("After", "Requires"):
        deps = run("systemctl", "show", SERVICE, "-p", prop, "--value").split()
        require(UNIT.encode() in deps, f"Falta {prop} de {UNIT}")
    args = run("systemctl", "show", SERVICE, "-p", "ExecStart", "--value")
    require(os.fsencode(WEB / "dashboard.py") in args, "Ruta del panel incompatible")


def health():
    run("systemctl", "is-active", SERVICE)
    html = run("curl", "-fsS", "--noproxy", "*", "--max-time", "50",
               "http://127.0.0.1:8080/")
    # Una lista puede llamarse «DNS operativo». Exigir los indicadores reales.
    markers = (b'<small>6 de 6 correctas</small>', b'</span>Panel de solo lectura</footer>',
               b'<span class="state ok">DNS operativo</span>')
    require(all(label in html for label in markers),
            "El panel no acredita DNS operativo y 6/6 en modo de solo lectura")
    status = json.loads(run(MENU, "status", "--json"))
    require(isinstance(status, dict) and type(status.get("schema_version")) is int
            and status["schema_version"] == 1 and status.get("engine") in ("pihole", "adguard")
            and all(isinstance(status.get(k), dict) for k in ("ports", "services", "resolution")),
            "Estado JSON incompleto")
    if "pending" in status:
        pending_state = status["pending"]
        require(isinstance(pending_state, dict)
                and all(pending_state.get(k) is False for k in ("dns", "firewall")),
                "Revisar cambios pendientes de DNS o cortafuegos")
    engine = "AdGuardHome" if status["engine"] == "adguard" else "pihole-FTL"
    for service in (engine, "unbound"):
        require(status["services"].get(service) == "active", f"Servicio inactivo: {service}")
    for layer in ("filter_dns", "unbound"):
        port = status["ports"].get(layer)
        require(type(port) is int and 1 <= port <= 65535, f"Puerto incorrecto: {layer}")
        value = status["resolution"].get(layer)
        require(isinstance(value, str), f"Sin respuesta DNS: {layer}")
        address = ipaddress.IPv4Address(value)
        require(address.is_global and not address.is_multicast, f"Respuesta DNS no utilizable: {layer}")
    require(status["ports"]["filter_dns"] != status["ports"]["unbound"], "Puertos DNS en conflicto")


def wait_panel():
    # La unidad Type=simple puede estar activa antes de abrir el puerto.
    for attempt in range(12):
        try:
            health()
            return
        except subprocess.CalledProcessError as exc:
            if exc.cmd[0] != "curl" or exc.returncode != 7 or attempt == 11:
                raise
            time.sleep(1)


def encode(files):
    return json.dumps({k: base64.b64encode(v).decode("ascii") for k, v in files.items()},
                      sort_keys=True).encode("ascii")


def decode(data, digest):
    """La huella del contenido se custodia fuera del equipo, aparte del archivo cifrado."""
    require(len(data) <= LIMIT and hashlib.sha256(data).hexdigest() == digest,
            "La copia no coincide con la huella de confianza")
    contents = json.loads(data)
    require(isinstance(contents, dict) and contents.keys() == FILES.keys(), "Contenido inesperado")
    return {name: base64.b64decode(contents[name], validate=True) for name in FILES}


def export():
    before = snapshot()
    data = encode({k: path.read_bytes() for k, path in FILES.items()})
    require(len(data) <= LIMIT and snapshot() == before, "Revisar copia o cambios simultáneos")
    print("SHA256 " + hashlib.sha256(data).hexdigest(), file=sys.stderr)
    sys.stdout.buffer.write(data)


def sources(root):
    require(root.is_absolute(), "Usa una ruta absoluta de root")
    trusted(root / "assets")
    for name in FILES:
        inspect(root / name)
    return {name: (root / name).read_bytes() for name in FILES}


def pending():
    paths = []
    for path in BASE.glob("*/state"):
        trusted(path.parent)
        value = path.read_text()
        if value in PENDING:
            paths.append(path.parent)
        else:
            require(value in ("accepted", "restored"), "Estado de operación desconocido")
    require(len(paths) <= 1, "Hay varias operaciones pendientes")
    return paths[0] if paths else None


def state(op, value):
    put(op / "state", data=value.encode())
    print(op.name, value, flush=True)


def unit(op):
    return "nexo-return-" + op.name


def stage(op, data):
    require(data.keys() == FILES.keys(), "Conjunto de archivos incompleto")
    compile(data["dashboard.py"], "dashboard.py", "exec")
    before = snapshot()
    target = {}
    for name, live in FILES.items():
        old, new = op / "backup" / name, op / "candidate" / name
        for path in (old, new):
            path.parent.mkdir(parents=True, exist_ok=True)
        put(old, source=live)
        require(inspect(old) == before[name], f"Cambio simultáneo: {name}")
        put(new, data=data[name], mode=0o755 if live == MENU else 0o644)
        target[name] = inspect(new)
    check_menu(op / "candidate" / "nexo-dns.sh")
    require(snapshot() == before, "Cambios simultáneos")
    return before, target

def manifest(op):
    return json.loads((op / "manifest").read_bytes())


def recover(op, startup=False):
    info = manifest(op)
    if startup:
        require(info["boot"] != boot_id(), "Operación en curso en este arranque")
    now = snapshot()
    previous = info["before"]
    # Comprobar la copia entera y la ausencia de cambios ajenos antes de parar el panel.
    for name in FILES:
        require(inspect(op / "backup" / name) == previous[name], f"Copia dañada: {name}")
        require(now[name] in (previous[name], info["target"][name]), f"Cambio ajeno: {name}")
    state(op, "recovering")
    if not startup:
        run("systemctl", "stop", SERVICE)
    for name in reversed(FILES):
        if now[name] != previous[name]:
            put(FILES[name], source=op / "backup" / name)
    require(snapshot() == previous, "Verificar restauración")
    # Al arrancar el panel espera esta unidad. Arrancarlo aquí produciría un ciclo.
    if not startup:
        run("systemctl", "reset-failed", SERVICE)
        run("systemctl", "start", SERVICE)
        wait_panel()
    state(op, "restored")


def apply(data, seconds):
    require(60 <= seconds <= 1800, "Plazo permitido: 60 a 1800 segundos")
    preflight()
    health()
    op = BASE / secrets.token_hex(8)
    op.mkdir(mode=0o700)
    before, target = stage(op, data)
    info = dict(before=before, target=target, boot=boot_id(), deadline=time.monotonic()+seconds)
    put(op / "manifest", data=json.dumps(info).encode())
    os.sync()
    run("systemd-run", "--quiet", "--unit=" + unit(op), "--on-active=%ds" % seconds,
        "--timer-property=AccuracySec=1s", "--property=TimeoutStartSec=5min",
        "--property=Type=oneshot", "--property=Restart=on-failure",
        "--property=RestartSec=15s", GUARD, "rollback", op.name)
    run("systemctl", "is-active", unit(op) + ".timer")
    state(op, "armed")
    try:
        require(snapshot() == before, "Cambio antes de instalar")
        for name, live in FILES.items():
            if target[name] != before[name]:
                put(live, source=op / "candidate" / name)
        require(snapshot() == target, "Actualización incompleta")
        run("systemctl", "restart", SERVICE)
        wait_panel()
        require(time.monotonic() < info["deadline"], "Plazo agotado durante la actualización")
        state(op, "deployed")
        print(f"Verifica desde la LAN antes de confirmar: sudo {GUARD} confirm {op.name}")
    except (OSError, ValueError, subprocess.SubprocessError):
        recover(op)
        raise


def confirm(op):
    info = manifest(op)
    require((op / "state").read_text() == "deployed" and info["boot"] == boot_id(),
            "No se puede confirmar esta operación")
    preflight()
    health()
    require(snapshot() == info["target"], "Cambió la instalación")
    run("systemctl", "is-active", unit(op) + ".timer")
    require(time.monotonic() + 5 < info["deadline"], "Plazo agotado")
    state(op, "accepted")
    run("systemctl", "stop", unit(op) + ".timer")


def dispatch(args):
    op = pending()
    if args.action == "status":
        if op:
            print(op.name, (op / "state").read_text())
        else:
            print("Sin actualización pendiente")
    elif args.action == "boot":
        if op:
            recover(op, startup=True)
    elif args.action in ("rollback", "confirm"):
        require(re.fullmatch("[0-9a-f]{16}", args.id), "Identificador incorrecto")
        requested = BASE / args.id
        if args.action == "rollback" and requested != op:
            require((requested / "state").read_text() in ("accepted", "restored"),
                    "Operación desconocida")
            return
        require(requested == op, "La operación no está pendiente")
        if args.action == "confirm":
            confirm(op)
        else:
            recover(op)
    else:
        require(not op, "Confirma o revierte la operación pendiente")
        if args.action == "export":
            require(not sys.stdout.isatty(), "Dirige la copia a una tubería privada")
            export()
        elif args.action == "restore":
            apply(decode(sys.stdin.buffer.read(LIMIT+1), args.sha256), args.seconds)
        else:
            apply(sources(args.source), args.seconds)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("install", "update-guard", "boot", "status", "export"):
        actions.add_parser(action)
    for action in ("confirm", "rollback"):
        actions.add_parser(action).add_argument("id")
    for action in ("apply", "restore"):
        sub = actions.add_parser(action)
        if action == "apply":
            sub.add_argument("source", type=Path)
        else:
            sub.add_argument("sha256")
        sub.add_argument("--seconds", type=int, default=900)
    args = parser.parse_args()
    require(os.geteuid() == 0, "Se necesita root")
    os.umask(0o077)
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C.UTF-8")
    trusted(BASE.parent)
    BASE.mkdir(mode=0o700, exist_ok=True)
    trusted(BASE)
    require(stat.S_IMODE(BASE.stat().st_mode) == 0o700, "Se requiere directorio privado")
    if args.action == "install":
        install()
        return
    if args.action == "update-guard":
        with lock(BASE / ".operation"), lock(LOCK):
            update_guard()
        return
    require(Path(__file__) == GUARD, "Utiliza la herramienta instalada")
    with lock(BASE / ".operation"), lock(LOCK):
        dispatch(args)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError) as exc:
        sys.exit(f"Actualización protegida: {exc}")
