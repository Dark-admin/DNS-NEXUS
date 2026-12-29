"""Recoge una fase en el laboratorio VMware con Pi-hole. No instala ni reinicia."""
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import urllib.request

from tools import release as r, rollback as rb


def command(*args):
    return subprocess.check_output(args, timeout=60, cwd="/tmp", text=True,
                                   env=dict(os.environ, LC_ALL="C.UTF-8", NO_COLOR="1")).strip()


def require(ok, name):
    if not ok:
        raise ValueError("Falló la comprobación de " + name)


def check_health(health, phase):
    summary = "Pruebas DNS correctas" if phase in ("updated", "rebooted") else "Todo correcto"
    for text in ("firma válida aceptada", "dnssec-failed.org rechazado", summary):
        require(text in health, text)


def measure(phase, expected):
    require(command("systemd-detect-virt") == "vmware", "VMware")
    for service in ("pihole-FTL", "unbound", "dns-nexus-panel", "nexo-dns-firewall"):
        require(command("systemctl", "is-active", service) == "active", service)
        require(command("systemctl", "is-enabled", service) == "enabled", service)
    menu = Path("/usr/local/bin/menu")
    alias = menu.with_name("menú")
    require(os.readlink(alias) == "menu", "enlace del menú")
    for entry in (menu, alias):
        require(command(str(entry), "--version") == expected, "versión instalada")
    status = json.loads(command("sudo", "-n", str(menu), "status", "--json"))
    require(status["schema_version"] == 1 and status["engine"] == "pihole"
            and status["ports"]["filter_dns"] == 53 and status["ports"]["unbound"] == 5335,
            "estado JSON")
    for port in ("53", "5335"):
        for transport in ("+tcp", "+notcp"):
            answer = command("dig", "-r", "@127.0.0.1", "-p", port, transport,
                             "example.org", "A", "+short", "+time=5", "+tries=2")
            require(any(line[:1].isdigit() for line in answer.splitlines()), transport)
    health = command("sudo", "-n", str(menu), "health")
    check_health(health, phase)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = "http://127.0.0.1:8080/"
    with opener.open(url, timeout=60) as response:
        html = response.read().decode()
    for text in ("6 de 6 correctas", "Panel de solo lectura", "DNS operativo"):
        require(text in html, text)
    root = Path("/usr/local/share/nexo-dns")
    panel = root / "dashboard.py"
    for name in ("pihole.svg", "unbound.svg", "logo.svg"):
        with opener.open(url + name, timeout=15) as response:
            require(response.read() == (root / "assets" / name).read_bytes(), name)
    state = {"unit": command("systemctl", "cat", "dns-nexus-panel")}
    unit = Path("/etc/systemd/system/dns-nexus-panel.service")
    for path in [menu, alias, panel, unit] + sorted((root / "assets").iterdir()):
        info = path.lstat()
        require(path == alias or stat.S_ISREG(info.st_mode), str(path))
        value = os.readlink(path) if path == alias else rb.digest(path.read_bytes())
        state[str(path)] = [info.st_mode, info.st_uid, info.st_gid, value]
    return dict(phase=phase, boot=rb.digest(Path("/proc/sys/kernel/random/boot_id").read_bytes()),
                state=rb.digest(rb.canonical(state)), menu=state[str(menu)][-1],
                panel=state[str(panel)][-1], checks=dict.fromkeys(rb.CHECKS, True))


def record(phase, directory, backup, journal):
    sha = command("git", "-C", str(Path.cwd()), "rev-parse", "HEAD")
    _, raw = r.metadata(directory, sha)
    meta = json.loads(raw)
    identity = dict(schema=rb.SCHEMA, commit=sha,
                    zip_sha256=meta["assets"][r.ZIP], backup_sha256=rb.digest(backup.read_bytes()))
    require(backup.stat().st_size > 0, "respaldo")
    if phase == "before":
        require(not journal.exists(), "carpeta nueva de evidencia")
        report = dict(identity, phases=[])
    else:
        report = json.loads(journal.read_bytes())
        require(all(report[k] == v for k, v in identity.items()), "continuidad del ensayo")
    rows = report["phases"]
    require([row["phase"] for row in rows] == list(rb.PHASES[:rb.PHASES.index(phase)]),
            "orden de fases")
    version = r.TAG[1:] if phase in ("updated", "rebooted") else "4.7"
    rows.append(measure(phase, "nexo-dns " + version))
    if phase == rb.PHASES[-1]:
        prefix = r.ZIP[:-4] + "/"
        rb.validate(report, sha, identity["zip_sha256"], meta["files"][prefix + "nexo-dns.sh"],
                    meta["files"][prefix + "dashboard.py"])
    temp = journal.with_suffix(".tmp")
    with temp.open("xb") as output:
        output.write(rb.canonical(report))
    temp.replace(journal)
    print("Fase verificada", phase, rows[-1]["state"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=rb.PHASES)
    parser.add_argument("directory", type=Path)
    parser.add_argument("backup", type=Path)
    parser.add_argument("journal", type=Path)
    args = parser.parse_args()
    record(args.phase, args.directory, args.backup, args.journal)
