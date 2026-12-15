#!/usr/bin/env python3
"""
dashboard.py - Panel web para Pi-hole o AdGuard Home + Unbound
Autor: nexo (Dark)
La versión de producto se consulta con nexo-dns.sh --version del mismo árbol.

Historial del panel:
v4.6 - Diagnósticos de zona raíz y confianza, más protección de AdGuard.
v4.5 - Verificaciones efectivas, instantáneas y plazo total de lectura HTTP.
v4.4 - Solo lectura por defecto, autenticación privada y conexiones limitadas.
v4.3 - Identidad visual compartida con el TUI y acento según el motor activo.
v4.2 - Sigue al motor activo: lee ENGINE de /etc/nexo-dns.conf y saca los
       datos de gravity.db o de AdGuardHome.yaml + querylog.json.
v4.1 - Alineado con nexo-dns.sh y endurecido para uso en red.

Uso:
    sudo python3 dashboard.py [--port 8080] [--host 0.0.0.0] [--auth usuario:password]
"""
import http.server
import subprocess
import re
import os
import sys
import argparse
import base64
import hmac
import html as html_lib
import io
import ipaddress
import json
import secrets
import urllib.parse
import socket
import threading
import stat
import time
from datetime import datetime, timedelta, timezone

# --- Utilidades de sistema ---
SUDO = [] if getattr(os, "geteuid", lambda: 1)() == 0 else ["sudo", "-n"]

NEXO_MENU = "/usr/local/bin/menu"
NEXO_LOCK = "/run/lock/nexo-dns.lock"
NEXO_CONF = "/etc/nexo-dns.conf"
UNBOUND_CONF = "/etc/unbound/unbound.conf.d/pi-hole.conf"
AGH_DIR = "/opt/AdGuardHome"
AGH_YAML = AGH_DIR + "/AdGuardHome.yaml"
AGH_LOG = AGH_DIR + "/data/querylog.json"
AGH_TAIL_BYTES = 4 * 1024 * 1024


def conf_value(key):
    """Lee una clave de /etc/nexo-dns.conf, que escribe nexo-dns.sh."""
    try:
        with open(NEXO_CONF, encoding="utf-8") as f:
            for line in f:
                name, sep, value = line.split("#", 1)[0].partition("=")
                if sep and name.strip() == key:
                    return value.strip()
    except OSError:
        pass
    return ""


def engine():
    """Que filtro manda: 'pihole' o 'adguard'. Lo normal es que lo diga el
    fichero de config; si no esta (instalacion vieja), se deduce de lo que
    haya instalado."""
    e = conf_value("ENGINE")
    if e in ("pihole", "adguard"):
        return e
    return "adguard" if os.path.isfile(AGH_YAML) else "pihole"


def engine_label(active_engine=None):
    return "AdGuard Home" if (active_engine or engine()) == "adguard" else "Pi-hole FTL"


def engine_svc(active_engine=None):
    return "AdGuardHome" if (active_engine or engine()) == "adguard" else "pihole-FTL"


def agh_dns_options():
    """Lee el bloque dns que escribe AdGuard. Otra sintaxis queda sin verificar."""
    options = {}
    in_dns, in_clients, seen_dns = False, False, False
    indent, key = None, None
    try:
        with open(AGH_YAML, encoding="utf-8") as f:
            for line in f:
                line = re.split(r"(^|\s+)#", line, maxsplit=1)[0].rstrip()
                if not line or line in ("---", "..."):
                    continue
                if not line[0].isspace():
                    section = re.fullmatch(r"([A-Za-z_]\w*):(?:\s+(.*))?", line)
                    if section is None:
                        if line.startswith("- ") and not in_dns:
                            continue
                        return None
                    in_dns = section[1] == "dns"
                    in_clients = section[1] == "clients"
                    if in_clients and section[2] not in (None, "{}", "null", "~"):
                        return None
                    if in_dns:
                        if seen_dns or section[2]:
                            return None
                        seen_dns = True
                    continue
                if in_clients:
                    upstream = re.fullmatch(r'''\s+(?:-\s+)?["']?upstreams["']?\s*:\s*(.*)''', line)
                    if upstream and not re.fullmatch(r"\[\s*\]|null|~", upstream[1]):
                        return None
                if not in_dns:
                    continue
                value = line.lstrip(" ")
                depth = len(line) - len(value)
                if indent is None:
                    indent = depth
                if not depth or depth < indent or value.startswith("\t"):
                    return None
                if depth == indent and not value.startswith("- "):
                    entry = re.fullmatch(r"([A-Za-z_]\w*):(?:\s+(.*))?", value)
                    if entry is None or entry[1] in options:
                        return None
                    key = entry[1]
                    options[key] = [entry[2] or ""]
                elif key is not None:
                    options[key].append(value)
                else:
                    return None
    except (OSError, UnicodeError):
        return None
    return options if seen_dns else None


def verify_upstream(uport, active_engine=None):
    if (active_engine or engine()) != "adguard":
        # El entorno del daemon puede prevalecer sobre el TOML y la CLI local.
        pid = run(SUDO + ["systemctl", "show", "-p", "MainPID", "--value", "pihole-FTL"])
        if pid.isascii() and pid.isdigit() and int(pid) > 0:
            try:
                with open("/proc/{}/environ".format(pid), "rb") as source:
                    if any(entry.startswith(b"FTLCONF_dns_upstreams=") for entry in source.read().split(b"\0")):
                        return None
            except OSError:
                return None
        raw = run(SUDO + ["pihole-FTL", "--config", "dns.upstreams"])
        target = "127.0.0.1#{}".format(uport)
        try:
            values = json.loads(raw)
        except ValueError:
            # Algunas versiones imprimen el array sin comillas. Solo se usa
            # la salida completa de la CLI, nunca una búsqueda en el TOML.
            item = r"[A-Za-z0-9._:#%/+-]+"
            plain = re.fullmatch(r"\[\s*(" + item + r"(?:\s*,\s*" + item + r")*)\s*\]", raw)
            if plain is None:
                return None
            values = [value.strip() for value in plain[1].split(",")]
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            return None
        return values == [target]

    options = agh_dns_options()
    if options is None or "upstream_dns" not in options:
        return None
    file_setting = options.get("upstream_dns_file", [""])
    if file_setting not in ([""], ['""'], ["''"], ["null"], ["~"]):
        # AdGuard da prioridad al archivo. Su contenido puede cambiar por separado.
        return None
    fallback = options.get("fallback_dns", [""])
    if len(fallback) > 1:
        return False
    if fallback[0] not in ("", "null", "~"):
        inline_list = re.fullmatch(r"\[(.*)\]", fallback[0])
        if inline_list is None:
            return None
        if inline_list[1].strip():
            return False
    values = options["upstream_dns"]
    target = "127.0.0.1:{}".format(uport)
    if not values[0] and all(value.startswith("- ") for value in values[1:]):
        return values[1:] in (["- " + target], ['- "{}"'.format(target)], ["- '{}'".format(target)])
    if re.fullmatch(r"\[\s*\]", values[0]):
        return False
    return None

def run(cmd):
    """Ejecuta una orden sin pasarla por un intérprete de shell."""
    try:
        out = subprocess.run(
            cmd, shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
            check=False,
        )
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return ""


def menu_supports_status_json():
    """Solo ejecuta el comando instalado por Nexo en una ruta administrada por root."""
    try:
        info = os.lstat(NEXO_MENU)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            return False
        if not info.st_mode & stat.S_IXUSR:
            return False
        parent = os.path.dirname(NEXO_MENU)
        while parent != os.path.dirname(parent):
            info = os.lstat(parent)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return False
            parent = os.path.dirname(parent)
        with open(NEXO_MENU, "rb") as source:
            header = source.read(4096).splitlines()
    except OSError:
        return False
    return (header[1:2] == ["# Gestionado por Nexo DNS como comando de menú.".encode("utf-8")]
            and b"# NEXO_STATUS_JSON=1" in header)


def read_nexo_status():
    if not menu_supports_status_json():
        return None
    raw = run(SUDO + [NEXO_MENU, "status", "--json"])
    if not raw or len(raw) > 16384:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        return None
    active_engine = data.get("engine")
    if active_engine not in ("pihole", "adguard"):
        return None
    ports, services, resolution = (data.get(key) for key in ("ports", "services", "resolution"))
    if not all(isinstance(item, dict) for item in (ports, services, resolution)):
        return None
    for role in ("filter_dns", "unbound"):
        port = ports.get(role)
        if type(port) is not int or not 1 <= port <= 65535:
            return None
        if role not in resolution or (resolution[role] is not None and not isinstance(resolution[role], str)):
            return None
    for service in (engine_svc(active_engine), "unbound"):
        if services.get(service) not in ("active", "inactive", "not_installed"):
            return None
    return data


def service_active(name):
    return run(SUDO + ["systemctl", "is-active", name]).strip() == "active"

def unbound_port():
    """Lee primero la configuración efectiva de Unbound, igual que el TUI."""
    try:
        with open(UNBOUND_CONF, encoding="utf-8") as f:
            config = f.read()
    except OSError:
        config = ""
    m = re.search(r'^\s*port:\s*(\d+)', config, re.M)
    if m and re.fullmatch(r"[0-9]{1,5}", m.group(1)) and 1 <= int(m.group(1)) <= 65535:
        return str(int(m.group(1)))
    port = conf_value("UNBOUND_PORT")
    return str(int(port)) if re.fullmatch(r"[0-9]{1,5}", port) and 1 <= int(port) <= 65535 else "5335"

def pihole_port():
    port = conf_value("PIHOLE_PORT")
    return str(int(port)) if re.fullmatch(r"[0-9]{1,5}", port) and 1 <= int(port) <= 65535 else "53"


def public_ipv4(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return ""
    return str(ip) if ip.is_global and not ip.is_multicast else ""


def dns_reply(name, server, port, *flags):
    cmd = ["dig", "-r", "+noall", "+comments", "+answer", "+time=2",
           "+tries=1", "-q", name, "-t", "A", "@{}".format(server), *flags]
    if port:
        cmd.extend(["-p", str(port)])
    output = run(cmd)
    status = re.search(r"^;; ->>HEADER<<- opcode: QUERY, status: ([A-Z]+),", output, re.M)
    flags_line = re.search(r"^;; flags: ([^;]+);", output, re.M)
    address = ""
    if status and status[1] == "NOERROR":
        for answer in re.finditer(r"^\S+\s+\d+\s+IN\s+A\s+([\d.]+)\s*$", output, re.M):
            address = public_ipv4(answer[1])
            if address:
                break
    return status[1] if status else None, flags_line[1].split() if flags_line else [], address


def dig_test(server, port=""):
    return dns_reply("google.com", server, port)[2]


def verify_dnssec(uport):
    status, flags, address = dns_reply("cloudflare.com", "127.0.0.1", uport,
                                       "+dnssec", "+adflag", "+nocdflag")
    if status is None:
        return None
    if status != "NOERROR" or "ad" not in flags or not address:
        return False
    status, _, _ = dns_reply("dnssec-failed.org", "127.0.0.1", uport,
                             "+dnssec", "+nocdflag")
    if status is None:
        return None
    if status != "SERVFAIL":
        return False
    # Sin validación el nombre debe resolver, o SERVFAIL podría ser un fallo de red.
    _, _, unchecked = dns_reply("dnssec-failed.org", "127.0.0.1", uport,
                                "+dnssec", "+cdflag")
    return True if unchecked else None

def count_gravity(active_engine=None):
    """Dominios bloqueados. Pi-hole los tiene en gravity; AdGuard hay que
    contarlos en los ficheros de filtros que se descarga."""
    if (active_engine or engine()) == "adguard":
        total = 0
        try:
            d = os.path.join(AGH_DIR, "data", "filters")
            for name in os.listdir(d):
                if not name.endswith(".txt"):
                    continue
                with open(os.path.join(d, name), encoding="utf-8",
                          errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if line and line[0] not in "!#":
                            total += 1
        except OSError:
            return "?"
        return str(total)
    return run(SUDO + [
        "pihole-FTL", "sqlite3", "/etc/pihole/gravity.db",
        "SELECT COUNT(*) FROM gravity;",
    ]).strip() or "?"

def list_adlists(active_engine=None):
    if (active_engine or engine()) == "adguard":
        filters = []
        entry = None
        in_filters = False
        try:
            with open(AGH_YAML, encoding="utf-8") as f:
                for line in f:
                    if re.match(r'^[A-Za-z_][A-Za-z0-9_]*:', line):
                        in_filters = line.startswith("filters:")
                        continue
                    if not in_filters:
                        continue
                    item = re.match(r'^[ \t]*-[ \t]+(.*)$', line)
                    if item:
                        entry = {}
                        filters.append(entry)
                        line = item.group(1)
                    field = re.match(r'^\s*(name|url|enabled):[ \t]*(.*)$', line)
                    if entry is not None and field:
                        key, value = field.groups()
                        value = value.strip()
                        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                            value = value[1:-1]
                        entry[key] = value
        except (OSError, UnicodeError):
            return None
        return ["{}|{}".format(row.get("name") or row["url"], row["url"])
                for row in filters if row.get("url")]
    try:
        sql = ("SELECT 'NEXO_LISTS' UNION ALL SELECT "
               "COALESCE(NULLIF(comment,''), address, '?') || '|' || COALESCE(address, '?') FROM adlist;")
        raw = run(SUDO + [
            "pihole-FTL", "sqlite3", "/etc/pihole/gravity.db", sql,
        ]).strip()
        lines = raw.splitlines()
        return lines[1:] if lines and lines[0] == "NEXO_LISTS" else None
    except Exception:
        return None

def listening_sockets():
    output = run(SUDO + ["ss", "-H", "-lntup"])
    sockets = []
    for line in output.splitlines():
        fields = line.split(None, 6)
        if len(fields) >= 6 and fields[0] in ("tcp", "udp"):
            host, _, port = fields[4].rpartition(":")
            process = fields[6] if len(fields) == 7 else ""
            sockets.append((fields[0], host.strip("[]").split("%", 1)[0], port, process))
    return sockets


def verify_unbound_listening(uport, sockets):
    # checkconf también carga los includes. ss contrasta lo que realmente abrió el proceso.
    interfaces = run(SUDO + ["unbound-checkconf", "-o", "interface"]).split()
    automatic = run(SUDO + ["unbound-checkconf", "-o", "interface-automatic"])
    if automatic == "yes" or any(
            not is_loopback_host(interface.split("@", 1)[0]) for interface in interfaces):
        return False
    protocols = set()
    unidentified = False
    for protocol, host, port, process in sockets:
        if re.search(r'\("unbound",pid=\d+,', process):
            if not is_loopback_host(host):
                return False
            if port == uport:
                protocols.add(protocol)
        elif port == uport and not process:
            unidentified = True
    if automatic == "no" and protocols == {"tcp", "udp"} and not unidentified:
        return True
    return None


def agh_client_count():
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=1)
    ips = set()
    found, incomplete = False, False
    for path in (AGH_LOG, AGH_LOG + ".1"):
        try:
            with open(path, "rb") as source:
                end = source.seek(0, os.SEEK_END)
                offset = max(0, end - AGH_TAIL_BYTES)
                source.seek(max(0, offset - 1))
                tail = source.read(end - offset + bool(offset))
        except FileNotFoundError:
            continue
        except OSError:
            return "?"
        found = True
        if offset:
            # Descarta solo la primera línea si quedó cortada por el seek.
            _, _, tail = tail.partition(b"\n")
        covers_cutoff = False
        for line in tail.splitlines():
            try:
                item = json.loads(line)
                stamp = item["T"]
                if not isinstance(stamp, str):
                    continue
                # AdGuard escribe RFC 3339 con hasta 9 decimales. Python 3.8
                # requiere una fracción de 3 o 6 dígitos y no reconoce Z.
                stamp = re.sub(r"\.(\d+)", lambda m: "." + m[1].ljust(6, "0")[:6], stamp)
                when = datetime.fromisoformat(stamp[:-1] + "+00:00" if stamp.endswith("Z") else stamp)
                if when.tzinfo is None:
                    continue
                if when < cutoff:
                    covers_cutoff = True
                elif when <= now:
                    ip = item["IP"]
                    if isinstance(ip, str):
                        ips.add(ipaddress.ip_address(ip))
            except (KeyError, TypeError, ValueError, RecursionError):
                continue
        incomplete |= bool(offset) and not covers_cutoff
    if not found:
        return "?"
    return "{}{}".format(len(ips), "+" if incomplete else "")

def clients_24h(active_engine=None):
    """Cuantos clientes usan de verdad este DNS. Si son muy pocos, casi seguro
    el router sigue repartiendo su propio DNS y esto esta de adorno."""
    if (active_engine or engine()) == "adguard":
        return agh_client_count()
    sql = ("SELECT COUNT(DISTINCT client) FROM query_storage "
           "WHERE timestamp > strftime('%s','now','-1 day');")
    n = run(SUDO + [
        "pihole-FTL", "sqlite3", "/etc/pihole/pihole-FTL.db", sql,
    ]).strip()
    return n if n.isdigit() else "?"

def verify(active_engine=None, pport=None, uport=None):
    active_engine = active_engine or engine()
    uport = uport or unbound_port()
    pport = pport or pihole_port()
    # root.hints puede venir del paquete dns-root-data o descargarse aparte
    hints_ok = any(
        os.path.isfile(p) and os.path.getsize(p) > 0
        for p in ("/usr/share/dns/root.hints",
                  "/var/lib/unbound/root.hints",
                  "/etc/unbound/root.hints")
    )
    sockets = listening_sockets()
    tcp_ports = {port for protocol, _, port, _ in sockets if protocol == "tcp"}
    udp_ports = {port for protocol, _, port, _ in sockets if protocol == "udp"}
    listening_ports = tcp_ports & udp_ports
    filtro = "AdGuard" if active_engine == "adguard" else "Pi-hole"
    return {
        "Puerto {} ({})".format(pport, filtro): pport in listening_ports,
        "Puerto {} (Unbound)".format(uport): uport in listening_ports,
        "Unbound solo en localhost": verify_unbound_listening(uport, sockets),
        "Upstream = Unbound": verify_upstream(uport, active_engine),
        "DNSSEC rechaza firmas rotas": verify_dnssec(uport),
        "Root hints": hints_ok,
    }

def restart():
    lock_fd = None
    try:
        # Mismo flock que el TUI: adquirirlo antes de leer el motor activo.
        # Sin soporte o permisos para el bloqueo, no se reinicia nada.
        import fcntl
        lock_fd = os.open(NEXO_LOCK, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o644)
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            return False
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for service in ("unbound", engine_svc()):
            result = subprocess.run(SUDO + ["systemctl", "restart", service],
                                    shell=False, capture_output=True, timeout=15,
                                    check=False)
            if result.returncode:
                return False
        return True
    except (ImportError, OSError, subprocess.SubprocessError):
        return False
    finally:
        if lock_fd is not None:
            os.close(lock_fd)

# --- Recoleccion de datos ---
def collect():
    status = read_nexo_status()
    if status is not None:
        active_engine = status["engine"]
        pport = str(status["ports"]["filter_dns"])
        uport = str(status["ports"]["unbound"])
        filter_active = status["services"][engine_svc(active_engine)] == "active"
        unbound_active = status["services"]["unbound"] == "active"
        dns_filter = public_ipv4(status["resolution"]["filter_dns"])
        dns_unbound = public_ipv4(status["resolution"]["unbound"])
    else:
        active_engine = engine()
        pport, uport = pihole_port(), unbound_port()
        filter_active = service_active(engine_svc(active_engine))
        unbound_active = service_active("unbound")
        dns_filter = dig_test("127.0.0.1", pport)
        dns_unbound = dig_test("127.0.0.1", uport)
    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "engine": active_engine,
        "engine_label": engine_label(active_engine),
        "filter_port": pport,
        "unbound_port": uport,
        "from_menu": status is not None,
        "pihole": filter_active,
        "unbound": unbound_active,
        "dns_pihole": dns_filter,
        "dns_unbound": dns_unbound,
        "gravity": count_gravity(active_engine),
        "clients": clients_24h(active_engine),
        "adlists": list_adlists(active_engine),
        "verify": verify(active_engine, pport, uport),
    }

# --- HTML / CSS ---
CSS = """
:root{color-scheme:dark;--bg:#0a111d;--surface:#111e2e;--edge:#29394d;--text:#eff5fd;
--muted:#adc0d5;--blue:#6cdaf4;--filter:#ff8692;--ok:#63e6b0;--bad:#ff909e;--warn:#ffd084}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 "Segoe UI",system-ui,sans-serif}
.engine-adguard{--filter:#82df95}
main{max-width:1140px;margin:auto;padding:28px 28px 44px}
header,.row,.item,.pair,footer,.controls{display:flex;align-items:center;gap:12px}
header,.row,.item,footer{justify-content:space-between}
header{border-bottom:1px solid var(--edge);padding-bottom:20px}
h1,h2,h3,p{margin:0}
h1{font-size:30px;letter-spacing:-1px;line-height:1.2;margin-bottom:6px}
h2{font-size:18px;letter-spacing:-.3px}
h3{font-size:22px;letter-spacing:-.5px}
.brand{font-size:21px;font-weight:700;letter-spacing:-.7px}
.brand img{width:40px;height:40px}
small,p,footer,.sub{color:var(--muted);font-size:14px}
.controls{flex-wrap:wrap}
a,button{color:var(--blue);font:inherit;text-decoration:none;cursor:pointer}
button,.link{padding:7px 14px;border-radius:8px;background:var(--surface);border:1px solid var(--edge);font-size:14px}
a:hover,button:hover{text-decoration:underline}
:focus-visible{outline:3px solid var(--blue);outline-offset:4px}
.intro{margin:28px 0 20px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-bottom:18px}
section,.metrics{background:var(--surface);border:1px solid var(--edge);border-radius:16px;min-width:0}
section{padding:22px 24px}
.service{border-top:3px solid var(--accent)}
.filter{--accent:var(--filter)}
.resolver{--accent:var(--blue)}
.eyebrow{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:1.6px;color:var(--accent)}
.mark{height:46px;width:36px;object-fit:contain}
.wordmark{display:block;width:146px;max-width:100%;height:46px;object-fit:contain;object-position:left}
.stats{border-top:1px solid var(--edge);margin-top:18px;padding-top:14px;display:grid;grid-template-columns:1fr 1.65fr;gap:12px}
strong{display:block;font-size:17px;font-weight:600;font-variant-numeric:tabular-nums}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}
.state{display:inline-flex;align-items:center;gap:7px;font-size:14px;font-weight:600;white-space:nowrap}
.state:before{content:"";width:8px;height:8px;border-radius:50%;background:currentColor}
.metrics{display:grid;grid-template-columns:repeat(3,1fr);padding:18px 0;margin-bottom:18px}
.metrics div{padding:0 24px}
.metrics div+div{border-left:1px solid var(--edge)}
.metrics strong{font-size:26px;letter-spacing:-.6px}
.item{padding:12px 0;border-top:1px solid var(--edge);font-size:14px;overflow-wrap:anywhere}
.item:last-child{padding-bottom:0}
.title{margin-bottom:15px}
.list{max-height:310px;overflow:auto}
.list .item{display:block}
.list small{display:block;margin-top:3px;font-size:13px}
.hint{margin:0 0 18px;color:var(--warn)}
footer{flex-wrap:wrap;font-size:13px}
details{margin:16px 0}summary{cursor:pointer;color:var(--warn)}details p{margin:12px 0}
@media(max-width:760px){
main{padding:18px 14px}.grid{grid-template-columns:1fr;gap:12px}
header,.intro{align-items:flex-start;flex-direction:column}.intro{margin:20px 0 14px}
section{padding:17px}.metrics div{padding:0 12px}.metrics strong{font-size:20px}
.metrics small{font-size:12px}h1{font-size:26px}.item{gap:8px}.wordmark{width:125px}
.controls{gap:8px}.pair{gap:8px}.state{font-size:13px}
}
@media(max-width:390px){.metrics{display:block;padding:6px 16px}.metrics div{display:flex;align-items:center;justify-content:space-between;padding:5px 0}.metrics div+div{border:0}.service .row{flex-wrap:wrap}}
"""

REFRESH = 15


def esc(value):
    return html_lib.escape(str(value), quote=True)


def metric(value):
    text = str(value)
    if re.fullmatch(r"[0-9]{1,18}", text):
        return format(int(text), ",").replace(",", " ")
    return text if re.fullmatch(r"[0-9]{1,18}\+", text) else "Sin datos"


def render_html(data, age=0, refresh=None):
    refresh = REFRESH if refresh is None else refresh
    adguard = data.get("engine") == "adguard"
    engine_key = "adguard" if adguard else "pihole"
    checks = data["verify"]
    passed = sum(v is True for v in checks.values())
    complete = bool(checks) and passed == len(checks)
    running = data["pihole"] and data["unbound"]
    resolved = bool(data.get("dns_pihole") and data.get("dns_unbound"))
    if not running:
        summary, tone = "Servicio inactivo", "bad"
    elif not resolved:
        summary, tone = "Resolución sin confirmar", "warn"
    elif any(v is False for v in checks.values()):
        summary, tone = "Revisar configuración", "bad"
    elif not complete:
        summary, tone = "Verificación parcial", "warn"
    else:
        summary, tone = "DNS operativo", "ok"

    def service(key, role, logo, port):
        active = data[key]
        answer = data.get("dns_" + key)
        state = "Activo" if active else "Inactivo"
        css = "ok" if active else "bad"
        reply = esc(answer) if answer else '<span class="warn">Sin confirmar</span>'
        return f"""<section class="service {role}">
        <div class="row"><div>{logo}</div><span class="state {css}">{state}</span></div>
        <div class="stats"><div><small>Puerto DNS</small><strong>{esc(port)}</strong></div>
        <div><small>Respuesta IPv4</small><strong>{reply}</strong></div></div></section>"""

    name = "AdGuard Home" if adguard else "Pi-hole"
    icon = "" if adguard else '<img class="mark" src="/pihole.svg" alt="">'
    left = f'<div class="eyebrow">01 · Filtro</div><div class="pair">{icon}<h3>{name}</h3></div>'
    right = ('<div class="eyebrow">02 · Resolución recursiva</div>'
             '<img class="wordmark" src="/unbound.svg" alt="Unbound">')
    cards = (service("pihole", "filter", left, data.get("filter_port", "—")) +
             service("unbound", "resolver", right, data.get("unbound_port", "—")))
    rows = []
    for label, value in checks.items():
        css, result = (("warn", "Sin verificar") if value is None else
                       ("ok", "Correcto") if value else ("bad", "Error"))
        title = {"Root hints": "Servidores raíz", "Upstream = Unbound": "Filtro conectado a Unbound"}.get(label, label)
        rows.append(f'<div class="item"><span>{esc(title)}</span><span class="state {css}">{result}</span></div>')
    lists = []
    for entry in data["adlists"] or []:
        label, _, url = str(entry).partition("|")
        # No publicar rutas, credenciales ni parámetros de suscripciones privadas.
        try:
            host = urllib.parse.urlsplit(url).hostname or ""
        except ValueError:
            host = ""
        if "://" in label or not label:
            label, host = host or "Lista sin nombre", ""
        detail = f"<small>{esc(host)}</small>" if host else ""
        lists.append(f'<div class="item">{esc(label)}{detail}</div>')
    count = len(lists) if data["adlists"] is not None else "Sin datos"
    hint = ""
    if str(data["clients"]) in ("0", "1", "2"):
        hint = '<p class="hint">Pocos clientes visibles. Si esperabas más, revisa el DNS que entrega el router por DHCP.</p>'
    action = "Panel de solo lectura"
    if ALLOW_RESTART:
        action = f"""<details><summary>Administrar servicios</summary>
        <p>Reiniciar Unbound y {name} interrumpe el DNS temporalmente.</p>
        <form method="post" action="/restart">
        <input type="hidden" name="csrf_token" value="{esc(CSRF_TOKEN)}">
        <button type="submit">Reiniciar servicios</button></form></details>"""
    refresh_tag = f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else ""
    controls = (f'<small>Cada {int(refresh)} s</small><a class="link" href="/?pausa=1">Pausar</a>'
                if refresh else '<small>En pausa</small><a class="link" href="/">Reanudar</a>')
    metric_name = "Reglas en archivos" if adguard else "Entradas de Gravity"
    source = "Menú JSON" if data.get("from_menu") else "Lectura local"
    return f"""<!doctype html><html lang="es"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Estado DNS · Nexo DNS</title><link rel="icon" href="/logo.svg">{refresh_tag}
    <style>{CSS}</style></head><body class="engine-{engine_key}"><main>
    <header><div class="pair brand"><img src="/logo.svg" alt="">Nexo DNS</div>
    <div class="controls">{controls}<a class="link" href="{'/' if refresh else '/?pausa=1'}">Actualizar</a></div></header>
    <div class="row intro"><div><h1>Estado de la red</h1>
    <p>Instantánea · {esc(data['timestamp'])} · hace {int(age)} s</p></div>
    <span class="state {tone}">{summary}</span></div>
    <div class="grid">{cards}</div>
    <div class="metrics"><div><small>{metric_name}</small><strong>{metric(data['gravity'])}</strong></div>
    <div><small>Clientes en 24 h</small><strong>{metric(data['clients'])}</strong></div>
    <div><small>Listas configuradas</small><strong>{count}</strong></div></div>{hint}
    <div class="grid"><section><div class="row title"><h2>Verificaciones</h2>
    <small>{passed} de {len(checks)} correctas</small></div>{''.join(rows) or '<p>Sin datos</p>'}</section>
    <section><div class="row title"><h2>Listas de bloqueo</h2></div>
    <div class="list">{''.join(lists) or '<p>Sin listas visibles</p>'}</div></section></div>
    <footer><span>{source} · Caché de {BoundedHTTPServer.snapshot_ttl} s</span>{action}</footer>
    </main></body></html>"""


# --- Autenticacion basica ---
AUTH_USER = None
AUTH_PASS = None
ALLOW_RESTART = False
CSRF_TOKEN = secrets.token_urlsafe(32)

def check_auth(headers):
    if AUTH_USER is None and AUTH_PASS is None:
        return True
    if AUTH_USER is None or AUTH_PASS is None:
        return False
    auth = headers.get("Authorization", "")
    if not auth.startswith("Basic "):
        return False
    try:
        decoded = base64.b64decode(auth[6:]).decode()
        user, _, pwd = decoded.partition(":")
        # compare_digest y no ==: el operador normal corta en cuanto encuentra
        # un byte distinto, y ese tiempo distinto se mide. Con --host 0.0.0.0
        # el panel queda expuesto y la contrasena se puede sacar a base de
        # cronometrar respuestas, caracter a caracter.
        # Los dos compare_digest se evaluan siempre —sin cortocircuito— para no
        # filtrar por tiempo si lo que falla es el usuario o la contrasena.
        ok_user = hmac.compare_digest(user.encode(), AUTH_USER.encode())
        ok_pass = hmac.compare_digest(pwd.encode(), AUTH_PASS.encode())
        return ok_user & ok_pass
    except Exception:
        return False

def csrf_valid(body):
    """Valida el token de acciones que cambian el sistema."""
    try:
        tokens = urllib.parse.parse_qs(body, strict_parsing=True)["csrf_token"]
        if len(tokens) != 1:
            return False
        token = tokens[0]
    except (KeyError, ValueError, IndexError):
        return False
    return hmac.compare_digest(token.encode(), CSRF_TOKEN.encode())

def same_origin(headers):
    """Rechaza peticiones POST enviadas desde otro sitio web."""
    origin = headers.get("Origin")
    if not origin:
        return True
    try:
        parsed = urllib.parse.urlsplit(origin)
        return (parsed.scheme in ("http", "https") and not parsed.username
                and parsed.netloc == headers.get("Host", ""))
    except ValueError:
        return False

def is_loopback_host(host):
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_host_authority(value):
    if not re.fullmatch(r"(?:[A-Za-z0-9_.-]+|\[[A-Za-z0-9:.%_-]+\])(?::[0-9]+)?", value):
        return None
    try:
        authority = urllib.parse.urlsplit("//" + value)
        if authority.hostname and authority.port != 0:
            return authority.hostname.lower(), authority.port
    except ValueError:
        pass
    return None


# --- Servidor HTTP ---
class DeadlineReader(io.RawIOBase):
    """Aplica el mismo plazo a cada lectura del socket, incluso dentro del búfer."""

    def __init__(self, connection, timeout):
        super().__init__()
        self.connection = connection
        self.deadline = time.monotonic() + timeout

    def readable(self):
        return True

    def readinto(self, buffer):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("Plazo de lectura agotado")
        previous = self.connection.gettimeout()
        try:
            self.connection.settimeout(remaining)
            return self.connection.recv_into(buffer)
        finally:
            self.connection.settimeout(previous)


class BoundedHTTPServer(http.server.ThreadingHTTPServer):
    """Panel privado: acota conexiones y tiempo de lectura; no servidor público."""
    daemon_threads = True
    request_queue_size = 16
    read_timeout = 5
    snapshot_ttl = 10

    def __init__(self, address, handler, max_connections=16):
        self.slots = threading.BoundedSemaphore(max_connections)
        self._snapshot_lock = threading.Lock()
        self._snapshot = None
        self.allowed_hosts = {address[0].lower()}
        if is_loopback_host(address[0]):
            self.allowed_hosts.update({"localhost", "127.0.0.1", "::1"})
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(address, handler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(self.read_timeout)
        return connection, address

    def get_snapshot(self):
        with self._snapshot_lock:
            now = time.monotonic()
            if self._snapshot is None or now - self._snapshot[1] >= self.snapshot_ttl:
                data = collect()
                self._snapshot = now, time.monotonic(), data
            started, _, data = self._snapshot
            return data, int(time.monotonic() - started)

    def restart_services(self):
        with self._snapshot_lock:
            self._snapshot = None
            return restart()

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def read_auth_file(path):
    """Credenciales fuera de argv; fichero regular, privado y del usuario actual."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, encoding="utf-8") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("El archivo de autenticación debe tener permisos 600")
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise ValueError("El archivo debe pertenecer al usuario que ejecuta el panel")
        value = source.read(4097).rstrip("\r\n")
        if len(value) > 4096 or "\n" in value or ":" not in value:
            raise ValueError("Formato de autenticación no válido")
        user, password = value.split(":", 1)
        if not user or not password:
            raise ValueError("Usuario y contraseña no pueden estar vacíos")
        return user, password


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "nexo-dns"
    sys_version = ""

    def setup(self):
        super().setup()
        self.rfile.close()
        self.rfile = io.BufferedReader(DeadlineReader(self.connection, self.server.read_timeout))

    def trusted_host(self):
        # Evita DNS rebinding: Origin no basta si el Host también es del atacante.
        values = self.headers.get_all("Host", [])
        if len(values) != 1:
            return False
        authority = parse_host_authority(values[0])
        if authority is None:
            return False
        host, port = authority
        return (port in (None, self.server.server_port) and host in self.server.allowed_hosts
                or port is not None and values[0].lower() in self.server.allowed_hosts)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", (
            "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        ))
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        super().end_headers()

    def _deny(self):
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="nexo-dns", charset="UTF-8"')
        self.end_headers()

    def do_GET(self):
        if not self.trusted_host():
            self.send_error(403, "Host no autorizado")
            return
        if not check_auth(self.headers):
            self._deny()
            return

        if self.path in ("/logo.svg", "/pihole.svg", "/unbound.svg"):
            try:
                path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", self.path[1:])
                with open(path, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "image/svg+xml")
                self.end_headers()
                self.wfile.write(data)
            except Exception:
                self.send_response(404)
                self.end_headers()
            return
        if self.path == "/restart":
            # Reiniciar es una accion con efecto: solo por POST, nunca por GET.
            self.send_response(302)
            self.send_header("Location", "/")
            self.end_headers()
            return
        if self.path not in ("/", "/?pausa=1"):
            self.send_error(404)
            return
        data, age = self.server.get_snapshot()
        html = render_html(data, age, 0 if self.path == "/?pausa=1" else REFRESH)
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(html.encode())

    def do_POST(self):
        if not self.trusted_host():
            self.send_error(403, "Host no autorizado")
            return
        if not check_auth(self.headers):
            self._deny()
            return
        if self.path == "/restart":
            if not ALLOW_RESTART:
                self.send_error(403, "Panel de solo lectura")
                return
            lengths = self.headers.get_all("Content-Length", [])
            if "Transfer-Encoding" in self.headers or len(lengths) != 1:
                self.send_error(400, "Solicitud no valida")
                return
            try:
                length = int(lengths[0])
            except ValueError:
                length = 0
            if length <= 0 or length > 4096:
                self.send_error(400, "Solicitud no valida")
                return
            if not same_origin(self.headers):
                self.send_error(403, "Solicitud rechazada")
                return
            raw_body = self.rfile.read(length)
            if len(raw_body) != length:
                self.send_error(400, "Solicitud no valida")
                return
            try:
                body = raw_body.decode("utf-8")
            except UnicodeDecodeError:
                self.send_error(400, "Solicitud no valida")
                return
            if not csrf_valid(body):
                self.send_error(403, "Solicitud rechazada")
                return
            if not self.server.restart_services():
                self.send_error(503, "No se pudo reiniciar: otra operacion, bloqueo sin acceso o fallo del servicio; revisa el TUI")
                return
            self.send_response(302)
            self.send_header("Location", "/")
            self.end_headers()
            return
        self.send_response(405)
        self.end_headers()

    def log_message(self, *a):
        pass

def main():
    ap = argparse.ArgumentParser(description="nexo-dns - panel web")
    ap.add_argument("--host", default="127.0.0.1", help="Host (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8080, help="Puerto (default: 8080)")
    ap.add_argument("--auth", help="Autenticacion basica: usuario:password")
    ap.add_argument("--auth-file", help="Archivo privado (600) con usuario:contraseña")
    ap.add_argument("--allowed-host", action="append", default=[],
                    help="Nombre DNS o IP autorizado en Host, con puerto opcional; repetible")
    ap.add_argument("--allow-restart", action="store_true", help="Habilita reinicios (por defecto: solo lectura)")
    ap.add_argument(
        "--allow-unauthenticated", action="store_true",
        help="Permite escuchar fuera de localhost sin autenticacion (peligroso)",
    )
    ap.add_argument("--refresh", type=int, choices=(15, 30, 60, 120), default=15,
                    help="Intervalo de actualización del panel en segundos")
    args = ap.parse_args()
    global REFRESH
    REFRESH = args.refresh

    global AUTH_USER, AUTH_PASS, ALLOW_RESTART
    ALLOW_RESTART = args.allow_restart
    if not 1 <= args.port <= 65535:
        ap.error("Puerto fuera de rango")
    if args.host in ("0.0.0.0", "::") and not args.allowed_host:
        ap.error("Una escucha global exige --allowed-host con la IP o nombre usado para acceder")
    allowed_hosts = set()
    for value in args.allowed_host:
        authority = parse_host_authority(value)
        if authority:
            host, port = authority
            allowed_hosts.add(host if port is None else value.lower())
        else:
            try:
                ipaddress.IPv6Address(value)
            except ValueError:
                ap.error("--allowed-host requiere un nombre DNS o IP; usa [IPv6]:puerto si añades puerto")
            allowed_hosts.add(value.lower())
    if args.auth and args.auth_file:
        ap.error("Usa --auth o --auth-file, no ambos")
    if args.auth_file:
        try:
            AUTH_USER, AUTH_PASS = read_auth_file(args.auth_file)
        except (OSError, ValueError):
            ap.error("Archivo de autenticación inválido: debe ser privado, propio y contener usuario:contraseña")
    if args.auth:
        if ":" not in args.auth:
            print("Error: --auth debe ser usuario:password")
            sys.exit(1)
        AUTH_USER, AUTH_PASS = args.auth.split(":", 1)
        if not AUTH_USER or not AUTH_PASS:
            ap.error("Usuario y contraseña no pueden estar vacíos")
        print("Autenticacion basica habilitada para el usuario: {}".format(AUTH_USER))
    if AUTH_USER is None and not is_loopback_host(args.host) and not args.allow_unauthenticated:
        print("Error: el panel no se expondra a la red sin autenticacion.")
        print("       Usa --auth-file /ruta/privada/auth o, bajo tu responsabilidad,")
        print("       --allow-unauthenticated.")
        sys.exit(2)

    if not is_loopback_host(args.host):
        print("AVISO: Basic Auth no cifra el trafico. Usa Tailscale o un proxy HTTPS.")

    with BoundedHTTPServer((args.host, args.port), Handler) as httpd:
        httpd.allowed_hosts.update(allowed_hosts)
        print("Dashboard en http://{}:{}".format(args.host, args.port))
        if args.host == "0.0.0.0":
            print("  Accede desde: http://<IP-del-servidor>:{}".format(args.port))
        print("Ctrl+C para detener")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nDetenido.")

if __name__ == "__main__":
    main()
