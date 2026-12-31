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
from concurrent.futures import ThreadPoolExecutor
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
import tempfile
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
AGH_REPORT = "/run/nexo-dns-adguard-lists.json"
PRIVATE_LAN = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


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


def read_nexo_audit(active_engine):
    """Conservar solo estados comprobados. El código 1 también puede traer un informe."""
    if not menu_supports_status_json():
        return None
    try:
        result = subprocess.run(SUDO + [NEXO_MENU, "audit", "--json"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=10, check=False)
        if result.returncode not in (0, 1) or len(result.stdout) > 16384:
            return None
        data = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        return None
    if (not isinstance(data, dict) or type(data.get("schema_version")) is not int
            or data["schema_version"] != 1 or data.get("engine") != active_engine):
        return None
    checks, summary = data.get("checks"), data.get("summary")
    required = {"dns_services", "dns_resolution", "unbound_config", "unbound_sockets",
                "firewall_loaded", "external_checks"}
    if not isinstance(checks, dict) or not required.issubset(checks) or not isinstance(summary, dict):
        return None
    states = {}
    for key, item in checks.items():
        if (not isinstance(item, dict) or not isinstance(item.get("message"), str)
                or item.get("state") not in ("pass", "fail", "warn", "info", "unknown")):
            return None
        states[key] = item["state"]
    for key, state in (("failures", "fail"), ("warnings", "warn")):
        if type(summary.get(key)) is not int or summary[key] != list(states.values()).count(state):
            return None
    if bool(result.returncode) != bool(summary["failures"]):
        return None
    return states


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
    return dns_probe(name, server, port, *flags)[:3]


def dns_probe(name, server, port, *flags):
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
    elapsed = re.search(r"^;; Query time: ([0-9]{1,5}) msec\s*$", output, re.M)
    return (status[1] if status else None, flags_line[1].split() if flags_line else [],
            address, int(elapsed[1]) if elapsed and address else None)


def dns_latency(port):
    return dns_probe("google.com", "127.0.0.1", port, "+stats")[3]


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

# El servidor directo vive entre peticiones. El recolector aislado termina tras
# cada muestra y solo comparte este índice privado, nunca el JSON de la web.
_FILTER_INDEX = {}


def filter_signature(info):
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Se esperaba una lista regular")
    # En Windows ctime puede ser creación en stat y cambio en fstat.
    change = info.st_ctime_ns if os.name == "posix" else 0
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, change]


def count_filter_file(path, signature):
    def opener(name, flags):
        return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))

    with open(path, encoding="utf-8", errors="replace", opener=opener) as source:
        if filter_signature(os.fstat(source.fileno())) != signature:
            raise ValueError("Lista reemplazada")
        count = 0
        for line in source:
            rule = line.strip()
            if rule and rule[0] not in "!#":
                count += 1
        if filter_signature(os.fstat(source.fileno())) != signature:
            raise ValueError("Lista modificada")
    return count


def read_filter_index(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 524288):
                return {}
            raw = json.loads(source.read(524289))
            return raw if isinstance(raw, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def save_filter_index(path, index):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as dest:
            os.fchmod(dest.fileno(), 0o600)
            json.dump(index, dest, separators=(",", ":"))
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def count_gravity(active_engine=None, *, cache_file=None, recount=False):
    """Cuenta entradas de listas en disco, no dominios únicos ni reglas activas."""
    if (active_engine or engine()) == "adguard":
        try:
            if cache_file and not trusted_snapshot_directory(cache_file):
                cache_file = None
            old = read_filter_index(cache_file) if cache_file else _FILTER_INDEX
            directory = os.path.join(AGH_DIR, "data", "filters")
            index = {}
            with os.scandir(directory) as entries:
                for item in entries:
                    if not item.name.endswith(".txt"):
                        continue
                    sig = filter_signature(os.stat(item.path, follow_symlinks=False))
                    prev = old.get(item.name)
                    if (not recount and isinstance(prev, list) and len(prev) == 6 and prev[:-1] == sig
                            and all(type(n) is int for n in prev) and 0 <= prev[-1] <= sig[2]):
                        count = prev[-1]
                    else:
                        count = count_filter_file(item.path, sig)
                    index[item.name] = sig + [count]
            # Una lista añadida, eliminada o sustituida a mitad de lectura invalida la muestra.
            with os.scandir(directory) as entries:
                after = {e.name: filter_signature(os.stat(e.path, follow_symlinks=False))
                         for e in entries if e.name.endswith(".txt")}
            if after != {name: row[:-1] for name, row in index.items()}:
                raise ValueError("Cambió el conjunto de filtros")
        except (OSError, ValueError):
            _FILTER_INDEX.clear()
            return "?"
        if cache_file:
            if index != old or recount:
                try:
                    save_filter_index(cache_file, index)
                except OSError:
                    pass  # La siguiente muestra volverá a contar.
        else:
            _FILTER_INDEX.clear()
            _FILTER_INDEX.update(index)
        return str(sum(row[-1] for row in index.values()))
    return run(SUDO + [
        "pihole-FTL", "sqlite3", "/etc/pihole/gravity.db",
        "SELECT COUNT(*) FROM gravity;",
    ]).strip() or "?"

def list_adlists(active_engine=None, *, summary=None):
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
                        entry[key] = value.split(" #", 1)[0].strip() if key == "enabled" else value
        except (OSError, UnicodeError):
            return None
        rows = [row for row in filters if row.get("url")]
        if summary is not None:
            active = sum(row.get("enabled") == "true" for row in rows)
            disabled = sum(row.get("enabled") == "false" for row in rows)
            summary.update(active=active, disabled=disabled, unknown=len(rows) - active - disabled)
        return ["{}|{}".format(row.get("name") or row["url"], row["url"]) for row in rows]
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


def verify_dns_port(sockets, port, owner):
    """¿Atiende el proceso por TCP y UDP en la IPv4 que consulta el panel?"""
    if not sockets:
        return None
    confirmed, uncertain = set(), set()
    for protocol, host, number, process in sockets:
        if number != port or host not in ("127.0.0.1", "0.0.0.0", "*"):
            continue
        if host != "127.0.0.1" and owner == "unbound":
            continue
        names = re.findall(r'\("([^"]+)",pid=\d+,', process)
        if names and owner not in names:
            if host == "*":
                continue  # Puede ser una escucha solo IPv6.
            return False
        if host == "*":
            uncertain.add(protocol)
        elif set(names) != {owner}:
            return None
        else:
            confirmed.add(protocol)
    if not {"tcp", "udp"} <= confirmed | uncertain:
        return False
    return True if confirmed == {"tcp", "udp"} else None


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


def agh_query_metrics(now):
    """Agregados de los registros persistidos que cubre la lectura acotada."""
    cutoff = now - timedelta(days=1)
    ips = set()
    queries = blocked = 0
    blocked_known = True
    found = incomplete = missing_client = False
    seen = set()
    for path in (AGH_LOG, AGH_LOG + ".1"):
        try:
            with open(path, "rb") as source:
                info = os.fstat(source.fileno())
                identity = (info.st_dev, info.st_ino)
                if identity in seen:  # Rotación entre las dos aperturas.
                    incomplete = True
                    continue
                seen.add(identity)
                end = source.seek(0, os.SEEK_END)
                offset = max(0, end - AGH_TAIL_BYTES)
                source.seek(max(0, offset - 1))
                boundary = source.read(1) if offset else b"\n"
                tail = source.read(end - offset)
                incomplete |= len(tail) != end - offset
        except FileNotFoundError:
            continue
        except OSError:
            return "?", "?", "?"
        found = True
        if boundary != b"\n":
            # Descarta solo la primera línea si quedó cortada por el seek.
            _, _, tail = tail.partition(b"\n")
        covers_cutoff = False
        for line in tail.splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                stamp = item["T"]
                if not isinstance(stamp, str):
                    raise ValueError("Marca temporal no válida")
                # AdGuard escribe RFC 3339 con hasta 9 decimales. Python 3.8
                # requiere una fracción de 3 o 6 dígitos y no reconoce Z.
                stamp = re.sub(r"\.(\d+)", lambda m: "." + m[1].ljust(6, "0")[:6], stamp)
                when = datetime.fromisoformat(stamp[:-1] + "+00:00" if stamp.endswith("Z") else stamp)
                if when.tzinfo is None:
                    raise ValueError("Falta la zona horaria")
                if when < cutoff:
                    covers_cutoff = True
                elif when <= now:
                    queries += 1
                    result = item.get("Result")
                    # AdGuard omite el booleano falso (omitempty) en Result.
                    filtered = result.get("IsFiltered", False) if isinstance(result, dict) else None
                    blocked_known &= type(filtered) is bool
                    blocked += filtered is True
                    ip = item.get("IP")
                    try:
                        ips.add(ipaddress.ip_address(ip if isinstance(ip, str) else ""))
                    except ValueError:
                        missing_client = True
            except (KeyError, TypeError, ValueError, RecursionError):
                incomplete = True
        incomplete |= bool(offset) and not covers_cutoff
    if not found or (incomplete and not queries):
        return "?", "?", "?"
    suffix = "+" if incomplete else ""
    clients = "?" if missing_client and not ips else f"{len(ips)}{'+' if incomplete or missing_client else ''}"
    return clients, f"{queries}{suffix}", f"{blocked}{suffix}" if blocked_known else "?"


def agh_client_count():
    return agh_query_metrics(datetime.now(timezone.utc))[0]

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
    filtro = "AdGuard" if active_engine == "adguard" else "Pi-hole"
    return {
        "Puerto {} ({})".format(pport, filtro): verify_dns_port(sockets, pport, engine_svc(active_engine)),
        "Puerto {} (Unbound)".format(uport): verify_dns_port(sockets, uport, "unbound"),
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
def list_health(counts):
    """La API se consulta desde el menú. Aquí solo se admite su resumen reciente."""
    try:
        fd = os.open(AGH_REPORT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 2048):
                return counts
            row = json.loads(source.read(2049))
        if isinstance(row, dict) and type(row.get("failed")) is int and 0 <= time.time() - row["failed"] <= 3600:
            return dict(counts, failed=row["failed"])
        keys = ("active", "disabled", "checked", "latest", "stale", "interval", "unknown")
        if (not all(type(row[k]) is int and 0 <= row[k] <= 9999999999 for k in keys)
                or not 0 <= time.time() - row["checked"] <= 3600
                or row["latest"] > row["checked"] or row["unknown"] + row["stale"] > row["active"]
                or (counts and any(row[k] != counts[k] for k in ("active", "disabled")))):
            return counts
        return dict(counts, active=row["active"], disabled=row["disabled"], checked=row["checked"],
                    latest=row["latest"], stale=row["stale"], interval=row["interval"], undated=row["unknown"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return counts


def local_addresses(addresses):
    result = []
    if isinstance(addresses, list):
        for value in addresses[:8]:
            try:
                addr = ipaddress.IPv4Address(value if isinstance(value, str) else "")
            except ValueError:
                continue
            if any(addr in net for net in PRIVATE_LAN) and str(addr) not in result:
                result.append(str(addr))
    return result


def transport_checks(addresses, port, *, probe_lan):
    """El menú enumera las direcciones propias. Esto no certifica el camino desde otro equipo."""
    servers = ["127.0.0.1"] + local_addresses(addresses)

    def check(args):
        addr, transport = args
        if addr != "127.0.0.1" and not probe_lan:
            return None
        return bool(dns_reply("example.com", addr, port, transport, "+ignore")[2])

    with ThreadPoolExecutor(max_workers=6) as pool:
        values = list(pool.map(check, ((ip, protocol) for ip in servers for protocol in ("+notcp", "+tcp"))))
    return [values[n:n + 2] for n in range(0, len(values), 2)]


def collect(for_snapshot=False, *, cache_file=None, recount=False, probe_lan=False):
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
    counts = {}
    data = {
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
        "gravity": (count_gravity(active_engine, cache_file=cache_file, recount=recount)
                    if for_snapshot else count_gravity(active_engine)),
        "adlists": list_adlists(active_engine, summary=counts),
        "verify": verify(active_engine, pport, uport),
    }
    if status and "lan_addresses" in status:
        addresses = local_addresses(status["lan_addresses"])
        data["lan_addresses"] = addresses
        data["transports"] = transport_checks(addresses, pport, probe_lan=not for_snapshot or probe_lan)
        data["pending"] = status.get("pending")
    if active_engine == "adguard":
        data["list_health"] = list_health(counts)
        data["clients"], data["queries"], data["blocked"] = agh_query_metrics(datetime.now(timezone.utc))
    else:
        data["clients"] = clients_24h(active_engine)
    if for_snapshot or "transports" in data:
        data["filter_latency_ms"] = dns_latency(pport)
        data["unbound_latency_ms"] = dns_latency(uport)
    if for_snapshot:
        loaded = run(["systemctl", "show", "tailscaled.service", "-p", "LoadState", "--value"])
        if loaded == "loaded":
            data["tailscaled"] = run(["systemctl", "show", "tailscaled.service", "-p", "ActiveState", "--value"])
        data["backups"] = local_backup_count()
    return data


def local_backup_count(root="/var/backups/nexo-dns"):
    """Cuenta marcas regulares sin abrir configuraciones ni seguir enlaces."""
    try:
        if not stat.S_ISDIR(os.lstat(root).st_mode):
            return None
        with os.scandir(root) as items:
            count = 0
            for item in items:
                if (not re.fullmatch(r"[0-9]{8}-[0-9]{6}\.[a-zA-Z0-9]{6}", item.name)
                        or not item.is_dir(follow_symlinks=False)):
                    continue
                try:
                    marker = os.lstat(os.path.join(item.path, ".nexo-dns-backup"))
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(marker.st_mode):
                    count += 1
            return count
    except OSError:
        return None


# El recolector comparte valores de un esquema fijo con el proceso web.
AUDIT_CHECK_IDS = frozenset((
    "dns_services", "dns_resolution", "unbound_config", "unbound_sockets", "firewall_loaded",
    "firewall_pending", "firewall_startup", "firewall_trust", "firewall_coverage", "ssh_password",
    "ssh_root", "ssh_config", "package_updates", "external_checks",
    "firewall_rules", "adguard_http", "ssh_interactive", "ssh_pubkey", "ssh_scope", "dns_pending",
))
AUDIT_STATES = ("pass", "fail", "warn", "info", "unknown")
STATUS_MAX_AGE = 300
AUDIT_MAX_AGE = 3600
HISTORY_LIMIT = 30


def latency_history(current, previous):
    same = previous and all(previous.get(k) == current[k] for k in ("engine", "filter_port", "unbound_port"))
    history = previous.get("history", []) if same else []
    return history[1-HISTORY_LIMIT:] + [[current["filter_latency_ms"], current["unbound_latency_ms"]]]


def filter_percent(total, filtered):
    if not all(re.fullmatch(r"[0-9]{1,18}", str(n)) for n in (total, filtered)):
        return ""
    if not 0 <= int(filtered) <= int(total) or not int(total):
        return ""
    return f"{100 * int(filtered) / int(total):.1f} %".replace(".", ",")


def panel_data(data):
    active_engine = data["engine"]
    if active_engine not in ("adguard", "pihole"):
        raise ValueError("Motor no válido")
    clean = {"engine": active_engine}
    for key in ("filter_port", "unbound_port"):
        port = str(data[key])
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            raise ValueError("Puerto no válido")
        clean[key] = port
    for key in ("pihole", "unbound", "dns_pihole", "dns_unbound"):
        clean[key] = bool(data[key])
    for key in ("gravity", "clients", "queries", "blocked"):
        value = str(data.get(key, "?"))
        clean[key] = value if re.fullmatch(r"[0-9]{1,18}\+?", value) else "?"
    for key in ("filter_latency_ms", "unbound_latency_ms"):
        value = data.get(key)
        clean[key] = value if type(value) is int and 0 <= value <= 99999 else None
    series = data.get("history", [])
    clean["history"] = series if (
        isinstance(series, list) and len(series) <= HISTORY_LIMIT and
        all(isinstance(pair, list) and len(pair) == 2 and
            all(v is None or type(v) is int and 0 <= v <= 99999 for v in pair) for pair in series)
    ) else []
    daemon = data.get("tailscaled")
    clean["tailscaled"] = daemon if daemon in ("active", "inactive", "failed") else None
    backups = data.get("backups")
    clean["backups"] = backups if type(backups) is int and 0 <= backups <= 999999 else None
    rules = data.get("adlists")
    count = len(rules) if isinstance(rules, list) else data.get("list_count")
    clean["list_count"] = count if type(count) is int and 0 <= count <= 999999 else None
    labels = (
        f"Puerto {clean['filter_port']} ({'AdGuard' if active_engine == 'adguard' else 'Pi-hole'})",
        f"Puerto {clean['unbound_port']} (Unbound)", "Unbound solo en localhost",
        "Upstream = Unbound", "DNSSEC rechaza firmas rotas", "Root hints",
    )
    matrix = data.get("transports")
    if (isinstance(matrix, list) and len(matrix) <= 9
            and all(isinstance(row, list) and len(row) == 2
                    and all(v is None or type(v) is bool for v in row) for row in matrix)):
        clean["transports"] = matrix
    pending = data.get("pending")
    if isinstance(pending, dict):
        clean["pending"] = {key: pending[key] for key in ("dns", "firewall") if type(pending.get(key)) is bool}
    health = data.get("list_health")
    if active_engine == "adguard" and isinstance(health, dict):
        keys = ("active", "disabled", "unknown", "checked", "latest", "stale", "interval", "undated", "failed")
        clean["list_health"] = {k: health[k] for k in keys if type(health.get(k)) is int and 0 <= health[k] <= 9999999999}
    checks = data["verify"]
    clean["verify"] = {key: checks.get(key) if type(checks.get(key)) is bool else None for key in labels}
    return clean


def trusted_snapshot_directory(path):
    parent = os.path.dirname(os.path.abspath(path))
    while True:
        info = os.lstat(parent)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            return False
        next_parent = os.path.dirname(parent)
        if parent == next_parent:
            return True
        parent = next_parent


def publish_panel_snapshot(path, data, *, audit=False):
    """Publica un JSON completo en el mismo directorio, sin seguir el destino."""
    if audit:
        active_engine = data["engine"]
        if active_engine not in ("adguard", "pihole"):
            raise ValueError("Motor no válido")
        states = {key if key in AUDIT_CHECK_IDS else f"other_{index}": state
                  for index, (key, state) in enumerate(data["states"].items()) if state in AUDIT_STATES}
        clean = {"engine": active_engine, "states": states}
    else:
        clean = panel_data(data)
        previous, _ = read_panel_snapshot(path)
        clean["history"] = latency_history(clean, previous)
    parent = os.path.dirname(os.path.abspath(path))
    fd, temporary = tempfile.mkstemp(prefix=".nexo-panel-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            if os.name == "posix":
                group = os.stat(parent).st_gid
                if os.fstat(stream.fileno()).st_gid != group:
                    os.fchown(stream.fileno(), -1, group)
                os.fchmod(stream.fileno(), 0o640)
            json.dump({"schema_version": 1, "created_at": int(time.time()), "data": clean}, stream)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def read_panel_snapshot(path, *, max_age=STATUS_MAX_AGE, active_engine=None):
    try:
        if not path:
            return None, 0
        path = os.path.abspath(path)
        if not trusted_snapshot_directory(path):
            return None, 0
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return None, 0
            raw = source.read(16385)
        if len(raw) > 16384:
            return None, 0
        envelope = json.loads(raw)
        created = envelope["created_at"]
        if (type(envelope["schema_version"]) is not int or envelope["schema_version"] != 1
                or type(created) is not int or not 0 <= int(time.time()) - created <= max_age):
            return None, 0
        data = envelope["data"]
        age = int(time.time()) - created
        if active_engine is not None:
            states = data["states"]
            if (data["engine"] != active_engine or not states or
                    any(not (key in AUDIT_CHECK_IDS or re.fullmatch(r"other_[0-9]{1,4}", key))
                        or value not in AUDIT_STATES for key, value in states.items())):
                return None, 0
            return states, age
        clean = panel_data(data)
        if data != clean or any(type(data[key]) is not bool for key in ("pihole", "unbound", "dns_pihole", "dns_unbound")):
            return None, 0
        clean.update(isolated=True, adlists=None, timestamp=datetime.fromtimestamp(created).strftime("%Y-%m-%d %H:%M:%S"))
        return clean, age
    except (OSError, ValueError, KeyError, AttributeError, TypeError, RecursionError):
        return None, 0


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
.service .pair{min-height:46px}.mark{height:46px;width:36px;object-fit:contain}
.wordmark{display:block;width:146px;max-width:100%;height:46px;object-fit:contain;object-position:left}
.stats{border-top:1px solid var(--edge);margin-top:18px;padding-top:14px;display:grid;grid-template-columns:1fr 1.65fr;gap:12px}
.stats.has-latency{grid-template-columns:repeat(3,minmax(0,1fr))}
.trend{margin-top:16px;display:block;width:100%;height:58px;color:var(--accent)}
.trend-label{font-size:12px;color:var(--muted);display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}
.metrics strong,.stats strong,.stats small{overflow-wrap:anywhere}
.metrics .ratio{color:var(--accent,var(--ok));font-weight:600;white-space:nowrap}
.summary-list .item{flex-wrap:wrap}
strong{display:block;font-size:17px;font-weight:600;font-variant-numeric:tabular-nums}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}
.state{display:inline-flex;align-items:center;gap:7px;font-size:14px;font-weight:600;white-space:nowrap}
.state:before{content:"";width:8px;height:8px;border-radius:50%;background:currentColor}
.metrics{display:grid;grid-template-columns:repeat(3,1fr);padding:18px 0;margin-bottom:18px}
.metrics.has-queries{grid-template-columns:repeat(5,minmax(0,1fr))}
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
.audit{margin-bottom:18px}.audit .row,.title{flex-wrap:wrap}
.audit p{margin-top:8px}.audit ul{padding-left:20px;margin:8px 0}
footer{flex-wrap:wrap;font-size:13px}
.alerts{padding:12px 16px;margin-bottom:18px;background:#33291a;border:1px solid #72542e;border-radius:12px}
.alerts strong{color:var(--warn);font-size:15px}.alerts p{color:var(--text);margin-top:4px}
.probes{width:100%;border-collapse:collapse;font-size:14px;font-variant-numeric:tabular-nums}
.probes th,.probes td{padding:9px 0;border-bottom:1px solid var(--edge);text-align:left}
.probes th{color:var(--muted);font-weight:500}.probes th:first-child{width:46%}
.probes td{font-weight:600}.probes + p,.health p,.audit .recent{margin-top:12px;font-size:13px}
.health .stats{margin:0 0 12px;padding:0 0 12px;border-top:0;border-bottom:1px solid var(--edge);grid-template-columns:repeat(3,1fr)}
.health strong{font-size:23px}.health small{font-size:13px}
details{margin:16px 0}summary{cursor:pointer;color:var(--warn)}details p{margin:12px 0}
@media(max-width:760px){
main{padding:18px 14px}.grid{grid-template-columns:1fr;gap:12px}
header,.intro{align-items:flex-start;flex-direction:column}.intro{margin:20px 0 14px}
section{padding:17px}.metrics div{padding:0 12px}.metrics strong{font-size:20px}
.metrics small{font-size:12px}h1{font-size:26px}.item{gap:8px}.wordmark{width:125px}
.metrics.has-queries{grid-template-columns:repeat(3,minmax(0,1fr));row-gap:12px}
.metrics.has-queries div:nth-child(4){border-left:0}
.controls{gap:8px}.pair{gap:8px}.state{font-size:13px}
}
@media(max-width:390px){
.metrics.has-queries{grid-template-columns:1fr}.metrics.has-queries div{flex-wrap:wrap;gap:5px}
.service .eyebrow{font-size:10px;letter-spacing:1px}.service .row{gap:5px}.service h3{font-size:19px}
.metrics.has-queries small:first-child{max-width:65%}
.probes{font-size:12px}.probes th:first-child{width:42%}.probes td{padding-left:4px}
.probes td[colspan]{text-align:right}.health .stats{gap:8px}.health small{font-size:12px}
.stats.has-latency{grid-template-columns:1fr 1fr}.item{flex-wrap:wrap}
.metrics{display:block;padding:6px 16px}.metrics div{display:flex;align-items:center;justify-content:space-between;padding:5px 0}.metrics div+div{border:0}.service .row{flex-wrap:wrap}}
"""

REFRESH = 15


def esc(value):
    return html_lib.escape(str(value), quote=True)


def metric(value):
    text = str(value)
    if re.fullmatch(r"[0-9]{1,18}", text):
        return format(int(text), ",").replace(",", " ")
    return text if re.fullmatch(r"[0-9]{1,18}\+", text) else "Sin datos"


def render_audit(states, age):
    heading = '<h2>Auditoría de seguridad</h2>'
    if age is None:
        return (f'<div class="row">{heading}<a class="link" href="/?auditoria=1">Consultar auditoría</a></div>'
                '<p>Las verificaciones DNS no incluyen el cortafuegos ni SSH.</p>')
    if states is None:
        return heading + '<p class="warn">Auditoría sin verificar. Consulta el menú local.</p>'
    labels = {
        "dns_services": "Servicios DNS", "dns_resolution": "Resolución DNS",
        "unbound_config": "Configuración de Unbound", "unbound_sockets": "Escucha de Unbound",
        "firewall_loaded": "Cortafuegos de Nexo · tabla propia",
        "firewall_pending": "Cambio de cortafuegos pendiente",
        "dns_pending": "Cambio de DNS o IP en curso o interrumpido",
        "firewall_rules": "Reglas de descarte para los puertos de Nexo",
        "adguard_http": "Alcance del puerto web de AdGuard y sus proxies",
        "ssh_interactive": "SSH admite autenticación interactiva",
        "ssh_pubkey": "SSH tiene deshabilitada la autenticación por clave",
        "firewall_startup": "Inicio del cortafuegos", "firewall_trust": "Redes de confianza",
        "firewall_coverage": "Comprobar la cobertura desde otra red",
        "ssh_password": "SSH permite contraseñas", "ssh_root": "SSH no deshabilita por completo el acceso de root",
        "ssh_config": "Configuración de SSH",
    }
    issues = []
    totals = []
    for state, singular, plural, css in (("fail", "fallo", "fallos", "bad"),
                                         ("warn", "advertencia", "advertencias", "warn"),
                                         ("unknown", "sin verificar", "sin verificar", "warn")):
        keys = [key for key, value in states.items() if value == state]
        if keys or state != "unknown":
            totals.append(f'{len(keys)} {singular if len(keys) == 1 else plural}')
        for key in keys:
            label = labels.get(key, "Otra comprobación del menú")
            issues.append(f'<li><span class="{css}">{singular.capitalize()}</span> · {label}</li>')
    items = '<ul>' + ''.join(issues) + '</ul>' if issues else ''
    return (f'<div class="row">{heading}<small>Hace {age} s</small></div>'
            f'<strong>{" · ".join(totals)}</strong>{items}'
            '<p>La auditoría local no determina la exposición a Internet. '
            'Revisa el router, IPv6 y los permisos de Tailscale por separado.</p>')


def trend_chart(history, column):
    if not history:
        return ""
    points = [row[column] for row in history]
    values = [v for v in points if v is not None]
    scale = max(values + [1])
    bars = []
    for i, value in enumerate(points):
        x = 10 * (HISTORY_LIMIT - len(points) + i) + 1
        if value is None:
            bars.append(f'<path d="M{x} 51h7" stroke="#adc0d5"><title>Sin medición</title></path>')
        else:
            height = 2 + round(value * 48 / scale)
            bars.append(f'<rect x="{x}" y="{52-height}" width="7" height="{height}" rx="1" fill="currentColor">'
                        f'<title>{value} ms</title></rect>')
    label = f"{len(values)} de {len(points)} muestras"
    peak = f"Máx. {max(values)} ms" if values else "Sin medición"
    return (f'<svg class="trend" viewBox="0 0 300 56" preserveAspectRatio="none" role="img" '
            f'aria-label="Latencia DNS · {label} · {peak}">'
            '<path d="M0 53h300 M0 27h300" stroke="#29394d" stroke-dasharray="3 3"/>'
            + "".join(bars) + f'</svg><div class="trend-label"><span>{label}</span><span>{peak}</span></div>')


def render_transports(data):
    def cell(value):
        if value is None:
            return '<td class="warn">Sin verificar</td>'
        return '<td class="ok">Responde</td>' if value else '<td class="bad">Falló</td>'

    matrix = data.get("transports") or [[None, None]]
    addresses = [] if data.get("isolated") else local_addresses(data.get("lan_addresses"))
    rows = []
    for index, (udp, tcp) in enumerate(matrix):
        label = "Local" if not index else f"LAN {index}"
        if 0 < index <= len(addresses):
            label += " · " + addresses[index - 1]
        rows.append(f'<tr><th scope="row">{esc(label)}</th>{cell(udp)}{cell(tcp)}</tr>')
    if len(matrix) == 1:
        rows.append('<tr><th scope="row">LAN</th><td colspan="2" class="warn">Sin verificar</td></tr>')
    return f"""<section><div class="row title"><h2>Acceso al filtro</h2><small>Puerto {esc(data.get("filter_port","—"))}</small></div>
    <table class="probes" aria-label="Resolución por dirección y protocolo">
    <thead><tr><th>Dirección</th><th>UDP</th><th>TCP</th></tr></thead><tbody>{''.join(rows)}
    <tr><th scope="row">Cliente externo</th><td colspan="2" class="warn">Sin verificar</td></tr>
    </tbody></table><p>Pruebas desde el servidor. El acceso desde otro equipo requiere una prueba independiente.</p></section>"""


def render_list_health(data):
    info = data.get("list_health") or {}
    title = '<section class="health"><div class="title"><h2>Salud de listas</h2></div>'
    counts = "".join(f'<div><small>{label}</small><strong>{metric(info.get(key))}</strong></div>'
                     for key, label in (("active", "Activas"), ("disabled", "Desactivadas"), ("unknown", "Sin estado")))
    text = '<p>API sin verificar. Consulta la opción 8 → 5 del menú para comprobar fechas y estadísticas.</p>'
    checked = info.get("checked")
    if info.get("failed") and 0 <= time.time() - info["failed"] <= 3600:
        text = '<p class="warn">Falló la consulta de listas. Revisa la API en la opción 8 → 5 del menú.</p>'
    elif checked and 0 <= time.time() - checked <= 3600:
        def date(ts):
            return datetime.fromtimestamp(ts).strftime("%d/%m/%Y %H:%M") if ts else "Sin verificar"
        interval = info.get("interval")
        delayed = (f'Fuera del intervalo de {interval} h · {metric(info.get("stale"))}' if interval
                   else "Actualización automática desactivada")
        text = (f'<p>{delayed} · Sin fecha · {metric(info.get("undated"))}</p>'
                f'<p>Actualización más reciente · {date(info.get("latest"))}</p>'
                f'<p>API consultada · {date(checked)} · Hora del servidor</p>')
    return title + f'<div class="stats">{counts}</div>{text}</section>'


def render_html(data, age=0, refresh=None, audit=None, audit_age=None, recent=None):
    refresh = REFRESH if refresh is None else refresh
    isolated = data.get("isolated", False)
    adguard = data.get("engine") == "adguard"
    engine_key = "adguard" if adguard else "pihole"
    checks = data["verify"]
    passed = sum(v is True for v in checks.values())
    complete = bool(checks) and passed == len(checks)
    running = data["pihole"] and data["unbound"]
    resolved = bool(data.get("dns_pihole") and data.get("dns_unbound"))
    pending = data.get("pending") or {}
    warnings = [label for key, label in (("dns", "Cambio DNS pendiente"), ("firewall", "Cortafuegos pendiente"))
                if pending.get(key) is True]
    if any(False in row for row in data.get("transports", [])):
        warnings.append("Falló una prueba de acceso al filtro")
    alerts = ('<div class="alerts" role="status"><strong>' + " · ".join(warnings) +
              '</strong><p>Revisa el detalle en el menú antes de confirmar cambios.</p></div>') if warnings else ""
    if not running:
        summary, tone = "Servicio inactivo", "bad"
    elif not resolved:
        summary, tone = "Resolución sin confirmar", "warn"
    elif any(v is False for v in checks.values()):
        summary, tone = "Revisar configuración", "bad"
    elif not complete:
        summary, tone = "Verificación parcial", "warn"
    elif warnings:
        summary, tone = "Revisión pendiente", "warn"
    else:
        summary, tone = "DNS operativo", "ok"

    def service(key, role, logo, port):
        active = data[key]
        answer = data.get("dns_" + key)
        state = "Activo" if active else "Inactivo"
        css = "ok" if active else "bad"
        reply = ("Confirmada" if isolated else esc(answer)) if answer else '<span class="warn">Sin confirmar</span>'
        latency = data.get("filter_latency_ms" if key == "pihole" else "unbound_latency_ms")
        show_latency = isolated or "filter_latency_ms" in data
        latency_card = (f'<div><small>Latencia DNS</small><strong>{latency if latency is not None else "Sin datos"}'
                        f'{" ms" if latency is not None else ""}</strong></div>') if show_latency else ""
        chart = trend_chart(data.get("history", []), int(key == "unbound")) if show_latency else ""
        return f"""<section class="service {role}">
        <div class="row"><div>{logo}</div><span class="state {css}">{state}</span></div>
        <div class="stats{' has-latency' if show_latency else ''}"><div><small>Puerto DNS</small><strong>{esc(port)}</strong></div>
        <div><small>Respuesta IPv4</small><strong>{reply}</strong></div>{latency_card}</div>{chart}</section>"""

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
    if isolated:
        count = metric(data.get("list_count"))
    hint = ""
    if str(data["clients"]) in ("0", "1", "2"):
        hint = '<p class="hint">Pocos clientes visibles. Si esperabas más, revisa el DNS que entrega el router por DHCP.</p>'
    action = "Panel de solo lectura"
    if ALLOW_RESTART and not isolated:
        action = f"""<details><summary>Administrar servicios</summary>
        <p>Reiniciar Unbound y {name} interrumpe el DNS temporalmente.</p>
        <form method="post" action="/restart">
        <input type="hidden" name="csrf_token" value="{esc(CSRF_TOKEN)}">
        <button type="submit">Reiniciar servicios</button></form></details>"""
    refresh_tag = f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else ""
    controls = (f'<small>Cada {int(refresh)} s</small><a class="link" href="/?pausa=1">Pausar</a>'
                if refresh else '<small>En pausa</small><a class="link" href="/">Reanudar</a>')
    update_url = "/" if refresh else "/?pausa=1"
    if audit_age is not None:
        controls = '<a class="link" href="/">Volver al estado DNS</a>'
        update_url = "/?auditoria=1"
    metric_name = "Reglas en archivos" if adguard else "Entradas de Gravity"
    source = "Menú JSON" if data.get("from_menu") else "Lectura local"
    source = "Recolector local" if isolated else f"{source} · Caché de {BoundedHTTPServer.snapshot_ttl} s"
    query_metrics = ""
    if adguard and "queries" in data and "blocked" in data:
        percent = filter_percent(data["queries"], data["blocked"])
        ratio = f'<small class="ratio">{percent}</small>' if percent else ""
        query_metrics = (f'<div><small>Consultas en 24 h</small><strong>{metric(data["queries"])}</strong></div>'
                         f'<div><small>Filtradas en 24 h</small><strong>{metric(data["blocked"])}</strong>{ratio}</div>')
    list_section = "" if isolated else ('<section><div class="row title"><h2>Listas de bloqueo</h2></div>'
        f'<div class="list">{"".join(lists) or "<p>Sin listas visibles</p>"}</div></section>')
    if isolated:
        daemon = {"active": "Activo", "inactive": "Inactivo", "failed": "Falló"}.get(data.get("tailscaled"), "Sin verificar")
        list_section = ('<section class="summary-list"><div class="title"><h2>Estado local</h2></div>'
                        f'<div class="item"><span>Servicio de Tailscale</span><strong>{daemon}</strong></div>'
                        f'<div class="item"><span>Copias DNS marcadas</span><strong>{metric(data.get("backups"))}</strong></div>'
                        '<p>Comprueba los permisos de la red y la restauración de las copias por separado.</p></section>')
    access = render_transports(data)
    if adguard:
        access = f'<div class="grid">{access}{render_list_health(data)}</div>'
    else:
        access = f'<div class="audit">{access}</div>'
    recency = ""
    if audit_age is None:
        text = "Última auditoría sin verificar"
        if recent is not None:
            seconds, errors, notices = recent
            moment = datetime.fromtimestamp(time.time() - seconds).strftime("%d/%m/%Y %H:%M")
            text = f"Última auditoría · {moment} · hace {seconds} s · Fallos {errors} · Avisos {notices}"
        recency = f'<p class="recent">{text}</p>'
    if any(str(data.get(key, "")).endswith("+") for key in ("queries", "blocked", "clients")):
        hint += '<p class="hint">El signo + indica un recuento mínimo. La muestra está incompleta.</p>'
    return f"""<!doctype html><html lang="es"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Estado DNS · Nexo DNS</title><link rel="icon" href="/logo.svg">{refresh_tag}
    <style>{CSS}</style></head><body class="engine-{engine_key}"><main>
    <header><div class="pair brand"><img src="/logo.svg" alt="">Nexo DNS</div>
    <div class="controls">{controls}<a class="link" href="{update_url}">Actualizar</a></div></header>
    <div class="row intro"><div><h1>Estado del DNS</h1>
    <p>Instantánea · {esc(data['timestamp'])} · hace {int(age)} s</p></div>
    <span class="state {tone}">{summary}</span></div>
    {alerts}<div class="grid">{cards}</div>
    <div class="metrics{' has-queries' if query_metrics else ''}"><div><small>{metric_name}</small><strong>{metric(data['gravity'])}</strong></div>
    <div><small>Clientes en 24 h</small><strong>{metric(data['clients'])}</strong></div>
    <div><small>Listas configuradas</small><strong>{count}</strong></div>{query_metrics}</div>{hint}
    {access}<section class="audit">{render_audit(audit, audit_age)}{recency}</section>
    <div class="grid"><section><div class="row title"><h2>Verificaciones DNS</h2>
    <small>{passed} de {len(checks)} correctas</small></div>{''.join(rows) or '<p>Sin datos</p>'}</section>
    {list_section}</div>
    <footer><span>{source}</span>{action}</footer>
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
    audit_ttl = 60

    def __init__(self, address, handler, max_connections=16, *, snapshot_file=None, audit_file=None):
        self.slots = threading.BoundedSemaphore(max_connections)
        self._snapshot_lock = threading.Lock()
        self._audit_lock = threading.Lock()
        self._snapshot = None
        self._audit = None
        self.snapshot_file = snapshot_file
        self.audit_file = audit_file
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
                if self.snapshot_file:
                    data, age = read_panel_snapshot(self.snapshot_file)
                else:
                    data, age = collect(), 0
                    if "filter_latency_ms" in data and "unbound_latency_ms" in data:
                        previous = self._snapshot[2] if self._snapshot and now - self._snapshot[0] <= STATUS_MAX_AGE else None
                        data = dict(data, history=latency_history(data, previous))
                self._snapshot = now - age, time.monotonic(), data
            started, _, data = self._snapshot
            age = int(time.monotonic() - started)
            if self.snapshot_file and age > STATUS_MAX_AGE:
                return None, 0
            return data, age

    def recent_audit(self, active_engine):
        # La portada solo lee el resultado anterior. Nunca inicia una auditoría ni espera por ella.
        if self.snapshot_file:
            states, age = read_panel_snapshot(self.audit_file, max_age=AUDIT_MAX_AGE, active_engine=active_engine)
        else:
            previous = self._audit
            if not previous or previous[0] != active_engine:
                return None
            _, started, states = previous
            age = int(time.monotonic() - started)
        if not states or not 0 <= age <= AUDIT_MAX_AGE:
            return None
        values = list(states.values())
        return age, values.count("fail"), values.count("warn")

    def get_audit(self, active_engine):
        if self.snapshot_file:
            return read_panel_snapshot(self.audit_file, max_age=AUDIT_MAX_AGE, active_engine=active_engine)
        # Una auditoría lenta no debe agotar los hilos de la vista DNS.
        if not self._audit_lock.acquire(blocking=False):
            return None, 0
        try:
            now = time.monotonic()
            if (self._audit is None or self._audit[0] != active_engine
                    or now - self._audit[1] >= self.audit_ttl):
                self._audit = active_engine, now, read_nexo_audit(active_engine)
            _, started, states = self._audit
            return states, int(time.monotonic() - started)
        finally:
            self._audit_lock.release()

    def restart_services(self):
        if self.snapshot_file:
            return False
        with self._audit_lock, self._snapshot_lock:
            self._snapshot = None
            self._audit = None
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
        if self.path not in ("/", "/?pausa=1", "/?auditoria=1"):
            self.send_error(404)
            return
        if (self.path == "/?auditoria=1" and AUTH_USER is None
                and not is_loopback_host(self.server.server_address[0])):
            self.send_error(403, "La auditoria remota requiere autenticacion")
            return
        data, age = self.server.get_snapshot()
        if data is None:
            self.send_error(503, "Instantanea DNS no disponible")
            return
        if self.path == "/?auditoria=1":
            started = time.monotonic()
            audit, audit_age = self.server.get_audit(data["engine"])
            html = render_html(data, age + int(time.monotonic() - started), 0, audit, audit_age)
        else:
            recent = None
            if AUTH_USER is not None or is_loopback_host(self.server.server_address[0]):
                recent = self.server.recent_audit(data["engine"])
            else:
                data = dict(data, lan_addresses=[])
            html = render_html(data, age, 0 if self.path == "/?pausa=1" else REFRESH, recent=recent)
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
            if self.server.snapshot_file or not ALLOW_RESTART:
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
    modes = ap.add_mutually_exclusive_group()
    modes.add_argument("--snapshot-file", help="Sirve una instantánea local como usuario sin privilegios")
    modes.add_argument("--collect-snapshot", help="Publica una instantánea DNS como root y termina")
    modes.add_argument("--collect-audit", help="Publica una auditoría local como root y termina")
    ap.add_argument("--probe-lan", action="store_true", help="Consultar las IP propias autorizadas al recolector")
    ap.add_argument("--recount", action="store_true", help="Recontar todas las listas con --collect-snapshot")
    ap.add_argument("--audit-file", help="Instantánea de auditoría para el modo aislado")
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
    if (args.recount or args.probe_lan) and not args.collect_snapshot:
        ap.error("--recount y --probe-lan requieren --collect-snapshot")
    output = args.collect_snapshot or args.collect_audit
    if output:
        output = os.path.abspath(output)
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            ap.error("El recolector requiere root")
        try:
            if not trusted_snapshot_directory(output):
                ap.error("El directorio de la instantánea debe estar administrado por root")
            if args.collect_audit:
                active_engine = engine()
                states = read_nexo_audit(active_engine)
                if states is None:
                    # Sustituye una auditoría anterior si la comprobación actual falla.
                    publish_panel_snapshot(output, {"engine": active_engine, "states": {}}, audit=True)
                    ap.exit(1, "Auditoría sin verificar\n")
                publish_panel_snapshot(output, {"engine": active_engine, "states": states}, audit=True)
            else:
                data = collect(for_snapshot=True, cache_file=output + ".filters-v1",
                               recount=args.recount, probe_lan=args.probe_lan)
                publish_panel_snapshot(output, data)
        except (OSError, ValueError):
            ap.exit(1, "No se pudo publicar la instantánea\n")
        return
    if args.audit_file and not args.snapshot_file:
        ap.error("--audit-file requiere --snapshot-file")
    if args.snapshot_file:
        if not hasattr(os, "geteuid") or os.geteuid() == 0:
            ap.error("--snapshot-file requiere un usuario sin privilegios en Linux")
        if args.allow_restart or not is_loopback_host(args.host):
            ap.error("El panel aislado escucha en localhost y es de solo lectura")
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

    with BoundedHTTPServer((args.host, args.port), Handler,
                           snapshot_file=args.snapshot_file, audit_file=args.audit_file) as httpd:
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
