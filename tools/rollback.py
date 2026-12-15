"""Verificación de evidencia de reversión independiente de la firma de publicación."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


PHASES = ("before", "updated", "rebooted", "restored", "restored-boot")
CHECKS = ("services", "menu", "json", "udp", "tcp", "dnssec", "panel", "assets")
# SubjectPublicKeyInfo DER para Ed25519 con 32 bytes de clave pública.
ED25519 = bytes.fromhex("302a300506032b6570032100")
SCHEMA = "DNS-NEXUS/v4.8.0/rollback/1"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(report):
    return json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def validate(report, commit, zip_hash, menu_hash, panel_hash):
    if not isinstance(report, dict) or set(report) != {
        "schema", "commit", "zip_sha256", "backup_sha256", "phases"
    }:
        raise ValueError("Formato de evidencia incorrecto")
    if (report["schema"] != SCHEMA or report["commit"] != commit
            or report["zip_sha256"] != zip_hash or not re.fullmatch("[a-f0-9]{40}", commit)):
        raise ValueError("Evidencia de otra revisión o paquete")
    phases = report["phases"]
    if not isinstance(phases, list) or len(phases) != len(PHASES):
        raise ValueError("Faltan fases de la reversión")
    for name, row in zip(PHASES, phases):
        if not isinstance(row, dict) or set(row) != {
            "phase", "boot", "state", "menu", "panel", "checks"
        } or row["phase"] != name:
            raise ValueError("Fase ausente o desordenada: " + name)
        for value in (zip_hash, report["backup_sha256"], row["state"],
                      row["boot"], row["menu"], row["panel"]):
            if not isinstance(value, str) or not re.fullmatch("[a-f0-9]{64}", value):
                raise ValueError("Huella inválida en " + name)
        checks = row["checks"]
        if (not isinstance(checks, dict) or set(checks) != set(CHECKS)
                or not all(v is True for v in checks.values())):
            raise ValueError("Comprobaciones incompletas en " + name)
    before, updated, rebooted, restored, final = phases
    boots = [row["boot"] for row in phases]
    if boots[0] != boots[1] or boots[2] != boots[3] or len(set(boots)) != 3:
        raise ValueError("Se requieren dos reinicios distintos")
    for key in ("state", "menu", "panel"):
        if before[key] != restored[key] or before[key] != final[key]:
            raise ValueError("Restauración distinta del origen: " + key)
        if updated[key] != rebooted[key]:
            raise ValueError("Actualización no persistente: " + key)
    if before["state"] == updated["state"] or before["menu"] == updated["menu"]:
        raise ValueError("No se observa un cambio de instalación")
    if updated["menu"] != menu_hash or updated["panel"] != panel_hash:
        raise ValueError("Los programas ensayados no coinciden con el candidato")


def decode(env, name, limit):
    value = env.get(name, "")
    if not value or len(value) > limit:
        raise ValueError("Entrada ausente o demasiado larga: " + name)
    return base64.b64decode(value, validate=True)


def verify(env, commit, directory):
    from tools import release as r

    data = decode(env, "ROLLBACK_REPORT", 16384)
    signature = decode(env, "ROLLBACK_SIGNATURE", 128)
    public = decode(env, "ROLLBACK_PUBLIC_KEY", 128)
    if len(signature) != 64 or len(public) != 44 or not public.startswith(ED25519):
        raise ValueError("Se requiere una firma Ed25519 y una clave pública DER de confianza")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, raw in (("key.der", public), ("report", data), ("sig", signature)):
            (root / name).write_bytes(raw)
        subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                        "-keyform", "DER", "-inkey", str(root / "key.der"),
                        "-sigfile", str(root / "sig"), "-in", str(root / "report")],
                       check=True, timeout=15, stdout=subprocess.DEVNULL)
    report = json.loads(data)
    if canonical(report) != data:
        raise ValueError("Informe ambiguo o no canónico")
    # Obtener las huellas de Git y del ZIP real, nunca de metadatos recibidos.
    _, manifest = r.metadata(directory, commit)
    expected = json.loads(manifest)
    files = expected["files"]
    prefix = r.ZIP[:-4] + "/"
    validate(report, commit, expected["assets"][r.ZIP], files[prefix + "nexo-dns.sh"],
             files[prefix + "dashboard.py"])
    return digest(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commit")
    parser.add_argument("directory", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("signature", type=Path)
    parser.add_argument("trusted_key", type=Path, help="Clave pública DER de una fuente independiente")
    args = parser.parse_args()
    inputs = {name: base64.b64encode(path.read_bytes()).decode() for name, path in (
        ("ROLLBACK_REPORT", args.report), ("ROLLBACK_SIGNATURE", args.signature),
        ("ROLLBACK_PUBLIC_KEY", args.trusted_key))}
    print("Reversión verificada. SHA256 del informe", verify(inputs, args.commit, args.directory))
