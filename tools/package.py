"""Construye o verifica un ZIP de un commit concreto con Git y la biblioteca estándar."""
import argparse
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile
import zipfile


REQUIRED = {
    "nexo-dns.sh", "dashboard.py", "LICENSE", "README.md", "CHANGELOG.md",
    "assets/Pi-hole-LICENSE.txt", "assets/logo.svg", "assets/pihole.svg",
    "assets/unbound.svg", "Makefile", "tests/test_tui.py", "tools/package.py",
}


def git(*args):
    return subprocess.check_output(["git", *args], env=dict(os.environ, TZ="UTC"))


def sources(commit):
    if (not re.fullmatch("[a-f0-9]{40}", commit)
            or git("rev-parse", commit + "^{commit}").strip().decode() != commit):
        raise ValueError("Se requiere el SHA completo del commit")
    files = {}
    for entry in git("ls-tree", "-rz", commit).split(b"\0"):
        if not entry:
            continue
        meta, raw = entry.split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        name = raw.decode("utf-8")
        path = PurePosixPath(name)
        if (kind != "blob" or mode not in ("100644", "100755") or path.is_absolute()
                or ".." in path.parts or "\\" in name or ":" in name):
            raise ValueError("Ruta o tipo no admitido: " + name)
        files[name] = git("cat-file", "blob", oid)
    if REQUIRED - files.keys():
        raise ValueError("Faltan archivos: " + str(sorted(REQUIRED - files.keys())))
    versions = re.findall(rb'^NEXO_VERSION="([0-9]+\.[0-9]+\.[0-9]+)"$', files["nexo-dns.sh"], re.M)
    if len(versions) != 1:
        raise ValueError("Versión ausente o ambigua")
    return "DNS-NEXUS-" + versions[0].decode(), files


def verify(archive, commit, root, files):
    expected = {root + "/" + name: data for name, data in files.items()}
    dirs = {str(p) + "/" for name in expected for p in PurePosixPath(name).parents if p != PurePosixPath(".")}
    names = archive.namelist()
    if archive.comment != commit.encode():
        raise ValueError("El ZIP pertenece a otra revisión")
    if len(names) != len(set(names)) or set(names) != dirs | expected.keys():
        raise ValueError("Rutas ausentes, adicionales o duplicadas")
    for item in archive.infolist():
        if stat.S_ISLNK(item.external_attr >> 16):
            raise ValueError("Enlace en el ZIP: " + item.filename)
        if item.is_dir():
            if item.file_size:
                raise ValueError("Directorio con contenido: " + item.filename)
            continue
        data = expected[item.filename]
        if item.file_size != len(data) or archive.read(item) != data:
            raise ValueError("Contenido alterado: " + item.filename)
        if b"\0" not in data and b"\r" in data:
            raise ValueError("Se esperaba texto LF: " + item.filename)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commit", help="SHA completo del commit revisado")
    parser.add_argument("--verify", type=Path, help="validar un ZIP existente sin reconstruirlo")
    parser.add_argument("--extract", type=Path, help="directorio nuevo para la extracción verificada")
    args = parser.parse_args()
    root, files = sources(args.commit)
    target = args.verify or Path("dist") / (root + ".zip")
    if not args.verify:
        target.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        path = args.verify or Path(tmp) / target.name
        if not args.verify:
            git("archive", "--format=zip", "--prefix=" + root + "/", "-o", str(path), args.commit)
        data = path.read_bytes()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            verify(archive, args.commit, root, files)
            if args.extract:
                args.extract.mkdir(parents=True, exist_ok=False)
                archive.extractall(args.extract)
        if not args.verify:
            target.write_bytes(data)
        print(hashlib.sha256(data).hexdigest(), target, sep="  ")


if __name__ == "__main__":
    main()
