"""Preparación reproducible y verificación de la entrega desde un clon de confianza."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import zipfile

from tools import package


REPO = "Dark-admin/DNS-NEXUS"
TAG = "v4.8.0"
ISSUER = "https://token.actions.githubusercontent.com"
IDENTITY = f"https://github.com/{REPO}/.github/workflows/release.yml@refs/tags/{TAG}"
ZIP = f"DNS-NEXUS-{TAG[1:]}.zip"
SUMS = "SHA256SUMS"
MANIFEST = "manifest.json"
BUNDLE = "manifest.sigstore.json"
ASSETS = (ZIP, SUMS, MANIFEST, BUNDLE)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def metadata(directory, commit):
    root, files = package.sources(commit)
    if root + ".zip" != ZIP:
        raise ValueError("La versión del script no coincide con la etiqueta prevista")
    path = directory / ZIP
    with zipfile.ZipFile(path) as archive:
        package.verify(archive, commit, root, files)
    zip_hash = digest(path.read_bytes())
    sums = f"{zip_hash}  {ZIP}\n".encode()
    document = {
        "repository": REPO, "version": TAG[1:], "tag": TAG, "commit": commit,
        "assets": {ZIP: zip_hash, SUMS: digest(sums)},
        "files": {root + "/" + name: digest(data) for name, data in files.items()},
    }
    return sums, (json.dumps(document, sort_keys=True, indent=2) + "\n").encode()


def prepare(directory, commit):
    directory.mkdir(parents=True, exist_ok=False)
    subprocess.run([sys.executable, "-m", "tools.package", commit], check=True)
    (directory / ZIP).write_bytes((Path("dist") / ZIP).read_bytes())
    sums, manifest = metadata(directory, commit)
    (directory / SUMS).write_bytes(sums)
    (directory / MANIFEST).write_bytes(manifest)


def check_contents(directory, commit):
    sums, manifest = metadata(directory, commit)
    if (directory / MANIFEST).read_bytes() != manifest:
        raise ValueError("Manifiesto ajeno a la revisión o al ZIP")
    if (directory / SUMS).read_bytes() != sums:
        raise ValueError("SHA256SUMS alterado")


def verify(directory, commit):
    if {p.name for p in directory.iterdir()} != set(ASSETS):
        raise ValueError("Conjunto de archivos incorrecto")
    if any(p.is_symlink() or not p.is_file() for p in directory.iterdir()):
        raise ValueError("Se requieren cuatro archivos regulares")
    subprocess.run([
        "cosign", "verify-blob", "--bundle", str(directory / BUNDLE),
        "--certificate-identity", IDENTITY, "--certificate-oidc-issuer", ISSUER,
        "--certificate-github-workflow-sha", commit, str(directory / MANIFEST),
    ], check=True)
    check_contents(directory, commit)
    print("Firma, revisión y archivos verificados:", commit, IDENTITY)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare", "verify"])
    parser.add_argument("commit")
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    (prepare if args.command == "prepare" else verify)(args.directory, args.commit)
