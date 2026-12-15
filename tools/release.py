"""Preparación reproducible y verificación de la entrega desde un clon de confianza."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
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
    data = (directory / ZIP).read_bytes()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        package.verify(archive, commit, root, files)
    zip_hash = digest(data)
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
    return manifest


def require_files(directory, names):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Directorio de entrega inválido")
    if {p.name for p in directory.iterdir()} != set(names):
        raise ValueError("Conjunto de archivos incorrecto")
    if any(p.is_symlink() or not p.is_file() for p in directory.iterdir()):
        raise ValueError("Se requieren archivos regulares")


def sign_oidc(manifest, bundle):
    subprocess.run(["cosign", "sign-blob", "--yes", "--bundle", str(bundle),
                    str(manifest)], check=True)


def sign(directory, commit, approved_digest, signer=sign_oidc):
    require_files(directory, (ZIP, SUMS, MANIFEST))
    manifest = check_contents(directory, commit)
    if digest(manifest) != approved_digest:
        raise ValueError("El manifiesto no coincide con el aprobado en validación")
    # Entregar a Cosign los bytes comprobados sin reabrir la entrada descargada.
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / MANIFEST
        bundle = Path(tmp) / BUNDLE
        source.write_bytes(manifest)
        signer(source, bundle)
        signature = bundle.read_bytes()
        if not signature:
            raise ValueError("Firma vacía")
        with (directory / BUNDLE).open("xb") as output:
            output.write(signature)


def verify(directory, commit):
    require_files(directory, ASSETS)
    subprocess.run([
        "cosign", "verify-blob", "--bundle", str(directory / BUNDLE),
        "--certificate-identity", IDENTITY, "--certificate-oidc-issuer", ISSUER,
        "--certificate-github-workflow-sha", commit, str(directory / MANIFEST),
    ], check=True)
    check_contents(directory, commit)
    print("Firma, revisión y archivos verificados:", commit, IDENTITY)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare", "sign", "verify"])
    parser.add_argument("commit")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--approved-manifest-sha256")
    args = parser.parse_args()
    if args.command == "sign":
        from tools import rollback

        if not args.approved_manifest_sha256:
            parser.error("Falta el SHA256 del manifiesto validado")
        rollback.verify(os.environ, args.commit, args.directory)
        sign(args.directory, args.commit, args.approved_manifest_sha256)
        verify(args.directory, args.commit)
    else:
        (prepare if args.command == "prepare" else verify)(args.directory, args.commit)
