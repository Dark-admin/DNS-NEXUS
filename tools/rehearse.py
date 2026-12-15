"""Ensayo Linux sin red. Ningún material de firma local se conserva ni se acepta en producción."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import zipfile

from tools import release as r


def run(*args):
    subprocess.run(args, check=True, timeout=45, env=dict(os.environ, COSIGN_PASSWORD=""))


def reject(label, check, errors):
    try:
        check()
    except errors:
        print("Rechazo correcto:", label)
        return
    raise RuntimeError("Se aceptó indebidamente: " + label)


def main(commit):
    if any(name != "lo" for _, name in socket.if_nameindex()):
        raise SystemExit("Usa un espacio de red aislado sin interfaces externas")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        config = work / "offline.json"
        config.write_text('{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json"}')
        folder = work / "candidate"
        r.prepare(folder, commit)
        approved = r.digest((folder / r.MANIFEST).read_bytes())

        def unexpected_sign(*_):
            raise RuntimeError("Se intentó firmar una entrada alterada")

        for name in (r.ZIP, r.SUMS, r.MANIFEST):
            path = folder / name
            original = path.read_bytes()
            path.write_bytes(original + b"!")
            reject("antes de firmar " + name,
                   lambda: r.sign(folder, commit, approved, unexpected_sign),
                   (ValueError, zipfile.BadZipFile))
            path.write_bytes(original)

        for key in ("test", "other"):
            run("cosign", "generate-key-pair", "--output-key-prefix", str(work / key))

        def local_sign(manifest, bundle):
            run("cosign", "sign-blob", "--key", str(work / "test.key"), "--signing-config",
                str(config), "--bundle", str(bundle), str(manifest))

        r.sign(folder, commit, approved, local_sign)

        def local_verify(directory, key="test"):
            # Solo las claves efímeras del ensayo carecen de registro público.
            run("cosign", "verify-blob", "--key", str(work / (key + ".pub")),
                "--bundle", str(directory / r.BUNDLE), "--insecure-ignore-tlog",
                str(directory / r.MANIFEST))
            r.check_contents(directory, commit)

        local_verify(folder)
        download = work / "download"
        shutil.copytree(folder, download)
        local_verify(download)
        for name in r.ASSETS:
            if (download / name).read_bytes() != (folder / name).read_bytes():
                raise ValueError(name)
        reject("otra clave", lambda: local_verify(download, "other"), subprocess.CalledProcessError)
        for name, error in ((r.MANIFEST, subprocess.CalledProcessError),
                            (r.SUMS, ValueError), (r.ZIP, (ValueError, zipfile.BadZipFile))):
            path = download / name
            path.write_bytes(path.read_bytes() + b"!")
            reject(name, lambda: local_verify(download), error)
            shutil.copyfile(folder / name, path)
        (download / r.ZIP).unlink()
        reject("ZIP ausente", lambda: local_verify(download), FileNotFoundError)
        print("Ensayo local correcto. No acredita OIDC ni publicación.")


if __name__ == "__main__":
    main(sys.argv[1])
