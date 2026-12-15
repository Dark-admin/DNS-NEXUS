"""Validaciones del flujo manual. La única operación de escritura crea un borrador."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from tools import release as r, rollback


def gh(*args):
    return subprocess.check_output(["gh", *args])


def api(path, *args):
    return json.loads(gh("api", f"repos/{r.REPO}/{path}", *args))


def gate(env):
    sha = env["APPROVED_SHA"]
    run = env["CI_RUN"]
    if not re.fullmatch("[a-f0-9]{40}", sha) or not re.fullmatch("[1-9][0-9]*", run):
        raise ValueError("SHA o ejecución incorrectos")
    expected = {
        "GITHUB_REPOSITORY": r.REPO, "GITHUB_REF": "refs/tags/" + r.TAG,
        "GITHUB_SHA": sha, "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF_PROTECTED": "true",
    }
    for name, value in expected.items():
        if env.get(name) != value:
            raise ValueError("Control fallido: " + name)
    evidence = rollback.verify(env, sha, Path("delivery"))
    ref = api("git/ref/tags/" + r.TAG)["object"]
    if ref["type"] == "tag":
        ref = api("git/tags/" + ref["sha"])["object"]
    if ref["type"] != "commit" or ref["sha"] != sha:
        raise ValueError("La etiqueta no apunta al commit aprobado")
    ci = api("actions/runs/" + run)
    checks = {"head_sha": sha, "event": "push", "head_branch": "main",
              "path": ".github/workflows/ci.yml", "status": "completed", "conclusion": "success"}
    if any(ci.get(k) != v for k, v in checks.items()):
        raise ValueError("Se requiere la CI correcta de main para este SHA")
    pages = api("releases?per_page=100", "--paginate", "--slurp")
    if any(item["tag_name"] == r.TAG for page in pages for item in page):
        raise ValueError("Ya existe una entrega o borrador de esta versión")
    return sha, evidence


def roundtrip(folder, sha, run, evidence):
    r.verify(folder, sha)
    notes = (f"Commit: {sha}\nReversión verificada, SHA256 del informe: {evidence}\n"
             f"CI: https://github.com/{r.REPO}/actions/runs/{run}\n"
             f"Firma: {r.IDENTITY}\nSHA256: {(folder / r.SUMS).read_text().strip()}")
    gh("release", "create", r.TAG, "--repo", r.REPO, "--draft", "--verify-tag",
       "--title", "DNS-NEXUS " + r.TAG, "--notes", notes,
       *(str(folder / name) for name in r.ASSETS))
    pages = api("releases?per_page=100", "--paginate", "--slurp")
    draft, = (item for page in pages for item in page if item["tag_name"] == r.TAG)
    assets = draft["assets"]
    if (draft["draft"] is not True or len(assets) != len(r.ASSETS)
            or {a["name"] for a in assets} != set(r.ASSETS)):
        raise ValueError("Borrador incompleto o inesperado")
    with tempfile.TemporaryDirectory() as tmp:
        for asset in assets:
            data = gh("api", f"repos/{r.REPO}/releases/assets/{asset['id']}",
                      "-H", "Accept: application/octet-stream")
            if data != (folder / asset["name"]).read_bytes():
                raise ValueError("Descarga diferente: " + asset["name"])
            (Path(tmp) / asset["name"]).write_bytes(data)
        r.verify(Path(tmp), sha)
    print("Borrador verificado. Pendiente de revisión manual:", draft["html_url"])


if __name__ == "__main__":
    commit, proof = gate(os.environ)
    if sys.argv[1:] == ["draft"] and os.environ.get("CONFIRM_DRAFT") == r.TAG:
        roundtrip(Path("delivery"), commit, os.environ["CI_RUN"], proof)
    elif sys.argv[1:] != ["check"]:
        raise SystemExit("Se requiere confirmación explícita del borrador")
