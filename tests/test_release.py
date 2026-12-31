from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from tools import draft, release as r


SHA = "a" * 40


class GateTests(unittest.TestCase):
    def setUp(self):
        self.env = dict(APPROVED_SHA=SHA, GITHUB_SHA=SHA, CI_RUN="42",
                        GITHUB_REPOSITORY=r.REPO, GITHUB_REF="refs/tags/v4.9.2",
                        GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF_PROTECTED="true")
        self.ref = {"object": {"type": "commit", "sha": SHA}}
        self.ci = dict(head_sha=SHA, event="push", head_branch="main",
                       path=".github/workflows/ci.yml", status="completed", conclusion="success")
        proof = patch.object(draft.rollback, "verify", return_value="c" * 64)
        self.proof = proof.start()
        self.addCleanup(proof.stop)

    def test_workflow_and_menu_match_release(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/release.yml").read_text(encoding="utf-8")
        menu = (root / "nexo-dns.sh").read_text(encoding="utf-8").splitlines()
        self.assertIn(f'NEXO_VERSION="{r.TAG[1:]}"', menu)
        self.assertIn(f"github.ref == 'refs/tags/{r.TAG}' && github.ref_protected", workflow)
        self.assertIn(f"inputs.confirmation == '{r.TAG}'", workflow)
        self.assertEqual(draft.rollback.SCHEMA, f"DNS-NEXUS/{r.TAG}/rollback/1")

    def test_invalid_proof_blocks_before_github(self):
        self.proof.side_effect = ValueError("evidencia inválida")
        with patch.object(draft, "gh") as gh, self.assertRaises(ValueError):
            draft.gate(self.env)
        self.proof.assert_called_once_with(self.env, SHA, Path("delivery"))
        gh.assert_not_called()

    def test_allowed_lightweight_and_annotated_tags(self):
        for extra in ([], [{"object": {"type": "tag", "sha": "b" * 40}}]):
            with patch.object(draft, "api", side_effect=extra + [self.ref, self.ci, [[]]]):
                self.assertEqual(draft.gate(self.env), (SHA, "c" * 64))

    def test_rejects_pr_wrong_tag_unprotected_tag_and_wrong_commit(self):
        for key, value in (("GITHUB_EVENT_NAME", "pull_request"), ("CI_RUN", "1/2"),
                           ("GITHUB_REF", "refs/tags/v4.9.1"), ("GITHUB_REF_PROTECTED", "false"),
                           ("GITHUB_REPOSITORY", "other/DNS-NEXUS"), ("GITHUB_SHA", "b" * 40),
                           ("APPROVED_SHA", "main")):
            with self.subTest(key=key), patch.object(draft, "api") as api:
                with self.assertRaises(ValueError):
                    draft.gate(dict(self.env, **{key: value}))
                api.assert_not_called()

    def test_rejects_moved_tag_failed_ci_and_existing_release(self):
        for calls in ([{"object": {"type": "commit", "sha": "b" * 40}}],
                      [self.ref, dict(self.ci, conclusion="failure")],
                      [self.ref, dict(self.ci, head_sha="b" * 40)],
                      [self.ref, dict(self.ci, path="other.yml")],
                      [self.ref, self.ci, [[], [{"tag_name": r.TAG}]]]):
            with patch.object(draft, "api", side_effect=calls), self.assertRaises(ValueError):
                draft.gate(self.env)


class BeforeSigningTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.root = r.ZIP[:-4]
        self.files = {"README.md": b"contenido aprobado\n"}
        sources = patch.object(r.package, "sources", return_value=(self.root, self.files))
        sources.start()
        self.addCleanup(sources.stop)
        self.build()
        self.approved = r.digest((self.folder / r.MANIFEST).read_bytes())

    def build(self, compression=zipfile.ZIP_STORED):
        with zipfile.ZipFile(self.folder / r.ZIP, "w", compression=compression) as archive:
            archive.comment = SHA.encode()
            archive.writestr(self.root + "/", b"")
            archive.writestr(self.root + "/README.md", self.files["README.md"])
        sums, manifest = r.metadata(self.folder, SHA)
        (self.folder / r.SUMS).write_bytes(sums)
        (self.folder / r.MANIFEST).write_bytes(manifest)

    def blocked(self, expected=None, sha=SHA):
        signer = Mock()
        with patch.object(subprocess, "run") as run, self.assertRaises((ValueError, zipfile.BadZipFile)):
            r.sign(self.folder, sha, self.approved if expected is None else expected, signer)
        signer.assert_not_called()
        run.assert_not_called()

    def test_each_altered_or_missing_input_stops_before_cosign(self):
        for name in (r.ZIP, r.MANIFEST, r.SUMS):
            path = self.folder / name
            data = path.read_bytes()
            with self.subTest(altered=name):
                path.write_bytes(data + b"!")
                self.blocked()
            with self.subTest(missing=name):
                path.unlink()
                self.blocked()
            path.write_bytes(data)
        self.assertFalse((self.folder / r.BUNDLE).exists())

    def test_repacked_candidate_with_consistent_new_metadata_is_rejected(self):
        self.build(zipfile.ZIP_DEFLATED)
        r.check_contents(self.folder, SHA)
        self.blocked()

    def test_commit_pin_and_exact_file_set_are_required(self):
        self.blocked(sha="b" * 40)
        self.blocked(expected="")
        self.blocked(expected="0" * 64)
        for name in (r.BUNDLE, "extra"):
            (self.folder / name).write_bytes(b"unexpected")
            self.blocked()
            (self.folder / name).unlink()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Enlaces POSIX")
    def test_symlink_is_rejected_even_with_correct_bytes(self):
        with tempfile.TemporaryDirectory() as other:
            path = self.folder / r.MANIFEST
            target = Path(other) / path.name
            target.write_bytes(path.read_bytes())
            path.unlink()
            path.symlink_to(target)
            self.blocked()

    def test_signs_verified_bytes_once_even_if_the_input_changes(self):
        def fake_cosign(command, check):
            self.assertTrue(check)
            self.assertEqual(command[:2], ["cosign", "sign-blob"])
            (self.folder / r.MANIFEST).write_bytes(b"changed")
            self.assertEqual(r.digest(Path(command[-1]).read_bytes()), self.approved)
            Path(command[command.index("--bundle") + 1]).write_bytes(b"test-bundle")
        with patch.object(subprocess, "run", side_effect=fake_cosign) as run:
            r.sign(self.folder, SHA, self.approved)
            run.assert_called_once()
        with self.assertRaises(ValueError):
            r.check_contents(self.folder, SHA)

    def test_signer_failure_never_leaves_a_partial_bundle(self):
        def fail(manifest, bundle):
            bundle.write_bytes(b"partial")
            raise subprocess.CalledProcessError(1, "cosign")
        with self.assertRaises(subprocess.CalledProcessError):
            r.sign(self.folder, SHA, self.approved, fail)
        self.assertFalse((self.folder / r.BUNDLE).exists())


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        for name in r.ASSETS:
            (self.folder / name).write_bytes(name.encode())

    def test_requires_exact_identity_issuer_and_sha_before_trusting_hashes(self):
        error = subprocess.CalledProcessError(1, "cosign")
        with patch.object(subprocess, "run", side_effect=error) as run, patch.object(r, "check_contents") as hashes:
            with self.assertRaises(subprocess.CalledProcessError):
                r.verify(self.folder, SHA)
            hashes.assert_not_called()
            cmd = run.call_args[0][0]
            self.assertEqual(cmd[cmd.index("--certificate-identity") + 1],
                             "https://github.com/Dark-admin/DNS-NEXUS/.github/workflows/release.yml@refs/tags/v4.9.2")
            self.assertEqual(cmd[cmd.index("--certificate-oidc-issuer") + 1],
                             "https://token.actions.githubusercontent.com")
            self.assertEqual(cmd[cmd.index("--certificate-github-workflow-sha") + 1], SHA)
            self.assertTrue(run.call_args[1]["check"])

    def test_missing_asset(self):
        (self.folder / r.BUNDLE).unlink()
        with self.assertRaises(ValueError):
            r.verify(self.folder, SHA)

    def test_wrong_manifest_or_checksums(self):
        for pair in ((b"wrong", r.MANIFEST.encode()), (r.SUMS.encode(), b"wrong")):
            with patch.object(r, "metadata", return_value=pair), self.assertRaises(ValueError):
                r.check_contents(self.folder, SHA)

    def test_draft_roundtrip_and_corrupted_download(self):
        assets = [{"id": i, "name": name} for i, name in enumerate(r.ASSETS)]
        page = [[dict(tag_name=r.TAG, draft=True, assets=assets, html_url="local")]]
        for corrupt in (True, False):
            data = [name.encode() for name in r.ASSETS]
            if corrupt:
                data[0] += b"!"
            with patch.object(draft, "api", return_value=page), \
                    patch.object(draft, "gh", side_effect=[b""] + data) as gh, \
                    patch.object(r, "verify") as verify:
                if corrupt:
                    with self.assertRaisesRegex(ValueError, "Descarga diferente"):
                        draft.roundtrip(self.folder, SHA, "42", "c" * 64)
                else:
                    draft.roundtrip(self.folder, SHA, "42", "c" * 64)
                self.assertEqual(verify.call_count, 1 if corrupt else 2)
                self.assertIn("--draft", gh.call_args_list[0][0])
                self.assertIn("--verify-tag", gh.call_args_list[0][0])
