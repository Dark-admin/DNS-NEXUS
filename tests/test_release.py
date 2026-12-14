from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import draft, release as r


SHA = "a" * 40


class GateTests(unittest.TestCase):
    def setUp(self):
        self.env = dict(APPROVED_SHA=SHA, GITHUB_SHA=SHA, CI_RUN="42", ROLLBACK_SHA=SHA,
                        GITHUB_REPOSITORY=r.REPO, GITHUB_REF="refs/tags/v4.8.0",
                        GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF_PROTECTED="true")
        self.ref = {"object": {"type": "commit", "sha": SHA}}
        self.ci = dict(head_sha=SHA, event="push", head_branch="main",
                       path=".github/workflows/ci.yml", status="completed", conclusion="success")

    def test_allowed_lightweight_and_annotated_tags(self):
        for extra in ([], [{"object": {"type": "tag", "sha": "b" * 40}}]):
            with patch.object(draft, "api", side_effect=extra + [self.ref, self.ci, [[]]]):
                self.assertEqual(draft.gate(self.env), SHA)

    def test_rejects_pr_wrong_tag_unprotected_tag_and_wrong_commit(self):
        for key, value in (("GITHUB_EVENT_NAME", "pull_request"), ("CI_RUN", "1/2"),
                           ("GITHUB_REF", "refs/tags/v4.7"), ("GITHUB_REF_PROTECTED", "false"),
                           ("GITHUB_REPOSITORY", "other/DNS-NEXUS"), ("GITHUB_SHA", "b" * 40),
                           ("ROLLBACK_SHA", "b" * 40), ("APPROVED_SHA", "main")):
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
                             "https://github.com/Dark-admin/DNS-NEXUS/.github/workflows/release.yml@refs/tags/v4.8.0")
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
                        draft.roundtrip(self.folder, SHA, "42")
                else:
                    draft.roundtrip(self.folder, SHA, "42")
                self.assertEqual(verify.call_count, 1 if corrupt else 2)
                self.assertIn("--draft", gh.call_args_list[0][0])
                self.assertIn("--verify-tag", gh.call_args_list[0][0])
