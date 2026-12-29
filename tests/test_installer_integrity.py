"""Ejercita la verificación de instaladores sin red ni servicios reales."""

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PAYLOAD = b'#!/bin/bash\n# pi-hole adguard tailscale\nprintf "%s\\n" "$@" > "$TEST_DIR/executed"\n'
HARNESS = r'''
source <(sed '/^COMMAND=/,$d' nexo-dns.sh)
curl() {
  while [[ "$1" != -o ]]; do shift; done
  printf '%s\n' "$3" > "$TEST_DIR/url"
  cat "$TEST_DIR/payload" > "$2"
  return "${TEST_DOWNLOAD_STATUS:-0}"
}
'''


class InstallerIntegrityTests(unittest.TestCase):
    def run_installer(self, name, payload=PAYLOAD, *, pinned_payload=None,
                      download_status=0, extra_shell="",
                      entry='fetch_and_run_installer "$@"'):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "temp").mkdir()
            (directory / "payload").write_bytes(payload)
            env = dict(os.environ, TEST_DIR=directory.as_posix(),
                       TMPDIR=(directory / "temp").as_posix(),
                       TEST_DOWNLOAD_STATUS=str(download_status))
            script = HARNESS
            if pinned_payload is not None:
                env["TEST_SHA256"] = hashlib.sha256(pinned_payload).hexdigest()
                script += r'''
installer_pin() { printf '%s %s\n' 'https://example.invalid/script' "$TEST_SHA256"; }
'''
            result = subprocess.run(
                ["bash", "-c", script + extra_shell + "\n" + entry,
                 "installer-test", name, "pi-hole", "dos palabras"],
                cwd=ROOT, env=env, capture_output=True, encoding="utf-8", timeout=20,
            )
            executed = directory / "executed"
            url = directory / "url"
            self.assertEqual(list((directory / "temp").iterdir()), [])
            return (result, executed.read_text(encoding="utf-8") if executed.exists() else None,
                    url.read_text(encoding="utf-8").strip() if url.exists() else None)

    def test_rejects_unapproved_bytes_for_each_remote_installer(self):
        sources = {
            "pihole": ("pi-hole/pi-hole", "automated%20install/basic-install.sh"),
            "adguard": ("AdguardTeam/AdGuardHome", "scripts/install.sh"),
            "tailscale": ("tailscale/tailscale", "scripts/installer.sh"),
        }
        for name, (repo, path) in sources.items():
            with self.subTest(name=name):
                result, executed, url = self.run_installer(name)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIsNone(executed)
                self.assertRegex(url, rf"^https://raw\.githubusercontent\.com/{repo}/[0-9a-f]{{40}}/{path}$")

    def test_matching_digest_executes_same_file_and_passes_arguments(self):
        result, executed, _ = self.run_installer("pihole", pinned_payload=PAYLOAD)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(executed, "pi-hole\ndos palabras\n")

    def test_mismatch_is_reported_before_checking_shell_syntax(self):
        result, executed, _ = self.run_installer("pihole", b"if\n", pinned_payload=PAYLOAD)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA-256", result.stdout + result.stderr)
        self.assertNotIn("syntax error", result.stderr)
        self.assertIsNone(executed)

    def test_valid_digest_still_requires_valid_shell_syntax(self):
        invalid = PAYLOAD + b"if\n"
        result, executed, _ = self.run_installer("pihole", invalid, pinned_payload=invalid)
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(executed)

    def test_rejects_unknown_installer_without_downloading(self):
        result, executed, url = self.run_installer("unknown")
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(executed)
        self.assertIsNone(url)

    def test_tailscale_menu_reports_integrity_failure(self):
        result, executed, _ = self.run_installer(
            "tailscale", entry="install_tailscale",
            extra_shell="need() { return 1; }; clear_screen() { :; }; pause() { :; }",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(executed)
        self.assertIn("SHA-256", result.stdout + result.stderr)

    def test_download_failure_never_runs_even_if_bytes_match(self):
        result, executed, _ = self.run_installer("pihole", pinned_payload=PAYLOAD, download_status=22)
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(executed)

    def test_hash_failure_never_runs_the_installer(self):
        result, executed, _ = self.run_installer(
            "pihole", pinned_payload=PAYLOAD, extra_shell="sha256sum() { return 1; }",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(executed)


if __name__ == "__main__":
    unittest.main()
