import base64
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import release, rollback as rb


SHA = "a" * 40
ZIP_HASH = "b" * 64
MENU = "c" * 64
PANEL = "d" * 64


def example():
    phases = []
    for i, phase in enumerate(rb.PHASES):
        new = i in (1, 2)
        phases.append(dict(phase=phase, boot="11223"[i] * 64,
                           state=("4" if new else "5") * 64,
                           menu=MENU if new else "6" * 64, panel=PANEL if new else "7" * 64,
                           checks=dict.fromkeys(rb.CHECKS, True)))
    return dict(schema="DNS-NEXUS/v4.9.1/rollback/1", commit=SHA, zip_sha256=ZIP_HASH,
                backup_sha256="8" * 64, phases=phases)


class RollbackTests(unittest.TestCase):
    def check(self, report):
        rb.validate(report, SHA, ZIP_HASH, MENU, PANEL)

    def test_good_measurements(self):
        self.check(example())

    def test_rejects_previous_release_schema(self):
        with self.assertRaises(ValueError):
            self.check(dict(example(), schema="DNS-NEXUS/v4.9.0/rollback/1"))

    def test_missing_or_out_of_order(self):
        for i in range(5):
            report = example()
            report["phases"].pop(i)
            with self.assertRaises(ValueError):
                self.check(report)
        report = example()
        report["phases"].reverse()
        with self.assertRaises(ValueError):
            self.check(report)

    def test_both_reboots_required_and_no_extra_reboot(self):
        for boots in ("11112", "11222", "11221", "12334", "11234"):
            report = example()
            for row, boot in zip(report["phases"], boots):
                row["boot"] = boot * 64
            with self.subTest(boots=boots), self.assertRaises(ValueError):
                self.check(report)

    def test_phase_integrity_and_strict_health(self):
        for i in range(5):
            for key in ("menu", "panel", "state"):
                report = example()
                report["phases"][i][key] = "f" * 64
                with self.subTest(i=i, key=key), self.assertRaises(ValueError):
                    self.check(report)
            for check in rb.CHECKS:
                for bad in (False, 1, "true", None):
                    report = example()
                    report["phases"][i]["checks"][check] = bad
                    with self.subTest(i=i, key=check, value=bad), self.assertRaises(ValueError):
                        self.check(report)

    def test_no_upgrade_or_wrong_payload(self):
        for menu in ("6" * 64, "a" * 64):
            report = example()
            for i in (1, 2):
                report["phases"][i]["menu"] = menu
            with self.assertRaises(ValueError):
                self.check(report)

    def test_wrong_binding_and_malformed_backup(self):
        for key in ("commit", "zip_sha256", "schema", "backup_sha256", "extra"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check(dict(example(), **{key: "f" * 40}))

    def test_old_confirmation_and_missing_keys_are_rejected(self):
        for env in ({"ROLLBACK_SHA": SHA}, {}, {"ROLLBACK_REPORT": "invalid!"}):
            with self.assertRaises(ValueError):
                rb.verify(env, SHA, Path("."))

    @unittest.skipUnless(sys.platform.startswith("linux"), "OpenSSL 3 del laboratorio Linux")
    def test_real_ed25519_signature_and_rejections(self):
        def encode(data):
            return base64.b64encode(data).decode()
        prefix = release.ZIP[:-4] + "/"
        meta = dict(assets={release.ZIP: ZIP_HASH},
                    files={prefix + "nexo-dns.sh": MENU, prefix + "dashboard.py": PANEL})
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(release, "metadata", return_value=(b"", json.dumps(meta).encode())):
            root = Path(tmp)

            def openssl(*args):
                return subprocess.check_output(["openssl", *args], cwd=tmp, stderr=subprocess.PIPE)

            for key in ("trusted", "foreign"):
                openssl("genpkey", "-algorithm", "Ed25519", "-out", key)
            pub = openssl("pkey", "-in", "trusted", "-pubout", "-outform", "DER")

            def signed(data, key="trusted"):
                (root / "report").write_bytes(data)
                sig = openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", "report")
                return dict(ROLLBACK_REPORT=encode(data), ROLLBACK_SIGNATURE=encode(sig),
                            ROLLBACK_PUBLIC_KEY=encode(pub))

            data = rb.canonical(example())
            env = signed(data)
            self.assertEqual(rb.verify(env, SHA, root), rb.digest(data))
            for key in env:
                incomplete = deepcopy(env)
                del incomplete[key]
                with self.assertRaises(ValueError):
                    rb.verify(incomplete, SHA, root)
            for invalid in (signed(data, "foreign"), dict(env, ROLLBACK_REPORT=encode(data + b" "))):
                with self.assertRaises(subprocess.CalledProcessError):
                    rb.verify(invalid, SHA, root)
            for invalid in (data + b" ", rb.canonical(dict(example(), commit="f" * 40)),
                            rb.canonical(dict(example(), zip_sha256="0" * 64))):
                with self.assertRaises(ValueError):
                    rb.verify(signed(invalid), SHA, root)
