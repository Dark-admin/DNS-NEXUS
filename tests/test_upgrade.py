"""Pruebas aisladas del gestor. Sin root, red, systemd real ni cambios en /etc."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from platform_support import LINUX, requires_linux

if LINUX:
    from tools import upgrade as u


@requires_linux
class UpgradeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root / "state"
        self.base.mkdir()
        self.menu = self.root / "menu"
        self.web = self.root / "web"
        (self.web / "assets").mkdir(parents=True)
        self.files = {n: self.menu if p == u.MENU else self.web / n for n, p in u.FILES.items()}
        self.menu.with_name("menú").symlink_to("menu")
        for name, path in self.files.items():
            path.write_bytes(b"#!/bin/bash\n" + u.MARK + b"\nexit 0\n" if path == self.menu else b"# v1\n")
            path.chmod(0o755 if path == self.menu else 0o644)
        self.new = {n: p.read_bytes() + b"# v2\n" for n, p in self.files.items()}
        self.calls = []
        real_run = u.run
        real_lstat = Path.lstat

        def lstat(path):
            # Simula únicamente el dueño bajo la raíz temporal.
            result = real_lstat(path)
            if self.root in path.parents or path == self.root:
                values = list(result)
                values[4] = 0
                return os.stat_result(values)
            return result

        def run(*args, **kwargs):
            if args[0] in ("cp", "/bin/bash"):
                return real_run(*args, **kwargs)
            self.calls.append(args)
            if args[:2] == ("systemctl", "show"):
                return (u.UNIT + " " + str(self.web / "dashboard.py")).encode()
            if args[0] == "curl":
                return b"Panel de solo lectura 6 de 6 correctas"
            if args[0] == self.menu:
                return b'{"schema_version":1, "engine":"pihole"}'
            return b""

        for mock in (patch.object(Path, "lstat", lstat), patch.object(os, "sync"),
                     patch.multiple(u, FILES=self.files, MENU=self.menu, WEB=self.web,
                                    BASE=self.base, run=run, trusted=lambda p: None,
                                    boot_id=lambda: "first")):
            mock.start()
            self.addCleanup(mock.stop)
        self.real_run = u.run
        self.old = u.snapshot()

    def deploy(self):
        u.apply(self.new, 900)
        op = u.pending()
        self.assertEqual((op / "state").read_text(), "deployed")
        self.assertNotEqual(self.old, u.snapshot())
        return op

    def test_timer_before_write_and_ssh_loss(self):
        original = u.put

        def save(path, *args, **kwargs):
            if path in self.files.values():
                self.assertEqual((u.pending() / "state").read_text(), "armed")
                self.assertTrue(any(x[0] == "systemd-run" for x in self.calls))
            original(path, *args, **kwargs)

        with patch.object(u, "put", save):
            op = self.deploy()
        args = SimpleNamespace(action="rollback", id=op.name)
        u.dispatch(args)
        self.assertEqual(self.old, u.snapshot())
        self.calls.clear()
        u.dispatch(args)
        self.assertFalse(self.calls)

    def test_panel_failure_triggers_immediate_recovery(self):
        with patch.object(u, "wait_panel", side_effect=[ValueError("panel"), None]):
            with self.assertRaisesRegex(ValueError, "panel"):
                u.apply(self.new, 900)
        self.assertEqual(u.snapshot(), self.old)
        self.assertIsNone(u.pending())

    def test_timer_failure_leaves_original_untouched(self):
        with patch.object(u, "run", side_effect=self.fail_timer):
            with self.assertRaises(subprocess.CalledProcessError):
                u.apply(self.new, 900)
        self.assertEqual(self.old, u.snapshot())
        self.assertIsNone(u.pending())

    def test_syntax_check_reads_staged_file_before_arming(self):
        bad = dict(self.new)
        bad["nexo-dns.sh"] += b"if true; then\n"
        with patch.object(u, "run", wraps=self.real_run) as calls:
            with self.assertRaises(subprocess.CalledProcessError):
                u.apply(bad, 900)
        argv = calls.call_args.args
        self.assertEqual(argv[:3], ("/bin/bash", "-n", "--"))
        self.assertEqual(argv[3].read_bytes(), bad["nexo-dns.sh"])
        self.assertIsNone(u.pending())
        self.assertEqual(u.snapshot(), self.old)

    def fail_timer(self, *args, **kw):
        if args[0] == "systemd-run":
            raise subprocess.CalledProcessError(1, args)
        return self.real_run(*args, **kw)

    def test_new_boot_resumes_partial_rollback_without_starting_panel(self):
        op = self.deploy()
        u.put(self.menu, source=op / "backup/nexo-dns.sh")
        u.state(op, "recovering")
        self.calls.clear()
        with patch.object(u, "boot_id", return_value="second"):
            u.dispatch(SimpleNamespace(action="boot"))
            u.dispatch(SimpleNamespace(action="boot"))
        self.assertEqual(self.old, u.snapshot())
        self.assertFalse(self.calls)

    def test_cut_between_menu_and_dashboard(self):
        op = self.deploy()
        for name, p in self.files.items():
            if p != self.menu:
                u.put(p, source=op / "backup" / name)
        u.state(op, "armed")
        with self.assertRaises(ValueError):
            u.dispatch(SimpleNamespace(action="boot"))
        with patch.object(u, "boot_id", return_value="reboot"):
            u.dispatch(SimpleNamespace(action="boot"))
        self.assertEqual(u.snapshot(), self.old)

    def test_confirm_disarms_even_if_late_callback_arrives(self):
        op = self.deploy()
        u.dispatch(SimpleNamespace(action="confirm", id=op.name))
        u.dispatch(SimpleNamespace(action="rollback", id=op.name))
        with patch.object(u, "boot_id", return_value="reboot"):
            u.dispatch(SimpleNamespace(action="boot"))
        self.assertEqual(u.snapshot(), u.manifest(op)["target"])
        self.assertIsNone(u.pending())

    def test_late_confirmation_and_concurrency(self):
        op = self.deploy()
        with patch.object(u.time, "monotonic", return_value=u.manifest(op)["deadline"]):
            with self.assertRaisesRegex(ValueError, "Plazo"):
                u.confirm(op)
        with self.assertRaisesRegex(ValueError, "pendiente"):
            u.dispatch(SimpleNamespace(action="apply"))
        with u.lock(self.root / "lock"):
            with self.assertRaises(BlockingIOError):
                with u.lock(self.root / "lock"):
                    self.fail("doble bloqueo")
        self.assertEqual(u.pending(), op)

    def test_tampered_backup_aborts_before_first_write(self):
        op = self.deploy()
        (op / "backup/dashboard.py").write_bytes(b"changed")
        self.calls.clear()
        with self.assertRaisesRegex(ValueError, "dañada"):
            u.recover(op)
        self.assertEqual(u.snapshot(), u.manifest(op)["target"])
        self.assertFalse(self.calls)

    def test_local_edit_is_not_overwritten(self):
        op = self.deploy()
        self.menu.write_bytes(self.new["nexo-dns.sh"] + b"# local\n")
        changed = u.snapshot()
        with self.assertRaisesRegex(ValueError, "ajeno"):
            u.recover(op)
        self.assertEqual(u.snapshot(), changed)

    def test_reject_link_and_unsafe_permissions(self):
        panel = self.files["dashboard.py"]
        panel.chmod(0o666)
        with self.assertRaises(ValueError):
            u.snapshot()
        panel.unlink()
        panel.symlink_to(self.menu)
        with self.assertRaises(ValueError):
            u.snapshot()

    def test_round_trip_export_and_restore(self):
        stdout = SimpleNamespace(buffer=io.BytesIO())
        with patch.object(u.sys, "stdout", stdout):
            u.export()
        data = stdout.buffer.getvalue()
        op = self.deploy()
        u.confirm(op)
        digest = hashlib.sha256(data).hexdigest()
        with patch.object(u.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(data))):
            u.dispatch(SimpleNamespace(action="restore", sha256=digest, seconds=300))
        self.assertEqual(u.snapshot(), self.old)

    def test_bad_digest_or_foreign_path_rejected(self):
        data = u.encode(self.new)
        with self.assertRaisesRegex(ValueError, "huella"):
            u.decode(data[:-1], hashlib.sha256(data).hexdigest())
        invalid = u.encode(dict(self.new, **{"../foreign": b"x"}))
        with self.assertRaisesRegex(ValueError, "Contenido"):
            u.decode(invalid, hashlib.sha256(invalid).hexdigest())
        self.assertIsNone(u.pending())
