"""Pruebas aisladas del gestor. Sin root, red, systemd real ni cambios en /etc."""
import hashlib
import io
import json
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
        candidate = self.root / "upgrade.py"
        candidate.write_bytes(Path(u.__file__).read_bytes())
        candidate.chmod(0o644)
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
        self.status = {
            "schema_version": 1, "engine": "pihole",
            "ports": {"filter_dns": 53, "unbound": 5335, "web": 80},
            "services": {"pihole-FTL": "active", "unbound": "active"},
            "resolution": {"filter_dns": "9.9.9.9", "unbound": "8.8.8.8"},
        }
        self.html = (b'<span class="state ok">DNS operativo</span><small>6 de 6 correctas</small>'
                     b'<footer><span>Prueba</span>Panel de solo lectura</footer>')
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
                return self.html
            if args[0] == self.menu:
                return json.dumps(self.status).encode()
            return b""

        for mock in (patch.object(Path, "lstat", lstat), patch.object(os, "sync"),
                     patch.multiple(u, __file__=str(candidate), FILES=self.files, MENU=self.menu, WEB=self.web,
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

    def test_unhealthy_confirmation_keeps_the_timer_armed(self):
        op = self.deploy()
        self.calls.clear()
        self.status.update(engine="adguard", services={"AdGuardHome": "active", "unbound": "active"})
        for section, field, value in (
            ("resolution", "filter_dns", None), ("resolution", "unbound", "0.0.0.0"),
            ("resolution", "filter_dns", "192.168.1.1"), ("resolution", "unbound", "224.0.0.1"),
            ("resolution", "filter_dns", 4294967294), ("services", "AdGuardHome", "inactive"),
            ("services", "unbound", "failed"), ("ports", "filter_dns", True),
            ("ports", "unbound", 65536), ("ports", "unbound", 53),
        ):
            with self.subTest(section=section, field=field, value=value), \
                    patch.dict(self.status[section], {field: value}):
                with self.assertRaises(ValueError):
                    u.confirm(op)
                self.assertEqual(u.pending(), op)
        original = self.html
        self.html = original.replace(b'state ok', b'state warn').replace(b'DNS operativo', b'Revisar')
        self.html += b'<div>Lista DNS operativo</div>'
        with self.assertRaises(ValueError):
            u.confirm(op)
        self.assertEqual(u.pending(), op)
        self.assertFalse(any(call[:2] == ("systemctl", "stop") for call in self.calls))
        self.html = original
        for pending in ({"dns": True, "firewall": False}, {"dns": False, "firewall": True}, None):
            with patch.dict(self.status, pending=pending), self.assertRaises(ValueError):
                u.confirm(op)
            self.assertEqual(u.pending(), op)
        u.confirm(op)
        self.assertIsNone(u.pending())

    def test_incomplete_status_stops_before_deploy(self):
        for bad in ([], {"schema_version": 1, "engine": "adguard"}, dict(self.status, ports=None)):
            with self.subTest(bad=bad), patch.object(self, "status", bad):
                with self.assertRaises(ValueError):
                    u.apply(self.new, 900)
                self.assertEqual(self.old, u.snapshot())
                self.assertIsNone(u.pending())

    def test_explicit_guard_refresh_only_accepts_unchanged_predecessor_and_keeps_backup(self):
        guard = self.root / "nexo-upgrade"
        guard.write_bytes(b"anterior")
        guard.chmod(0o755)
        old = u.inspect(guard)
        with patch.multiple(u, GUARD=guard, PRIOR_GUARD=old["sha256"], create=True):
            u.update_guard()
            self.assertEqual(guard.read_bytes(), Path(u.__file__).read_bytes())
            self.assertEqual(u.inspect(self.base / ("guard-" + old["sha256"] + ".py")), old)
            u.update_guard()
            guard.write_bytes(b"edicion local")
            with self.assertRaises(ValueError):
                u.update_guard()
            self.assertEqual(guard.read_bytes(), b"edicion local")
            guard.write_bytes(b"anterior")
            self.deploy()
            with self.assertRaisesRegex(ValueError, "pendiente"):
                u.update_guard()
            self.assertEqual(guard.read_bytes(), b"anterior")

    def test_guard_refresh_rolls_back_when_installed_command_fails(self):
        guard = self.root / "nexo-upgrade"
        guard.write_bytes(b"anterior")
        guard.chmod(0o755)
        old = u.inspect(guard)

        def reject(*args, **kwargs):
            if args[0] == guard:
                raise subprocess.CalledProcessError(1, args)
            return self.real_run(*args, **kwargs)

        with patch.multiple(u, GUARD=guard, PRIOR_GUARD=old["sha256"], run=reject, create=True):
            with self.assertRaises(subprocess.CalledProcessError):
                u.update_guard()
            self.assertEqual(u.inspect(guard), old)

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
