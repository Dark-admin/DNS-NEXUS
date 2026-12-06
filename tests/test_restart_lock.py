"""Bloqueo real entre procesos; systemctl siempre simulado."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import dashboard
from platform_support import requires_linux


@requires_linux
class RestartLockTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "nexo.lock"
        self.lock_patch = mock.patch.object(dashboard, "NEXO_LOCK", str(self.path), create=True)
        self.lock_patch.start()
        self.addCleanup(self.lock_patch.stop)
        self.real_run = subprocess.run

    def lock_available(self):
        return self.real_run(["flock", "-n", str(self.path), "true"],
                             timeout=5, capture_output=True).returncode == 0

    def ready_line(self, process):
        import select
        readable, _, _ = select.select([process.stdout], [], [], 5)
        self.assertTrue(readable, "El proceso no anunció disponibilidad en 5 s")
        return process.stdout.readline().strip()

    def test_busy_bash_lock_prevents_engine_read_and_all_restarts(self):
        holder = subprocess.Popen(
            ["bash", "-c", 'exec 9>"$1"; flock -n 9 || exit 1; echo ready; read -r done',
             "bash", str(self.path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            text=True)
        try:
            self.assertEqual(self.ready_line(holder), "ready")
            with mock.patch.object(dashboard, "engine_svc") as engine, \
                    mock.patch.object(dashboard.subprocess, "run") as run:
                self.assertFalse(dashboard.restart())
                engine.assert_not_called()
                run.assert_not_called()
        finally:
            holder.communicate("done\n", timeout=5)

    def test_lock_covers_engine_selection_and_both_restarts(self):
        def engine():
            self.assertFalse(self.lock_available())
            return "AdGuardHome"

        def restart_service(*args, **kwargs):
            self.assertFalse(self.lock_available())
            return mock.Mock(returncode=0)

        with mock.patch.object(dashboard, "engine_svc", side_effect=engine), \
                mock.patch.object(dashboard.subprocess, "run", side_effect=restart_service) as run:
            self.assertTrue(dashboard.restart())
        self.assertEqual([call.args[0][-1] for call in run.call_args_list],
                         ["unbound", "AdGuardHome"])
        self.assertTrue(self.lock_available())

    def test_failure_releases_lock_and_stops_remaining_restarts(self):
        for outcome in (mock.Mock(returncode=1), OSError("systemctl absent"),
                        subprocess.TimeoutExpired("systemctl", 15)):
            with self.subTest(outcome=outcome), \
                    mock.patch.object(dashboard, "engine_svc", return_value="pihole-FTL"), \
                    mock.patch.object(dashboard.subprocess, "run", side_effect=[outcome]) as run:
                self.assertFalse(dashboard.restart())
                run.assert_called_once()
            self.assertTrue(self.lock_available())

    def test_unusable_lock_path_never_restarts(self):
        self.path.mkdir()
        with mock.patch.object(dashboard, "engine_svc") as engine, \
                mock.patch.object(dashboard.subprocess, "run") as run:
            self.assertFalse(dashboard.restart())
            engine.assert_not_called()
            run.assert_not_called()

    def test_second_dashboard_process_cannot_restart_during_first(self):
        script = '''
import sys
from unittest import mock
import dashboard
dashboard.NEXO_LOCK = sys.argv[1]
def service(*args, **kwargs):
    if args[0][-1] == "unbound":
        print("locked", flush=True)
        sys.stdin.readline()
    return mock.Mock(returncode=0)
with mock.patch.object(dashboard, "engine_svc", return_value="AdGuardHome"), mock.patch.object(dashboard.subprocess, "run", side_effect=service):
    print(dashboard.restart(), flush=True)
'''
        first = subprocess.Popen([sys.executable, "-c", script, str(self.path)],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(self.ready_line(first), "locked")
            with mock.patch.object(dashboard, "engine_svc") as engine, \
                    mock.patch.object(dashboard.subprocess, "run") as run:
                self.assertFalse(dashboard.restart())
                engine.assert_not_called()
                run.assert_not_called()
        finally:
            output, _ = first.communicate("continue\n", timeout=5)
        self.assertEqual(first.returncode, 0)
        self.assertEqual(output.strip(), "True")
        self.assertTrue(self.lock_available())

    def test_symlink_and_fifo_are_not_used_as_lock(self):
        import os
        target = Path(self.directory.name) / "target"
        target.write_text("preserve")
        for kind in ("symlink", "fifo"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    self.path.symlink_to(target)
                else:
                    os.mkfifo(self.path)
                try:
                    with mock.patch.object(dashboard.subprocess, "run") as run:
                        self.assertFalse(dashboard.restart())
                        run.assert_not_called()
                finally:
                    self.path.unlink()
        self.assertEqual(target.read_text(), "preserve")
