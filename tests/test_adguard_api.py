"""Prueba el cliente de listas con HTTP y una terminal simulados."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import warnings

from test_transactions import ROOT


class LocalApiTests(unittest.TestCase):
    def invoke(self, action, replies, *, pid="345", fails=False):
        script = (ROOT / "nexo-dns.sh").read_text(encoding="utf8")
        self.assertIn("agh_local_api() {", script)
        code = script.split("agh_local_api() {", 1)[1].split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        connection = mock.Mock()
        connection.sock.getsockname.return_value = ("127.0.0.1", 41000)
        connection.getresponse.side_effect = [
            mock.Mock(status=status, read=mock.Mock(return_value=json.dumps(body).encode()))
            for status, body in replies]
        peer = f"ESTAB 0 0 127.0.0.1:8300 127.0.0.1:41000 users:((agh,pid={pid},fd=5))"
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as directory, warnings.catch_warnings(), \
                mock.patch("builtins.open", mock.mock_open(read_data="admin\n")), \
                mock.patch("getpass.getpass", return_value="privado-ejemplo"), \
                mock.patch("subprocess.check_output", side_effect=["345", peer] * 4), \
                mock.patch("http.client.HTTPConnection", return_value=connection) as http, \
                contextlib.redirect_stdout(output):
            target = Path(directory) / "listas.json"
            if fails:
                target.write_text('{"checked":123}')
            with mock.patch("sys.argv", ["-", "53", "8300", "AdGuardHome", action, str(target)]):
                if fails:
                    with self.assertRaises(SystemExit) as error:
                        exec(code, {})
                    self.assertTrue(error.exception.code)
                    output.write(str(error.exception))
                else:
                    exec(code, {})
            summary = target.read_text() if target.exists() else ""
            for call in http.call_args_list:
                self.assertEqual(call.args[:2], ("127.0.0.1", 8300))
            for sensitive in ("privado-ejemplo", "https://lista.test", "cliente-secreto", "Authorization"):
                self.assertNotIn(sensitive, output.getvalue() + summary)
        return connection.request.call_args_list, output.getvalue(), summary

    @staticmethod
    def status(count=1):
        return 200, {"interval": 24, "filters": [
            {"enabled": True, "id": 1, "url": "https://lista.test", "rules_count": count,
             "last_updated": "2025-01-01T01:02:03Z"},
            {"enabled": False, "id": 2, "rules_count": 0},
        ]}

    def test_refresh_is_normal_and_checked_before_and_after(self):
        for updated in (0, 1):
            with self.subTest(updated=updated):
                calls, output, summary = self.invoke("refresh", [
                    self.status(), (200, {"updated": updated}), self.status(1 + updated)])
                self.assertEqual([c.args[:2] for c in calls], [
                    ("GET", "/control/filtering/status"), ("POST", "/control/filtering/refresh"),
                    ("GET", "/control/filtering/status")])
                self.assertEqual(json.loads(calls[1].args[2]), {"whitelist": False, "force": False})
                self.assertIn("Sin cambios" if not updated else "Actualizadas: 1", output)
                data = json.loads(summary)
                self.assertEqual((data["active"], data["disabled"], data["stale"]), (1, 1, 1))

    def test_local_status_only_uses_get(self):
        calls, output, _ = self.invoke("status", [
            self.status(), (200, {"num_dns_queries": 41, "num_blocked_filtering": 7,
                                  "top_clients": [{"cliente-secreto": 3}]})])
        self.assertEqual([c.args[0] for c in calls], ["GET", "GET"])
        self.assertIn("41", output)
        self.assertIn("7", output)

    def test_wrong_process_never_receives_credentials(self):
        calls, _, _ = self.invoke("refresh", [], pid="777", fails=True)
        self.assertEqual(calls, [])

    def test_no_redirection_retry_or_success_on_ambiguous_response(self):
        for replies in ([(302, {})], [(401, {})], [(200, {"filters": {}})], [(200, {"filters": []})],
                        [(200, {"interval": 12, "filters": [{"enabled": True}]})],
                        [self.status(), (200, {"updated": True})],
                        [self.status(), (200, {"updated": 1}), (503, {})]):
            with self.subTest(replies=replies):
                calls, output, summary = self.invoke("refresh", replies, fails=True)
                self.assertEqual(set(json.loads(summary)), {"failed"})
                self.assertEqual(len(calls), len(replies))
                self.assertNotIn("Actualizadas: 1", output)
