import base64
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

import dashboard
import test_dashboard
from platform_support import requires_linux


class HttpIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.patches = [
            mock.patch.object(dashboard, "AUTH_USER", None),
            mock.patch.object(dashboard, "AUTH_PASS", None),
            mock.patch.object(dashboard, "ALLOW_RESTART", False),
            mock.patch.object(dashboard, "collect", return_value=test_dashboard.DashboardSecurityTests().sample_data()),
            mock.patch.object(dashboard, "restart", return_value=True),
        ]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.server = dashboard.BoundedHTTPServer(("127.0.0.1", 0), dashboard.Handler, max_connections=2)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.addCleanup(self.close_server)

    def close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        try:
            connection.request(method, path, body, headers or {})
            response = connection.getresponse()
            return response.status, response.read().decode(), dict(response.getheaders())
        finally:
            connection.close()

    def test_direct_mode_keeps_only_recent_latency_history_for_same_ports(self):
        self.server.snapshot_ttl = 0
        sample = dict(dashboard.collect.return_value, filter_port="53", unbound_port="5335",
                      filter_latency_ms=0, unbound_latency_ms=3)
        dashboard.collect.side_effect = [sample, dict(sample, filter_latency_ms=2),
                                         dict(sample, filter_port="5300")]
        self.assertEqual(self.server.get_snapshot()[0]["history"], [[0, 3]])
        self.assertEqual(self.server.get_snapshot()[0]["history"], [[0, 3], [2, 3]])
        page = self.request("GET", "/")[1]
        self.assertEqual(self.server._snapshot[2]["history"], [[0, 3]])
        self.assertEqual(page.count('class="trend"'), 2)
        self.assertIn("Latencia DNS", page)

    def test_readonly_page_and_restart_rejection(self):
        status, body, headers = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertNotIn('action="/restart"', body)
        self.assertIn("solo lectura", body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(self.request("POST", "/restart", "csrf_token=" + dashboard.CSRF_TOKEN)[0], 403)
        dashboard.restart.assert_not_called()

    def test_unknown_route_returns_404(self):
        self.assertEqual(self.request("GET", "/anything")[0], 404)

    def audit_result(self):
        checks = {key: {"state": "pass", "message": "dato privado"}
                  for key in ("dns_services", "dns_resolution", "unbound_config", "unbound_sockets")}
        checks["firewall_loaded"] = {"state": "fail", "message": "dato privado"}
        checks["ssh_password"] = {"state": "warn", "message": "dato privado"}
        checks["external_checks"] = {"state": "info", "message": "dato privado"}
        return {"schema_version": 1, "engine": "adguard", "checks": checks,
                "summary": {"failures": 1, "warnings": 1}}

    def test_normal_view_stays_available_during_audit(self):
        started, finish = threading.Event(), threading.Event()

        def slow_audit(engine):
            started.set()
            finish.wait(5)
            return None

        with mock.patch.object(dashboard, 'read_nexo_audit', slow_audit), ThreadPoolExecutor(2) as pool:
            audit = pool.submit(self.request, 'GET', '/?auditoria=1')
            try:
                self.assertTrue(started.wait(2))
                home = pool.submit(self.request, 'GET', '/')
                self.assertEqual(home.result(timeout=1.5)[0], 200)
                self.assertFalse(audit.done())
            finally:
                finish.set()
            self.assertEqual(audit.result()[0], 200)

    def test_home_shows_only_a_recent_audit_of_current_engine_without_triggering_one(self):
        with mock.patch.object(dashboard, "read_nexo_audit", return_value={"dns_services": "pass"}) as audit:
            self.assertIn("Última auditoría sin verificar", self.request("GET", "/")[1])
            audit.assert_not_called()
            self.request("GET", "/?auditoria=1")
            self.assertIn("Última auditoría ·", self.request("GET", "/")[1])
            _, started, states = self.server._audit
            self.server._audit = "pihole", started, states
            self.assertIn("Última auditoría sin verificar", self.request("GET", "/")[1])
            self.server._audit = "adguard", started - 3605, states
            self.assertIn("Última auditoría sin verificar", self.request("GET", "/")[1])
            audit.assert_called_once()

    def test_on_demand_audit_keeps_exit_one_and_separates_it_from_dns(self):
        dashboard.collect.return_value["verify"] = {str(i): True for i in range(6)}
        result = dashboard.subprocess.CompletedProcess([], 1, json.dumps(self.audit_result()))
        with mock.patch.object(dashboard, "menu_supports_status_json", return_value=True), \
                mock.patch.object(dashboard.subprocess, "run", return_value=result) as run:
            home = self.request("GET", "/")[1]
            self.assertIn("Verificaciones DNS", home)
            self.assertIn('href="/?auditoria=1"', home)
            run.assert_not_called()
            for _ in range(2):
                code, body, _ = self.request("GET", "/?auditoria=1")
                self.assertEqual(code, 200)
                self.assertIn("6 de 6 correctas", body)
                self.assertIn("1 fallo", body)
                self.assertIn("1 advertencia", body)
                self.assertIn("Cortafuegos de Nexo", body)
                self.assertIn("SSH permite contraseñas", body)
                self.assertNotIn("dato privado", body)
                self.assertNotIn('http-equiv="refresh"', body)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0], dashboard.SUDO + [dashboard.NEXO_MENU, "audit", "--json"])
            self.server.audit_ttl = 0
            self.request("GET", "/?auditoria=1")
            self.assertEqual(run.call_count, 2)

    def test_invalid_or_mismatched_audit_never_claims_success(self):
        report = self.audit_result()
        for rc, output in (
                (0, json.dumps(report)), (2, json.dumps(report)), (1, "{broken"),
                (1, json.dumps(dict(report, engine="pihole"))),
                (1, json.dumps(dict(report, schema_version=True))),
                (1, json.dumps(dict(report, summary={"failures": 1, "warnings": 0}))),
                (1, json.dumps(dict(report, checks={"firewall_loaded": {"state": []}}))),
                (0, json.dumps(dict(report, checks={}, summary={"failures": 0, "warnings": 0})))):
            self.server.audit_ttl = 0
            result = dashboard.subprocess.CompletedProcess([], rc, output)
            with self.subTest(rc=rc, output=output), \
                    mock.patch.object(dashboard, "menu_supports_status_json", return_value=True), \
                    mock.patch.object(dashboard.subprocess, "run", return_value=result):
                code, body, _ = self.request("GET", "/?auditoria=1")
                self.assertEqual(code, 200)
                self.assertIn("Auditoría sin verificar", body)
                self.assertNotIn("0 fallos", body)

    def test_audit_respects_host_authentication_and_menu_trust(self):
        with mock.patch.object(dashboard, "menu_supports_status_json", return_value=False), \
                mock.patch.object(dashboard.subprocess, "run") as run:
            path = "/?auditoria=1"
            self.assertEqual(self.request("GET", path, headers={"Host": "invalid.test"})[0], 403)
            with mock.patch.object(dashboard, "AUTH_USER", "usuario"):
                self.assertEqual(self.request("GET", path)[0], 401)
            self.assertIn("Auditoría sin verificar", self.request("GET", path)[1])
            run.assert_not_called()

    def test_unauthenticated_lan_does_not_disclose_server_addresses_or_last_audit(self):
        dashboard.collect.return_value.update(lan_addresses=["192.168.50.10"], transports=[[True, True]] * 2)
        self.assertIn("192.168.50.10", self.request("GET", "/")[1])
        with mock.patch.object(self.server, "server_address", ("0.0.0.0", self.server.server_port)), \
                mock.patch.object(self.server, "recent_audit") as read:
            conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
            self.addCleanup(conn.close)
            conn.request("GET", "/")
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            body = response.read().decode()
            self.assertIn("LAN 1", body)
            self.assertNotIn("192.168.50.10", body)
            read.assert_not_called()
        self.assertIn("192.168.50.10", self.request("GET", "/")[1])

    def test_no_audit_over_unauthenticated_network_listener(self):
        with mock.patch.object(self.server, "server_address", ("0.0.0.0", self.server.server_port)), \
                mock.patch.object(self.server, "get_audit", return_value=(None, 0)) as audit:
            conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
            self.addCleanup(conn.close)
            conn.request("GET", "/?auditoria=1")
            self.assertEqual(conn.getresponse().status, 403)
            audit.assert_not_called()

    def test_audit_exit_zero_preserves_unknown_and_invalidates_after_restart(self):
        report = self.audit_result()
        del report["checks"]["ssh_password"]
        report["checks"]["firewall_loaded"]["state"] = "unknown"
        report["summary"] = {"failures": 0, "warnings": 0}
        result = dashboard.subprocess.CompletedProcess([], 0, json.dumps(report).encode())
        with mock.patch.object(dashboard, "menu_supports_status_json", return_value=True), \
                mock.patch.object(dashboard.subprocess, "run", return_value=result) as run:
            self.assertIn("1 sin verificar", self.request("GET", "/?auditoria=1")[1])
            self.server.restart_services()
            run.side_effect = dashboard.subprocess.TimeoutExpired("menu", 10)
            self.assertIn("Auditoría sin verificar", self.request("GET", "/?auditoria=1")[1])
            self.assertEqual(run.call_count, 2)

    def test_untrusted_host_is_rejected(self):
        self.assertEqual(self.request("GET", "/", headers={"Host": "attacker.example"})[0], 403)
        dashboard.ALLOW_RESTART = True
        self.assertEqual(self.request("POST", "/restart", "csrf_token=" + dashboard.CSRF_TOKEN,
                                      {"Host": "attacker.example"})[0], 403)
        dashboard.restart.assert_not_called()

    def test_proxy_authority_only_allows_its_explicit_port(self):
        self.server.allowed_hosts.add("proxy.example:8443")
        self.assertEqual(self.request("GET", "/", headers={"Host": "proxy.example:8443"})[0], 200)
        self.assertEqual(self.request("GET", "/", headers={"Host": "proxy.example:8444"})[0], 403)
        self.assertEqual(self.request("GET", "/", headers={"Host": "proxy.example"})[0], 403)
        dashboard.ALLOW_RESTART = True
        form = "csrf_token=" + dashboard.CSRF_TOKEN
        self.assertEqual(self.request("POST", "/restart", form, {
            "Host": "proxy.example:8443", "Origin": "https://proxy.example:8444",
        })[0], 403)
        self.assertEqual(self.request("POST", "/restart", form, {
            "Host": "proxy.example:8443", "Origin": "https://proxy.example:8443",
        })[0], 302)

    def test_get_restart_never_restarts(self):
        self.assertEqual(self.request("GET", "/restart")[0], 302)
        dashboard.restart.assert_not_called()

    def test_restart_requires_token_and_origin(self):
        dashboard.ALLOW_RESTART = True
        self.assertEqual(self.request("POST", "/restart", "csrf_token=wrong")[0], 403)
        self.assertEqual(self.request("POST", "/restart", "csrf_token=" + dashboard.CSRF_TOKEN,
                                      {"Origin": "http://evil.test"})[0], 403)
        dashboard.restart.assert_not_called()
        self.assertEqual(self.request("POST", "/restart", "csrf_token=" + dashboard.CSRF_TOKEN)[0], 302)
        dashboard.restart.assert_called_once()

    def test_auth_accepts_unicode_and_rejects_missing_auth(self):
        dashboard.AUTH_USER = "dueño"
        dashboard.AUTH_PASS = "contraseña-de-prueba"
        self.assertEqual(self.request("GET", "/")[0], 401)
        value = base64.b64encode((dashboard.AUTH_USER + ":" + dashboard.AUTH_PASS).encode()).decode()
        self.assertEqual(self.request("GET", "/", headers={"Authorization": "Basic " + value})[0], 200)

    def test_capacity_limit_closes_extra_connection(self):
        self.assertTrue(self.server.slots.acquire(False))
        self.assertTrue(self.server.slots.acquire(False))
        try:
            with socket.create_connection(self.server.server_address, timeout=2) as connection:
                connection.settimeout(2)
                self.assertEqual(connection.recv(1), b"")
        finally:
            self.server.slots.release()
            self.server.slots.release()

    @requires_linux
    def test_slow_header_fragments_release_the_slot_after_total_deadline(self):
        self.server.read_timeout = 0.5
        self.assertTrue(self.server.slots.acquire(False))
        try:
            with socket.create_connection(self.server.server_address, timeout=2) as slow:
                slow.sendall(b"GET / HTTP/1.1\r\nHost:")
                for _ in range(8):
                    time.sleep(0.1)
                    try:
                        slow.sendall(b" ")
                    except (BrokenPipeError, ConnectionResetError):
                        break
                try:
                    status = self.request("GET", "/")[0]
                except (http.client.RemoteDisconnected, ConnectionResetError):
                    status = None
                self.assertEqual(status, 200, "El cliente lento retuvo la plaza")
        finally:
            self.server.slots.release()

    @requires_linux
    def test_authenticated_body_shares_header_deadline(self):
        self.server.read_timeout = 0.6
        dashboard.ALLOW_RESTART = True
        dashboard.AUTH_USER = "tester"
        dashboard.AUTH_PASS = "local"
        auth = base64.b64encode(b"tester:local").decode()
        form = ("csrf_token=" + dashboard.CSRF_TOKEN).encode()
        request_start = ("POST /restart HTTP/1.1\r\nHost: localhost\r\n"
                         "Authorization: Basic {}\r\n".format(auth)).encode()
        with socket.create_connection(self.server.server_address, timeout=2) as slow:
            slow.sendall(request_start)
            time.sleep(0.35)
            slow.sendall(("Content-Length: {}\r\n\r\n".format(len(form))).encode())
            try:
                for offset in range(0, len(form), 8):
                    slow.sendall(form[offset:offset + 8])
                    time.sleep(0.07)
                response = slow.recv(1024)
            except (BrokenPipeError, ConnectionResetError):
                response = b""
            self.assertNotIn(b"302", response)
        dashboard.restart.assert_not_called()
        self.assertEqual(self.request("GET", "/", headers={"Authorization": "Basic " + auth})[0], 200)

    def test_truncated_body_cannot_authorize_restart(self):
        dashboard.ALLOW_RESTART = True
        form = ("csrf_token=" + dashboard.CSRF_TOKEN).encode()
        request = ("POST /restart HTTP/1.1\r\nHost: localhost\r\n"
                   "Content-Length: {}\r\n\r\n".format(len(form) + 1)).encode()
        with socket.create_connection(self.server.server_address, timeout=2) as client:
            client.sendall(request + form)
            client.shutdown(socket.SHUT_WR)
            self.assertIn(b"400", client.recv(1024))
        dashboard.restart.assert_not_called()

    def test_simultaneous_page_requests_share_a_snapshot(self):
        entered = threading.Event()
        release = threading.Event()
        both = threading.Barrier(2)
        do_get = dashboard.Handler.do_GET

        def observe_requests(handler):
            both.wait(2)
            return do_get(handler)

        def collect_once():
            entered.set()
            if not release.wait(2):
                raise TimeoutError("No se liberó el recolector de pruebas")
            return test_dashboard.DashboardSecurityTests().sample_data()

        dashboard.collect.side_effect = collect_once
        with mock.patch.object(dashboard.Handler, "do_GET", observe_requests), \
                ThreadPoolExecutor(max_workers=2) as executor:
            requests = [executor.submit(self.request, "GET", "/") for _ in range(2)]
            try:
                self.assertTrue(entered.wait(2))
            finally:
                release.set()
            self.assertEqual([request.result()[0] for request in requests], [200, 200])
        dashboard.collect.assert_called_once()

    def test_snapshot_expires_and_restart_invalidates_it_even_on_error(self):
        self.server.snapshot_ttl = 10
        self.assertIn("Instantánea", self.request("GET", "/")[1])
        self.assertEqual(self.request("GET", "/")[0], 200)
        self.assertEqual(dashboard.collect.call_count, 1)

        self.server.snapshot_ttl = 0
        self.assertEqual(self.request("GET", "/")[0], 200)
        self.assertEqual(dashboard.collect.call_count, 2)
        self.server.snapshot_ttl = 10

        dashboard.ALLOW_RESTART = True
        form = "csrf_token=" + dashboard.CSRF_TOKEN
        for restart_ok, expected_status in ((True, 302), (False, 503)):
            dashboard.collect.reset_mock()
            dashboard.restart.return_value = restart_ok
            self.assertEqual(self.request("POST", "/restart", form)[0], expected_status)
            self.assertEqual(self.request("GET", "/")[0], 200)
            dashboard.collect.assert_called_once()

    @requires_linux
    def test_credentials_file_requires_private_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth"
            path.write_text("test-user:password-for-test\n")
            path.chmod(0o600)
            self.assertEqual(dashboard.read_auth_file(str(path)), ("test-user", "password-for-test"))
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                dashboard.read_auth_file(str(path))

    def test_duplicate_csrf_and_invalid_scheme_rejected(self):
        token = dashboard.CSRF_TOKEN
        self.assertFalse(dashboard.csrf_valid("csrf_token={0}&csrf_token={0}".format(token)))
        self.assertFalse(dashboard.same_origin({"Origin": "ftp://pi.local", "Host": "pi.local"}))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "Requiere FIFO de Unix")
    def test_credentials_reject_fifo_without_waiting_for_a_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth"
            os.mkfifo(str(path), 0o600)
            with self.assertRaises(ValueError):
                dashboard.read_auth_file(str(path))

    @requires_linux
    def test_credentials_reject_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth"
            path.write_text("user:password-for-test\n")
            path.chmod(0o600)
            link = Path(directory) / "link"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                dashboard.read_auth_file(str(link))

    def test_all_untrusted_card_values_are_escaped(self):
        data = test_dashboard.DashboardSecurityTests().sample_data()
        for key in ("timestamp", "gravity", "clients"):
            data[key] = '<img src=x onerror="alert(1)">'
        page = dashboard.render_html(data)
        self.assertNotIn('<img src=x', page)


if __name__ == "__main__":
    unittest.main()
