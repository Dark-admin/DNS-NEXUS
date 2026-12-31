from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import dashboard


class DashboardSecurityTests(unittest.TestCase):
    def test_collect_uses_one_shared_snapshot_for_services_and_ports(self):
        payload = {
            "schema_version": 1,
            "engine": "adguard",
            "ports": {"filter_dns": 5354, "unbound": 5336, "web": 8081},
            "services": {"AdGuardHome": "active", "unbound": "inactive"},
            "resolution": {"filter_dns": "9.9.9.9", "unbound": "0.0.0.0"},
        }
        with mock.patch.object(dashboard, "menu_supports_status_json", return_value=True), \
                mock.patch.object(dashboard, "run", return_value=json.dumps(payload)) as run, \
                mock.patch.object(dashboard, "engine", side_effect=AssertionError("consulta duplicada")), \
                mock.patch.object(dashboard, "service_active") as service_active, \
                mock.patch.object(dashboard, "dig_test") as dig_test, \
                mock.patch.object(dashboard, "count_gravity", return_value="80") as gravity, \
                mock.patch.object(dashboard, "agh_query_metrics", return_value=("4", "6", "1")) as clients, \
                mock.patch.object(dashboard, "list_adlists", return_value=[]) as adlists, \
                mock.patch.object(dashboard, "verify", return_value={}) as verify:
            data = dashboard.collect()
        run.assert_called_once_with(dashboard.SUDO + [dashboard.NEXO_MENU, "status", "--json"])
        service_active.assert_not_called()
        dig_test.assert_not_called()
        gravity.assert_called_once_with("adguard")
        clients.assert_called_once()
        self.assertEqual(data["clients"], "4")
        self.assertEqual((data["queries"], data["blocked"]), ("6", "1"))
        adlists.assert_called_once_with("adguard", summary={})
        verify.assert_called_once_with("adguard", "5354", "5336")
        self.assertEqual(data["engine"], "adguard")
        self.assertTrue(data["pihole"])
        self.assertFalse(data["unbound"])
        self.assertEqual(data["dns_pihole"], "9.9.9.9")
        self.assertEqual(data["dns_unbound"], "")

    def test_collect_falls_back_if_menu_json_is_unavailable_or_invalid(self):
        for available, output in ((False, ""), (True, ""), (True, "{broken"),
                                  (True, '{"schema_version": 2}'),
                                  (True, '{"schema_version": 1, "engine": "adguard"}')):
            with self.subTest(available=available, output=output), \
                    mock.patch.object(dashboard, "menu_supports_status_json", return_value=available), \
                    mock.patch.object(dashboard, "run", return_value=output) as run, \
                    mock.patch.object(dashboard, "engine", return_value="pihole"), \
                    mock.patch.object(dashboard, "pihole_port", return_value="53"), \
                    mock.patch.object(dashboard, "unbound_port", return_value="5335"), \
                    mock.patch.object(dashboard, "service_active", side_effect=[True, True]) as active, \
                    mock.patch.object(dashboard, "dig_test", return_value="9.9.9.9") as dig, \
                    mock.patch.object(dashboard, "count_gravity"), \
                    mock.patch.object(dashboard, "clients_24h"), \
                    mock.patch.object(dashboard, "list_adlists"), \
                    mock.patch.object(dashboard, "verify", return_value={}) as verify:
                data = dashboard.collect()
                self.assertEqual(data["engine"], "pihole")
                self.assertTrue(data["unbound"])
                self.assertEqual(active.call_args_list, [mock.call("pihole-FTL"), mock.call("unbound")])
                self.assertEqual(dig.call_args_list, [mock.call("127.0.0.1", "53"),
                                                     mock.call("127.0.0.1", "5335")])
                self.assertEqual(run.call_count, int(available))
                verify.assert_called_once_with("pihole", "53", "5335")

    def test_shared_snapshot_rejects_unmanaged_or_writable_menu(self):
        trusted = mock.Mock(st_uid=0, st_mode=dashboard.stat.S_IFREG | 0o755)
        secure_dir = mock.Mock(st_uid=0, st_mode=dashboard.stat.S_IFDIR | 0o755)
        marker = b"#!/usr/bin/env bash\n# Gestionado por Nexo DNS como comando de men\xc3\xba.\n# NEXO_STATUS_JSON=1\n"
        for info, content, supported in (
                (trusted, marker, True),
                (trusted, marker.replace(b"NEXO_STATUS_JSON=1", b""), False),
                (trusted, b"#!/usr/bin/env bash\n# otro programa\n# NEXO_STATUS_JSON=1\n", False),
                (mock.Mock(st_uid=0, st_mode=dashboard.stat.S_IFREG | 0o775), marker, False),
                (mock.Mock(st_uid=1000, st_mode=trusted.st_mode), marker, False),
                (mock.Mock(st_uid=0, st_mode=dashboard.stat.S_IFLNK | 0o777), marker, False)):
            with self.subTest(info=info, content=content), \
                    mock.patch.object(dashboard.os, "lstat",
                                      side_effect=lambda path: info if path == dashboard.NEXO_MENU else secure_dir), \
                    mock.patch("builtins.open", mock.mock_open(read_data=content)):
                self.assertIs(dashboard.menu_supports_status_json(), supported)
        secure_dir.st_mode |= 0o020
        with mock.patch.object(dashboard.os, "lstat",
                               side_effect=lambda path: trusted if path == dashboard.NEXO_MENU else secure_dir), \
                mock.patch("builtins.open", mock.mock_open(read_data=marker)):
            self.assertFalse(dashboard.menu_supports_status_json())

    def test_adguard_lists_keep_each_name_with_its_url(self):
        yaml = """filters:
- enabled: true
  url: https://example.test/unnamed
- url: https://example.test/named
  name: Named filter
  enabled: false
whitelist_filters:
- url: https://example.test/allow
"""
        with mock.patch.object(dashboard, "engine", return_value="adguard"), \
                mock.patch("builtins.open", mock.mock_open(read_data=yaml)):
            self.assertEqual(dashboard.list_adlists(), [
                "https://example.test/unnamed|https://example.test/unnamed",
                "Named filter|https://example.test/named",
            ])

    def test_unbound_port_prefers_actual_config_and_falls_back_to_nexo(self):
        with tempfile.TemporaryDirectory() as directory:
            unbound = Path(directory) / "unbound.conf"
            nexo = Path(directory) / "nexo.conf"
            unbound.write_text("server:\n  port: 5353\n")
            nexo.write_text("UNBOUND_PORT = 5336  # anterior\n")
            with mock.patch.object(dashboard, "UNBOUND_CONF", unbound), \
                    mock.patch.object(dashboard, "NEXO_CONF", nexo):
                self.assertEqual(dashboard.unbound_port(), "5353")
                unbound.unlink()
                self.assertEqual(dashboard.unbound_port(), "5336")

    def test_verify_requires_both_dns_transports(self):
        with mock.patch.object(dashboard, "pihole_port", return_value="53"), \
                mock.patch.object(dashboard, "unbound_port", return_value="5335"), \
                mock.patch.object(dashboard, "engine", return_value="pihole"), \
                mock.patch.object(dashboard, "run", return_value=""), \
                mock.patch.object(dashboard, "listening_sockets") as sockets:
            sockets.return_value = [
                ("tcp", "127.0.0.1", "53", 'users:(("pihole-FTL",pid=12,fd=4))'),
                ("tcp", "127.0.0.1", "5335", 'users:(("unbound",pid=14,fd=5))'),
                ("udp", "127.0.0.1", "5335", 'users:(("unbound",pid=14,fd=6))'),
            ]
            checks = dashboard.verify()
            self.assertIs(checks["Puerto 53 (Pi-hole)"], False)
            self.assertTrue(checks["Puerto 5335 (Unbound)"])

    def test_dns_ports_need_the_expected_owner_on_the_ipv4_probe_address(self):
        for engine, label, owner in (("adguard", "AdGuard", "AdGuardHome"),
                                     ("pihole", "Pi-hole", "pihole-FTL")):
            for host, process, expected in (
                    ("127.0.0.1", owner, True), ("0.0.0.0", owner, True),
                    ("192.0.2.5", owner, False), ("[::1]", owner, False),
                    ("127.0.0.1", owner + "-old", False), ("127.0.0.1", "", None)):
                udp_owner = 'users:(("{}",pid=12,fd=3))'.format(process) if process else ""
                raw = (
                    f'tcp LISTEN 0 0 127.0.0.1:5300 *:* users:(("{owner}",pid=12,fd=4))\n'
                    f'udp UNCONN 0 0 {host}:5300 *:* {udp_owner}\n'
                    'tcp LISTEN 0 0 127.0.0.1:5355 *:* users:(("unbound",pid=16,fd=5))\n'
                    'udp UNCONN 0 0 127.0.0.1:5355 *:* users:(("other",pid=18,fd=6))')
                with self.subTest(engine=engine, host=host, process=process), \
                        mock.patch.object(dashboard, "run", side_effect=lambda cmd: raw if "ss" in cmd else ""):
                    checks = dashboard.verify(engine, "5300", "5355")
                    self.assertIs(checks[f"Puerto 5300 ({label})"], expected)
                    self.assertIs(checks["Puerto 5355 (Unbound)"], False)

    def test_missing_socket_inventory_is_not_evidence_of_closed_ports(self):
        with mock.patch.object(dashboard, "run", return_value=""):
            checks = dashboard.verify("adguard", "53", "5335")
        self.assertIsNone(checks["Puerto 53 (AdGuard)"])
        self.assertIsNone(checks["Puerto 5335 (Unbound)"])

    def test_dual_stack_filter_requires_unambiguous_ipv4_ownership(self):
        owner = 'users:(("pihole-FTL",pid=84,fd=1))'
        dual = [(proto, "*", "53", owner) for proto in ("tcp", "udp")]
        ipv4 = [(proto, "0.0.0.0", "53", owner) for proto in ("tcp", "udp")]
        self.assertIsNone(dashboard.verify_dns_port(dual, "53", "pihole-FTL"))
        self.assertIs(dashboard.verify_dns_port(dual + ipv4, "53", "pihole-FTL"), True)
        other = ("udp", "127.0.0.1", "53", 'users:(("other",pid=12,fd=3))')
        self.assertIsNot(dashboard.verify_dns_port(ipv4 + [other], "53", "pihole-FTL"), True)
        hidden = ("udp", "127.0.0.1", "53", "")
        self.assertIsNone(dashboard.verify_dns_port(ipv4 + [hidden], "53", "pihole-FTL"))

    def sample_data(self):
        return {
            "timestamp": "2026-08-21 12:00:00",
            "engine": "adguard",
            "engine_label": "AdGuard Home",
            "pihole": True,
            "unbound": True,
            "dns_pihole": "192.0.2.1",
            "dns_unbound": "192.0.2.1",
            "gravity": "123",
            "clients": "4",
            "adlists": ["<script>alert(1)</script>|https://example.test"],
            "verify": {"<b>comprobación</b>": True},
        }

    def test_dynamic_html_is_escaped(self):
        page = dashboard.render_html(self.sample_data())
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<b>comprobación</b>", page)
        self.assertIn("&lt;b&gt;comprobación&lt;/b&gt;", page)

    def test_render_includes_csrf_token(self):
        with mock.patch.object(dashboard, "ALLOW_RESTART", True):
            page = dashboard.render_html(self.sample_data())
        self.assertIn('name="csrf_token"', page)
        self.assertIn(dashboard.CSRF_TOKEN, page)

    def test_render_uses_active_engine_theme(self):
        page = dashboard.render_html(self.sample_data())
        self.assertIn('class="engine-adguard"', page)
        self.assertIn("AdGuard Home", page)

    def test_unknown_engine_falls_back_to_pihole_theme(self):
        data = self.sample_data()
        data["engine"] = "valor-manipulado"
        page = dashboard.render_html(data)
        self.assertIn('class="engine-pihole"', page)

    def test_csrf_requires_exact_token(self):
        good = "csrf_token={}".format(
            dashboard.urllib.parse.quote_plus(dashboard.CSRF_TOKEN))
        self.assertTrue(dashboard.csrf_valid(good))
        self.assertFalse(dashboard.csrf_valid("csrf_token=incorrecto"))
        self.assertFalse(dashboard.csrf_valid(""))

    def test_cross_origin_request_is_rejected(self):
        self.assertTrue(dashboard.same_origin({
            "Origin": "http://pi.local:8080", "Host": "pi.local:8080",
        }))
        self.assertFalse(dashboard.same_origin({
            "Origin": "https://evil.example", "Host": "pi.local:8080",
        }))

    def test_loopback_detection(self):
        self.assertTrue(dashboard.is_loopback_host("127.0.0.1"))
        self.assertTrue(dashboard.is_loopback_host("::1"))
        self.assertTrue(dashboard.is_loopback_host("localhost"))
        self.assertFalse(dashboard.is_loopback_host("0.0.0.0"))
        self.assertFalse(dashboard.is_loopback_host("192.168.1.10"))

    @mock.patch("dashboard.subprocess.run")
    def test_commands_never_use_a_shell(self, run_mock):
        run_mock.return_value = subprocess.CompletedProcess(
            ["systemctl"], 0, stdout="active\n", stderr="")
        dashboard.run(["systemctl", "is-active", "unbound"])
        self.assertFalse(run_mock.call_args.kwargs["shell"])

    def test_verify_rejects_additional_public_unbound_interface(self):
        def output(command):
            return "127.0.0.1\n0.0.0.0" if "unbound-checkconf" in command else '[ "127.0.0.1#5335" ]'
        with mock.patch("builtins.open", mock.mock_open(read_data="interface: 127.0.0.1\n")), \
                mock.patch.object(dashboard, "run", side_effect=output), \
                mock.patch.object(dashboard, "engine", return_value="pihole"):
            self.assertFalse(dashboard.verify()["Unbound solo en localhost"])

    def test_pihole_cli_failure_leaves_toml_upstreams_unverified(self):
        fixtures = (
            '[dns]\n# upstreams = ["127.0.0.1#5335"]\nupstreams = []\n',
            "[dns]\nupstreams = [\"127.0.0.1#5335\", '1.1.1.1']\n",
        )
        for toml in fixtures:
            with self.subTest(toml=toml), mock.patch("builtins.open", mock.mock_open(read_data=toml)), \
                    mock.patch.object(dashboard, "run", return_value=""), \
                    mock.patch.object(dashboard, "engine", return_value="pihole"):
                self.assertIsNone(dashboard.verify()["Upstream = Unbound"])

    @mock.patch("dashboard.subprocess.run")
    def test_failed_command_output_is_not_used_for_checks(self, run_mock):
        run_mock.return_value = subprocess.CompletedProcess(
            ["pihole-FTL"], 1, stdout='["127.0.0.1#5335"]\n', stderr="error")
        with mock.patch.object(dashboard, "engine", return_value="pihole"):
            self.assertIsNone(dashboard.verify()["Upstream = Unbound"])

    def test_adguard_does_not_show_file_or_fallback_as_local(self):
        fixtures = (
            ('  upstream_dns_file: /tmp/upstreams.txt\n  fallback_dns: []\n', None),
            ('  upstream_dns_file: ""\n  fallback_dns:\n    - 9.9.9.9\n', False),
            ('  upstream_dns_file: ""\n  fallback_dns: [9.9.9.9]\n', False),
            ('  upstream_dns_file: ""\n  "fallback_dns": [9.9.9.9]\n', None),
            ('  fallback_dns: []\nclients:\n  persistent:\n    - name: test\n      upstreams: [9.9.9.9]\n', None),
            ('  fallback_dns: []\nclients:\n  persistent:\n    - name: test\n      upstreams: []\n', True),
            ('  upstream_dns_file: ""\n  fallback_dns: []\n', True),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "AdGuardHome.yaml"
            for options, expected in fixtures:
                path.write_text("dns:\n  upstream_dns:\n    - 127.0.0.1:5335\n" + options, encoding="utf-8")
                with self.subTest(options=options), mock.patch.object(dashboard, "AGH_YAML", str(path)), \
                        mock.patch.object(dashboard, "run", return_value=""), \
                        mock.patch.object(dashboard, "engine", return_value="adguard"):
                    self.assertIs(dashboard.verify()["Upstream = Unbound"], expected)

    def test_verify_checks_unbound_automatic_interface_and_live_sockets(self):
        localhost_tcp = 'tcp LISTEN 0 256 127.0.0.1:5335 0.0.0.0:* users:(("unbound",pid=84,fd=4))'
        localhost_udp = 'udp UNCONN 0 0 [::1]:5335 [::]:* users:(("unbound",pid=84,fd=5))'
        wildcard_udp = 'udp UNCONN 0 0 0.0.0.0:5335 0.0.0.0:* users:(("unbound",pid=84,fd=5))'
        for automatic, sockets, expected in (
            ("yes", localhost_tcp + "\n" + localhost_udp, False),
            ("no", localhost_tcp + "\n" + wildcard_udp, False),
            ("no", localhost_tcp + "\n" + localhost_udp, True),
            ("no", "", None),
            ("", localhost_tcp + "\n" + localhost_udp, None),
        ):
            def output(command):
                if "unbound-checkconf" in command:
                    return automatic if command[-1] == "interface-automatic" else "127.0.0.1\n::1"
                if "ss" in command:
                    return sockets
                return ""

            with self.subTest(automatic=automatic, sockets=sockets), \
                    mock.patch.object(dashboard, "run", side_effect=output):
                self.assertIs(dashboard.verify()["Unbound solo en localhost"], expected)

    def test_dnssec_needs_authenticated_answer_and_working_bogus_control(self):
        ok = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 123\n"
        signed = ok + ";; flags: qr rd ra ad; QUERY: 1, ANSWER: 1\ncloudflare.com. 60 IN A 104.16.132.229"
        rejected = ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 123\n;; flags: qr rd ra; QUERY: 1, ANSWER: 0"
        control = ok + ";; flags: qr rd ra cd; QUERY: 1, ANSWER: 1\ndnssec-failed.org. 60 IN A 68.87.109.242"
        for positive, negative, unchecked, expected in (
            (signed, rejected, control, True),
            (signed.replace("ra ad;", "ra;"), rejected, control, False),
            (signed.replace("104.16.132.229", "0.0.0.0"), rejected, control, False),
            (signed, rejected, "", None),
            (signed, ";; communication error: SERVFAIL", control, None),
            (signed, control, control, False),
        ):
            def output(command):
                if "cloudflare.com" in command:
                    return positive
                if "dnssec-failed.org" in command:
                    return unchecked if "+cdflag" in command else negative
                return ""

            with self.subTest(positive=positive, negative=negative, unchecked=unchecked), \
                    mock.patch.object(dashboard, "run", side_effect=output):
                self.assertIs(dashboard.verify()["DNSSEC rechaza firmas rotas"], expected)

    def test_resolution_probe_rejects_blocking_address(self):
        reply = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 123\nexample.com. 60 IN A 0.0.0.0"
        def output(command):
            return "0.0.0.0" if "+short" in command else reply
        with mock.patch.object(dashboard, "run", side_effect=output):
            self.assertEqual(dashboard.dig_test("127.0.0.1"), "")

    def test_adguard_client_count_uses_24_hours_across_rotation(self):
        now = datetime.now(timezone.utc)

        def entry(ip, when):
            timestamp = when.isoformat(timespec="microseconds").replace("+00:00", "123Z")
            return json.dumps({"T": timestamp, "IP": ip, "QH": "example.com"})

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "querylog.json"
            path.write_text("\n".join([
                entry("192.0.2.3", now - timedelta(days=2)),
                entry("192.0.2.1", now - timedelta(minutes=5)),
                entry("192.0.2.4", now + timedelta(hours=1)),
                '{"T":"truncated',
            ]), encoding="utf-8")
            path.with_suffix(".json.1").write_text("\n".join([
                entry("192.0.2.5", now - timedelta(hours=25)),
                entry("192.0.2.1", now - timedelta(hours=10)),
                entry("192.0.2.2", now - timedelta(hours=20)),
            ]), encoding="utf-8")
            with mock.patch.object(dashboard, "AGH_LOG", str(path)), \
                    mock.patch.object(dashboard, "engine", return_value="adguard"):
                self.assertEqual(dashboard.clients_24h(), "2+")

    def test_adguard_client_count_marks_truncated_window_as_lower_bound(self):
        timestamp = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
        old_in_tail = '{{"T":"{}","IP":"192.0.2.2"}}\n'.format(timestamp)
        newest = '{{"T":"{}","IP":"192.0.2.1"}}\n'.format(timestamp)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "querylog.json"
            path.write_text(old_in_tail + "x" * 10000 + "\n" + newest, encoding="utf-8")
            with mock.patch.object(dashboard, "AGH_LOG", str(path)), \
                    mock.patch.object(dashboard, "AGH_TAIL_BYTES", 4096, create=True), \
                    mock.patch.object(dashboard, "engine", return_value="adguard"):
                self.assertEqual(dashboard.clients_24h(), "1+")

    def test_unverified_check_has_visible_label(self):
        data = self.sample_data()
        data["verify"] = {"Upstream = Unbound": None}
        self.assertIn("Sin verificar", dashboard.render_html(data))

    def test_verify_rejects_public_fallback_upstream(self):
        with mock.patch("builtins.open", mock.mock_open(read_data="interface: 127.0.0.1\n")), \
                mock.patch.object(dashboard, "run", return_value='[ "127.0.0.1#5335", "1.1.1.1" ]'), \
                mock.patch.object(dashboard, "engine", return_value="pihole"):
            self.assertFalse(dashboard.verify()["Upstream = Unbound"])

    def test_verify_accepts_only_local_upstream(self):
        with mock.patch("builtins.open", mock.mock_open(read_data="interface: 127.0.0.1\n")), \
                mock.patch.object(dashboard, "run", return_value='[ "127.0.0.1#5335" ]'), \
                mock.patch.object(dashboard, "engine", return_value="pihole"):
            self.assertTrue(dashboard.verify()["Upstream = Unbound"])

    def test_pihole_cli_unquoted_arrays_are_checked_in_full(self):
        for raw, expected in (
            ("[ 127.0.0.1#5335 ]", True),
            ("[ 127.0.0.1#5335, 9.9.9.9 ]", False),
            ("warning: [ 127.0.0.1#5335 ]", None),
        ):
            with self.subTest(raw=raw), mock.patch.object(dashboard, "run", return_value=raw), \
                    mock.patch.object(dashboard, "engine", return_value="pihole"):
                self.assertIs(dashboard.verify()["Upstream = Unbound"], expected)


if __name__ == "__main__":
    unittest.main()
