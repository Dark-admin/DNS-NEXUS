"""Métricas del panel con archivos sintéticos, sin consultar el equipo."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import dashboard
from platform_support import requires_linux


class AdGuardPanelTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        self.filters = self.path / "data" / "filters"
        self.filters.mkdir(parents=True)
        self.log = self.path / "querylog.json"
        settings = mock.patch.multiple(dashboard, AGH_DIR=str(self.path), AGH_LOG=str(self.log),
                                       AGH_YAML=str(self.path / "AdGuardHome.yaml"))
        settings.start()
        self.addCleanup(settings.stop)

    def test_partial_or_invalid_log_never_yields_exact_percent(self):
        now = datetime.now(timezone.utc)
        row = {"T": now.isoformat(), "IP": "192.0.2.2"}
        first = json.dumps(dict(row, Result={})) + "\n"
        last = json.dumps(dict(row, Result={"IsFiltered": True})) + "\n"
        for bad in ('{"T":\n', '[]\n', '{"T":1}\n', '{"T":"ayer"}\n', '{}\n'):
            with self.subTest(bad=bad):
                self.log.write_text(first + bad + last)
                metrics = dashboard.agh_query_metrics(now)
                self.assertEqual(metrics, ("1+", "2+", "1+"))
                self.assertFalse(dashboard.filter_percent(*metrics[1:]))
                self.log.write_text(bad)
                self.assertEqual(dashboard.agh_query_metrics(now), ("?", "?", "?"))
        self.log.write_text("")
        self.assertEqual(dashboard.agh_query_metrics(now), ("0", "0", "0"))

    def test_invalid_client_does_not_discard_a_valid_query(self):
        now = datetime.now(timezone.utc)
        self.log.write_text(json.dumps(dict(T=now.isoformat(), IP="inválida", Result={})) + "\n")
        self.assertEqual(dashboard.agh_query_metrics(now), ("?", "1", "0"))

    def test_unchanged_lists_are_not_rescanned(self):
        first = self.filters / "1.txt"
        second = self.filters / "2.txt"
        first.write_text("! comentario\n\na\n")
        second.write_text("# comentario\nb\nc\n")
        self.assertEqual(dashboard.count_gravity("adguard"), "3")
        with mock.patch("builtins.open", side_effect=AssertionError("relectura de una lista intacta")):
            self.assertEqual(dashboard.count_gravity("adguard"), "3")
        old = first.stat()
        replacement = self.filters / "temp"
        replacement.write_bytes(b"x" * (old.st_size - 5) + b"\ny\nz\n")
        os.utime(replacement, ns=(old.st_atime_ns, old.st_mtime_ns))
        replacement.replace(first)
        self.assertEqual(dashboard.count_gravity("adguard"), "5")
        second.unlink()
        self.assertEqual(dashboard.count_gravity("adguard"), "3")
        first.write_text("a\n")
        self.assertEqual(dashboard.count_gravity("adguard"), "1")

    @requires_linux
    def test_symlink_is_not_a_filter(self):
        self.log.write_text("dato fuera del directorio\n")
        (self.filters / "1.txt").symlink_to(self.log)
        self.assertEqual(dashboard.count_gravity("adguard"), "?")

    @requires_linux
    def test_private_cache_survives_collector_and_recounts_on_demand(self):
        private = self.path / "status.json.filters-v1"
        (self.filters / "81.txt").write_text("a\nb\n")
        with mock.patch.object(dashboard, "trusted_snapshot_directory", return_value=True):
            self.assertEqual(dashboard.count_gravity("adguard", cache_file=private), "2")
            self.assertEqual(private.stat().st_mode & 0o777, 0o600)
            with mock.patch.object(dashboard, "count_filter_file", side_effect=AssertionError("lectura")):
                self.assertEqual(dashboard.count_gravity("adguard", cache_file=private), "2")
            with mock.patch.object(dashboard, "count_filter_file", wraps=dashboard.count_filter_file) as read:
                self.assertEqual(dashboard.count_gravity("adguard", cache_file=private, recount=True), "2")
                read.assert_called_once()
            for bad in ("no es JSON", '{"81.txt":[1]}', '{"81.txt":"error"}'):
                private.write_text(bad)
                self.assertEqual(dashboard.count_gravity("adguard", cache_file=private), "2")
            private.chmod(0o644)
            with mock.patch.object(dashboard, "count_filter_file", wraps=dashboard.count_filter_file) as read:
                self.assertEqual(dashboard.count_gravity("adguard", cache_file=private), "2")
                read.assert_called_once()
            self.assertEqual(private.stat().st_mode & 0o777, 0o600)

    def test_transport_matrix_isolates_one_failed_protocol_and_hides_addresses(self):
        addresses = ["192.168.50.10", "192.168.50.11"]

        def reply(name, host, port, *flags):
            self.assertEqual((name, port), ("example.com", "5353"))
            self.assertIn("+ignore", flags)
            return ("NOERROR", [], "" if host == addresses[1] and "+tcp" in flags else "8.8.8.8")

        with mock.patch.object(dashboard, "dns_reply", side_effect=reply) as resolver:
            matrix = dashboard.transport_checks(addresses, "5353", probe_lan=True)
            self.assertEqual(matrix, [[True, True], [True, True], [True, False]])
            self.assertEqual(resolver.call_count, 6)
            resolver.reset_mock()
            self.assertEqual(dashboard.transport_checks(addresses, "5353", probe_lan=False),
                             [[True, True], [None, None], [None, None]])
            self.assertEqual(resolver.call_count, 2)
        import test_panel_isolation
        data = test_panel_isolation.PanelIsolationTests().sample_data()
        data.update(transports=matrix, lan_addresses=addresses, pending={"dns": True, "firewall": False})
        clean = dashboard.panel_data(data)
        self.assertEqual(clean["transports"], matrix)
        self.assertNotIn("192.168.", json.dumps(clean))
        page = dashboard.render_html(dict(clean, isolated=True, adlists=None, timestamp="demo"))
        for label in ("LAN 2", "UDP", "TCP", "Cliente externo", "Sin verificar", "Cambio DNS pendiente"):
            self.assertIn(label, page)
        self.assertNotIn("192.168.", page)

    def test_public_or_invalid_ip_and_private_labels_are_never_used(self):
        with mock.patch.object(dashboard, "dns_reply", return_value=("NOERROR", [], "9.9.9.9")) as probe:
            dashboard.transport_checks(["8.8.8.8", "127.0.0.1", "bad", "-f", "192.168.0.1:53"], "53",
                                       probe_lan=True)
            self.assertEqual({call.args[1] for call in probe.call_args_list}, {"127.0.0.1"})
        import test_panel_isolation
        data = test_panel_isolation.PanelIsolationTests().sample_data()
        data.update(transports=[[True, "dato-privado"]], pending={"dns": "dato-privado", "firewall": True},
                    list_health={"active": "dato-privado", "extra": "dato-privado"})
        clean = dashboard.panel_data(data)
        self.assertNotIn("dato-privado", json.dumps(clean))
        self.assertEqual(clean.get("transports", []), [])
        page = dashboard.render_html(dict(clean, isolated=True, adlists=None, timestamp="demo"))
        self.assertIn("Cortafuegos pendiente", page)
        self.assertNotIn("Cambio DNS pendiente", page)

    def test_yaml_counts_enabled_disabled_and_unknown_without_api(self):
        Path(dashboard.AGH_YAML).write_text(
            "filters:\n  - url: https://uno.test\n    enabled: false\n"
            "  - enabled: true # activa\n    url: https://dos.test\n"
            "  - url: https://tres.test\nwhitelist_filters:\n  - url: https://cuatro.test\n")
        counts = {}
        self.assertEqual(len(dashboard.list_adlists("adguard", summary=counts)), 3)
        self.assertEqual(counts, dict(active=1, disabled=1, unknown=1))

    @requires_linux
    def test_fresh_summary_expires_and_is_not_accepted_for_different_list_counts(self):
        now = 1800000000
        report = self.path / "private.json"
        report.write_text(json.dumps(dict(active=2, disabled=1, stale=1, unknown=0,
                                         latest=now - 600, checked=now, interval=24, rules=123)))
        report.chmod(0o600)
        counts = dict(active=2, disabled=1, unknown=0)
        with mock.patch.object(dashboard, "AGH_REPORT", str(report)), mock.patch("time.time", return_value=now), \
                mock.patch.object(dashboard.os, "geteuid", return_value=report.stat().st_uid, create=True):
            health = dashboard.list_health(counts)
            self.assertEqual((health["stale"], health["latest"]), (1, now - 600))
            self.assertNotIn("checked", dashboard.list_health(dict(counts, active=1)))
            with mock.patch("time.time", return_value=now + 3601):
                self.assertNotIn("checked", dashboard.list_health(counts))
            report.write_text(json.dumps({"failed": now}))
            failed = dashboard.list_health(counts)
            message = dashboard.render_list_health({"list_health": failed})
            self.assertIn("Falló la consulta de listas", message)
            self.assertNotIn("API consultada", message)
            with mock.patch("time.time", return_value=now + 3601):
                self.assertEqual(dashboard.list_health(counts), counts)
            report.write_text("{}")
            self.assertEqual(dashboard.list_health(counts), counts)
