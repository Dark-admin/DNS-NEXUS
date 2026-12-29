from datetime import datetime, timedelta, timezone
import http.client
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import time
import unittest
from unittest import mock

import dashboard


class PanelIsolationTests(unittest.TestCase):
    def sample_data(self):
        return {
            "engine": "adguard", "filter_port": "53", "unbound_port": "5335",
            "pihole": True, "unbound": False, "from_menu": True,
            "dns_pihole": "9.9.9.9", "dns_unbound": "", "gravity": "251",
            "clients": "3+", "adlists": ["nombre-secreto|https://internal.test/private"],
            "verify": {"Puerto 53 (AdGuard)": True, "nombre-secreto": True},
            "filter_latency_ms": 0, "unbound_latency_ms": None,
            "queries": "10+", "blocked": "2+", "raw": "nombre-secreto",
        }

    def test_filter_percent_requires_complete_denominator(self):
        for total, filtered, expected in (("6","2","33,3 %"),("0","0",""),("4","0","0,0 %"),
                                          ("5+","3",""),("5","3+",""),("1","2",""),("?","2","")):
            self.assertEqual(dashboard.filter_percent(total, filtered), expected)

    def test_history_is_bounded_and_separated_by_ports_and_engine(self):
        current = dashboard.panel_data(self.sample_data())
        old = dict(current, history=[[2, 1]] * 30)
        series = dashboard.latency_history(current, old)
        self.assertEqual(series, [[2, 1]] * 29 + [[0, None]])
        for key, value in (("engine", "pihole"), ("filter_port", "54"), ("unbound_port", "5336")):
            self.assertEqual(dashboard.latency_history(current, dict(old, **{key: value})), [[0, None]])
        self.assertEqual(dashboard.panel_data(dict(current, history=[[True, 8]]))["history"], [])
        self.assertEqual(dashboard.panel_data(dict(current, history=[["private", 8]]))["history"], [])

    def test_read_only_charts_show_separate_samples_and_incomplete_counts(self):
        data = dict(dashboard.panel_data(self.sample_data()), isolated=True, adlists=None,
                    timestamp="demo", history=[[0, 3], [2, None], [1, 6]], blocked="2", queries="6")
        page = dashboard.render_html(data)
        self.assertEqual(page.count('class="trend"'), 2)
        self.assertIn("33,3 %", page)
        self.assertIn("Sin medición", page)
        self.assertNotIn("33,3 %", dashboard.render_html(dict(data, queries="6+")))
        self.assertNotIn("<script", page)

    def test_publisher_only_writes_approved_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "status.json"
            dashboard.publish_panel_snapshot(path, self.sample_data())
            output = path.read_text()
            for value in ("nombre-secreto", "internal.test", "9.9.9.9"):
                self.assertNotIn(value, output)
            row = json.loads(output)["data"]
            self.assertEqual(row["list_count"], 1)
            self.assertIs(row["dns_pihole"], True)
            self.assertEqual(row["filter_latency_ms"], 0)
            self.assertEqual(row["queries"], "10+")
            self.assertEqual(row["verify"]["Puerto 53 (AdGuard)"], True)
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o640)

    def test_backup_count_only_includes_managed_folders(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("20261228-183000.ABC123", "other", "20261228-183001.ABC124"):
                (root / name).mkdir()
            (root / "other" / ".nexo-dns-backup").touch()
            (root / "20261228-183000.ABC123" / ".nexo-dns-backup").touch()
            self.assertEqual(dashboard.local_backup_count(root), 1)
            self.assertIsNone(dashboard.local_backup_count(root / "missing"))
            data = self.sample_data()
            data.update(tailscaled="secret", backups=-1)
            self.assertIsNone(dashboard.panel_data(data)["tailscaled"])
            self.assertIsNone(dashboard.panel_data(data)["backups"])

    def test_audit_publisher_preserves_states_without_arbitrary_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.json"
            dashboard.publish_panel_snapshot(path, {
                "engine": "adguard", "states": {"firewall_loaded": "fail", "red-interna.test": "warn"},
                "private_data": "red-interna.test",
            }, audit=True)
            raw = path.read_text()
        self.assertNotIn("red-interna.test", raw)
        self.assertEqual(json.loads(raw)["data"]["states"], {"firewall_loaded": "fail", "other_1": "warn"})

    def test_loader_rejects_expired_snapshot_and_group_writable_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "status.json"
            dashboard.publish_panel_snapshot(path, self.sample_data())
            modified = json.loads(path.read_text())
            with mock.patch.object(dashboard, "trusted_snapshot_directory", return_value=True), \
                    mock.patch.object(dashboard.os, "O_NOFOLLOW", 0, create=True), \
                    mock.patch.object(dashboard.os, "O_NONBLOCK", 0, create=True), \
                    mock.patch.object(dashboard.os, "fstat", return_value=mock.Mock(
                        st_uid=0, st_mode=stat.S_IFREG | 0o640)) as file_info:
                snapshot, _ = dashboard.read_panel_snapshot(path)
                self.assertEqual(snapshot["engine"], "adguard")
                self.assertEqual(snapshot["filter_latency_ms"], 0)
                file_info.return_value.st_mode = stat.S_IFREG | 0o660
                self.assertEqual(dashboard.read_panel_snapshot(path), (None, 0))
                file_info.return_value.st_mode = stat.S_IFREG | 0o640
                modified["created_at"] = int(time.time()) - 301
                path.write_text(json.dumps(modified))
                self.assertEqual(dashboard.read_panel_snapshot(path), (None, 0))

    def test_missing_snapshot_returns_503_without_privileged_fallback(self):
        self.assertEqual(self.request_with_snapshot("GET", "/"), 503)

    def test_snapshot_post_refuses_restart_even_if_direct_restart_enabled(self):
        self.assertEqual(self.request_with_snapshot("POST", "/restart"), 403)

    def request_with_snapshot(self, method, path):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(dashboard, "AUTH_USER", None), \
                mock.patch.object(dashboard, "ALLOW_RESTART", True), \
                mock.patch.object(dashboard, "collect", side_effect=AssertionError("lectura directa")), \
                mock.patch.object(dashboard, "restart", side_effect=AssertionError("reinicio")), \
                dashboard.BoundedHTTPServer(("127.0.0.1", 0), dashboard.Handler,
                                            snapshot_file=Path(directory) / "missing.json") as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                connection = http.client.HTTPConnection(*server.server_address, timeout=2)
                try:
                    connection.request(method, path)
                    return connection.getresponse().status
                finally:
                    connection.close()
            finally:
                server.shutdown()
                thread.join()

    def test_adguard_reports_only_aggregates_for_records_inside_window(self):
        now = datetime.now(timezone.utc)
        rows = [
            {"T": (now - timedelta(hours=25)).isoformat(), "IP": "192.0.2.1", "Result": {"IsFiltered": True}},
            {"T": (now - timedelta(hours=1)).isoformat(), "IP": "192.0.2.2", "Result": {"IsFiltered": True}},
            {"T": (now - timedelta(hours=2)).isoformat(), "IP": "192.0.2.2", "Result": {"IsFiltered": False}},
            {"T": now.isoformat(), "IP": "192.0.2.3", "Result": {"IsFiltered": False}},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "querylog.json"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            with mock.patch.object(dashboard, "AGH_LOG", str(path)):
                self.assertEqual(dashboard.agh_query_metrics(now), ("2", "3", "1"))

    def test_adguard_omits_false_but_missing_result_stays_unknown(self):
        now = datetime.now(timezone.utc)
        row = {"T": now.isoformat(), "IP": "192.0.2.2"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "querylog.json"
            with mock.patch.object(dashboard, "AGH_LOG", str(path)):
                path.write_text("".join(json.dumps(dict(row, Result=result)) + "\n"
                                        for result in ({}, {"IsFiltered": True})), encoding="utf-8")
                self.assertEqual(dashboard.agh_query_metrics(now), ("1", "2", "1"))
                path.write_text(json.dumps(row) + "\n", encoding="utf-8")
                self.assertEqual(dashboard.agh_query_metrics(now), ("1", "1", "?"))

    def test_probe_latency_is_only_reported_for_successful_public_answer(self):
        response = (';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12\n'
                    'google.com. 3 IN A 8.8.8.8\n;; Query time: 0 msec')
        with mock.patch.object(dashboard, "run", return_value=response):
            self.assertEqual(dashboard.dns_latency("5335"), 0)
        with mock.patch.object(dashboard, "run", return_value=response.replace("NOERROR", "SERVFAIL")):
            self.assertIsNone(dashboard.dns_latency("5335"))
