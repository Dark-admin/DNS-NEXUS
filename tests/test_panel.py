import unittest
from unittest import mock

import dashboard
import test_dashboard
import test_http


class PanelTests(unittest.TestCase):
    def setUp(self):
        self.data = test_dashboard.DashboardSecurityTests().sample_data()
        self.data.update(engine="pihole", filter_port="5353", unbound_port="5336")

    def test_manual_mode_and_local_marks(self):
        page = dashboard.render_html(self.data, refresh=0)
        self.assertNotIn('http-equiv="refresh"', page)
        self.assertIn('src="/pihole.svg"', page)
        self.assertIn('src="/unbound.svg"', page)
        self.assertIn("5353", page)
        self.assertIn("5336", page)
        self.assertIn("DNS operativo", page)
        self.assertNotIn(dashboard.CSRF_TOKEN, page)

    def test_active_without_response_is_not_healthy(self):
        self.data.update(dns_unbound="", gravity="?", clients="0")
        page = dashboard.render_html(self.data)
        self.assertIn("Resolución sin confirmar", page)
        self.assertNotIn("DNS operativo", page)
        self.assertIn("Sin datos", page)
        self.assertIn(">0</strong>", page)

    def test_failed_or_unknown_checks_are_not_green(self):
        for result in (None, False):
            self.data["verify"]["DNSSEC"] = result
            self.assertNotIn("DNS operativo", dashboard.render_html(self.data))

    def test_adguard_and_subscription_privacy(self):
        url = "https://user:password@example.test/secret?id=private"
        self.data.update(engine="adguard", adlists=[url + "|" + url])
        page = dashboard.render_html(self.data)
        self.assertNotIn('src="/pihole.svg"', page)
        self.assertIn("example.test", page)
        for fragment in ("password", "secret", "private"):
            self.assertNotIn(fragment, page)

    def test_invalid_filter_port_and_missing_gravity(self):
        with mock.patch.object(dashboard, "conf_value", return_value="99999"), \
                mock.patch.object(dashboard, "run", return_value=""):
            self.assertEqual(dashboard.pihole_port(), "53")
            self.assertEqual(dashboard.count_gravity("pihole"), "?")

    def test_empty_lists_differ_from_failed_read(self):
        with mock.patch.object(dashboard, "run", side_effect=["NEXO_LISTS", ""]):
            self.assertEqual(dashboard.list_adlists("pihole"), [])
            self.assertIsNone(dashboard.list_adlists("pihole"))

    def test_http_pause_and_assets(self):
        suite = test_http.HttpIntegrationTests()
        suite.setUp()
        self.addCleanup(suite.doCleanups)
        with mock.patch.object(dashboard, "REFRESH", 60):
            self.assertIn('content="60"', suite.request("GET", "/")[1])
            self.assertNotIn('http-equiv="refresh"', suite.request("GET", "/?pausa=1")[1])
        for path in ("/pihole.svg", "/unbound.svg"):
            code, body, headers = suite.request("GET", path)
            self.assertEqual(code, 200)
            self.assertIn("<svg", body)
            self.assertEqual(headers["Content-Type"], "image/svg+xml")
        self.assertEqual(suite.request("GET", "/assets/../dashboard.py")[0], 404)
        with mock.patch.object(dashboard, "AUTH_USER", "usuario"):
            self.assertEqual(suite.request("GET", "/unbound.svg")[0], 401)
            with mock.patch.object(dashboard, "AUTH_PASS", "simulada"):
                self.assertEqual(suite.request("GET", "/pihole.svg")[0], 401)
