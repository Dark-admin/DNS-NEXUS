"""Contrato JSON de diagnósticos en ambos motores, con servicios simulados."""
import json
from pathlib import Path
import subprocess
import unittest
from unittest import mock

import dashboard


ROOT = Path(__file__).resolve().parents[1]


class DiagnosticJsonTests(unittest.TestCase):
    def shell(self, code):
        return subprocess.run(
            ["bash", "-c", "source <(sed '/^COMMAND=/,$d' nexo-dns.sh)\n" + code],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=10,
        )

    def test_status_shares_aliases_and_pending_markers_without_backup_names(self):
        result = self.shell(r'''
ENGINE=adguard
LISTEN_IP=192.168.50.10
ip() { printf '2: eth0 inet 192.168.50.10/24\n2: eth0 inet 192.168.50.11/24\n3: other inet 192.168.50.12/24\n'; }
systemctl() { return 1; }
dig_short() { :; }
dns_pending() { echo 'operacion-privada'; }
FW_GUARD=$PWD
status_json
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["pending"], {"dns": True, "firewall": True})
        self.assertEqual(data["lan_addresses"], ["192.168.50.10", "192.168.50.11"])
        self.assertNotIn("operacion-privada", result.stdout)

    def test_status_exposes_effective_engine_ports_services_and_probes(self):
        for engine, service in (("pihole", "pihole-FTL"), ("adguard", "AdGuardHome")):
            with self.subTest(engine=engine):
                result = self.shell("ENGINE={}\n".format(engine) + r'''
LISTEN_IP=192.0.2.10
PIHOLE_PORT=5300
UNBOUND_PORT=5336
WEB_PORT=8090
systemctl() {
  case "$*" in
    'is-active --quiet unbound'|'is-active --quiet '"$(engine_svc)"|'cat tailscaled') return 0 ;;
    *) return 1 ;;
  esac
}
dig_short() {
  case "$*" in
    *5300) [[ "$*" == *doubleclick.net* ]] || printf '192.0.2.21\n' ;;
    *5336) printf '192.0.2.22\n' ;;
  esac
}
status_json
''')
                self.assertEqual(result.returncode, 0, result.stderr)
                data = json.loads(result.stdout)
                self.assertEqual(data["schema_version"], 1)
                self.assertEqual(data["engine"], engine)
                self.assertEqual(data["ports"], {"filter_dns": 5300, "unbound": 5336, "web": 8090})
                self.assertEqual(data["services"][service], "active")
                self.assertEqual(data["services"]["tailscaled"], "inactive")
                self.assertEqual(data["resolution"], {
                    "filter_dns": "192.0.2.21", "unbound": "192.0.2.22", "block_probe": None,
                })

    def test_audit_keeps_failure_exit_status_and_reports_checks_by_id(self):
        result = self.shell(r'''
ENGINE=adguard
systemctl() { return 0; }
dns_healthy() { return 1; }
unbound-checkconf() { case "$2" in interface) echo 127.0.0.1 ;; *) echo no ;; esac; }
ss() { :; }
fw_active() { return 0; }
fw_trust_drift() { return 2; }
sshd() { echo 'passwordauthentication no'; }
apt() { printf 'Listing...\n'; }
security_audit --json
''')
        self.assertEqual(result.returncode, 1, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["engine"], "adguard")
        self.assertEqual(data["summary"], {"failures": 1, "warnings": 2})
        self.assertEqual(data["checks"]["dns_resolution"]["state"], "fail")
        self.assertEqual(data["checks"]["unbound_sockets"]["state"], "warn")
        self.assertEqual(data["checks"]["firewall_trust"]["state"], "unknown")
        self.assertEqual(data["checks"]["dns_services"]["state"], "pass")

    def test_diagnostic_commands_reject_unknown_options_before_root_gate(self):
        for command in ("status", "audit"):
            with self.subTest(command=command):
                result = subprocess.run(
                    ["bash", "nexo-dns.sh", command, "--unknown"],
                    cwd=ROOT, capture_output=True, encoding="utf-8", timeout=10,
                )
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn(command + " [--json]", result.stderr)

    def test_audit_distinguishes_absent_table_from_failed_inspection(self):
        for listing, state, rc in (("echo 'table ip filter'", "fail", 1),
                                   ("return 1", "unknown", 0)):
            result = self.shell(r'''
ENGINE=adguard
systemctl() { return 0; }
dns_healthy() { return 0; }
unbound-checkconf() { case "$2" in interface) echo 127.0.0.1 ;; *) echo no ;; esac; }
ss() {
  printf 'tcp LISTEN 0 0 127.0.0.1:5335 *:* users:(("unbound",pid=1,fd=5))\n'
  printf 'udp UNCONN 0 0 127.0.0.1:5335 *:* users:(("unbound",pid=1,fd=6))\n'
}
sshd() { echo 'passwordauthentication yes'; }
apt() { printf 'Listing...\n'; }
nft() {
  [[ "$*" == "list tables" ]] || return 1
  ''' + listing + r'''
}
security_audit --json
''')
            with self.subTest(listing=listing):
                self.assertEqual(result.returncode, rc, result.stderr)
                data = json.loads(result.stdout)
                self.assertEqual(data["checks"]["firewall_loaded"]["state"], state)
                self.assertEqual(data["checks"]["ssh_password"]["state"], "warn")
                self.assertEqual(data["summary"], {"failures": rc, "warnings": 1})

    def test_pending_firewall_reaches_the_panel_without_reading_or_changing_the_marker(self):
        result = self.shell(r'''
ENGINE=pihole
systemctl() { return 0; }
dns_healthy() { return 0; }
unbound-checkconf() { case "$2" in interface) echo 127.0.0.1 ;; *) echo no ;; esac; }
ss() { :; }
fw_active() { return 0; }
fw_trust_drift() { return 0; }
sshd() { echo 'passwordauthentication no'; }
apt() { echo Listing; }
FW_GUARD=$(mktemp) || exit 3
trap 'rm -f "$FW_GUARD"' EXIT
echo reservado > "$FW_GUARD"
security_audit --json || exit 4
grep -qx reservado "$FW_GUARD" || exit 5
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("reservado", result.stdout)
        with mock.patch.object(dashboard, "menu_supports_status_json", return_value=True), \
                mock.patch.object(dashboard.subprocess, "run", return_value=result):
            states = dashboard.read_nexo_audit("pihole")
        self.assertIsNotNone(states)
        self.assertIn("Cambio de cortafuegos pendiente", dashboard.render_audit(states, 0))
