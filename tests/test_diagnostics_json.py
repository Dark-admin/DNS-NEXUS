"""Contrato JSON de diagnósticos en ambos motores, con servicios simulados."""
import json
from pathlib import Path
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]


class DiagnosticJsonTests(unittest.TestCase):
    def shell(self, code):
        return subprocess.run(
            ["bash", "-c", "source <(sed '/^COMMAND=/,$d' nexo-dns.sh)\n" + code],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=10,
        )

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
