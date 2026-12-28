"""Regresiones defensivas. No se contacta con ningún servicio."""
import json
from pathlib import Path
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]


class AdminAuditTests(unittest.TestCase):
    def audit(self, overrides):
        program = r'''
source <(sed '/^COMMAND=/,$d' nexo-dns.sh)
ENGINE=adguard; WEB_PORT=8081; UNBOUND_PORT=5335
FW_GUARD=/nonexistent/audit-fixture
systemctl() { return 0; }
dns_healthy() { return 0; }
unbound-checkconf() { case "$2" in interface) echo 127.0.0.1 ;; *) echo no ;; esac; }
ss() {
  printf 'tcp LISTEN 0 0 127.0.0.1:5335 *:* users:(("unbound",pid=1,fd=5))\n'
  printf 'udp UNCONN 0 0 127.0.0.1:5335 *:* users:(("unbound",pid=1,fd=6))\n'
  printf 'tcp LISTEN 0 0 127.0.0.1:8081 *:* users:(("AdGuardHome",pid=3,fd=7))\n'
  printf '%s\n' "$extra"
}
extra=""
fw_active() { return 0; }
fw_trust_drift() { return 0; }
nft() { return 1; }
sshd() { printf 'passwordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\npermitrootlogin no\n'; }
apt() { echo Listing; }
''' + overrides + '\nsecurity_audit --json'
        result = subprocess.run(["bash", "-c", program], cwd=ROOT, text=True,
                                capture_output=True, timeout=15)
        self.assertIn(result.returncode, (0, 1), result.stderr)
        data = json.loads(result.stdout)
        self.checks = data["checks"]
        states = {k: v["state"] for k, v in data["checks"].items()}
        self.assertEqual(result.returncode, int("fail" in states.values()))
        self.assertEqual(data["summary"]["warnings"], list(states.values()).count("warn"))
        return states

    def test_pending_ip_change_warns_without_offering_automatic_recovery(self):
        states = self.audit(r'''
BACKUP_ROOT=$(mktemp -d) || exit 2
dir="$BACKUP_ROOT/20261228-101010.123abc"
mkdir "$dir" && touch "$dir/.pending" "$dir/network-profile" || exit 2
trap 'rm -f "$dir/.pending" "$dir/network-profile"; rmdir "$dir" "$BACKUP_ROOT"' EXIT
''')
        self.assertEqual(states.get("dns_pending"), "warn")
        self.assertIn('NetworkManager', self.checks['dns_pending']['message'])
        self.assertNotIn('menu recover', self.checks['dns_pending']['message'])

    def test_lan_proxy_visible_even_with_loopback_adguard(self):
        states = self.audit("""extra='tcp LISTEN 0 0 192.0.2.1:8081 *:* users:(("systemd",pid=1,fd=4))'""")
        self.assertEqual(states.get("adguard_http"), "warn")

    def test_loopback_and_unrelated_port_are_not_a_lan_proxy(self):
        states = self.audit("""extra='tcp LISTEN 0 0 [::]:18081 *:*'""")
        self.assertEqual(states.get("adguard_http"), "pass")

    def test_missing_inventory_cannot_confirm_http_scope(self):
        self.assertEqual(self.audit("ss() { return 1; }").get("adguard_http"), "unknown")

    def test_interactive_ssh_is_not_key_only(self):
        states = self.audit(r"""sshd() { printf 'passwordauthentication no\nkbdinteractiveauthentication yes\npubkeyauthentication no\n'; }""")
        self.assertEqual(states.get("ssh_interactive"), "warn")
        self.assertEqual(states.get("ssh_pubkey"), "warn")

    def test_table_without_rules_is_not_coverage(self):
        states = self.audit("""nft() { echo 'table inet nexo_dns { }'; }""")
        self.assertEqual(states.get("firewall_rules"), "fail")

    def test_root_with_keys_is_distinct_from_password_login(self):
        states = self.audit(r"""sshd() { printf 'passwordauthentication no\npermitrootlogin without-password\n'; }""")
        self.assertEqual(states.get("ssh_root"), "warn")
        self.assertNotIn("ssh_password", states)
