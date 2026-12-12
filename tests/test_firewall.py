"""Regresiones de puertos, confianza y comprobaciones DNS; sin tocar /etc."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class FirewallTests(unittest.TestCase):
    def shell(self, code):
        env = dict(os.environ, NO_COLOR="1", TERM="xterm")
        result = subprocess.run(
            ["bash", "-c", "source <(sed '/^COMMAND=/,$d' nexo-dns.sh)\n" + code],
            cwd=str(ROOT), env=env, text=True, capture_output=True, timeout=10)
        return result

    def test_pihole_all_civetweb_ports_and_deduplication(self):
        result = self.shell('''
ENGINE=pihole
ph_get() { echo '"+80o,443os,[::]:80o,[::]:443os,192.168.1.10:8443s"'; }
engine_fw_ports || exit 1
echo "$FW_TCP|$FW_UDP"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "53,80,443,5335,8080,8443|53,5335")

    def test_missing_pihole_config_covers_fallbacks(self):
        result = self.shell('ENGINE=pihole; ph_get() { :; }; engine_fw_ports; echo "$FW_TCP"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "53,80,443,5335,8080,8443")

    def test_malformed_port_fails_closed_without_executing_it(self):
        result = self.shell('ENGINE=pihole; ph_get() { echo "80o,invalid"; }; engine_fw_ports')
        self.assertNotEqual(result.returncode, 0)

    def test_invalid_ports_rejected(self):
        for port in ("0", "65536", "not-a-port"):
            result = self.shell('fw_port_list "{}"'.format(port))
            self.assertNotEqual(result.returncode, 0)

    def test_only_connected_private_networks_are_trusted(self):
        result = self.shell('''
FW_TRUST_CONF=/nonexistent/nexo-test
ip() { printf '192.168.1.0/24 dev eth0 proto kernel scope link\n100.64.0.0/10 dev tailscale0 scope link\n203.0.113.0/24 dev eth1 scope link\n'; }
fw_trusted_networks || exit 1
echo "$FW_V4|$FW_V6"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "192.168.1.0/24|fe80::/10")

    def test_connected_lan_ignores_dhcp_host_routes(self):
        result = self.shell(r'''
FW_TRUST_CONF=/nonexistent/nexo-test
ip() {
  echo "10.77.88.0/24 dev eth0 proto kernel src 10.77.88.42 metric 100"
  echo "10.77.88.2 dev eth0 proto dhcp src 10.77.88.42 metric 100"
  echo "10.42.0.9 dev eth0 proto dhcp src 10.77.88.42 metric 100"
}
fw_trusted_networks || exit 1
printf '%s\n' "$FW_V4"
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.strip(), "10.77.88.0/24")

    def test_trusted_networks_fails_when_routes_cannot_be_read(self):
        """Un ip que falla no puede convertirse en «no hay redes privadas»."""
        result = self.shell('''
FW_TRUST_CONF=/nonexistent/nexo-test
ip() { return 1; }
fw_trusted_networks
printf 'rc=%s v4=<%s>\\n' "$?" "$FW_V4"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip().splitlines()[-1], "rc=1 v4=<>")

    def test_trusted_networks_rejects_failed_awk_including_partial_output(self):
        for output in ("", "10.9.0.0/16"):
            with self.subTest(output=output):
                result = self.shell(r'''
FW_TRUST_CONF=/nonexistent/nexo-test
ip() { printf '10.9.0.0/16 dev eth0 scope link\n'; }
awk() {
  if [[ "$1" == *tailscale0* ]]; then printf '%s\n' "__OUTPUT__"; return 42; fi
  command awk "$@"
}
fw_trusted_networks
printf 'rc=%s v4=<%s>\n' "$?" "$FW_V4"
'''.replace("__OUTPUT__", output))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip().splitlines()[-1], "rc=1 v4=<>")

    def test_explicit_trust_does_not_require_route_commands(self):
        result = self.shell(r'''
FW_TRUST_CONF=$(mktemp)
trap 'rm -f -- "$FW_TRUST_CONF"' EXIT
ip() { return 42; }
awk() {
  if [[ "$1" == *tailscale0* ]]; then return 42; fi
  command awk "$@"
}
printf 'IPV4=10.9.0.0/16\nIPV6=fd42::/64\n' > "$FW_TRUST_CONF"
fw_trusted_networks || exit 1
printf '%s|%s\n' "$FW_V4" "$FW_V6"
printf 'IPV4=\nIPV6=\n' > "$FW_TRUST_CONF"
fw_trusted_networks || exit 2
printf '%s|%s\n' "$FW_V4" "$FW_V6"
printf 'IPV4=invalid\n' > "$FW_TRUST_CONF"
if fw_trusted_networks; then exit 3; fi
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[:2], ["10.9.0.0/16|fd42::/64", "|"])

    def test_failed_awk_aborts_before_firewall_side_effects(self):
        result = self.shell(r'''
TEST_DIR=$(mktemp -d)
trap 'rm -rf -- "$TEST_DIR"' EXIT
FW_TRUST_CONF="$TEST_DIR/trusted"
FW_NFT="$TEST_DIR/firewall.nft"
printf 'existing rules\n' > "$FW_NFT"
need() { :; }
engine_fw_ports() { FW_TCP=53; FW_UDP=53; }
ip() { printf '10.9.0.0/16 dev eth0 scope link\n'; }
awk() {
  if [[ "$1" == *tailscale0* ]]; then printf '10.9.0.0/16\n'; return 42; fi
  command awk "$@"
}
dns_healthy() { touch "$TEST_DIR/side-effect"; return 1; }
install() { touch "$TEST_DIR/side-effect"; return 1; }
nft() { touch "$TEST_DIR/side-effect"; return 1; }
systemctl() { touch "$TEST_DIR/side-effect"; return 1; }
for mode in apply prepare; do
  if install_firewall_quiet "$mode"; then exit 1; fi
  [[ ! -e "$TEST_DIR/side-effect" ]] || exit 2
  [[ "$(cat "$FW_NFT")" == 'existing rules' ]] || exit 3
done
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_trusted_networks_accepts_a_vps_without_private_routes(self):
        """Una lectura correcta sin LAN privada da éxito con FW_V4 vacío."""
        result = self.shell('''
FW_TRUST_CONF=/nonexistent/nexo-test
ip() { printf 'default via 203.0.113.1 dev eth0 proto dhcp src 203.0.113.10 metric 100\\n203.0.113.0/24 dev eth0 proto kernel scope link src 203.0.113.10\\n'; }
fw_trusted_networks
printf 'rc=%s v4=<%s>\\n' "$?" "$FW_V4"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "rc=0 v4=<>")

    def test_trusted_networks_accepts_empty_route_output(self):
        result = self.shell('''
FW_TRUST_CONF=/nonexistent/nexo-test
ip() { :; }
fw_trusted_networks
printf 'rc=%s v4=<%s>\\n' "$?" "$FW_V4"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "rc=0 v4=<>")

    def test_unreadable_routes_abort_before_writing_or_applying_firewall(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code = '''
TEST_DIR="__ROOT__"
FW_NFT="$TEST_DIR/firewall.nft"
FW_UNIT="$TEST_DIR/firewall.service"
FW_TRUST_CONF="$TEST_DIR/trusted"
FW_NFTABLES_CONF="$TEST_DIR/nftables.conf"
FW_NFTABLES_LOAD="$TEST_DIR/nftables-nexo.conf"
FW_NFTABLES_DROPIN="$TEST_DIR/90-nexo-dns.conf"
BACKUP_ROOT="$TEST_DIR/backups"
printf 'existing rules\\n' > "$FW_NFT"
ENGINE=pihole
ph_get() { echo 80; }
ip() { return 1; }
nft() { if [[ "$1" == -f ]]; then touch "$TEST_DIR/applied"; fi; }
systemctl() { return 0; }
dns_healthy() { return 0; }
install_firewall_quiet
'''.replace("__ROOT__", str(root))
            result = self.shell(code)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((root / "firewall.nft").read_text(), "existing rules\n")
            self.assertFalse((root / "applied").exists())
            self.assertFalse((root / "backups").exists())

    def test_loopback_and_tailscale_routes_are_not_trusted(self):
        """Solo la LAN privada real: ni loopback ni la interfaz de Tailscale."""
        result = self.shell('''
FW_TRUST_CONF=/nonexistent/nexo-test
ip() { printf '%s\\n' '127.0.0.0/8 dev lo proto kernel scope link' '100.64.0.0/10 dev tailscale0 scope link' '10.9.0.0/16 dev eth1 proto kernel scope link'; }
fw_trusted_networks || exit 1
echo "$FW_V4"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "10.9.0.0/16")

    def test_trust_drift_detects_a_stale_subnet_and_the_uncovered_one(self):
        result = self.shell('''
nft() { printf 'table inet nexo_dns {\\n\\tchain input {\\n\\t\\tip saddr { 192.168.1.0/24 } accept\\n\\t}\\n}\\n'; }
ip() { printf '192.168.0.0/24 dev eth0 proto kernel scope link src 192.168.0.10\\n'; }
LISTEN_IP=192.168.0.10
out=$(fw_trust_drift); rc=$?
printf '%s|%s\\n' "$rc" "$out"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        rc, msg = result.stdout.strip().split("|", 1)
        self.assertEqual(rc, "1")
        self.assertIn("192.168.1.0/24", msg)
        self.assertIn("192.168.0.0/24", msg)

    def test_trust_drift_is_clean_when_rules_match_the_lan(self):
        result = self.shell('''
nft() { printf 'table inet nexo_dns {\\n\\tchain input {\\n\\t\\tip saddr { 192.168.0.0/24 } accept\\n\\t}\\n}\\n'; }
ip() { printf '192.168.0.0/24 dev eth0 proto kernel scope link src 192.168.0.10\\n'; }
LISTEN_IP=192.168.0.10
out=$(fw_trust_drift); printf '%s|%s\\n' "$?" "$out"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "0|")

    def test_trust_drift_respects_explicit_routed_networks(self):
        result = self.shell('''
FW_TRUST_CONF=$(mktemp)
trap 'rm -f -- "$FW_TRUST_CONF"' EXIT
printf 'IPV4=192.168.1.0/24, 10.9.0.0/16\\nIPV6=fe80:0:0:0:0:0:0:0/10\\n' > "$FW_TRUST_CONF"
nft() { printf 'table inet nexo_dns {\\n\\tchain input {\\n\\t\\tip saddr { 192.168.1.0/24, 10.9.0.0/16 } accept\\n\\t\\tip6 saddr fe80::/10 accept\\n\\t}\\n}\\n'; }
ip() { printf '192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.10\\n'; }
LISTEN_IP=192.168.1.10
out=$(fw_trust_drift); printf '%s|%s\\n' "$?" "$out"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "0|")

    def test_trust_drift_detects_missing_lan_when_rules_are_empty(self):
        result = self.shell('''
nft() { printf 'table inet nexo_dns {\\n\\tchain input {\\n\\t\\tiifname "lo" accept\\n\\t\\ttcp dport { 53, 80 } drop\\n\\t}\\n}\\n'; }
ip() { printf '192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.10\\n'; }
LISTEN_IP=192.168.1.10
out=$(fw_trust_drift); rc=$?
printf '%s|%s\\n' "$rc" "$out"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        rc, message = result.stdout.strip().split("|", 1)
        self.assertEqual(rc, "1")
        self.assertIn("192.168.1.0/24", message)

    def test_explicit_trust_replaces_lan_even_when_empty(self):
        result = self.shell(r'''
FW_TRUST_CONF=$(mktemp)
trap 'rm -f -- "$FW_TRUST_CONF"' EXIT
LISTEN_IP=192.168.1.10
ip() { printf '192.168.1.0/24 dev eth0 scope link src 192.168.1.10\n'; }
nft() { printf '%s\n' "$fake_rules"; }
printf ' IPV4 = 10.9.0.0/16  # VPN\r\n IPV6 = # ninguna\r\n' > "$FW_TRUST_CONF"
fake_rules='ip saddr 10.9.0.0/16 accept'
fw_trust_drift || exit 1
fake_rules='ip saddr 192.168.1.0/24 accept'
out=$(fw_trust_drift); [[ $? == 1 && "$out" == *10.9.0.0/16* && "$out" == *192.168.1.0/24* ]] || exit 2
printf 'IPV4 = # ninguna\r\nIPV6=\r\n' > "$FW_TRUST_CONF"
fake_rules=''
fw_trust_drift
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_load_conf_accepts_spaces_comments_crlf_and_final_line(self):
        result = self.shell(r'''
CONF=$(mktemp)
trap 'rm -f -- "$CONF"' EXIT
printf ' LISTEN_IP = 192.0.2.10  # LAN\r\n WEB_PORT = 8181\r\n ENGINE = adguard' > "$CONF"
UNBOUND_CONF=/nonexistent/nexo-test
detect_engine() { :; }
load_conf
printf '%s\n' "$LISTEN_IP|$WEB_PORT|$ENGINE"
''')
        self.assertEqual(result.stdout.strip(), "192.0.2.10|8181|adguard")

    def test_explicit_trust_does_not_count_drops_or_conditional_allows(self):
        result = self.shell(r'''
FW_TRUST_CONF=$(mktemp)
trap 'rm -f -- "$FW_TRUST_CONF"' EXIT
printf 'IPV4=10.9.0.0/16\nIPV6=fd42::/64\n' > "$FW_TRUST_CONF"
nft() {
  [[ "$*" == "list chain inet nexo_dns input" ]] || return 1
  printf 'ip saddr 10.9.0.0/16 drop\nip6 saddr fd42::/64 tcp dport 53 accept\n'
}
fw_trust_drift
''')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("10.9.0.0/16", result.stdout)
        self.assertIn("fd42::/64", result.stdout)

    def test_trust_drift_parses_single_element_without_braces(self):
        """nft quita las llaves cuando el conjunto tiene un solo elemento."""
        result = self.shell('''
nft() { printf 'table inet nexo_dns {\\n\\tchain input {\\n\\t\\tip saddr 192.168.1.0/24 accept\\n\\t}\\n}\\n'; }
fw_rules_v4
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "192.168.1.0/24")

    def test_trust_drift_parses_multiline_nft_sets(self):
        result = self.shell('''
nft() { printf 'table inet nexo_dns {\\n\\tchain input {\\n\\t\\tip saddr { 192.168.0.0/24,\\n\\t\\t    10.9.0.0/16 } accept\\n\\t}\\n}\\n'; }
ip() { printf '192.168.0.0/24 dev eth0 proto kernel scope link src 192.168.0.10\\n10.9.0.0/16 dev eth1 proto kernel scope link src 10.9.1.5\\n'; }
LISTEN_IP=192.168.0.10
fw_rules_v4 | paste -sd, -
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "192.168.0.0/24,10.9.0.0/16")

    def test_trust_drift_without_a_firewall_table_is_unknown(self):
        result = self.shell('nft() { return 1; }; fw_trust_drift; echo "rc=$?"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "rc=2")

    def test_trust_drift_without_readable_routes_is_unknown(self):
        result = self.shell('''
FW_TRUST_CONF=/nonexistent/nexo-test
nft() { printf 'table inet nexo_dns {\\n\\tchain input {\\n\\t\\tiifname "lo" accept\\n\\t}\\n}\\n'; }
ip() { return 1; }
LISTEN_IP=192.168.1.10
fw_trust_drift
echo "rc=$?"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "rc=2")

    def test_status_shows_the_reapply_hint_when_trust_drifted(self):
        result = self.shell('''
fw_active() { return 0; }
fw_trust_drift() { printf '%s' "las reglas confían en 192.168.1.0/24, que ya no está conectada"; return 1; }
show_fw_trust_status
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("192.168.1.0/24", result.stdout)
        self.assertIn("sudo bash nexo-dns.sh firewall", result.stdout)

    def test_trust_file_cannot_execute_shell(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trusted"
            marker = Path(directory) / "executed"
            path.write_text('IPV4=$(touch {})\n'.format(marker))
            result = self.shell('FW_TRUST_CONF="{}"; fw_trusted_networks'.format(path))
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(marker.exists())

    def test_dns_servfail_exit_zero_is_not_healthy(self):
        result = self.shell("dig() { echo ';; ->>HEADER<<- status: SERVFAIL'; return 0; }; dns_healthy 53")
        self.assertNotEqual(result.returncode, 0)

    def test_dns_noerror_without_answer_is_not_healthy(self):
        result = self.shell("dig() { echo ';; ->>HEADER<<- status: NOERROR'; }; dns_healthy 53")
        self.assertNotEqual(result.returncode, 0)

    def test_dns_requires_actual_answer(self):
        result = self.shell("dig() { printf ';; ->>HEADER<<- status: NOERROR\nexample.com. 60 IN A 192.0.2.1\n'; }; dns_healthy 53")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_adguard_encrypted_dns_ports_are_covered(self):
        result = self.shell('''
ENGINE=adguard; AGH_YAML=README.md; AGH_READY=1
agh_get() {
  case "$2" in
    port) echo 53 ;; address) echo '"0.0.0.0:80"' ;;
    enabled) echo true ;; port_https) echo 443 ;;
    port_dns_over_tls) echo 853 ;; port_dns_over_quic) echo 784 ;;
    port_dnscrypt) echo 5443 ;; esac
}
engine_fw_ports || exit 1
echo "$FW_TCP|$FW_UDP"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "53,80,443,853,5335,5443,8080|53,784,5335,5443")

    def test_adguard_quoted_panel_port_is_covered(self):
        """AdGuard escribe http.address entre comillas; el puerto debe cubrirse."""
        result = self.shell('''
ENGINE=adguard; AGH_READY=1
AGH_YAML=$(mktemp)
trap 'rm -f -- "$AGH_YAML"' EXIT
printf 'http:\\n  address: "0.0.0.0:3000"\\ndns:\\n  port: 53\\n  serve_http3: false\\ntls:\\n  enabled: false\\n' > "$AGH_YAML"
engine_fw_ports || exit 1
echo "$FW_TCP|$FW_UDP"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "53,80,3000,5335,8080|53,5335")

    def test_adguard_address_variants_normalise_to_port(self):
        for value in ("3000", ":3000", "0.0.0.0:3000", '"0.0.0.0:3000"',
                      "'[::]:3000'", '"  3000  "'):
            result = self.shell(
                'agh_get() {{ printf "%s" "$FAKE"; }}; FAKE={}; agh_port http address'.format(
                    shlex.quote(value)))
            self.assertEqual(result.returncode, 0, "{} → {}".format(value, result.stderr))
            self.assertEqual(result.stdout.strip(), "3000", value)

    def test_adguard_unreadable_panel_port_covers_fallbacks(self):
        """Sin http.address legible no se omiten puertos: se cubren los habituales."""
        result = self.shell('''
ENGINE=adguard; AGH_YAML=README.md; AGH_READY=1
agh_get() { case "$2" in enabled) echo false ;; serve_http3) echo false ;; esac; }
engine_fw_ports || exit 1
echo "$FW_TCP|$FW_UDP"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("53,80,3000,5335,8080,8443|53,5335", result.stdout)
        self.assertIn("se cubren 80, 3000, 8080 y 8443", result.stdout)

    def test_adguard_missing_web_port_keeps_previous_value(self):
        """Compatibilidad: no romper la activación si el YAML no deja leer el panel."""
        result = self.shell('''
ENGINE=adguard; AGH_YAML=README.md; WEB_PORT=8081
agh_get() { return 0; }
dns_read_engine_web_port || exit 1
echo "$WEB_PORT"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "8081")

    def test_engine_switch_prepares_the_target_engine_ports(self):
        result = self.shell('''
txn_fw=1
ENGINE=pihole
AGH_YAML=README.md
seen=""
engine_fw_ports() { seen="$ENGINE"; FW_TCP="3000"; FW_UDP=""; return 0; }
install_firewall_quiet() { printf '%s|%s|%s\\n' "$seen" "$FW_PENDING_TCP" "$FW_PENDING_UDP"; }
dns_prepare_engine_firewall adguard
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "adguard|3000|")

    def test_adguard_http3_adds_the_configured_https_port_to_udp(self):
        result = self.shell('''
ENGINE=adguard; AGH_READY=1
AGH_YAML=$(mktemp)
trap 'rm -f -- "$AGH_YAML"' EXIT
printf 'http:\\n  address: "0.0.0.0:80"\\ndns:\\n  port: 53\\n  serve_http3: true # DoH3\\ntls:\\n  enabled: true # TLS\\n  port_https: 8443 # custom\\n' > "$AGH_YAML"
engine_fw_ports || exit 1
echo "$FW_TCP|$FW_UDP"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "53,80,5335,8080,8443|53,5335,8443")

    def test_adguard_rejects_an_out_of_range_encrypted_port(self):
        result = self.shell('''
ENGINE=adguard; AGH_YAML=README.md; AGH_READY=1
agh_get() {
  case "$2" in enabled) echo true ;; port_dns_over_quic) echo 65536 ;; esac
}
engine_fw_ports
''')
        self.assertNotEqual(result.returncode, 0)

    def test_firewall_command_reports_failed_application(self):
        result = self.shell('''
need() { return 0; }
clear_screen() { :; }
yes_no() { return 0; }
pause() { return 0; }
engine_fw_ports() { :; }
fw_trusted_networks() { FW_V4=""; FW_V6=""; }
install_firewall_quiet() { return 1; }
install_firewall
''')
        self.assertNotEqual(result.returncode, 0)

    def test_failed_firewall_backup_aborts_before_applying_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = self.shell('''
TEST_DIR="{}"
FW_NFT="$TEST_DIR/firewall.nft"
FW_UNIT="$TEST_DIR/firewall.service"
FW_TRUST_CONF="$TEST_DIR/trusted"
FW_NFTABLES_CONF="$TEST_DIR/nftables.conf"
FW_NFTABLES_LOAD="$TEST_DIR/nftables-nexo.conf"
FW_NFTABLES_DROPIN="$TEST_DIR/90-nexo-dns.conf"
BACKUP_ROOT="$TEST_DIR/backups"
printf 'existing rules\n' > "$FW_NFT"
ENGINE=pihole
ph_get() {{ echo 80; }}
nft() {{
  if [[ "$1" == -f ]]; then touch "$TEST_DIR/applied"; fi
}}
systemctl() {{ return 0; }}
dns_healthy() {{ return 0; }}
cp() {{ return 1; }}
install_firewall_quiet
'''.format(root))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((root / "firewall.nft").read_text(), "existing rules\n")
            self.assertFalse((root / "applied").exists())

    def test_leading_zero_port_is_decimal(self):
        result = self.shell('fw_port_list 08')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "8")

    def test_audit_uses_active_engine_without_loading_panel(self):
        result = self.shell('''
ENGINE=pihole
systemctl() { echo "$*" >&2; return 0; }
dns_healthy() { return 0; }
unbound-checkconf() {
  case "$2" in interface) echo 127.0.0.1 ;; interface-automatic) echo no ;; esac
}
ss() {
  printf 'udp UNCONN 0 0 127.0.0.1:5335 0.0.0.0:* users:(("unbound",pid=40,fd=5))\n'
  printf 'tcp LISTEN 0 0 [::1]:5335 [::]:* users:(("unbound",pid=40,fd=6))\n'
}
fw_active() { return 0; }
sshd() { printf 'passwordauthentication no\\npermitrootlogin no\\n'; }
apt() { echo Listing; }
security_audit
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("is-active --quiet pihole-FTL", result.stderr)
        self.assertIn("0 fallo(s)", result.stdout)

    def test_audit_rejects_unbound_automatic_interfaces(self):
        result = self.shell('''
ENGINE=pihole
systemctl() { return 0; }
dns_healthy() { return 0; }
unbound-checkconf() {
  case "$2" in interface) echo 127.0.0.1 ;; interface-automatic) echo yes ;; esac
}
fw_active() { return 0; }
ss() {
  printf 'udp UNCONN 0 0 127.0.0.1:5335 0.0.0.0:* users:(("unbound",pid=40,fd=5))\n'
}
sshd() { printf 'passwordauthentication no\npermitrootlogin no\n'; }
apt() { echo Listing; }
security_audit
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("interface-automatic", result.stdout)

    def test_audit_rejects_unbound_wildcard_socket_on_another_port(self):
        result = self.shell('''
ENGINE=pihole
systemctl() { return 0; }
dns_healthy() { return 0; }
unbound-checkconf() {
  case "$2" in interface) echo 127.0.0.1 ;; interface-automatic) echo no ;; esac
}
fw_active() { return 0; }
ss() {
  printf 'udp UNCONN 0 0 127.0.0.1:5335 0.0.0.0:* users:(("unbound",pid=40,fd=5))\n'
  printf 'tcp LISTEN 0 0 [::]:5533 [::]:* users:(("unbound",pid=40,fd=6))\n'
}
sshd() { printf 'passwordauthentication no\npermitrootlogin no\n'; }
apt() { echo Listing; }
security_audit
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("[::]:5533", result.stdout)


if __name__ == "__main__":
    unittest.main()
