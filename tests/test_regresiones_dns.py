"""Cambios de puerto, listas y diagnóstico en una instalación simulada."""
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import tempfile
import unittest

from platform_support import requires_linux
from test_transactions import ROOT, SETUP


LOCAL = r'''
sed -i -e 's/- 1.1.1.1$/- "127.0.0.1:5335"/' -e 's|upstream_dns_file: .*|upstream_dns_file: ""|' \
  -e 's/^  fallback_dns:$/  fallback_dns: []/' -e '/- 8.8.8.8/d' "$AGH_YAML"
sed -i '/^dns:$/a\  ratelimit: 37\n  cache_size: 1234567\n  cache_optimistic: false\n  cache_ttl_min: 0' "$AGH_YAML"
'''

PROBES = r'''
show_root_zone_status() { :; }
dns_query() {
  if [[ "$3" == dnssec-failed.org && ( "$*" != *+cdflag* || -e "$TEST_DIR/fail-cd" ) ]]; then
    printf ';; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1\n'
    return
  fi
  printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr rd ra ad;\nexample.com. 30 IN A 8.8.8.8\n'
}
'''


@requires_linux
class AdGuardDnsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)

    def shell(self, code):
        setup = SETUP + r'''
ENGINE=adguard
IS_VPS=0
systemctl stop pihole-FTL
systemctl start AdGuardHome
: > "$TEST_DIR/events"
printf 'ENGINE=adguard\nUNBOUND_PORT=5335\nPIHOLE_PORT=53\n' > "$CONF"
AGH_LOG="$TEST_DIR/querylog.json"
FTL_DB="$TEST_DIR/pihole-FTL.db"
dns_healthy() { return 0; }
'''
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", setup + code],
            cwd=ROOT, env=dict(os.environ, TEST_DIR=str(self.path), TERM="xterm", NO_COLOR="1"),
            text=True, capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def test_port_only_preserves_settings_and_stop_snapshot(self):
        self.shell(LOCAL + r'''
sed -i '/127.0.0.1:5335/s/$/  # destino/' "$AGH_YAML"
touch "$TEST_DIR/AdGuardHome.persist-on-stop"
agh_validate_config() {
  [[ "$2" != "$AGH_DIR" && "$1" == "$2/AdGuardHome.yaml" ]] || return 1
  echo '# migración simulada' >> "$1"
}
ask() { echo 5533; }
change_unbound_port || exit 10
grep -q '^UNBOUND_PORT=5533$' "$CONF" || exit 11
''')
        yaml = (self.path / "AdGuardHome.yaml").read_text()
        for value in ("ratelimit: 37", "cache_size: 1234567", "cache_optimistic: false",
                      "cache_ttl_min: 0", "127.0.0.1:5533", "ajustes persistidos"):
            self.assertIn(value, yaml)
        self.assertIn('  - "127.0.0.1:5533"  # destino', yaml)
        self.assertNotIn("migración simulada", yaml)
        self.assertNotIn("5335", yaml)

    def test_port_only_refuses_ambiguous_targets_without_stopping(self):
        for edit in (
                "s|upstream_dns_file: .*|upstream_dns_file: /tmp/otros|",
                "s|fallback_dns: .*|fallback_dns: [1.1.1.1]|",
                "/^  upstream_dns:$/a\\  - 9.9.9.9",
                '/127.0.0.1:5335/a\\    # segundo destino\\n    - 9.9.9.9',
                '/^  fallback_dns:/a\\  fallback_dns: [9.9.9.9]',
                '/^  upstream_dns_file:/a\\  upstream_dns_file: /tmp/otro',
                "s/127.0.0.1:5335/127.0.0.1:9999/",
                "$a\\clients:\\n  persistent:\\n    - upstreams: [9.9.9.9]"):
            with self.subTest(edit=edit):
                self.shell(LOCAL + f"sed -i '{edit}' \"$AGH_YAML\"\n" + r'''
cp "$AGH_YAML" "$TEST_DIR/before"
ask() { echo 5533; }
if change_unbound_port; then exit 10; fi
cmp "$AGH_YAML" "$TEST_DIR/before" && grep -q 'port: 5335' "$UNBOUND_CONF" && [[ ! -s "$TEST_DIR/events" ]]
''')

    def test_port_only_validation_failure_restores_dns(self):
        self.shell(LOCAL + r'''
cp "$AGH_YAML" "$TEST_DIR/before"
agh_validate_config() { return 1; }
ask() { echo 5533; }
if change_unbound_port; then exit 10; fi
cmp "$AGH_YAML" "$TEST_DIR/before" && grep -q 'port: 5335' "$UNBOUND_CONF" &&
  systemctl is-active --quiet AdGuardHome && systemctl is-active --quiet unbound && [[ -z $(dns_pending) ]]
''')

    def test_failed_tcp_on_secondary_address_reverts_filter_port(self):
        self.shell(r'''
LISTEN_IP=192.168.50.10
ip() { printf '2: eth0 inet 192.168.50.10/24 scope global eth0\n2: eth0 inet 192.168.50.11/24 scope global secondary eth0\n'; }
sed -i '/^  - 127.0.0.1$/a\  - 192.168.50.10\n  - 192.168.50.11' "$AGH_YAML"
dns_query() {
  echo "$*" >> "$TEST_DIR/probes"
  if [[ $1 == 192.168.50.11 && $2 == 5534 && "$*" == *+tcp* ]]; then return 9; fi
  printf ';; ->>HEADER<<- status: NOERROR\nexample.com. 15 IN A 8.8.8.8\n'
}
ask() { echo 5534; }
if change_pihole_port; then exit 10; fi
grep -q '192.168.50.11 5534 .*+tcp' "$TEST_DIR/probes" && grep -q '^PIHOLE_PORT=53$' "$CONF" &&
  [[ $(agh_port dns port) == 53 && -z $(dns_pending) ]] && dns_verify_lan
''')

    def test_explicit_restart_must_start_and_resolve(self):
        self.shell(r'''
ask() { echo 2; }
touch "$TEST_DIR/AdGuardHome.fail-stop"
if manage_lists_adguard; then exit 11; fi
rm "$TEST_DIR/AdGuardHome.fail-stop"
dns_healthy() { return 1; }
if manage_lists_adguard; then exit 12; fi
dns_healthy() { return 0; }
manage_lists_adguard
''')
        self.assertIn("stop:AdGuardHome", (self.path / "events").read_text())

    def test_health_distinguishes_missing_empty_and_partial_logs(self):
        result = self.shell(PROBES + r'''
pihole-FTL() { touch "$TEST_DIR/wrong-engine"; echo 321; }
touch "$FTL_DB"
health_check || exit 11
: > "$AGH_LOG"
health_check || exit 12
printf '{"IP":"192.0.2.2"}\n{"IP":\n' > "$AGH_LOG"
health_check
''')
        self.assertFalse((self.path / "wrong-engine").exists())
        self.assertIn("AdGuard sin datos", result)
        self.assertIn("0 consultas recientes", result)
        self.assertIn("1+ consultas recientes", result)
        self.assertNotIn("La red lo está usando", result)

    def test_servfail_alone_does_not_prove_dnssec(self):
        result = self.shell(PROBES + r'''
touch "$TEST_DIR/fail-cd"
if health_check; then exit 11; fi
if apply_unbound; then exit 12; fi
rm "$TEST_DIR/fail-cd"
health_check && apply_unbound
''')
        self.assertIn("sin confirmar", result)
        self.assertIn("dnssec-failed.org rechazado", result)

    def test_duplicate_url_as_first_field_leaves_lists_intact(self):
        self.shell(r'''
for field in '- url: "https://filters.test/one" # nota' '- url: https://filters.test/one' "- url: 'https://filters.test/one'"; do
  printf 'filters:\n  %s\n    enabled: false\n    id: 81\n' "$field" > "$AGH_YAML"
  cp "$AGH_YAML" "$TEST_DIR/before"
  agh_add_filter "$AGH_YAML" https://filters.test/one Lista
  [[ $? == 2 ]] && cmp "$AGH_YAML" "$TEST_DIR/before" || exit 10
done
LISTAS_RECOMENDADAS=('https://filters.test/one|Prueba')
ask() { echo 1; }
manage_lists_adguard && [[ ! -s "$TEST_DIR/events" ]]
''')

    def test_prewarm_preserves_service_labels_only_for_https_and_svcb(self):
        stamp = datetime.now(timezone.utc).isoformat()
        rows = (("_8443._https.example.test", "HTTPS", False), ("_dns.example.test", "SVCB", False),
                ("_no.example.test", "A", False), ("_no.example.test", "AAAA", False),
                ("prohibido.example.test", "A", True))
        (self.path / "querylog.json").write_text("".join(
            json.dumps(dict(T=stamp, QH=name, QT=kind, Result=dict(IsFiltered=blocked))) + "\n"
            for name, kind, blocked in rows))
        result = self.shell(r'''
dns_query() {
  echo "$3 $4" >> "$TEST_DIR/selected"
  printf ';; ->>HEADER<<- status: NOERROR\nexample.test. 5 IN %s 1 .\n' "$4"
}
prewarm_cache 100 1
''')
        self.assertIn("precalentados: 2", result)
        self.assertIn("descartados: 2", result)
        self.assertCountEqual((self.path / "selected").read_text().splitlines(),
                              ["_8443._https.example.test HTTPS", "_dns.example.test SVCB"])

    def test_optimization_reports_kernel_failure_separately(self):
        result = self.shell(r'''
detect_engine() { :; }
MODEL=test; CORES=2; THREADS=2; MSG=32m; RRSET=64m
printf 'filtering:\n  filtering_enabled: false\n' >> "$AGH_YAML"
dns_transaction() { echo DNS_OK; return 0; }
apply_sysctl_dns() { return 1; }
if do_optimize; then exit 10; fi
''')
        self.assertIn("DNS_OK", result)
        self.assertIn("sysctl", result)
        self.assertNotIn("Optimización aplicada", result)

    def test_sysctl_loads_only_the_managed_file_and_reads_back_values(self):
        self.shell(r'''
source <(sed -n '/^apply_sysctl_dns()/,/^}/p' nexo-dns.sh | sed "s|/etc/sysctl.d/99-nexo-dns.conf|$TEST_DIR/dns.conf|g")
SYSCTL_DNS="$TEST_DIR/dns.conf"
sysctl() {
  case "$*" in
    "-q -p $SYSCTL_DNS") [[ -s "$SYSCTL_DNS" && ! -f "$TEST_DIR/fail" ]] ;;
    "-n net.core.netdev_max_backlog") echo 2048; [[ ! -f "$TEST_DIR/read-failed" ]] ;;
    "-n net.core.rmem_max"|"-n net.core.wmem_max") echo "$readback" ;;
    *) echo "$*" >> "$TEST_DIR/unrelated"; return 1 ;;
  esac
}
readback=4194304
apply_sysctl_dns || exit 10
readback=1
if apply_sysctl_dns; then exit 11; fi
readback=4194304
touch "$TEST_DIR/read-failed"
if apply_sysctl_dns; then exit 13; fi
rm "$TEST_DIR/read-failed"
touch "$TEST_DIR/fail"
if apply_sysctl_dns; then exit 12; fi
[[ ! -e "$TEST_DIR/unrelated" ]]
''')

    def test_cancelled_preview_has_no_write_download_or_restart(self):
        result = self.shell(LOCAL + r'''
printf 'filtering:\n  filtering_enabled: false\n  protection_enabled: false\n' >> "$AGH_YAML"
detect_engine() { :; }
MODEL=test
yes_no() { return 1; }
curl() { touch "$TEST_DIR/download"; return 1; }
apply_sysctl_dns() { touch "$TEST_DIR/changed"; }
cp "$AGH_YAML" "$TEST_DIR/before"
cp "$UNBOUND_CONF" "$TEST_DIR/resolver"
do_optimize || exit 12
cmp "$AGH_YAML" "$TEST_DIR/before" && cmp "$UNBOUND_CONF" "$TEST_DIR/resolver" &&
  [[ ! -s "$TEST_DIR/events" && ! -d "$BACKUP_ROOT" && ! -e "$TEST_DIR/download" && ! -e "$TEST_DIR/changed" ]]
''')
        for text in ("Vista previa", "cache_size", "1234567 → 2097152", "ratelimit", "37 → 0",
                     "cache_optimistic", "false → true", "cache_ttl_min", "0 → 120"):
            self.assertIn(text, result)
        self.assertNotIn("password", result)

    def test_matching_profile_does_not_interrupt_dns(self):
        result = self.shell(LOCAL + r'''
printf 'filtering:\n  filtering_enabled: false\n  protection_enabled: false\n' >> "$AGH_YAML"
MODEL=test
detect_engine() { :; }
find_root_hints() { echo /test.hints; }
write_unbound_conf || exit 10
optimize_filter=1
agh_build_profile "$TEST_DIR" 2097152 0 || exit 11
sysctl_dns_current() { return 0; }
apply_sysctl_dns() { touch "$TEST_DIR/changed"; }
dns_transaction() { touch "$TEST_DIR/changed"; }
do_optimize || exit 12
[[ ! -s "$TEST_DIR/events" && ! -e "$TEST_DIR/changed" ]]
''')
        self.assertIn("Sin cambios", result)

    def test_adguard_diagnostic_pairs_queries_and_alternates_order(self):
        result = self.shell(r'''
dns_query() {
  echo "$2 $3 $4" >> "$TEST_DIR/probes"
  local record=8.8.8.8
  [[ "$4" == AAAA ]] && record=2001:4860:4860::8888
  printf ';; ->>HEADER<<- status: NOERROR\n%s. 60 IN %s %s\n;; Query time: 130 usec\n' "$3" "$4" "$record"
}
ph_set() { touch "$TEST_DIR/write"; }
agh_set() { touch "$TEST_DIR/write"; }
perf_diagnostic 60 || exit 10
[[ ! -e "$TEST_DIR/write" && ! -s "$TEST_DIR/events" ]]
''')
        probes = (self.path / "probes").read_text().splitlines()
        self.assertEqual(len(probes), 48)
        for index in range(0, len(probes), 2):
            first, second = (line.split() for line in probes[index:index + 2])
            self.assertEqual(first[1:], second[1:])
            self.assertEqual([first[0], second[0]], ["53", "5335"] if index % 4 == 0 else ["5335", "53"])
        self.assertIn("20/20 útiles", result)
        self.assertIn("máximo", result)
        self.assertIn("p95", result)
        self.assertNotIn("p99 130", result)

    def test_adguard_perf_reports_missing_layer(self):
        result = self.shell(r'''
dns_query() {
  [[ "$2" == 5335 ]] && return 9
  printf ';; ->>HEADER<<- status: NOERROR\nexample.org. 60 IN %s 8.8.8.8\n;; Query time: 130 usec\n' "$4"
}
if perf_diagnostic 60; then exit 10; fi
''')
        self.assertIn("sin respuesta=20", result)
        self.assertIn("0/20 útiles", result)
