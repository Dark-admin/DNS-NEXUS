import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parents[1]


class DnsToolsTests(unittest.TestCase):
    def shell(self, code, **variables):
        return subprocess.run(
            ['bash', '-c', "source <(sed '/^COMMAND=/,$d' nexo-dns.sh)\n" + code],
            cwd=ROOT, env=dict(os.environ, NO_COLOR='1', **variables),
            capture_output=True, text=True, timeout=12,
        )

    def test_health_rejects_null_blocking_address(self):
        result = self.shell(r'''
dig() { printf ';; ->>HEADER<<- status: NOERROR\nexample.com. 2 IN A 0.0.0.0\n'; }
dns_healthy 53
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_health_rejects_private_address_for_public_probe(self):
        result = self.shell(r'''
dig() { printf ';; ->>HEADER<<- status: NOERROR\nexample.com. 2 IN A 192.168.1.7\n'; }
dns_healthy 53
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_transport_failure_does_not_count_as_blocked(self):
        result = self.shell(r'''
clear_screen() { :; }
dig() { return 9; }
pause() { :; }
FTL_DB=/nonexistent
AGH_LOG=/nonexistent
ENGINE=pihole
IS_VPS=0
health_check
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertNotIn('✓ doubleclick.net bloqueado', result.stdout)

    def test_root_zone_indicator_reports_only_observed_state(self):
        fixtures = (
            ('rpz.test.\tserial 22\n.\tserial 2026112701\t since 1795825083 2026-11-27T18:18:03', 0, 'cargada · serial 2026112701 · desde 2026-11-27T18:18:03'),
            ('.\tserial 0', 0, 'cargada · serial 0'),
            ('.\tno serial', 0, 'pendiente de carga'),
            ('.\texpired', 0, 'caducada'),
            ('rpz.test.\tserial 22', 0, 'no configurada'),
            ('', 0, 'no configurada'),
            ('error unknown command', 0, 'no se pudo comprobar'),
            ('.\tserial NaN', 0, 'no se pudo comprobar'),
            ('.\tserial 22', 124, 'no se pudo comprobar'),
            ('', 1, 'no se pudo comprobar'),
        )
        for output, rc, expected in fixtures:
            with self.subTest(output=output, rc=rc):
                result = self.shell(r'''
need() { :; }
timeout() {
    [[ $* == '2 unbound-control list_auth_zones' ]] || return 127
    printf '%s\n' "$TEST_ZONES"
    return "$TEST_RC"
}
show_root_zone_status
''', TEST_ZONES=output, TEST_RC=str(rc))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), 'Zona raíz local: ' + expected)

    def test_root_zone_indicator_does_not_affect_health_result(self):
        result = self.shell(r'''
clear_screen() { :; }
pause() { :; }
need() { :; }
timeout() { return 1; }
FTL_DB=/nonexistent; AGH_LOG=/nonexistent; ENGINE=pihole; IS_VPS=0
dns_query() {
  case "$3" in
    dnssec-failed.org) printf ';; ->>HEADER<<- status: SERVFAIL\n'; return ;;
    doubleclick.net|googleadservices.com) ip=0.0.0.0 ;;
    *) ip=192.0.2.1 ;;
  esac
  printf ';; ->>HEADER<<- status: NOERROR\n;; flags: qr rd ra ad;\n%s. 60 IN A %s\n' "$3" "$ip"
}
health_check
''')
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn('Zona raíz local: no se pudo comprobar', result.stdout)
        self.assertIn('Todo correcto', result.stdout)

    def test_status_includes_root_zone_indicator(self):
        result = self.shell(r'''
clear_screen() { :; }
pause() { :; }
detect_os() { OS_NAME=fixture; }
detect_hw() { MODEL=fixture; RAM_MB=900; CORES=4; }
detect_platform() { PLATFORM=fixture; IS_VPS=0; }
systemctl() { return 1; }
dig_short() { :; }
free() { :; }
cpu_temp() { :; }
need() { [[ $1 != tailscale ]]; }
unbound-control() { :; }
timeout() { printf '.\tno serial\n'; }
ENGINE=pihole; PH_MAJOR=6; LISTEN_IP=127.0.0.1; AGH_SVC=AdGuardHome
show_status
''')
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn('Zona raíz local: pendiente de carga', result.stdout)

    def test_prewarm_selects_active_engine_and_checks_dns_rcode(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder, 'nexo.conf')
            conf.write_text('ENGINE=adguard\n', encoding='utf-8')
            log = Path(folder, 'querylog.json')
            now = datetime.now(timezone.utc).isoformat()
            rows = [
                {'T': now, 'QH': 'active.example', 'QT': 'AAAA', 'Result': {'IsFiltered': False}},
                {'T': now, 'QH': 'blocked.example', 'QT': 'A', 'Result': {'IsFiltered': True}},
                {'T': '2000-01-01T00:00:00Z', 'QH': 'old.example', 'QT': 'A'},
            ]
            log.write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
            result = self.shell(r'''
CONF=$TEST_CONF; AGH_LOG=$TEST_LOG; FTL_DB=$TEST_CONF; UNBOUND_CONF=/nonexistent
systemctl() { [[ ${*: -1} == AdGuardHome ]]; }
pihole-FTL() { printf 'wrong.example|A\n'; }
dig() {
  printf 'sent: %s\n' "$*" >&2
  printf ';; ->>HEADER<<- status: SERVFAIL\n'
}
sleep() { :; }
prewarm_cache 4 7
''', TEST_CONF=str(conf), TEST_LOG=str(log))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('precalentados: 0', result.stdout)
        self.assertIn('fallidos: 1', result.stdout)
        self.assertIn('-q active.example -t AAAA', result.stderr)
        self.assertNotRegex(result.stderr, r'wrong\.example|blocked\.example|old\.example')

    def test_generated_prewarm_is_valid_bash(self):
        result = self.shell('render_prewarm_script | bash -n; render_prewarm_script')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('prewarm_cache "$@"', result.stdout)
        subprocess.run(['bash', '-n'], input=result.stdout, text=True, check=True)

    def test_bench_reports_separate_phases_and_percentiles(self):
        with tempfile.TemporaryDirectory() as folder:
            names = Path(folder, 'names')
            names.write_text('example.com A\n', encoding='ascii')
            result = self.shell(r'''
dig() {
  printf ';; ->>HEADER<<- status: NOERROR\nexample.com. 60 IN A 192.0.2.1\n'
  printf ';; Query time: 12 msec\n'
}
sleep() { :; }
bench_dns --json --layer filter --samples 2 --names "$TEST_NAMES"
''', TEST_NAMES=str(names))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        first, repeated = report['results']
        self.assertEqual((first['phase'], first['queries']), ('first_pass', 1))
        self.assertEqual((repeated['phase'], repeated['queries']), ('repeat', 2))
        self.assertEqual(first['p95_ms'], 12)
        self.assertEqual(repeated['noerror'], 2)

    def test_bench_records_submillisecond_latency_and_marked_stale_answers(self):
        with tempfile.TemporaryDirectory() as folder:
            names = Path(folder, 'names')
            names.write_text('example.com A\n', encoding='ascii')
            result = self.shell(r'''
dig() {
  [[ " $* " == *' -u '* ]] || return 1
  printf ';; ->>HEADER<<- status: NOERROR\n; EDE: 3 (Stale Answer)\n'
  printf 'example.com. 30 IN A 192.0.2.1\n;; Query time: 147 usec\n'
}
sleep() { :; }
bench_dns --json --microseconds --layer unbound --samples 2 --names "$TEST_NAMES"
''', TEST_NAMES=str(names))
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        first, repeated = json.loads(result.stdout)['results']
        self.assertEqual(first['p95_us'], 147)
        self.assertEqual(repeated['timed_samples'], 2)
        self.assertEqual(repeated['ede_stale'], 2)
        self.assertNotIn('p95_ms', first)

    def test_bench_accepts_windows_line_endings_and_svcb_owner_name(self):
        with tempfile.TemporaryDirectory() as folder:
            names = Path(folder, 'names')
            names.write_bytes(b'# corpus\r\n_dns.resolver.arpa. SVCB\r\nexample.org\r\n')
            result = self.shell(r'''
dig() {
  printf ';; ->>HEADER<<- status: NOERROR\n'
  case " $* " in
    *' -q _dns.resolver.arpa. -t SVCB '*) printf '_dns.resolver.arpa. 60 IN SVCB 1 resolver.example.org.\n' ;;
    *' -q example.org -t A '*) printf 'example.org. 60 IN A 192.0.2.1\n' ;;
    *) return 1 ;;
  esac
  printf ';; Query time: 3 msec\n'
}
sleep() { :; }
bench_dns --json --layer filter --samples 1 --names "$TEST_NAMES"
''', TEST_NAMES=str(names))
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report['pairs'], 2)
        self.assertEqual(report['results'][0]['timed_samples'], 2)

    def test_bench_rejects_option_like_query_names_without_querying(self):
        with tempfile.TemporaryDirectory() as folder:
            names = Path(folder, 'names')
            names.write_text('@1.1.1.1 A\n', encoding='ascii')
            result = self.shell(r'''
dig() { echo 'unexpected query'; }
bench_dns --json --names "$TEST_NAMES"
''', TEST_NAMES=str(names))
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('unexpected query', result.stdout)

    def test_unbound_standard_referral_profile_keeps_dnssec(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder, 'unbound.conf')
            result = self.shell(r'''
UNBOUND_CONF=$TEST_UNBOUND; MODEL=fixture; OS_NAME=fixture
detect_hw() { RAM_MB=900 CORES=4 THREADS=2 MSG=32m RRSET=64m KEYC=8m NEG=2m SLABS=2; }
find_root_hints() { :; }
prune_unsupported() { :; }
parse_optimize_args --referral standard --min-ttl 0 && write_unbound_conf
''', TEST_UNBOUND=str(conf))
            self.assertEqual(result.returncode, 0, result.stderr)
            content = conf.read_text(encoding='utf-8')
        self.assertIn('harden-referral-path: no', content)
        self.assertIn('cache-min-ttl: 0', content)
        self.assertIn('harden-dnssec-stripped: yes', content)
        self.assertIn('module-config: "validator iterator"', content)

    def test_unbound_default_referral_is_standard(self):
        """Sin opción ni valor previo, el perfil nuevo es estándar."""
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder, 'unbound.conf')
            result = self.shell(r'''
UNBOUND_CONF=$TEST_UNBOUND; MODEL=fixture; OS_NAME=fixture
detect_hw() { RAM_MB=900 CORES=4 THREADS=2 MSG=32m RRSET=64m KEYC=8m NEG=2m SLABS=2; }
find_root_hints() { :; }
prune_unsupported() { :; }
parse_optimize_args && write_unbound_conf
''', TEST_UNBOUND=str(conf))
            self.assertEqual(result.returncode, 0, result.stderr)
            content = conf.read_text(encoding='utf-8')
        self.assertIn('harden-referral-path: no', content)
        self.assertIn('module-config: "validator iterator"', content)

    def test_unbound_keeps_a_previous_extra_referral_choice(self):
        """Una instalación existente con extra no cambia sola al reoptimizar."""
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder, 'unbound.conf')
            conf.write_text('server:\n  harden-referral-path: yes\n', encoding='ascii')
            result = self.shell(r'''
UNBOUND_CONF=$TEST_UNBOUND; MODEL=fixture; OS_NAME=fixture
detect_hw() { RAM_MB=900 CORES=4 THREADS=2 MSG=32m RRSET=64m KEYC=8m NEG=2m SLABS=2; }
find_root_hints() { :; }
prune_unsupported() { :; }
parse_optimize_args && write_unbound_conf
''', TEST_UNBOUND=str(conf))
            self.assertEqual(result.returncode, 0, result.stderr)
            content = conf.read_text(encoding='utf-8')
        self.assertIn('harden-referral-path: yes', content)

    def test_unbound_defaults_raise_min_ttl_and_cut_expired_wait(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder, 'unbound.conf')
            result = self.shell(r'''
UNBOUND_CONF=$TEST_UNBOUND; MODEL=fixture; OS_NAME=fixture
detect_hw() { RAM_MB=900 CORES=4 THREADS=2 MSG=32m RRSET=64m KEYC=8m NEG=2m SLABS=2; }
find_root_hints() { :; }
prune_unsupported() { :; }
parse_optimize_args && write_unbound_conf
''', TEST_UNBOUND=str(conf))
            self.assertEqual(result.returncode, 0, result.stderr)
            content = conf.read_text(encoding='utf-8')
        self.assertIn('cache-min-ttl: 300', content)
        self.assertIn('serve-expired-client-timeout: 300', content)

    def test_unbound_min_ttl_preserves_persisted_user_values(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder, 'unbound.conf')
            code = r'''
UNBOUND_CONF=$TEST_UNBOUND; MODEL=fixture; OS_NAME=fixture
detect_hw() { RAM_MB=900 CORES=4 THREADS=2 MSG=32m RRSET=64m KEYC=8m NEG=2m SLABS=2; }
find_root_hints() { :; }
prune_unsupported() { :; }
printf 'server:\n  cache-min-ttl: %s\n' "$TEST_OLD_TTL" > "$UNBOUND_CONF"
parse_optimize_args && write_unbound_conf
'''
            result = self.shell(code, TEST_UNBOUND=str(conf), TEST_OLD_TTL='120')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('cache-min-ttl: 120', conf.read_text(encoding='utf-8'))
            result = self.shell(code, TEST_UNBOUND=str(conf), TEST_OLD_TTL='60')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('cache-min-ttl: 60', conf.read_text(encoding='utf-8'))

    def test_unbound_bootstraps_root_zone_without_installer_download(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder, 'unbound.conf')
            zone = Path(folder, 'root.zone')
            result = self.shell(r'''
UNBOUND_CONF=$TEST_UNBOUND; MODEL=fixture; OS_NAME=fixture
detect_hw() { RAM_MB=900 CORES=4 THREADS=2 MSG=32m RRSET=64m KEYC=8m NEG=2m SLABS=2; }
find_root_hints() { :; }
curl() { printf 'unexpected root-zone download\n' >&2; return 1; }
prune_unsupported() { :; }
parse_optimize_args && write_unbound_conf
''', TEST_UNBOUND=str(conf), ROOT_ZONE=str(zone))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('unexpected root-zone download', result.stderr)
            self.assertFalse(zone.exists())
            content = conf.read_text(encoding='utf-8')
        self.assertIn('auth-zone:', content)
        self.assertIn('name: "."', content)
        self.assertIn('master: 192.0.47.132', content)
        self.assertIn('master: 192.0.32.132', content)
        self.assertIn('for-upstream: yes', content)
        self.assertIn('for-downstream: no', content)
        self.assertIn('fallback-enabled: yes', content)
        self.assertNotIn('zonefile:', content)

    def test_adguard_keeps_legacy_cache_ttl_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder, 'unbound.conf')
            code = r'''
UNBOUND_CONF=$TEST_UNBOUND; IS_VPS=0
detect_adguard() { AGH_PRESENT=1; AGH_READY=1; }
detect_hw() { RAM_MB=900; }
agh_no_client_upstreams() { :; }
systemctl() { :; }
agh_set_list() { :; }
agh_put() { :; }
agh_validate_config() { :; }
sleep() { :; }
agh_set() { if [[ $2 == cache_ttl_min ]]; then printf 'ttl=%s\n' "$3"; fi; }
printf 'server:\n  cache-min-ttl: %s\n' "$TEST_OLD_TTL" > "$UNBOUND_CONF"
configure_adguard
'''
            for current, expected in ((300, 120), (120, 120), (60, 60), (0, 0)):
                with self.subTest(current=current):
                    result = self.shell(code, TEST_UNBOUND=str(conf), TEST_OLD_TTL=str(current))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn('ttl=%s' % expected, result.stdout.splitlines())

    def test_prune_removes_whole_unknown_clause_block(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder, 'unbound.conf')
            conf.write_text(
                'server:\n    port: 5335\n\n'
                'auth-zone:\n    name: "."\n    zonefile: "/tmp/root.zone"\n'
                '    for-upstream: yes\n\n'
                'remote-control:\n    control-enable: yes\n',
                encoding='ascii')
            result = self.shell(r'''
UNBOUND_CONF=$TEST_UNBOUND
unbound-checkconf() {
  if grep -q 'auth-zone' "$UNBOUND_CONF"; then
    echo "unbound-checkconf: error: unknown keyword 'auth-zone'" >&2
    return 1
  fi
  ! grep -q 'zonefile\|for-upstream' "$UNBOUND_CONF"
}
prune_unsupported
''', TEST_UNBOUND=str(conf))
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            content = conf.read_text(encoding='ascii')
        self.assertNotIn('auth-zone', content)
        self.assertNotIn('zonefile', content)
        self.assertNotIn('for-upstream', content)
        self.assertIn('remote-control:', content)
        self.assertIn('control-enable: yes', content)
        self.assertIn('port: 5335', content)

    def test_prune_never_leaves_root_zone_without_fallback(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder, 'unbound.conf')
            conf.write_text(
                'server:\n    port: 5335\nauth-zone:\n    name: "."\n'
                '    for-upstream: yes\n    fallback-enabled: yes\n'
                'remote-control:\n    control-enable: yes\n', encoding='ascii')
            result = self.shell(r'''
UNBOUND_CONF=$TEST_UNBOUND
unbound-checkconf() {
  if grep -q 'fallback-enabled:' "$UNBOUND_CONF"; then
    echo "unknown keyword 'fallback-enabled'" >&2
    return 1
  fi
}
prune_unsupported
''', TEST_UNBOUND=str(conf))
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            content = conf.read_text(encoding='ascii')
        self.assertNotIn('auth-zone:', content)
        self.assertIn('remote-control:', content)

    def test_unbound_reload_retains_cache_only_with_compatible_config(self):
        with tempfile.TemporaryDirectory() as folder:
            old = Path(folder, 'old.conf')
            new = Path(folder, 'new.conf')
            shared = 'server:\n  interface: 127.0.0.1\n  port: 5335\n  num-threads: 2\n'
            old.write_text(shared + '  harden-referral-path: yes\n', encoding='ascii')
            new.write_text(shared + '  harden-referral-path: no\n', encoding='ascii')
            code = r'''
UNBOUND_CONF=$TEST_NEW
systemctl() { [[ $1 == is-active ]]; }
unbound-control() { :; }
timeout() { printf '%s\n' "$*"; }
unbound_reload_if_compatible "$TEST_OLD"
'''
            result = self.shell(code, TEST_OLD=str(old), TEST_NEW=str(new))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('unbound-control reload_keep_cache', result.stdout)
            new.write_text(shared.replace('5335', '5533'), encoding='ascii')
            result = self.shell(code, TEST_OLD=str(old), TEST_NEW=str(new))
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertNotIn('reload_keep_cache', result.stdout)


if __name__ == '__main__':
    unittest.main()
