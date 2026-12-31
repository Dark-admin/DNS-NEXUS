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
    dnssec-failed.org)
      if [[ "$*" != *+cdflag* ]]; then printf ';; ->>HEADER<<- status: SERVFAIL\n'; return; fi
      ip=8.8.8.8 ;;
    doubleclick.net|googleadservices.com) ip=0.0.0.0 ;;
    *) ip=192.0.2.1 ;;
  esac
  printf ';; ->>HEADER<<- status: NOERROR\n;; flags: qr rd ra ad;\n%s. 60 IN A %s\n' "$3" "$ip"
}
health_check
''')
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn('Zona raíz local: no se pudo comprobar', result.stdout)
        from tools import measure_rollback as mr
        self.assertIn('Pruebas DNS correctas', result.stdout)
        mr.check_health(result.stdout, 'updated')
        legacy = result.stdout.replace('Pruebas DNS correctas', 'Todo correcto')
        mr.check_health(legacy, 'restored-boot')
        with self.assertRaises(ValueError):
            mr.check_health(legacy, 'rebooted')
        with self.assertRaises(ValueError):
            mr.check_health(result.stdout.replace('dnssec-failed.org rechazado', ''), 'updated')
        self.assertIn('menu audit', result.stdout)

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

    def bench_sample_warnings(self, samples):
        return self.shell(r'''
bench_sample_warnings "$TEST_SAMPLES"
printf '%s\n' "${BENCH_SAMPLE_WARNINGS[@]}"
''', TEST_SAMPLES=str(samples)).stdout

    def bench_phase_sized(self, samples, json_mode):
        return self.shell(r'''
sleep() { :; }
dns_query() {
  local sample=${3#q}
  printf ';; ->>HEADER<<- status: NOERROR\n'
  printf ';; Query time: %s msec\n' "${sample%%.*}"
  printf 'example.com. 60 IN A 192.0.2.1\n'
}
dns_rcode() { printf 'NOERROR\n'; }
dns_answer_has_record() { return 0; }
pairs=()
for ((i = 1; i <= TEST_SAMPLES; i++)); do pairs+=("q$i.example A"); done
bench_phase "$TEST_JSON" filter 127.0.0.1 53 repeat 1 ms "${pairs[@]}"
''', TEST_SAMPLES=str(samples), TEST_JSON='1' if json_mode else '0')

    def test_bench_nearest_rank_p95_boundary_19_20(self):
        nineteen = self.bench_sample_warnings(19)
        twenty = self.bench_sample_warnings(20)
        self.assertIn('p95 es el máximo', nineteen)
        self.assertIn('p99 es el máximo', nineteen)
        self.assertNotIn('p95', twenty)
        self.assertIn('p99 es el máximo', twenty)
        self.assertIn('no garantiza estabilidad', twenty)

    def test_bench_warns_p95_and_p99_for_nineteen_samples_in_json_and_console(self):
        report = json.loads(self.bench_phase_sized(19, True).stdout)
        self.assertTrue(any('p95 es el máximo' in warning for warning in report['warnings']))
        self.assertTrue(any('p99 es el máximo' in warning for warning in report['warnings']))
        console = self.bench_phase_sized(19, False).stdout
        self.assertIn('p95 es el máximo', console)
        self.assertIn('p99 es el máximo', console)

    def test_bench_nearest_rank_p99_boundary_99_100(self):
        ninety_nine = self.bench_sample_warnings(99)
        hundred = self.bench_sample_warnings(100)
        zero = self.bench_sample_warnings(0)
        self.assertIn('p99 es el máximo', ninety_nine)
        self.assertNotIn('p95', ninety_nine)
        self.assertEqual(hundred.strip(), '')
        self.assertIn('no hay percentiles interpretables', zero)
        self.assertNotIn('p95', zero)
        self.assertNotIn('p99', zero)

    def test_bench_twenty_samples_reports_timed_samples_and_p99_limit(self):
        result = self.shell(r'''
sleep() { :; }
dns_query() {
  local sample=${3#q}
  printf ';; ->>HEADER<<- status: NOERROR\n'
  printf ';; Query time: %s msec\n' "${sample%%.*}"
  printf 'example.com. 60 IN A 192.0.2.1\n'
}
dns_rcode() { printf 'NOERROR\n'; }
dns_answer_has_record() { return 0; }
pairs=()
for ((i = 1; i <= 20; i++)); do pairs+=("q$i.example A"); done
bench_phase 1 filter 127.0.0.1 53 repeat 1 ms "${pairs[@]}"
''')
        report = json.loads(result.stdout)
        self.assertEqual(report['timed_samples'], 20)
        self.assertEqual(report['p95_ms'], 19)
        self.assertEqual(report['p99_ms'], 20)
        self.assertTrue(any('p99 es el máximo' in warning for warning in report['warnings']))

    def test_bench_json_warns_first_pass_cache_and_small_sample_percentiles(self):
        with tempfile.TemporaryDirectory() as folder:
            names = Path(folder, 'names')
            names.write_text('example.com A\n', encoding='ascii')
            result = self.shell(r'''
dig() {
  printf ';; ->>HEADER<<- status: NOERROR\n'
  printf 'example.com. 60 IN A 192.0.2.1\n;; Query time: 12 msec\n'
}
sleep() { :; }
bench_dns --json --layer filter --samples 1 --names "$TEST_NAMES"
''', TEST_NAMES=str(names))
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        report = json.loads(result.stdout)
        self.assertTrue(any('first_pass' in warning and 'frío' in warning
                            for warning in report['warnings']))
        self.assertTrue(any('p95 es el máximo' in warning
                            for warning in report['results'][0]['warnings']))
        self.assertTrue(any('p99 es el máximo' in warning
                            for warning in report['results'][0]['warnings']))

    def test_bench_json_warns_only_when_both_layers_are_measured(self):
        with tempfile.TemporaryDirectory() as folder:
            names = Path(folder, 'names')
            names.write_text('example.com A\n', encoding='ascii')
            script = r'''
dig() {
  printf ';; ->>HEADER<<- status: NOERROR\n'
  printf 'example.com. 60 IN A 192.0.2.1\n;; Query time: 5 msec\n'
}
sleep() { :; }
args=(--json --samples 1 --names "$TEST_NAMES")
[[ -z "${TEST_LAYER:-}" ]] || args+=(--layer "$TEST_LAYER")
bench_dns "${args[@]}"
'''
            both = self.shell(script, TEST_NAMES=str(names))
            filtered = self.shell(script, TEST_NAMES=str(names), TEST_LAYER='filter')
            unbound = self.shell(script, TEST_NAMES=str(names), TEST_LAYER='unbound')
        both = json.loads(both.stdout)
        filtered = json.loads(filtered.stdout)
        unbound = json.loads(unbound.stdout)
        self.assertTrue(any('ambas capas' in warning and 'calentar' in warning
                            for warning in both['warnings']))
        self.assertFalse(any('ambas capas' in warning for warning in filtered['warnings']))
        self.assertFalse(any('ambas capas' in warning for warning in unbound['warnings']))

    def test_bench_zero_timed_samples_reports_no_interpretable_percentiles(self):
        with tempfile.TemporaryDirectory() as folder:
            names = Path(folder, 'names')
            names.write_text('example.com A\n', encoding='ascii')
            script = r'''
dig() { printf ';; ->>HEADER<<- status: NXDOMAIN\n'; }
sleep() { :; }
bench_dns --layer filter --samples 1 --names "$TEST_NAMES"
'''
            result = self.shell(script, TEST_NAMES=str(names))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no hay percentiles interpretables', result.stdout)

    def test_bench_zero_timed_samples_keeps_json_pure_and_null_percentiles(self):
        with tempfile.TemporaryDirectory() as folder:
            names = Path(folder, 'names')
            names.write_text('example.com A\n', encoding='ascii')
            result = self.shell(r'''
dig() { printf ';; ->>HEADER<<- status: NXDOMAIN\n'; }
sleep() { :; }
bench_dns --json --layer filter --samples 1 --names "$TEST_NAMES"
''', TEST_NAMES=str(names))
        self.assertNotEqual(result.returncode, 0)
        report = json.loads(result.stdout)
        for phase in report['results']:
            self.assertEqual(phase['timed_samples'], 0)
            self.assertIsNone(phase['p50_ms'])
            self.assertIsNone(phase['p95_ms'])
            self.assertIsNone(phase['p99_ms'])
            self.assertTrue(any('no hay percentiles interpretables' in warning
                                for warning in phase['warnings']))

    def test_bench_console_prints_cache_and_sample_warnings(self):
        with tempfile.TemporaryDirectory() as folder:
            names = Path(folder, 'names')
            names.write_text('example.com A\n', encoding='ascii')
            result = self.shell(r'''
dig() {
  printf ';; ->>HEADER<<- status: NOERROR\n'
  printf 'example.com. 60 IN A 192.0.2.1\n;; Query time: 12 msec\n'
}
sleep() { :; }
bench_dns --layer filter --samples 1 --names "$TEST_NAMES"
''', TEST_NAMES=str(names))
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn('no es una medición en frío', result.stdout)
        self.assertIn('p95 es el máximo', result.stdout)
        self.assertIn('p99 es el máximo', result.stdout)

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
agh_has_admin() { :; }
agh_port() { echo 80; }
agh_ensure_bind() { :; }
agh_no_client_upstreams() { :; }
agh_set_list() { :; }
agh_put() { :; }
agh_validate_config() { :; }
agh_set() { if [[ $2 == cache_ttl_min ]]; then printf 'ttl=%s\n' "$3"; fi; }
printf 'server:\n  cache-min-ttl: %s\n' "$TEST_OLD_TTL" > "$UNBOUND_CONF"
agh_build_profile . 8388608 0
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

    def perf_fixture(self, initial="false", engine="pihole", sleep_result=0,
                     term_on_enable=False, fail_restore=False):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        log = root / "FTL.log"
        state = root / "performance"
        events = root / "events"
        log.write_text("inicio\n", encoding="utf-8")
        state.write_text(initial + "\n", encoding="ascii")
        code = r'''
ENGINE=$TEST_ENGINE
PH_MAJOR=6
FTL_LOG=$TEST_LOG
ph_get() { cat "$TEST_STATE"; }
ph_set() {
  if [[ "${TEST_FAIL_RESTORE:-0}" == 1 && "$2" == false ]]; then
    printf 'set:%s\n' "$2" >> "$TEST_EVENTS"
    return 1
  fi
  printf '%s\n' "$2" > "$TEST_STATE"
  printf 'set:%s\n' "$2" >> "$TEST_EVENTS"
  [[ "${TEST_TERM_ON_ENABLE:-0}" == 1 && "$2" == true ]] && kill -TERM "$BASHPID"
  return 0
}
emit_window() {
  local cache=$1 name
  printf '%s\n' "$cache" >> "$FTL_LOG"
  while IFS= read -r name; do
    if [[ "$name" == 'check_blocking (primary path)' ]]; then
      printf '[2026-11-29 12:05:00.001 1083M] Query perf [%s]: 100 calls, avg 12.3 us, max 2100.0 us, 1 slow (>1ms, 1.0%%)\n' "$name" >> "$FTL_LOG"
    else
      printf '[2026-11-29 12:05:00.002 1083M] Query perf [%s]: no calls in last 5 minutes\n' "$name" >> "$FTL_LOG"
    fi
  done <<'EOF'
new_query (total under lock)
findClientID
findDomainID
check_blocking (primary path)
reply (total under lock)
check_blocking -> allowlist (miss path)
check_blocking -> denylist/gravity (miss path)
check_blocking (CNAME path, per-hop)
check_domain_blocked -> exact denylist
check_domain_blocked -> gravity+antigravity
check_domain_blocked -> regex denylist
EOF
}
sleep() {
  if [[ ! -e "$FTL_LOG.emitted" ]]; then
    [[ "$TEST_INITIAL" == false ]] && emit_window '[2026-11-29 12:00:00.000 1083M] FTL cache stats: no queries in last 5 minutes'
    emit_window '[2026-11-29 12:05:00.000 1083M] FTL cache stats: 100 queries, 80 hits (80.0%), 20 misses (20.0%)'
    : > "$FTL_LOG.emitted"
  fi
  return "$TEST_SLEEP_RESULT"
}
bench_dns() { printf 'BENCH_OK\n'; }
pihole_perf_diagnostic 10
'''
        result = self.shell(
            code,
            TEST_ENGINE=engine,
            TEST_LOG=str(log),
            TEST_STATE=str(state),
            TEST_EVENTS=str(events),
            TEST_SLEEP_RESULT=str(sleep_result),
            TEST_INITIAL=initial,
            TEST_TERM_ON_ENABLE="1" if term_on_enable else "0",
            TEST_FAIL_RESTORE="1" if fail_restore else "0",
        )
        return result, state.read_text(encoding="ascii").strip(), (
            events.read_text(encoding="ascii") if events.exists() else ""
        )

    def test_pihole_perf_restores_disabled_setting_after_success(self):
        result, state, events = self.perf_fixture()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(state, "false")
        self.assertEqual(events.splitlines(), ["set:true", "set:false"])
        self.assertIn("80.0%", result.stdout)
        self.assertIn("BENCH_OK", result.stdout)

    def test_pihole_perf_keeps_previously_enabled_setting(self):
        result, state, events = self.perf_fixture(initial="true")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(state, "true")
        self.assertEqual(events, "")

    def test_pihole_perf_restores_setting_after_collection_failure(self):
        result, state, events = self.perf_fixture(sleep_result=1)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(state, "false")
        self.assertEqual(events.splitlines(), ["set:true", "set:false"])

    def test_pihole_perf_arms_restore_before_enabling(self):
        result, state, events = self.perf_fixture(term_on_enable=True)
        self.assertEqual(result.returncode, 143, result.stdout + result.stderr)
        self.assertEqual(state, "false")
        self.assertEqual(events.splitlines(), ["set:true", "set:false"])

    def test_pihole_perf_reports_failed_restoration(self):
        result, state, events = self.perf_fixture(fail_restore=True)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(state, "true")
        self.assertEqual(events.splitlines(), ["set:true", "set:false"])
        self.assertIn("No se pudo restaurar", result.stderr)

    def test_pihole_perf_rejects_adguard_without_mutation(self):
        result, state, events = self.perf_fixture(engine="adguard")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(state, "false")
        self.assertEqual(events, "")
        self.assertIn("Pi-hole", result.stdout)

    def test_pihole_perf_parser_reports_cache_and_slow_paths(self):
        result = self.shell(r'''
pihole_perf_parse <<'EOF'
[2026-11-29 12:00:00.000 1083M] FTL cache stats: 100 queries, 80 hits (80.0%), 20 misses (20.0%)
[2026-11-29 12:00:00.001 1083M] Query perf [new_query (total under lock)]: no calls in last 5 minutes
[2026-11-29 12:00:00.002 1083M] Query perf [findClientID]: no calls in last 5 minutes
[2026-11-29 12:00:00.003 1083M] Query perf [findDomainID]: no calls in last 5 minutes
[2026-11-29 12:00:00.004 1083M] Query perf [check_blocking (primary path)]: 100 calls, avg 12.3 us, max 2100.0 us, 1 slow (>1ms, 1.0%)
[2026-11-29 12:00:00.005 1083M] Query perf [reply (total under lock)]: no calls in last 5 minutes
[2026-11-29 12:00:00.006 1083M] Query perf [check_blocking -> allowlist (miss path)]: no calls in last 5 minutes
[2026-11-29 12:00:00.007 1083M] Query perf [check_blocking -> denylist/gravity (miss path)]: no calls in last 5 minutes
[2026-11-29 12:00:00.008 1083M] Query perf [check_blocking (CNAME path, per-hop)]: no calls in last 5 minutes
[2026-11-29 12:00:00.009 1083M] Query perf [check_domain_blocked -> exact denylist]: no calls in last 5 minutes
[2026-11-29 12:00:00.010 1083M] Query perf [check_domain_blocked -> gravity+antigravity]: no calls in last 5 minutes
[2026-11-29 12:00:00.011 1083M] Query perf [check_domain_blocked -> regex denylist]: no calls in last 5 minutes
EOF
''')
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("100 consultas", result.stdout)
        self.assertIn("80 aciertos", result.stdout)
        self.assertIn("check_blocking (primary path)", result.stdout)
        self.assertIn("2100.0", result.stdout)

    def test_pihole_perf_parser_marks_incomplete_or_malformed_metrics(self):
        for metrics in (
            "Query perf [check_blocking]: 2 calls, avg 1 us, max 2 us, 0 slow (>1ms, 0.0%)\n",
            "FTL cache stats: NaN queries, 1 hits (x%), 2 misses (x%)\n",
            "FTL cache stats: 1 queries, 1 hits (100.0%), 0 misses (0.0%)\n"
            "Query perf [new_query (total under lock)]: 1 calls, avg 1.0 us, max 1.0 us, 0 slow (>1ms, 0.0%)\n",
        ):
            with self.subTest(metrics=metrics):
                result = self.shell("printf '%s' \"$TEST_METRICS\" | pihole_perf_parse",
                                    TEST_METRICS=metrics)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("Evidencia insuficiente", result.stdout)

    def test_perf_command_is_recognized_before_root_gate(self):
        result = subprocess.run(
            ["bash", str(ROOT / "nexo-dns.sh"), "perf", "--seconds", "9"],
            cwd=ROOT,
            env=dict(os.environ, NO_COLOR="1"),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Orden desconocida", result.stdout)
        self.assertIn("entre 10 y 900", result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
