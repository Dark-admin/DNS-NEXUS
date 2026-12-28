import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which('bash')


@unittest.skipUnless(BASH, 'Bash requerido')
class NetworkChangesTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.addresses = self.state / 'addresses'
        self.addresses.write_bytes(b'192.168.40.10/24,192.168.40.11/24\n')
        (self.state / 'active').write_bytes(self.addresses.read_bytes())
        self.conf = self.state / 'nexo.conf'
        self.conf.write_text('LISTEN_IP=192.168.40.10\n')
        self.corpdns = self.state / 'corpdns'
        self.corpdns.write_bytes(b'true\n')
        (self.state / 'forward').write_bytes(b'0 1\n')

    def shell(self, code):
        path = self.state.as_posix()
        if os.name == 'nt':
            path = '/' + path[0].lower() + path[2:]
        return subprocess.run(
            [BASH, '-c', "source <(sed '/^COMMAND=/,$d' nexo-dns.sh)\n" + r'''
CONF="$STATE/nexo.conf"; BACKUP_ROOT="$STATE/backups"
AGH_YAML="$STATE/AdGuardHome.yaml"; AGH_SVC=AdGuardHome; AGH_DIR=$STATE
PIHOLE_TOML="$STATE/pihole.toml"; UNBOUND_CONF="$STATE/unbound.conf"
TS_GRO_UNIT="$STATE/tailscale-udp-gro.service"; TS_FORWARD_CONF="$STATE/99-tailscale.conf"
LISTEN_IP=192.168.40.10; ENGINE=pihole
export LC_ALL=C
unset SSH_CONNECTION SSH_CLIENT SSH_TTY
clear_screen() { :; }
pause() { :; }
tty() { echo /dev/tty1; }
setsid() { return 1; }
sleep() { :; }
systemctl() {
  case "$1" in
    is-active|start|stop|daemon-reload) return 0 ;;
    is-enabled) [[ -f "$STATE/unit-enabled" ]] ;;
    enable) touch "$STATE/unit-enabled"; ethtool -K eth0 rx-udp-gro-forwarding on rx-gro-list off ;;
    disable) rm -f "$STATE/unit-enabled" ;;
    *) return 1 ;;
  esac
}
arping() { :; }
python3() { "$TEST_PYTHON" "$@"; }
if [[ $TEST_PLATFORM == nt ]]; then
  install() { [[ $* == '-d -m 700 '* ]] && mkdir -p -- "$4"; }
  chmod() { [[ $1 == 644 && -f "$2" ]]; }
fi
dns_wait_ready() { :; }
need() { [[ $1 != ethtool || -f "$STATE/gro" ]]; }
uname() { echo 6.5.0; }
command() {
  if [[ $* == '-v ethtool' ]]; then echo /usr/sbin/ethtool; else builtin command "$@"; fi
}
ethtool() {
  local forward list
  case "$1" in
    -k) read -r forward list < "$STATE/gro" &&
        printf 'rx-udp-gro-forwarding: %s\nrx-gro-list: %s\n' "$forward" "$list" ;;
    -K) printf '%s %s\n' "$4" "$6" > "$STATE/gro" ;;
    *) return 120 ;;
  esac
}
ip() {
  case " $* " in
    *" route "*)
      echo 'default via 192.168.40.1 dev eth0 proto static metric 100'
      ;;
    *" addr "*)
      local addr
      while read -r addr; do echo "2: eth0 inet $addr scope global eth0"; done \
        < <(tr ',' '\n' < "$STATE/active")
      ;;
    *) return 120 ;;
  esac
}
nmcli() {
  local field=""
  if [[ $1 == --wait ]]; then shift 2; fi
  case "$1" in
    -g) field=$2; shift 2 ;;
    -t) echo 'perfil:eth0'; return ;;
  esac
  case "$field/$*" in
    UUID,DEVICE/"con show --active") echo 'ed908d41-ed00-11ee-a098-020042975000:eth0' ;;
    ipv4.method/"con show uuid "*) echo manual ;;
    connection.type/"con show uuid "*) echo 802-3-ethernet ;;
    ipv4.gateway/"con show uuid "*) echo 192.168.40.1 ;;
    ipv4.addresses/"con show uuid "*) cat "$STATE/addresses" ;;
    /"con mod uuid "*) [[ $5 == ipv4.addresses ]] && echo "$6" > "$STATE/addresses" ;;
    /"con up uuid "*)
      if [[ -f "$STATE/fail_activation" ]] && grep -q 192.168.40.19 "$STATE/addresses"; then
        return 4
      fi
      if [[ -f "$STATE/fail_rollback" ]] && grep -q 192.168.40.10 "$STATE/addresses"; then
        return 4
      fi
      cp "$STATE/addresses" "$STATE/active" ;;
    *) return 120 ;;
  esac
}
dns_query() {
  if [[ "$1" == 192.168.40.19 && -f "$STATE/fail_dns" ]]; then return 1; fi
  printf ';; ->>HEADER<<- status: NOERROR\nexample.com. 2 IN A 192.0.2.22\n'
}
tailscale() {
  local routes='[]'
  if [[ -f "$STATE/routes" ]]; then routes='["192.168.40.0/24"]'; fi
  case "$*" in
    status) return 0 ;;
    "ip -4") echo 100.64.1.2 ;;
    "ip -6") echo fd7a:115c:a1e0::1 ;;
    version) echo 1.54.0 ;;
    "debug prefs") printf '{\n "CorpDNS": %s,\n "AdvertiseRoutes": %s\n}\n' "$(cat "$STATE/corpdns")" "$routes" ;;
    "set --accept-dns="*) echo "${2#*=}" > "$STATE/corpdns" ;;
    *) return 120 ;;
  esac
}
sysctl() {
  local v4 v6
  read -r v4 v6 < "$STATE/forward"
  case "$*" in
    "-n net.ipv4.ip_forward") echo "$v4" ;;
    "-n net.ipv6.conf.all.forwarding") echo "$v6" ;;
    "-q -w net.ipv4.ip_forward="*)
      printf '%s %s\n' "${3#*=}" "${4#*=}" > "$STATE/forward"
      [[ ${3#*=} == 0 || ! -f "$STATE/fail_forward" ]] ;;
    *) return 120 ;;
  esac
}
''' + code],
            cwd=ROOT, env=dict(os.environ, NO_COLOR='1', STATE=path,
                               TEST_PYTHON=sys.executable, TEST_PLATFORM=os.name),
            capture_output=True, encoding='utf-8', timeout=15,
        )

    def change_ip(self, prologue=''):
        return self.shell(prologue + r'''
ask() {
  case "$1" in
    *"Nueva IP"*) echo 192.168.40.19 ;;
    *"Máscara"*) echo 24 ;;
    *"Puerta de enlace"*) echo 192.168.40.1 ;;
    *"SI"*) echo SI ;;
    *) printf '%s\n' "$2" ;;
  esac
}
change_ip
''')

    def test_ip_success_preserves_secondary_and_saves_after_activation(self):
        result = self.change_ip()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.addresses.read_text(), '192.168.40.19/24,192.168.40.11/24\n')
        self.assertIn('LISTEN_IP=192.168.40.19\n', self.conf.read_text())
        self.assertFalse(list((self.state / 'backups').glob('*/.pending')))

    def test_ip_refuses_an_unresolved_dns_transaction(self):
        pending = self.state / 'backups' / '20261228-080000.abc123' / '.pending'
        pending.parent.mkdir(parents=True)
        pending.touch()
        result = self.change_ip()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(pending.parent.name, result.stdout)
        self.assertEqual(self.addresses.read_text(), '192.168.40.10/24,192.168.40.11/24\n')
        self.assertEqual(self.conf.read_text(), 'LISTEN_IP=192.168.40.10\n')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'SIGKILL en una subshell de Linux')
    def test_ip_kill_retains_sealed_manual_recovery_and_blocks_reentry(self):
        result = self.change_ip('save_conf() { kill -KILL "$BASHPID"; }\n')
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('192.168.40.19/', self.addresses.read_text())
        self.assertEqual(self.conf.read_text(), 'LISTEN_IP=192.168.40.10\n')
        marker, = (self.state / 'backups').glob('*/.pending')
        check = self.shell(r'''
id=$(dns_pending)
[[ -n "$id" ]] && backup_valid "$BACKUP_ROOT/$id" || exit 2
backup_prune dns other || exit 3
dns_recover "$id" && exit 4
dns_transaction pihole-FTL true && exit 5
exit 0
''')
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        self.assertIn('NetworkManager', check.stdout)
        self.assertTrue(marker.exists())
        (marker.parent / 'network-profile').write_text('incompleto\n')
        self.assertNotEqual(self.shell('backup_valid "$BACKUP_ROOT/$(dns_pending)"').returncode, 0)

    def test_ip_rollback_preserves_adguard_setting_written_on_stop(self):
        yaml = self.state / 'AdGuardHome.yaml'
        yaml.write_bytes(b'http:\n  address: 127.0.0.1:80\ndns:\n  bind_hosts: [127.0.0.1, 192.168.40.10]\n')
        (self.state / 'fail_dns').touch()
        result = self.change_ip(r'''
ENGINE=adguard
agh_validate_config() { :; }
systemctl() {
  if [[ $1 == stop && ! -f "$STATE/saved" ]]; then
    echo 'language: es' >> "$AGH_YAML"
    touch "$STATE/saved"
  fi
  return 0
}
''')
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Se restauró la IP anterior', result.stdout)
        self.assertEqual(yaml.read_text().count('language: es'), 1)
        self.assertIn('192.168.40.10', yaml.read_text())
        self.assertFalse(list((self.state / 'backups').glob('*/.pending')))
        saved, = (self.state / 'backups').glob('*/AdGuardHome.yaml')
        self.assertEqual(saved.read_bytes(), yaml.read_bytes())
        self.assertEqual(self.shell('backup_valid "$BACKUP_ROOT/"*/').returncode, 0)

    def test_ip_activation_failure_retains_original_profile_and_config(self):
        (self.state / 'fail_activation').touch()
        result = self.change_ip()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Se restauró la IP anterior', result.stdout)
        self.assertEqual(self.addresses.read_text(), '192.168.40.10/24,192.168.40.11/24\n')
        self.assertEqual(self.conf.read_text(), 'LISTEN_IP=192.168.40.10\n')

    def test_ip_dns_failure_restores_original_active_addresses(self):
        (self.state / 'fail_dns').touch()
        result = self.change_ip()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Falló la consulta', result.stdout)
        self.assertEqual((self.state / 'active').read_text(), '192.168.40.10/24,192.168.40.11/24\n')
        self.assertEqual(self.conf.read_text(), 'LISTEN_IP=192.168.40.10\n')

    def test_ip_change_refuses_ssh(self):
        result = self.change_ip('SSH_CONNECTION="192.168.40.2 1234 192.168.40.10 22"\n')
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.conf.read_text(), 'LISTEN_IP=192.168.40.10\n')

    def test_ip_change_updates_adguard_bind_and_preserves_aliases(self):
        yaml = self.state / 'AdGuardHome.yaml'
        yaml.write_text('http:\n  address: 0.0.0.0:3000\ndns:\n  bind_hosts:\n'
                        '    - 127.0.0.1\n    - 192.168.40.10 # principal\n'
                        '    - 192.168.40.11\n    - 100.64.1.2\n  port: 53\n')
        result = self.change_ip('ENGINE=adguard; agh_validate_config() { :; }\n')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(yaml.read_text(), 'http:\n  address: 0.0.0.0:3000\ndns:\n  bind_hosts:\n'
                         '    - 127.0.0.1\n    - 192.168.40.19 # principal\n'
                         '    - 192.168.40.11\n    - 100.64.1.2\n  port: 53\n')

    def test_ip_dns_failure_restores_adguard_yaml_after_edit(self):
        yaml = self.state / 'AdGuardHome.yaml'
        original = ('http:\n  address: 0.0.0.0:3000\ndns:\n'
                    '  bind_hosts: [127.0.0.1, "192.168.40.10", 192.168.40.11]\n  port: 53\n')
        yaml.write_bytes(original.encode('utf-8'))
        (self.state / 'fail_dns').touch()
        result = self.change_ip('ENGINE=adguard; agh_validate_config() { :; }\n')
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Falló la consulta', result.stdout)
        self.assertIn('Se restauró la IP anterior', result.stdout)
        self.assertEqual(yaml.read_bytes(), original.encode('utf-8'))
        self.assertEqual(self.conf.read_text(), 'LISTEN_IP=192.168.40.10\n')

    def test_ip_rollback_failure_is_reported_and_snapshot_is_retained(self):
        (self.state / 'fail_dns').touch()
        (self.state / 'fail_rollback').touch()
        result = self.change_ip()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Reversión incompleta', result.stdout)
        self.assertNotIn('Se restauró la IP anterior', result.stdout)
        snapshot, = (self.state / 'backups').glob('*/network-profile')
        self.assertIn('IPV4_ADDRESSES=192.168.40.10/24,192.168.40.11/24', snapshot.read_text())
        self.assertTrue((snapshot.parent / '.pending').is_file())

    def test_tailscale_syncs_each_record_before_changing_settings(self):
        (self.state / 'routes').touch()
        (self.state / 'gro').write_bytes(b'off on\n')
        result = self.shell(r'''
sync() {
  if [[ $# == 0 ]]; then return 0; fi
  [[ $1 == -f && -s "$2/node" ]] || return 9
  printf '%s %s ' "$(cat "$STATE/corpdns")" "$(cat "$STATE/forward")" >> "$STATE/order"
  for f in "$2"/*.before; do printf '%s ' "${f##*/}" >> "$STATE/order"; done
  echo end >> "$STATE/order"
}
ask() { echo APLICAR; }
optimize_tailscale
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        log = self.state / 'order'
        self.assertTrue(log.exists())
        self.assertEqual(log.read_text().splitlines(), [
            'true 0 1 dns.before end',
            'false 0 1 dns.before forward.before end',
            'false 1 1 dns.before forward.before gro.before end',
        ])

    def test_tailscale_failed_restore_sync_preserves_backup(self):
        self.assertEqual(self.shell('ask() { echo APLICAR; }; optimize_tailscale').returncode, 0)
        result = self.shell('ask() { echo REVERTIR; }; sync() { return 1; }; optimize_tailscale')
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.state / 'backups/tailscale-optimization/dns.before').is_file())

    def test_tailscale_preview_never_changes_dns_preference(self):
        result = self.shell("ask() { echo; }; optimize_tailscale\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.corpdns.read_text(), 'true\n')
        self.assertIn('accept-dns', result.stdout)

    def test_tailscale_apply_and_revert_restore_dns_preference(self):
        result = self.shell("ask() { echo APLICAR; }; optimize_tailscale\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.corpdns.read_text(), 'false\n')
        result = self.shell("ask() { echo REVERTIR; }; optimize_tailscale\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.corpdns.read_text(), 'true\n')

    def test_tailscale_forwarding_reversion_removes_managed_file(self):
        (self.state / 'routes').touch()
        forward = self.state / 'forward'
        persistent = self.state / '99-tailscale.conf'
        result = self.shell('ask() { echo APLICAR; }; optimize_tailscale\n')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(forward.read_text(), '1 1\n')
        self.assertIn('net.ipv4.ip_forward = 1', persistent.read_text())
        result = self.shell('ask() { echo REVERTIR; }; optimize_tailscale\n')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(forward.read_text(), '0 1\n')
        self.assertFalse(persistent.exists())

    def test_tailscale_partial_forwarding_failure_restores_all_changes(self):
        (self.state / 'routes').touch()
        (self.state / 'fail_forward').touch()
        result = self.shell('ask() { echo APLICAR; }; optimize_tailscale\n')
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Se restauraron los ajustes de Tailscale', result.stdout)
        self.assertEqual(self.corpdns.read_text(), 'true\n')
        self.assertEqual((self.state / 'forward').read_text(), '0 1\n')
        self.assertFalse((self.state / '99-tailscale.conf').exists())

    def test_tailscale_gro_revert_restores_feature_flags_and_unit_state(self):
        (self.state / 'routes').touch()
        gro = self.state / 'gro'
        gro.write_bytes(b'off on\n')
        unit = self.state / 'tailscale-udp-gro.service'
        result = self.shell('ask() { echo APLICAR; }; optimize_tailscale\n')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(gro.read_text(), 'on off\n')
        self.assertIn('ExecStart=/usr/sbin/ethtool -K eth0', unit.read_text())
        self.assertTrue((self.state / 'unit-enabled').exists())
        result = self.shell('ask() { echo REVERTIR; }; optimize_tailscale\n')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(gro.read_text(), 'off on\n')
        self.assertFalse(unit.exists())
        self.assertFalse((self.state / 'unit-enabled').exists())


if __name__ == '__main__':
    unittest.main()
