"""Ejercita transacciones DNS con ficheros temporales y systemd simulado."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from platform_support import requires_linux


ROOT = Path(__file__).resolve().parents[1]

SETUP = r'''
source <(sed '/^COMMAND=/,$d' nexo-dns.sh)
CONF="$TEST_DIR/nexo-dns.conf"
UNBOUND_CONF="$TEST_DIR/pi-hole.conf"
PIHOLE_TOML="$TEST_DIR/pihole.toml"
AGH_YAML="$TEST_DIR/AdGuardHome.yaml"
AGH_BIN=/bin/true
AGH_DIR="$TEST_DIR"
AGH_SETUP_DROPIN="$TEST_DIR/AdGuardHome.service.d/99-nexo-setup.conf"
BACKUP_ROOT="$TEST_DIR/backups"
FW_NFT="$TEST_DIR/firewall.nft"
FW_UNIT="$TEST_DIR/firewall.service"
FW_NFTABLES_LOAD="$TEST_DIR/nftables-load.conf"
FW_NFTABLES_DROPIN="$TEST_DIR/nftables-dropin.conf"
ENGINE=pihole
LISTEN_IP=192.0.2.2
PH_MAJOR=6
AGH_PRESENT=1
AGH_READY=1
RAM_MB=512
printf 'ENGINE=pihole\nUNBOUND_PORT=5335\n' > "$CONF"
printf 'server:\n  port: 5335\n' > "$UNBOUND_CONF"
printf 'pihole-config\n' > "$PIHOLE_TOML"
cat > "$AGH_YAML" <<'EOF'
users:
- name: admin
  password: '$2a$10$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
dns:
  port: 53
  upstream_dns:
  - 1.1.1.1
  bootstrap_dns: []
  fallback_dns:
  - 8.8.8.8
  upstream_dns_file: /private/upstreams
  bind_hosts:
  - 127.0.0.1
http:
  address: 127.0.0.1:80
querylog:
  interval: 24h
statistics:
  interval: 24h
EOF
for service in pihole-FTL AdGuardHome unbound; do
  touch "$TEST_DIR/$service.exists"
done
touch "$TEST_DIR/pihole-FTL.active" "$TEST_DIR/unbound.active" "$TEST_DIR/unbound.enabled"
detect_pihole() { :; }
detect_adguard() { :; }
detect_hw() { :; }
detect_os() { :; }
detect_platform() { :; }
clear_screen() { :; }
splash() { :; }
pause() { :; }
sleep() { :; }
yes_no() { return 0; }
fw_active() { return 1; }
resolved_conflicts() { return 1; }
port_taken_by_other() { return 1; }
unbound-checkconf() { return 0; }
apply_sysctl_dns() { :; }
dig() {
  if [[ "$*" == *dnssec-failed.org* ]]; then echo 'status: SERVFAIL'; else echo 'flags: qr ad;'; fi
}
systemctl() {
  local verb="$1" service="${@: -1}" p="$TEST_DIR/${@: -1}"
  shift
  case "$verb" in
    daemon-reload) [[ ! -f "$TEST_DIR/fail-reload" ]] ;;
    show)
      case "$*" in
        '--property=DropInPaths --value AdGuardHome')
          if [[ -f "$AGH_SETUP_DROPIN" && ! -f "$TEST_DIR/missing-loaded-guard" ]]; then
            printf '%s\n' "$AGH_SETUP_DROPIN"
          fi ;;
        '--property=MainPID --value nexo-adguard-setup.service') printf '12345\n' ;;
        *) return 1 ;;
      esac ;;
    cat) [[ -f "$p.exists" ]] ;;
    is-active) [[ -f "$p.active" ]] ;;
    is-enabled)
      [[ -f "$p.exists" ]] || return 1
      if [[ -f "$p.enabled" ]]; then echo enabled; else echo disabled; return 1; fi ;;
    enable) touch "$p.enabled"; [[ "$1" != --now ]] || systemctl start "$service" ;;
    disable) rm -f "$p.enabled"; [[ "$1" != --now ]] || systemctl stop "$service" ;;
    stop)
      printf 'stop:%s\n' "$service" >> "$TEST_DIR/events"
      [[ ! -f "$p.fail-stop" ]] || return 1
      if [[ "$service" == AdGuardHome && -f "$p.active" && -f "$p.persist-on-stop" ]]; then
        printf '# ajustes persistidos al detener AdGuard\n' >> "$AGH_YAML"
        rm -f "$p.persist-on-stop"
      fi
      rm -f "$p.active" ;;
    restart) systemctl stop "$service" && systemctl start "$service" ;;
    start)
      [[ -f "$p.exists" ]] || return 1
      if [[ "$service" == AdGuardHome && -f "$AGH_SETUP_DROPIN" ]]; then return 0; fi
      if [[ "$service" == AdGuardHome ]] && grep -q '^  port: 5354$' "$AGH_YAML"; then return 1; fi
      printf 'start:%s\n' "$service" >> "$TEST_DIR/events"
      touch "$p.active" ;;
    *) return 1 ;;
  esac
}
systemd-run() {
  [[ "$*" == *'--web-addr 127.0.0.1:3000' && ! -f "$TEST_DIR/AdGuardHome.active" ]] || return 1
  [[ -f "$AGH_SETUP_DROPIN" ]] || return 1
  touch "$TEST_DIR/nexo-adguard-setup.service.exists" "$TEST_DIR/nexo-adguard-setup.service.active"
}
busctl() {
  [[ "$*" == *' org.freedesktop.systemd1.Unit Conditions' ]] || return 1
  if [[ -f "$TEST_DIR/reset-guard-condition" ]]; then printf 'a(sbbsi) 0\n'; return; fi
  printf 'a(sbbsi) 1 "ConditionPathExists" false true "%s" 0\n' "$AGH_SETUP_DROPIN"
}
ss() { printf '%s\n' 'LISTEN 0 128 127.0.0.1:3000 0.0.0.0:* users:(("AdGuardHome",pid=12345,fd=3))'; }
'''


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)

    def shell(self, code):
        env = dict(os.environ, NO_COLOR="1", TERM="xterm", TEST_DIR=str(self.path))
        return subprocess.run(["bash", "-c", SETUP + code], cwd=ROOT, env=env,
                              text=True, capture_output=True, timeout=15)

    def state(self, service):
        return ((self.path / (service + ".active")).exists(),
                (self.path / (service + ".enabled")).exists())

    def test_tailscale_for_adguard_checks_binding_and_offers_firewall_on_vps(self):
        result = self.shell(r'''
ENGINE=adguard
IS_VPS=1
ph_get() { echo 'unexpected Pi-hole call' >&2; return 1; }
install_firewall() { echo 'firewall offered'; }
tailscale() {
  case "$1" in ip) echo 100.101.102.103 ;; version) echo 1.54.0 ;; esac
}
uname() { echo 5.15.0; }
optimize_tailscale
sed -i 's/127\.0\.0\.1$/0.0.0.0/' "$AGH_YAML"
optimize_tailscale
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("unexpected Pi-hole call", result.stderr)
        self.assertIn("bind_hosts", result.stdout)
        self.assertIn("firewall offered", result.stdout)

    def test_adguard_list_without_name_shows_url_and_status(self):
        result = self.shell(r'''
cat >> "$AGH_YAML" <<'EOF'
filters:
- url: https://example.test/no-name
  enabled: false
- enabled: true
  name: Named filter
  url: https://example.test/named
EOF
ask() { echo 0; }
manage_lists_adguard
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("[off] https://example.test/no-name", result.stdout)
        self.assertIn("[on] Named filter", result.stdout)

    @requires_linux
    def test_restore_active_adguard_config_from_backup_menu(self):
        result = self.shell(r'''
ENGINE=adguard
systemctl stop pihole-FTL
systemctl start "$AGH_SVC"
dns_healthy() { return 0; }
sed -i 's/^  cache_size:.*//; /^dns:$/a\  cache_size: 123456' "$AGH_YAML"
printf 'ENGINE=adguard\nLISTEN_IP=192.0.2.12\nPIHOLE_PORT=53\n' > "$CONF"
saved=$(backup_now) || exit 1
sed -i 's/cache_size: 123456/cache_size: 654321/' "$AGH_YAML"
printf 'ENGINE=adguard\nLISTEN_IP=192.0.2.99\nPIHOLE_PORT=53\n' > "$CONF"
ask() { case "$1" in *copia*) echo 1 ;; *) echo 2 ;; esac; }
backups_menu
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("cache_size: 123456", (self.path / "AdGuardHome.yaml").read_text())
        self.assertIn("LISTEN_IP=192.0.2.12", (self.path / "nexo-dns.conf").read_text())
        self.assertEqual(self.state("AdGuardHome"), (True, False))

    @requires_linux
    def test_engine_backup_reverts_after_failed_dns_check(self):
        result = self.shell(r'''
ENGINE=adguard
systemctl stop pihole-FTL
systemctl start "$AGH_SVC"
printf 'ENGINE=adguard\nLISTEN_IP=192.0.2.12\n' > "$CONF"
saved=$(backup_now) || exit 1
sed -i 's/port: 53/port: 5356/' "$saved/AdGuardHome.yaml"
printf 'ENGINE=adguard\nLISTEN_IP=192.0.2.99\n' > "$CONF"
dns_healthy() { [[ "$1" != 5356 ]]; }
dns_transaction "$AGH_SVC" dns_restore_engine_backup "$saved"
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Se restauró el estado anterior", result.stdout + result.stderr)
        self.assertIn("  port: 53\n", (self.path / "AdGuardHome.yaml").read_text())
        self.assertIn("LISTEN_IP=192.0.2.99", (self.path / "nexo-dns.conf").read_text())
        self.assertEqual(self.state("AdGuardHome"), (True, False))

    @requires_linux
    def test_restore_protects_dns_web_and_encrypted_ports_before_restarting(self):
        result = self.shell(r'''
ENGINE=adguard
IS_VPS=1
systemctl stop pihole-FTL
systemctl start "$AGH_SVC"
printf 'ENGINE=adguard\n' > "$CONF"
saved=$(backup_now) || exit 1
sed -i 's/port: 53$/port: 5356/; s/address: 127.0.0.1:80$/address: 127.0.0.1:8181/' "$saved/AdGuardHome.yaml"
cat >> "$saved/AdGuardHome.yaml" <<'EOF'
tls:
  enabled: true
  port_https: 8443
  port_dns_over_tls: 853
  port_dns_over_quic: 8853
EOF
fw_active() { return 0; }
fw_snapshot() { return 0; }
dns_healthy() { [[ "$1" == 5356 ]]; }
install_firewall_quiet() {
  systemctl is-active --quiet "$AGH_SVC" || return 1
  case "${1:-}" in
    prepare)
      [[ "$FW_PENDING_TCP" == 853,5335,5356,8080,8181,8443 &&
         "$FW_PENDING_UDP" == 5335,5356,8853 ]] || return 1
      grep -q 'port: 53$' "$AGH_YAML" || return 1
      echo prepared
      ;;
    '') grep -q 'port: 5356$' "$AGH_YAML" ;;
  esac
}
dns_transaction "$AGH_SVC" dns_restore_engine_backup "$saved"
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("prepared", result.stdout)

    @requires_linux
    def test_backup_retention_keeps_only_managed_directories_in_its_group(self):
        result = self.shell(r'''
mkdir -p "$BACKUP_ROOT/manual" "$BACKUP_ROOT/firewall.oldtest"
for i in $(seq 10 22); do
  mkdir "$BACKUP_ROOT/20200101-0101$i.abcDEF"
  cp "$UNBOUND_CONF" "$BACKUP_ROOT/20200101-0101$i.abcDEF/"
  touch "$BACKUP_ROOT/20200101-0101$i.abcDEF/.nexo-dns-backup"
  touch -d "2020-01-01 01:01:$i" "$BACKUP_ROOT/20200101-0101$i.abcDEF"
done
mkdir "$BACKUP_ROOT/20200101-010101.abcDEF"
cp "$UNBOUND_CONF" "$BACKUP_ROOT/20200101-010101.abcDEF/"
ln -s "$BACKUP_ROOT/manual" "$BACKUP_ROOT/20200101-010100.abcDEF"
dns_transaction unbound true || exit 1
[[ -L "$BACKUP_ROOT/20200101-010100.abcDEF" &&
   -d "$BACKUP_ROOT/20200101-010101.abcDEF" &&
   -d "$BACKUP_ROOT/firewall.oldtest" && -d "$BACKUP_ROOT/manual" &&
   ! -e "$BACKUP_ROOT/20200101-010110.abcDEF" &&
   -d "$BACKUP_ROOT/20200101-010122.abcDEF" ]] || exit 2
find "$BACKUP_ROOT" -name '.nexo-dns-backup' -type f | wc -l
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines()[-1], "10")

    @requires_linux
    def test_invalid_adguard_backup_leaves_service_untouched(self):
        result = self.shell(r'''
ENGINE=adguard
systemctl start "$AGH_SVC"
printf 'ENGINE=adguard\n' > "$CONF"
saved=$(backup_now) || exit 1
rm "$TEST_DIR/events"
agh_validate_config() { [[ "$1" == "$txn_dir/validate-adguard/AdGuardHome.yaml" ]] || exit 2; return 1; }
dns_transaction "$AGH_SVC" dns_restore_engine_backup "$saved"
''')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertFalse((self.path / "events").exists())
        self.assertEqual(self.state("AdGuardHome"), (True, False))

    @requires_linux
    def test_pihole_toml_backup_and_nexo_settings_are_restored(self):
        try:
            import tomllib
        except ImportError:
            try:
                import tomli as tomllib
            except ImportError:
                self.skipTest("Esta versión de Python no incluye un lector TOML")
        result = self.shell(r'''
IS_VPS=0
dns_healthy() { [[ "$1" == 5300 ]]; }
ph_get() { case "$1" in dns.port) echo 5300 ;; webserver.port) echo 8181 ;; esac; }
pihole-FTL() { [[ "$*" == dnsmasq-test ]] && grep -q 'port = 5300' "$PIHOLE_TOML"; }
printf '[dns]\nport = 5300\n[webserver]\nport = "8181"\n' > "$PIHOLE_TOML"
printf 'ENGINE=pihole\nPIHOLE_PORT=5300\nWEB_PORT=8181\n' > "$CONF"
saved=$(backup_now) || exit 1
printf '[dns]\nport = 53\n' > "$PIHOLE_TOML"
printf 'ENGINE=pihole\nPIHOLE_PORT=53\n' > "$CONF"
dns_transaction pihole-FTL dns_restore_engine_backup "$saved"
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("port = 5300", (self.path / "pihole.toml").read_text())
        self.assertIn("WEB_PORT=8181", (self.path / "nexo-dns.conf").read_text())
        self.assertEqual(self.state("pihole-FTL"), (True, False))

    def test_pihole_adlist_quotes_are_escaped_and_invalid_urls_are_skipped(self):
        result = self.shell(r"""
pihole-FTL() { printf '%s\n' "$3" >> "$TEST_DIR/sql"; echo 1; }
pihole_insert_adlist "$TEST_DIR/gravity.db" "https://example.test/team's-list" "O'Brien"
pihole_insert_adlist "$TEST_DIR/gravity.db" "https://example.test:99999/list" "Invalid port"
[[ $? == 2 ]] || exit 1
""")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        sql = (self.path / "sql").read_text().splitlines()
        self.assertEqual(len(sql), 1)
        self.assertIn("'https://example.test/team''s-list','O''Brien'", sql[0])

    def test_failed_final_switch_probe_restores_previous_filter(self):
        result = self.shell(r'''
configure_engine() { echo target-configured > "$AGH_YAML"; systemctl start "$AGH_SVC"; }
dns_healthy() { ! grep -q 'target-configured' "$AGH_YAML"; }
switch_engine
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("ENGINE=pihole", (self.path / "nexo-dns.conf").read_text())
        self.assertEqual(self.state("pihole-FTL"), (True, False))
        self.assertEqual(self.state("AdGuardHome"), (False, False))
        self.assertIn("upstream_dns_file", (self.path / "AdGuardHome.yaml").read_text())

    def test_failed_switch_save_restores_existing_adguard_setup_guard(self):
        result = self.shell(r'''
agh_prepare_setup || exit 99
cp "$AGH_SETUP_DROPIN" "$TEST_DIR/previous-guard" &&
  mkdir "$TEST_DIR/snapshot" &&
  cp "$AGH_YAML" "$CONF" "$PIHOLE_TOML" "$TEST_DIR/snapshot/" || exit 99
backup_now() { printf '%s\n' "$TEST_DIR/snapshot"; }
dns_healthy() { return 0; }
save_conf() {
  [[ ! -e "$AGH_SETUP_DROPIN" ]] && systemctl is-active --quiet "$AGH_SVC" || return 1
  touch "$TEST_DIR/attempted-save"
  printf 'ENGINE=adguard\n' > "$CONF"
  return 1
}
switch_engine
''')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertTrue((self.path / "attempted-save").is_file(), result.stdout)
        guard = self.path / "AdGuardHome.service.d/99-nexo-setup.conf"
        self.assertTrue(guard.is_file(), result.stdout + result.stderr)
        self.assertEqual(guard.read_bytes(), (self.path / "previous-guard").read_bytes())
        snapshot = self.path / "snapshot"
        self.assertEqual((self.path / "AdGuardHome.yaml").read_bytes(),
                         (snapshot / "AdGuardHome.yaml").read_bytes())
        self.assertEqual((self.path / "nexo-dns.conf").read_bytes(),
                         (snapshot / "nexo-dns.conf").read_bytes())
        self.assertEqual(self.state("pihole-FTL"), (True, False))
        self.assertEqual(self.state("AdGuardHome"), (False, False))

    def test_failed_adguard_dns_port_start_rolls_back(self):
        result = self.shell(r'''
ENGINE=adguard
systemctl start "$AGH_SVC"
ask() { echo 5354; }
dns_healthy() { return 0; }
change_pihole_port
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.state("AdGuardHome"), (True, False))
        self.assertIn("  port: 53\n", (self.path / "AdGuardHome.yaml").read_text())
        self.assertNotIn("5354", (self.path / "nexo-dns.conf").read_text())

    def test_cancelled_adguard_wizard_brings_back_pihole(self):
        result = self.shell(r'''
backup_now() { mkdir "$TEST_DIR/snapshot" && printf '%s\n' "$TEST_DIR/snapshot"; }
detect_adguard() { AGH_PRESENT=0; AGH_READY=0; [[ ! -f "$TEST_DIR/installed" ]] || AGH_PRESENT=1; }
fetch_and_run_installer() {
  [[ -f "$AGH_SETUP_DROPIN" ]] || return 1
  touch "$TEST_DIR/installed"
  systemctl enable "$AGH_SVC"
}
rm "$AGH_YAML"
install_adguard
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.state("pihole-FTL"), (True, False))
        self.assertEqual(self.state("AdGuardHome"), (False, False))
        self.assertEqual(self.state("nexo-adguard-setup.service"), (False, False))
        self.assertIn("ssh -N", result.stdout)
        self.assertTrue((self.path / "AdGuardHome.service.d/99-nexo-setup.conf").is_file())

    def test_setup_limits_first_service_command_before_running_installer(self):
        result = self.shell(r'''
AGH_PRESENT=0; AGH_READY=0; ENGINE=adguard
backup_now() { mkdir "$TEST_DIR/snapshot" && printf '%s\n' "$TEST_DIR/snapshot"; }
detect_adguard() { :; }
rm "$AGH_YAML"
fetch_and_run_installer() {
  if [[ -f "$AGH_SETUP_DROPIN" ]]; then cp "$AGH_SETUP_DROPIN" "$TEST_DIR/during-install.conf"; fi
  return 1
}
dns_transaction "pihole-FTL $AGH_SVC" dns_install_adguard
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        created = self.path / "during-install.conf"
        self.assertTrue(created.is_file(), result.stdout + result.stderr)
        self.assertIn("[Unit]\nConditionPathExists=!", created.read_text())
        self.assertNotIn("ExecStart=", created.read_text())
        self.assertEqual(self.state("pihole-FTL"), (True, False))

    def test_setup_failed_reload_leaves_previous_filter_untouched(self):
        result = self.shell(r'''
AGH_PRESENT=0; AGH_READY=0; ENGINE=adguard
backup_now() { mkdir "$TEST_DIR/snapshot" && printf '%s\n' "$TEST_DIR/snapshot"; }
rm "$AGH_YAML"
touch "$TEST_DIR/fail-reload"
fetch_and_run_installer() { touch "$TEST_DIR/installer-was-called"; return 1; }
dns_transaction "pihole-FTL $AGH_SVC" dns_install_adguard
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("No se pudo cargar la protección", result.stdout)
        self.assertFalse((self.path / "installer-was-called").exists())
        self.assertNotIn("stop:pihole-FTL", (self.path / "events").read_text())
        self.assertEqual(self.state("pihole-FTL"), (True, False))

    def test_setup_aborts_if_systemd_did_not_load_guard(self):
        result = self.shell(r'''
AGH_PRESENT=1; AGH_READY=0; ENGINE=adguard
backup_now() { mkdir "$TEST_DIR/snapshot" && printf '%s\n' "$TEST_DIR/snapshot"; }
rm "$AGH_YAML"
touch "$TEST_DIR/missing-loaded-guard"
dns_transaction "pihole-FTL $AGH_SVC" dns_install_adguard
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Systemd no cargó la protección", result.stdout)
        self.assertNotIn("stop:pihole-FTL", (self.path / "events").read_text())
        self.assertEqual(self.state("pihole-FTL"), (True, False))

    def test_setup_requires_effective_condition_not_just_dropin(self):
        result = self.shell(r'''
touch "$TEST_DIR/reset-guard-condition"
agh_prepare_setup
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Systemd no conservó la condición", result.stdout)

    def test_setup_guard_is_reinstated_after_activation_fails(self):
        result = self.shell(r'''
backup_now() { mkdir "$TEST_DIR/snapshot" && cp -p "$AGH_YAML" "$TEST_DIR/snapshot/AdGuardHome.yaml" && printf '%s\n' "$TEST_DIR/snapshot"; }
dns_healthy() { return 1; }
agh_prepare_setup || exit 1
dns_transaction "pihole-FTL $AGH_SVC" dns_install_adguard
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("start:AdGuardHome", (self.path / "events").read_text())
        self.assertTrue((self.path / "AdGuardHome.service.d/99-nexo-setup.conf").is_file())
        self.assertEqual(self.state("pihole-FTL"), (True, False))
        self.assertEqual(self.state("AdGuardHome"), (False, False))
        self.assertIn("address: 127.0.0.1:80", (self.path / "AdGuardHome.yaml").read_text())

    def test_setup_socket_check_allows_other_ports_but_requires_loopback_web(self):
        result = self.shell(r'''
ss() {
  printf '%s\n' \
    'LISTEN 0 128 127.0.0.1:3000 0.0.0.0:* users:(("AdGuardHome",pid=12345,fd=3))' \
    'LISTEN 0 128 0.0.0.0:53 0.0.0.0:* users:(("AdGuardHome",pid=12345,fd=4))'
}
touch "$TEST_DIR/nexo-adguard-setup.service.exists"
agh_setup_socket_local
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_setup_socket_check_rejects_exposed_web_port(self):
        result = self.shell(r'''
ss() {
  printf '%s\n' \
    'LISTEN 0 128 0.0.0.0:3000 0.0.0.0:* users:(("AdGuardHome",pid=12345,fd=3))' \
    'LISTEN 0 128 127.0.0.1:3000 0.0.0.0:* users:(("AdGuardHome",pid=12345,fd=4))'
}
touch "$TEST_DIR/nexo-adguard-setup.service.exists"
! agh_setup_socket_local
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_rollback_of_ready_adguard_restores_previous_service_state(self):
        result = self.shell(r'''
backup_now() { mkdir "$TEST_DIR/snapshot" && cp -p "$AGH_YAML" "$TEST_DIR/snapshot/AdGuardHome.yaml" && printf '%s\n' "$TEST_DIR/snapshot"; }
systemctl enable --now "$AGH_SVC" || exit 1
# Una condición cargada después del arranque no detiene el servicio activo.
mkdir -p "${AGH_SETUP_DROPIN%/*}" && agh_setup_unit > "$AGH_SETUP_DROPIN" || exit 1
failing_op() {
  dns_prepare_adguard_setup || return 1
  dns_touch_service "$AGH_SVC" "$AGH_YAML"
  return 1
}
dns_transaction "pihole-FTL $AGH_SVC" failing_op
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.state("AdGuardHome"), (True, True))

    def test_configured_adguard_removes_its_setup_override(self):
        result = self.shell(r'''
agh_prepare_setup || exit 1
configure_adguard
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.path / "AdGuardHome.service.d/99-nexo-setup.conf").exists())
        self.assertEqual(self.state("AdGuardHome"), (True, False))
        self.assertIn("  address: 127.0.0.1:80", (self.path / "AdGuardHome.yaml").read_text())

    def test_failed_full_install_restores_prior_services_and_configuration(self):
        result = self.shell(r'''
ask() { echo 2; }
apt-get() { return 0; }
write_unbound_conf() { printf 'server:\n  port: 9999\n' > "$UNBOUND_CONF"; }
dns_healthy() { return 1; }
do_install
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.state("pihole-FTL"), (True, False))
        self.assertEqual(self.state("AdGuardHome"), (False, False))
        self.assertEqual(self.state("unbound"), (True, True))
        self.assertEqual((self.path / "pi-hole.conf").read_text(), "server:\n  port: 5335\n")

    @requires_linux
    def test_restore_filters_invalid_backups_and_repoints_filter(self):
        result = self.shell(r'''
mkdir -p "$BACKUP_ROOT/valid" "$BACKUP_ROOT/firewall"
printf 'server:\n  port: 5533\n' > "$BACKUP_ROOT/valid/pi-hole.conf"
touch "$BACKUP_ROOT/firewall"
ask() { echo 1; }
configure_engine() { printf 'upstream=127.0.0.1#%s\n' "$UNBOUND_PORT" > "$PIHOLE_TOML"; }
dns_healthy() {
  case "$1" in
    5533) grep -q 'port: 5533' "$UNBOUND_CONF" ;;
    53) grep -q 'upstream=127.0.0.1#5533' "$PIHOLE_TOML" ;;
    *) return 1 ;;
  esac
}
backups_menu
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(") firewall", result.stdout)
        self.assertIn("port: 5533", (self.path / "pi-hole.conf").read_text())
        self.assertIn("#5533", (self.path / "pihole.toml").read_text())
        self.assertIn("UNBOUND_PORT=5533", (self.path / "nexo-dns.conf").read_text())

    def test_configure_adguard_clears_external_upstreams_and_preserves_admin(self):
        result = self.shell(r'''
configure_adguard
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        yaml = (self.path / "AdGuardHome.yaml").read_text()
        self.assertNotIn("/private/upstreams", yaml)
        self.assertNotIn("1.1.1.1", yaml)
        self.assertNotIn("8.8.8.8", yaml)
        self.assertIn("- 127.0.0.1:5335", yaml)
        self.assertIn("- name: admin\n  password: '$2a$10$", yaml)

    def test_adguard_uses_unbound_minimum_ttl_from_selected_profile(self):
        result = self.shell(r'''
printf '  cache-min-ttl: 0\n' >> "$UNBOUND_CONF"
configure_adguard
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('cache_ttl_min: 0', (self.path / 'AdGuardHome.yaml').read_text())

    def test_adguard_rejects_per_client_external_upstreams_before_writing(self):
        result = self.shell(r'''
cat >> "$AGH_YAML" <<'YAML'
clients:
  persistent:
    - name: test-client
      ids: [192.0.2.7]
      upstreams: [9.9.9.9]
YAML
configure_adguard
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('upstream_dns_file: /private/upstreams', (self.path / 'AdGuardHome.yaml').read_text())

    def test_resolved_restart_failure_is_reported(self):
        result = self.shell(r'''
source <(sed -n '/^fix_resolved()/,/^}/p' nexo-dns.sh |
  sed "s|/etc/systemd/resolved.conf.d|$TEST_DIR/resolved|g; s|/etc/resolv.conf|$TEST_DIR/resolv.conf|g")
resolved_conflicts() { return 1; }
systemctl() { return 1; }
fix_resolved "$TEST_DIR/resolved/no-stub.conf" "$TEST_DIR/resolv.conf"
''')
        self.assertTrue((self.path / 'resolved/no-stub.conf').is_file())
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertNotIn('Puerto 53 libre', result.stdout)

    def test_mutation_rejects_managed_firewall_missing_live_table(self):
        result = self.shell(r'''
FW_NFT="$TEST_DIR/firewall.nft"; FW_UNIT="$TEST_DIR/firewall.service"; FW_NFTABLES_DROPIN="$TEST_DIR/unused"
touch "$FW_NFT"
custom_operation() { echo 'operation ran'; }
dns_transaction 'pihole-FTL' custom_operation
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertNotIn('operation ran', result.stdout)

    @requires_linux
    def test_rollback_stops_pending_target_and_protects_old_port_before_start(self):
        result = self.shell(r'''
fw_active() { return 0; }
fw_snapshot() { :; }
fw_restore_snapshot() { echo firewall-restored >> "$TEST_DIR/events"; }
failed_change() {
  dns_touch_service pihole-FTL
  dns_touch_service "$AGH_SVC"
  txn_fw_changed=1
  systemctl stop pihole-FTL
  return 1
}
dns_transaction "pihole-FTL $AGH_SVC" failed_change
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        events = (self.path / 'events').read_text().splitlines()
        self.assertLess(events.index('stop:AdGuardHome'), events.index('firewall-restored'))
        self.assertLess(events.index('firewall-restored'), events.index('start:pihole-FTL'))

    @requires_linux
    def test_rollback_preserves_current_firewall_when_service_cannot_stop(self):
        result = self.shell(r'''
fw_active() { return 0; }
fw_snapshot() { :; }
fw_restore_snapshot() { touch "$TEST_DIR/restored-firewall"; }
failed_change() {
  dns_touch_service "$AGH_SVC" "$AGH_YAML"
  txn_fw_changed=1
  touch "$TEST_DIR/AdGuardHome.fail-stop"
  return 1
}
dns_transaction "$AGH_SVC" failed_change
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Reversión incompleta", result.stdout)
        self.assertFalse((self.path / "restored-firewall").exists())

    @requires_linux
    def test_rollback_preserves_current_firewall_when_config_cannot_restore(self):
        result = self.shell(r'''
fw_active() { return 0; }
fw_snapshot() { :; }
fw_restore_snapshot() { touch "$TEST_DIR/restored-firewall"; }
dns_restore_file() { return 1; }
failed_change() {
  dns_touch_service pihole-FTL "$PIHOLE_TOML"
  txn_fw_changed=1
  txn_resolved=1
  return 1
}
dns_transaction pihole-FTL failed_change
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Reversión incompleta", result.stdout)
        self.assertFalse((self.path / "restored-firewall").exists())
        self.assertFalse(self.state("pihole-FTL")[0])
        self.assertNotIn("stop:systemd-resolved", (self.path / "events").read_text())

    @requires_linux
    def test_adguard_lists_keep_existing_yaml_indentation(self):
        result = self.shell(r'''
ENGINE=adguard
systemctl start "$AGH_SVC"
printf '\nfilters:\n- enabled: true\n  url: https://example.org/list\n  name: Existing\n  id: 15\n' >> "$AGH_YAML"
LISTAS_RECOMENDADAS=('https://example.org/extra|Extra')
ask() { echo 1; }
dns_healthy() { return 0; }
agh_validate_config() {
  [[ "$2" != "$AGH_DIR" && "$1" == "$2/AdGuardHome.yaml" ]] || return 1
  printf '# migración del validador\n' >> "$1"
}
manage_lists_adguard
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        config = (self.path / "AdGuardHome.yaml").read_text()
        self.assertEqual(config.count("\n- enabled: true\n"), 2)
        self.assertNotIn("migración del validador", config)
        self.assertTrue(self.state("AdGuardHome")[0])

    @requires_linux
    def test_adguard_lists_validate_before_replacing_current_yaml(self):
        result = self.shell(r'''
ENGINE=adguard
systemctl start "$AGH_SVC"
cp "$AGH_YAML" "$TEST_DIR/before.yaml"
LISTAS_RECOMENDADAS=('https://example.org/extra|Extra')
agh_validate_config() {
  cmp -s "$AGH_YAML" "$TEST_DIR/before.yaml" &&
    grep -q 'example.org/extra' "$1" && touch "$TEST_DIR/validated-copy"
  return 1
}
ask() { echo 1; }
manage_lists_adguard
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertTrue((self.path / "validated-copy").is_file())
        self.assertEqual((self.path / "AdGuardHome.yaml").read_bytes(),
                         (self.path / "before.yaml").read_bytes())
        self.assertTrue(self.state("AdGuardHome")[0])

    @requires_linux
    def test_adguard_lists_restore_previous_config_after_failed_start(self):
        result = self.shell(r'''
ENGINE=adguard
systemctl start "$AGH_SVC"
printf '\nfilters: []\n' >> "$AGH_YAML"
cp "$AGH_YAML" "$TEST_DIR/before.yaml"
printf '# ajustes persistidos al detener AdGuard\n' >> "$TEST_DIR/before.yaml"
touch "$TEST_DIR/AdGuardHome.persist-on-stop"
LISTAS_RECOMENDADAS=('https://example.org/extra|Extra')
live_systemctl=$(declare -f systemctl)
eval "${live_systemctl/systemctl ()/fixture_systemctl ()}"
systemctl() {
  if [[ "$1" == start && "${@: -1}" == "$AGH_SVC" ]] &&
     grep -q 'example.org/extra' "$AGH_YAML"; then return 1; fi
  fixture_systemctl "$@"
}
ask() { echo 1; }
manage_lists_adguard
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual((self.path / "AdGuardHome.yaml").read_bytes(),
                         (self.path / "before.yaml").read_bytes())
        self.assertTrue(self.state("AdGuardHome")[0])

    def test_missing_admin_hash_keeps_adguard_in_setup_state(self):
        result = self.shell(r'''
source <(sed -n '/^detect_adguard()/,/^}/p' nexo-dns.sh)
sed -i '/^  password:/d' "$AGH_YAML"
detect_adguard
[[ "$AGH_READY" == 0 ]]
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
