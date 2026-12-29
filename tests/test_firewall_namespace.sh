#!/usr/bin/env bash
# Aplica reglas reales en un namespace nuevo; nunca en la red del equipo anfitrión.
# shellcheck disable=SC1090,SC2034 # Funciones y variables compartidas con el script cargado.
set -euo pipefail
if [[ ${1:-} != inside ]]; then
  exec unshare --net bash "$0" inside
fi
cd "$(dirname "$0")/.."
source <(sed '/^COMMAND=/,$d' nexo-dns.sh)
set -euo pipefail
task_dir=$(mktemp -d)
client_pid=""; echo_pid=""
cleanup() {
  [[ -z "$echo_pid" ]] || kill "$echo_pid" 2>/dev/null || true
  [[ -z "$client_pid" ]] || kill "$client_pid" 2>/dev/null || true
  rm -rf -- "$task_dir"
}
trap cleanup EXIT
FW_NFT="$task_dir/firewall.nft"
FW_UNIT="$task_dir/firewall.service"
FW_NFTABLES_CONF="$task_dir/nftables.conf"
FW_NFTABLES_LOAD="$task_dir/nftables-nexo.conf"
FW_NFTABLES_DROPIN="$task_dir/nftables.service.d/90-nexo-dns.conf"
FW_TRUST_CONF="$task_dir/trusted"
BACKUP_ROOT="$task_dir/backups"
printf 'IPV4=192.168.1.0/24\nIPV6=fe80::/10,fd42::/64\n' > "$FW_TRUST_CONF"
printf 'flush ruleset\ntable inet unrelated { }\n' > "$FW_NFTABLES_CONF"
ENGINE=pihole
WEB_TEST='80o,443os,[::]:80o,[::]:443os'
ph_get() { printf '%s\n' "$WEB_TEST"; }
SYSTEMD_TEST=ok
SERVICE_ACTIVE=no
SERVICE_ENABLED=no
STOP_CALLS=0
NATIVE_TEST=ok
STATE_TEST=ok
FILTER_STOP_TEST=ok
systemctl() {
  if [[ "$1" == stop && "${*: -1}" == pihole-FTL && "$FILTER_STOP_TEST" == fail ]]; then
    return 1
  fi
  if [[ "$1" == show && "${*: -1}" == nexo-dns-firewall.service ]]; then
    [[ "$STATE_TEST" == ok ]] || return 1
    if [[ "$SERVICE_ACTIVE" == yes ]]; then
      printf 'ActiveState=active\n'
    else
      printf 'ActiveState=inactive\n'
    fi
    if [[ "$SERVICE_ENABLED" == yes ]]; then
      printf 'UnitFileState=enabled\n'
    elif [[ -f "$FW_UNIT" ]]; then
      printf 'UnitFileState=disabled\n'
    else
      printf 'UnitFileState=\n'
    fi
    return
  fi
  if [[ "$1" == show && "${*: -1}" == nftables.service ]]; then
    local nftbin config
    nftbin=$(command -v nft)
    config="$FW_NFTABLES_CONF"
    [[ "$NATIVE_TEST" == ok ]] || config="$task_dir/custom.conf"
    if [[ -f "$FW_NFTABLES_DROPIN" ]]; then
      config="$FW_NFTABLES_LOAD"
    else
      printf 'ExecStop={ path=%s ; argv[]=%s flush ruleset ; ignore_errors=no ; }\n' "$nftbin" "$nftbin"
    fi
    printf 'ExecStart={ path=%s ; argv[]=%s -f %s ; ignore_errors=no ; }\n' "$nftbin" "$nftbin" "$config"
    printf 'ExecReload={ path=%s ; argv[]=%s -f %s ; ignore_errors=no ; }\n' "$nftbin" "$nftbin" "$config"
    return
  fi
  if [[ "$1" == is-enabled ]]; then [[ "$SERVICE_ENABLED" == yes ]]; return; fi
  if [[ "$1" == is-active ]]; then [[ "$SERVICE_ACTIVE" == yes ]]; return; fi
  if [[ "$1" == stop ]]; then STOP_CALLS=$((STOP_CALLS+1)); SERVICE_ACTIVE=no; fi
  if [[ "$1" == start ]]; then SERVICE_ACTIVE=yes; fi
  if [[ "$1" == disable ]]; then SERVICE_ENABLED=no; fi
  if [[ "$1" == enable && "$SYSTEMD_TEST" == ok ]]; then SERVICE_ACTIVE=yes; SERVICE_ENABLED=yes; fi
  [[ "$SYSTEMD_TEST" != fail || "$1" != enable ]]
}
sshd() { printf 'port 22\n'; }
DNS_TEST=ok
DNS_CALLS=0
dns_healthy() {
  DNS_CALLS=$((DNS_CALLS+1))
  [[ "$DNS_TEST" == ok || "$DNS_CALLS" -eq 1 ]]
}
nft add table inet unrelated
NATIVE_TEST=fail
if install_firewall_quiet; then echo 'ERROR: reemplazó un nftables.service personalizado'; exit 1; fi
if fw_active; then echo 'ERROR: aplicó reglas con nftables.service personalizado'; exit 1; fi
NATIVE_TEST=ok
install_firewall_quiet
fw_trust_drift
(
  format=--json; failures=0; warnings=0; records=()
  audit_firewall_rules
  [[ ${records[1]} == pass ]] || { echo "ERROR: ${records[2]}"; exit 1; }
  echo 'PASS auditoría de los descartes TCP y UDP en la cadena cargada'
)
cp "$FW_TRUST_CONF" "$task_dir/trusted.snapshot"
printf 'IPV4=\nIPV6=\n' > "$FW_TRUST_CONF"
drift_rc=0
drift=$(fw_trust_drift) || drift_rc=$?
[[ "$drift_rc" == 1 && "$drift" == *192.168.1.0/24* && "$drift" == *fd42::/64* ]]
mv -- "$task_dir/trusted.snapshot" "$FW_TRUST_CONF"
old_saved=$(sha256sum "$FW_NFT")
old_live=$(nft -s list table inet nexo_dns)
WEB_TEST='9443s'
STATE_TEST=fail
if install_firewall_quiet; then echo 'ERROR: aceptó respaldo sin estado de servicio'; exit 1; fi
STATE_TEST=ok
WEB_TEST='80o,443os,[::]:80o,[::]:443os'
[[ $(sha256sum "$FW_NFT") == "$old_saved" ]]
[[ $(nft -s list table inet nexo_dns) == "$old_live" ]]
systemd-analyze verify "$FW_UNIT"
# Con pipefail, grep -q puede cerrar antes de que nft termine (SIGPIPE, 141).
loaded_rules=$(nft list table inet nexo_dns)
grep -q '443' <<<"$loaded_rules"
grep -q 'tailscale0' <<<"$loaded_rules"
nft list table inet unrelated >/dev/null
ip link set lo up
ip link add probe-s type veth peer name probe-c
unshare --net sh -c 'echo "$$" > "$1"; exec sleep 120' probe "$task_dir/client.pid" &
for ((attempt=0; attempt<50; attempt++)); do
  [[ -s "$task_dir/client.pid" ]] && break
  sleep 0.02
done
client_pid=$(cat "$task_dir/client.pid")
ip link set probe-c netns "$client_pid"
ip address add 192.168.1.10/24 dev probe-s
ip address add 198.51.100.1/24 dev probe-s
ip address add 100.64.0.1/24 dev probe-s
ip -6 address add fd42::10/64 dev probe-s nodad
ip -6 address add 2001:db8::10/64 dev probe-s nodad
ip link set probe-s up
nsenter -t "$client_pid" -n ip link set lo up
nsenter -t "$client_pid" -n ip address add 192.168.1.49/24 dev probe-c
nsenter -t "$client_pid" -n ip address add 198.51.100.2/24 dev probe-c
nsenter -t "$client_pid" -n ip address add 100.64.0.2/24 dev probe-c
nsenter -t "$client_pid" -n ip -6 address add fd42::49/64 dev probe-c nodad
nsenter -t "$client_pid" -n ip -6 address add 2001:db8::49/64 dev probe-c nodad
nsenter -t "$client_pid" -n ip link set probe-c up
python3 tests/firewall_probe.py serve &
echo_pid=$!
sleep 0.2
nsenter -t "$client_pid" -n python3 tests/firewall_probe.py client 192.168.1.49 open
nsenter -t "$client_pid" -n python3 tests/firewall_probe.py client 198.51.100.2 blocked
nsenter -t "$client_pid" -n python3 tests/firewall_probe.py client 100.64.0.2 blocked
nsenter -t "$client_pid" -n python3 tests/firewall_probe.py client fd42::49 open
nsenter -t "$client_pid" -n python3 tests/firewall_probe.py client 2001:db8::49 blocked
# La interfaz Tailscale es la frontera de confianza, no cualquier IP CGNAT.
ip link set probe-s name tailscale0
nsenter -t "$client_pid" -n python3 tests/firewall_probe.py client 100.64.0.2 open
ip link set tailscale0 name probe-s
# Aplica las órdenes generadas, con nft real y la configuración nativa que
# contiene flush ruleset. El caso de reinicio ejecuta también la fase Stop.
apply_native() {
  local operation="$1" command
  while IFS= read -r command; do
    [[ -z "$command" ]] || $command || return 1
    fw_active || return 1
    nft list table inet unrelated >/dev/null || return 1
  done < <(sed -n "s/^Exec$operation=//p" "$FW_NFTABLES_DROPIN")
}
[[ -s "$FW_NFTABLES_DROPIN" ]]
apply_native Reload
apply_native Stop
apply_native Start
# El diagnóstico de subred debe leer la tabla real aplicada, no el fichero.
[[ "$(fw_rules_v4 | paste -sd, -)" == "192.168.1.0/24" ]] || {
  echo "fw_rules_v4 no leyó la confianza aplicada: '$(fw_rules_v4 | paste -sd, -)'"
  exit 1
}
nsenter -t "$client_pid" -n python3 tests/firewall_probe.py client 198.51.100.2 blocked
# Esta tabla existe solo en ejecución, fuera de la configuración de nftables.
nft add table inet runtime_only

# Cambia a las reglas de AdGuard para probar el puerto HTTP/3 en UDP real.
ENGINE=adguard
AGH_YAML="$task_dir/AdGuardHome.yaml"
AGH_READY=1
printf 'http:\n  address: "0.0.0.0:3000"\ndns:\n  port: 53\n  serve_http3: true # DoH3\ntls:\n  enabled: true # TLS\n  port_https: 443\n' > "$AGH_YAML"
install_firewall_quiet
nsenter -t "$client_pid" -n python3 tests/firewall_probe.py client 192.168.1.49 open http3 panel
nsenter -t "$client_pid" -n python3 tests/firewall_probe.py client 198.51.100.2 blocked http3 panel
ENGINE=pihole
install_firewall_quiet
[[ $(nft list table inet nexo_dns | grep -c 'tcp dport') == 1 ]]
fw_prepare_port_change 9443 tcp
loaded_rules=$(nft list table inet nexo_dns)
grep -q '9443' <<<"$loaded_rules"
[[ -z "$FW_PENDING_TCP" && -z "$FW_PENDING_UDP" ]]
old_saved=$(sha256sum "$FW_NFT")
old_live=$(nft -s list table inet nexo_dns)
WEB_TEST='9443s'
# Los respaldos se leen y verifican antes de mutar archivos o reglas.
if (cp() { return 1; }; install_firewall_quiet); then
  echo 'ERROR: aceptó copia previa fallida'
  exit 1
fi
[[ $(sha256sum "$FW_NFT") == "$old_saved" ]]
[[ $(nft -s list table inet nexo_dns) == "$old_live" ]]
DNS_TEST=fail
DNS_CALLS=0
if install_firewall_quiet; then echo 'ERROR: aceptó DNS fallido'; exit 1; fi
[[ $(sha256sum "$FW_NFT") == "$old_saved" ]]
[[ $(nft -s list table inet nexo_dns) == "$old_live" ]]
nft list table inet unrelated >/dev/null
DNS_TEST=ok
SYSTEMD_TEST=fail
WEB_TEST='9444s'
if install_firewall_quiet; then echo 'ERROR: aceptó persistencia fallida'; exit 1; fi
[[ $(sha256sum "$FW_NFT") == "$old_saved" ]]
[[ $(nft -s list table inet nexo_dns) == "$old_live" ]]
SYSTEMD_TEST=ok
SERVICE_ACTIVE=no
SYSTEMD_TEST=fail
if install_firewall_quiet; then echo 'ERROR: aceptó nueva instalación fallida'; exit 1; fi
[[ "$STOP_CALLS" -eq 1 && "$SERVICE_ACTIVE" == no ]]
[[ $(nft -s list table inet nexo_dns) == "$old_live" ]]
SYSTEMD_TEST=ok
WEB_TEST='22'
if install_firewall_quiet; then echo 'ERROR: aceptó conflicto con SSH'; exit 1; fi
[[ $(nft -s list table inet nexo_dns) == "$old_live" ]]
nft list table inet runtime_only >/dev/null
WEB_TEST='9443s'
CONF="$task_dir/nexo-dns.conf"
PIHOLE_TOML="$task_dir/pihole.toml"
UNBOUND_CONF="$task_dir/unbound.conf"
printf 'configuración de prueba\n' > "$PIHOLE_TOML"
fail_port_change() {
  dns_touch_service pihole-FTL "$PIHOLE_TOML"
  dns_prepare_firewall_port 9452 tcp || return 2
  FILTER_STOP_TEST=fail
  return 3
}
change_rc=0
dns_transaction pihole-FTL fail_port_change || change_rc=$?
if [[ "$change_rc" -ne 3 ]]; then echo "ERROR: código de salida inesperado: $change_rc"; exit 1; fi
if ! grep -Fq '9452' <<<"$(nft -s list table inet nexo_dns)"; then
  echo 'ERROR: se retiró la protección de transición'
  exit 1
fi
if [[ $(cat "$PIHOLE_TOML") != 'configuración de prueba' ]]; then
  echo 'ERROR: se alteró la configuración después de una detención fallida'
  exit 1
fi
echo 'PASS: carga real, HTTPS, Tailscale, idempotencia, rollback, SSH y tablas ajenas'
