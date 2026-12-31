#!/usr/bin/env bash
# Gestionado por Nexo DNS como comando de menú.
#
#  nexo-dns.sh — Instalador y panel de DNS privado
#  Pi-hole o AdGuard Home + Unbound + Tailscale
#
#  Autor: nexo (Dᵃʳᵏ- ᵃᵈᵐᶤᶰ)
#  Compatible: Raspberry Pi OS · Debian 11+ · Ubuntu 20.04+ · VPS
#
#  Uso:
#     sudo menú (o sudo menu)            → panel instalado
#     sudo bash nexo-dns.sh               → panel desde esta copia
#     sudo bash nexo-dns.sh install      → instalación completa
#     sudo bash nexo-dns.sh install-menu → instalar o actualizar solo el acceso
#     sudo menu upgrade status           → consultar una actualización protegida
#     sudo bash nexo-dns.sh status [--json] → estado
#     sudo bash nexo-dns.sh health       → chequeo con pruebas reales
#     sudo bash nexo-dns.sh audit [--json]  → auditoría de seguridad sin cambios
#     sudo menu recover ID               → revisar y recuperar un cambio interrumpido
#     sudo bash nexo-dns.sh perf         → diagnóstico del motor activo
#     sudo bash nexo-dns.sh optimize     → reaplica la optimización
#     bash nexo-dns.sh bench --json      → mide latencia del filtro y Unbound
#     sudo bash nexo-dns.sh security     → qué hay expuesto a internet
#     sudo menu firewall [--timeout 180] → probar y confirmar el cortafuegos
#     sudo bash nexo-dns.sh engine       → cambia entre Pi-hole y AdGuard Home
#     sudo bash nexo-dns.sh banner       → portada
#
#  El filtro se elige al instalar: Pi-hole o AdGuard Home. Unbound va detrás de
#  cualquiera de los dos. Pueden convivir instalados, pero solo uno tiene el 53.
#
#  Todo cambio hace copia previa y se revierte solo si la verificación falla.
#
#  Detecta si corre en una máquina doméstica o en una VPS pública y cambia
#  en consecuencia los consejos y las comprobaciones de seguridad: en una VPS
#  el riesgo no es quedarse sin internet, es dejar un resolver DNS abierto.
#
# NEXO_STATUS_JSON=1
set -uo pipefail

# Los bordes del cuadro se calculan con ${#cadena}. Sin una locale UTF-8, bash
# cuenta BYTES en vez de caracteres y cada acento o símbolo descuadra la caja.
# C.UTF-8 viene de serie en Debian y Ubuntu, no hace falta generarla.
if [[ -z "${LC_ALL:-}" ]] && locale -a 2>/dev/null | grep -qiE '^C\.utf-?8$'; then
  export LC_ALL=C.UTF-8
fi

# OJO: no llamarla VERSION. /etc/os-release define VERSION y al leerlo
# machacaría la nuestra ("nexo-dns v13 (trixie)").
NEXO_VERSION="4.9.2"
CONF=/etc/nexo-dns.conf
UNBOUND_CONF=/etc/unbound/unbound.conf.d/pi-hole.conf
PIHOLE_TOML=/etc/pihole/pihole.toml
FTL_DB=/etc/pihole/pihole-FTL.db
FTL_LOG=/var/log/pihole/FTL.log
BACKUP_ROOT=/var/backups/nexo-dns
SYSCTL_DNS=/etc/sysctl.d/99-nexo-dns.conf
# AdGuard Home no tiene paquete en Debian ni en Ubuntu: su instalador oficial
# deja un binario Go en /opt con su propio servicio systemd.
AGH_DIR=/opt/AdGuardHome
AGH_BIN=$AGH_DIR/AdGuardHome
AGH_YAML=$AGH_DIR/AdGuardHome.yaml
AGH_LOG=$AGH_DIR/data/querylog.json
AGH_SVC=AdGuardHome
AGH_SETUP_DROPIN=/etc/systemd/system/AdGuardHome.service.d/99-nexo-setup.conf
AGH_SETUP_SVC=nexo-adguard-setup.service

# ══════════════════════════════════════════════════════════ presentación ═══════
# Paleta inspirada en ambas marcas y equilibrada para fondo oscuro:
#   Pi-hole   coral + cereza  + verde de las hojas
#   AdGuard   verde bosque + verde de marca + menta
#   Unbound   cian + índigo
# Se usa la mayor profundidad de color que soporte el terminal y se degrada
# hasta ANSI de 8 colores sin perder legibilidad. NO_COLOR=1 lo desactiva todo.
COLOR_DEPTH=0
if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-dumb}" != "dumb" ]]; then
  case "${COLORTERM:-}" in
    truecolor|24bit) COLOR_DEPTH=24 ;;
    *)
      _nc=$(tput colors 2>/dev/null) || _nc=8
      [[ "$_nc" =~ ^[0-9]+$ ]] || _nc=8
      if   (( _nc >= 256 )); then COLOR_DEPTH=8
      elif (( _nc >= 8   )); then COLOR_DEPTH=4
      fi ;;
  esac
fi

# fg R G B N256 ANSI → la secuencia que toque según lo que soporte el terminal.
fg() {
  case $COLOR_DEPTH in
    24) printf '\033[38;2;%s;%s;%sm' "$1" "$2" "$3" ;;
    8)  printf '\033[38;5;%sm' "$4" ;;
    4)  printf '\033[%sm' "$5" ;;
  esac
}
# Lo mismo para el color de FONDO. Hace falta para los logotipos: pintando el
# fondo de una celda y el texto de otra se meten dos píxeles en cada carácter.
bg() {
  case $COLOR_DEPTH in
    24) printf '\033[48;2;%s;%s;%sm' "$1" "$2" "$3" ;;
    8)  printf '\033[48;5;%sm' "$4" ;;
    4)  printf '\033[%sm' "$5" ;;
  esac
}

if (( COLOR_DEPTH )); then
  # ── Paleta ───────────────────────────────────────────────────────────
  # Tomada de los dos logotipos. El panel NO usa el color por defecto del
  # terminal: si lo hiciera, heredaria el verde, el ambar o lo que tenga el
  # tema de cada uno y no habria tematica que valga. Aqui todo va explicito.
  PH=$(fg  255 110 128 210 '1;31')   # Pi-hole  rojo coral #FF6E80
  PHD=$(fg 231  63  94 204 '0;31')   # Pi-hole  cereza    #E73F5E
  PHG=$(fg  74 222 128  84 '1;32')   # Pi-hole  hoja      #4ADE80
  UB=$(fg   34 211 238  45 '1;36')   # Unbound  cian      #22D3EE
  UBN=$(fg  129 140 248 105 '1;34')   # Unbound  índigo    #818CF8
  UBC=$(fg 103 232 249  87 '0;36')   # Unbound  cian claro
  # AdGuard Home entra con su verde de marca. NO se usa para la cabecera de su
  # sección: ESTADO ya lleva verde y dos verdes en la misma columna no se
  # distinguen. La sección del motor va en índigo, que estaba libre.
  AGD=$(fg  47 141  70  28 '0;32')   # AdGuard  bosque     #2F8D46
  AG=$(fg  103 178 121  71 '1;32')   # AdGuard  marca      #67B279
  AGL=$(fg 158 215 168 157 '1;32')   # AdGuard  menta      #9ED7A8
  TS=$(fg  203 213 225 252 '0;37')   # Tailscale, gris frío
  # ── Interfaz ─────────────────────────────────────────────────────────
  TXT=$(fg 241 245 249 255 '0;37')   # texto principal, blanco frío
  MUT=$(fg 148 163 184 246 '0;37')   # texto secundario y valores
  LIN=$(fg  90 112 137 243 '1;30')   # bordes pizarra
  NUM=$(fg 255 255 255 231 '1;37')   # números: máxima legibilidad
  VAL=$(fg 165 243 252 159 '0;36')   # valores configurados
  # ── Estado ───────────────────────────────────────────────────────────
  GRN=$(fg  76 222 166  79 '0;32')   # bien
  YEL=$(fg 250 204  21 220 '1;33')   # ojo
  RED=$(fg 255 128 143 210 '0;31')   # mal
  BLU="$UB"
  DIM=$'\033[2m'; BLD=$'\033[1m'; NC=$'\033[0m'
else
  PH=''; PHD=''; PHG=''; UB=''; UBN=''; UBC=''; AGD=''; AG=''; AGL=''; TS=''
  TXT=''; MUT=''; LIN=''; NUM=''; VAL=''
  GRN=''; YEL=''; RED=''; BLU=''
  RED=''; GRN=''; YEL=''; BLU=''; DIM=''; BLD=''; NC=''
fi

# Bordes: Unicode si la terminal lo soporta, ASCII si no.
# Se consulta la codificación EFECTIVA, no las variables de entorno sueltas:
# `locale charmap` respeta la precedencia LC_ALL > LC_CTYPE > LANG, que es
# exactamente la que usa bash para contar caracteres en ${#cadena}. Mirando
# solo las variables se elegían bordes Unicode con LC_ALL=C y se descuadraba.
if [[ "$(locale charmap 2>/dev/null)" == "UTF-8" ]]; then
  UTF8_OK=1
  TL='╭'; TR='╮'; BL='╰'; BR='╯'; HZ='─'; VT='│'; LT='├'; RT='┤'
  SHZ='─'; ARROW='›'; BULLET='•'; DOT='●'; DOT_OFF='○'
  I_EST='◆'; I_CFG='◇'; I_TS='▲'; I_SYS='■'; I_SEC='▼'
else
  UTF8_OK=0
  TL='+'; TR='+'; BL='+'; BR='+'; HZ='-'; VT='|'; LT='+'; RT='+'
  SHZ='-'; ARROW='>'; BULLET='-'; DOT='o'; DOT_OFF='-'
  I_EST='*'; I_CFG='o'; I_TS='^'; I_SYS='#'; I_SEC='!'
fi

BOXW=64   # ancho interior del cuadro (se recalcula segun la ventana)

# ── Logotipos ──────────────────────────────────────────────────────────────
# Los logotipos de Pi-hole y Unbound en arte ASCII, al estilo de los que
# enseñan screenfetch y neofetch. 30 columnas cada uno.
#
# El caracter '@' es el FONDO del dibujo — el hueco del molinillo de Pi-hole,
# la separacion entre los dos brazos de Unbound— y no se pinta: se deja pasar
# el fondo del terminal, que es como lo hace neofetch. Para verlo dibujado,
# ponle un color a LOGO_BG mas abajo.
#
# El resto de caracteres llevan color por zonas. Las dos convenciones no son
# iguales, ojo al retocarlos:
#   Pi-hole  se colorea por FILA: arriba las hojas, abajo la baya
#   Unbound  por fila tambien, salvo la 13 —la del cambio— donde manda el
#            caracter: '%' es ya el galon azul y el resto sigue siendo cian
LOGO_BG=''          # color del fondo '@'; vacio = no se pinta

# shellcheck disable=SC2034  # por nameref desde render_logo
LOGO_PIH=(
  '@*+***#%@@@@@@@@@@@@@@@@@@@@@@'
  '@#+++++++*%@@@@@@@@@@@@@@@@@@@'
  '@@*++++++++*@@@@@@@%#**#@@@@@@'
  '@@%++++++++++%@@@*+====#@@@@@@'
  '@@@@*+++++**+*@%+=====*@@@@@@@'
  '@@@@@%#*+++*#+#+===+*%@@@@@@@@'
  '@@@@@@@@%##*%@***#%@@@@@@@@@@@'
  '@@@@@@@@@@@%#***##%@@@@@@@@@@@'
  '@@@@@@@@@#**********%@@@@@@@@@'
  '@@@@@@@#*************#%@@@@@@@'
  '@@@@@#***************###%@@@@@'
  '@@@#***************#######%@@@'
  '@%#######%%%######%%########%@'
  '%#########%@@@@@@@@##########%'
  '###########%@@@@@@%###########'
  '%##########@@@@@@@@%#########%'
  '@%########%@%#####%%%#######%@'
  '@@@%#######***************#@@@'
  '@@@@@%###***************#@@@@@'
  '@@@@@@@%#*************#@@@@@@@'
  '@@@@@@@@@%**********#@@@@@@@@@'
  '@@@@@@@@@@@##*****#@@@@@@@@@@@'
)
# Los mismos dos dibujos reducidos a la mitad, para ventanas pequeñas. Se
# sacaron del grande promediando la densidad de cada bloque de 2x2 y volviendo
# a mapearla a la misma rampa de caracteres, no redibujandolos: por eso se
# parecen.
# shellcheck disable=SC2034  # por nameref desde render_logo
LOGO_PIH_MIN=(
  '=++*=@@@@@@@@@@'
  '@*++++=@@++*@@@'
  '@@+*+**+==+@@@@'
  '@@@@+***#+@@@@@'
  '@@@@+******@@@@'
  '@@+*******##*@@'
  '*####*===*####*'
  '#####*@@@*#####'
  '@*###*#**##***@'
  '@@@********+@@@'
  '@@@@@+***+@@@@@'
)
# AdGuard Home: escudo con una marca de verificación. Comparte la misma caja de
# 30x22 (y 15x11 en mini) que Pi-hole, por lo que cambiar de motor no mueve ni
# una columna de la cabecera.
# shellcheck disable=SC2034  # por nameref desde render_logo
LOGO_AGH=(
  '@@@@@@@@@############@@@@@@@@@'
  '@@@@@@@################@@@@@@@'
  '@@@@@####################@@@@@'
  '@@@@######################@@@@'
  '@@@########################@@@'
  '@@@########################@@@'
  '@@@###############++#######@@@'
  '@@@##############+++#######@@@'
  '@@@#############++++#######@@@'
  '@@@@####+######++++#######@@@@'
  '@@@@####++####+++++#######@@@@'
  '@@@@@####+++++++++#######@@@@@'
  '@@@@@#####+++++++########@@@@@'
  '@@@@@@#####+++++########@@@@@@'
  '@@@@@@######+++#########@@@@@@'
  '@@@@@@@######+#########@@@@@@@'
  '@@@@@@@@##############@@@@@@@@'
  '@@@@@@@@@############@@@@@@@@@'
  '@@@@@@@@@@##########@@@@@@@@@@'
  '@@@@@@@@@@@########@@@@@@@@@@@'
  '@@@@@@@@@@@@######@@@@@@@@@@@@'
  '@@@@@@@@@@@@@####@@@@@@@@@@@@@'
)
# shellcheck disable=SC2034  # por nameref desde render_logo
LOGO_AGH_MIN=(
  '@@@@#######@@@@'
  '@@@#########@@@'
  '@@###########@@'
  '@##########+##@'
  '@####+####++##@'
  '@###++++++####@'
  '@@###++++####@@'
  '@@@###++####@@@'
  '@@@@#######@@@@'
  '@@@@@#####@@@@@'
  '@@@@@@###@@@@@@'
)
# shellcheck disable=SC2034  # por nameref desde render_logo
LOGO_UNB_MIN=(
  '@@=++=+@+=++=@@'
  '=======@======='
  '=======@======='
  '=======@======='
  '=======@======='
  '====++@@@++===='
  '=+#%++@@@++%#+='
  '@*%%%%%%%%%%%*@'
  '@@+%%%%%%%%%+@@'
  '@@@@@+%%%+@@@@@'
)

# shellcheck disable=SC2034  # por nameref desde render_logo
LOGO_UNB=(
  '@@@@@@@%*+=+%@@@@%+=+*%@@@@@@@'
  '@@@@#*+=====#@@@@#=====+*#@@@@'
  '@#+=========#@@@@#=========+#@'
  '+===========#@@@@#===========+'
  '============#@@@@#============'
  '============#@@@@#============'
  '============#@@@@#============'
  '============#@@@@#============'
  '============#@@@@#============'
  '============#@@@@#============'
  '===========+@@@@@@+==========='
  '=======+*#%@@@@@@@@%#*+======='
  '====+*#%@@@@@@@@@@@@@@%#*+===='
  '=+*#%%%%%%%%@@@@@@%%%%%%%%#*+='
  '%@@%%%%%%%%%%%%%%%%%%%%%%%%@@%'
  '@@%%%%%%%%%%%%##%%%%%%%%%%%%@@'
  '@@@%%%%%%%%%%%%%%%%%%%%%%%%@@@'
  '@@@@@@%%%%%%%%%%%%%%%%%%@@@@@@'
  '@@@@@@@@@%%%%%%%%%%%%@@@@@@@@@'
  '@@@@@@@@@@@@%%%%%%@@@@@@@@@@@@'
)

# Devuelve el color de una celda del dibujo.
logo_color() {   # $1 PIH|AGH|UNB · $2 fila · $3 carácter · $4 nº de filas
  # Deja el color en LOGO_COL en vez de imprimirlo: render_logo lo llama una vez
  # por carácter —unas 1.500 en una ventana grande— y con `$(...)` cada llamada
  # costaba un proceso. En la Raspberry se notaba en cada redibujado y en
  # Windows/MSYS convertía el banner en 20 s.
  if [[ "$3" == '@' ]]; then LOGO_COL="$LOGO_BG"; return; fi
  # Las fronteras van en proporcion al alto para que valgan igual con el dibujo
  # grande de 22 filas y con el reducido de 11.
  local r=$(( $2 * 22 / $4 ))
  if [[ "$1" == PIH ]]; then
    if   (( r <= 6  )); then LOGO_COL="$PHG"     # hojas
    elif (( r <= 13 )) || [[ "$3" == "*" ]]; then LOGO_COL="$PH"      # baya, mitad de arriba
    else                     LOGO_COL="$PHD"     # baya, mitad de abajo
    fi
  elif [[ "$1" == AGH ]]; then
    if [[ "$3" == '+' ]]; then LOGO_COL="$AGL"   # marca de verificación
    elif (( r <= 10 )); then LOGO_COL="$AG"      # mitad iluminada
    else                     LOGO_COL="$AGD"     # base del escudo
    fi
  else
    if   (( r <= 12 )); then LOGO_COL="$UB"      # brazos cian
    elif (( r <= 14 )); then [[ "$3" == '%' ]] && LOGO_COL="$UBN" || LOGO_COL="$UB"
    else                     LOGO_COL="$UBN"     # galon azul
    fi
  fi
}

# Pinta un dibujo, agrupando las tiradas del mismo color en una sola secuencia
# en vez de emitir un escape por caracter.
ASCII_OUT=()
render_logo() {         # $1 nombre del array · $2 etiqueta PIH|AGH|UNB
  local -n _a="$1"
  local r i ch col prev line n=${#_a[@]}
  ASCII_OUT=()
  for r in "${!_a[@]}"; do
    line=''; prev='@@'
    for (( i=0; i<${#_a[r]}; i++ )); do
      ch="${_a[r]:i:1}"
      logo_color "$2" "$r" "$ch" "$n"; col="$LOGO_COL"
      if [[ "$col" != "$prev" ]]; then line+="${NC}${col}"; prev="$col"; fi
      # el fondo sin color se deja en blanco, que es lo que lo hace legible
      if [[ "$ch" == '@' && -z "$LOGO_BG" ]]; then line+=' '; else line+="$ch"; fi
    done
    ASCII_OUT+=( "$line$NC" )
  done
}

# Cabecera: los dos logotipos uno al lado del otro. Se compone al arrancar.
BANNER_ROWS=()
build_banner() {   # $1 = grande|mini
  local -a L R
  local hueco filter_array filter_tag
  if [[ "${ENGINE:-pihole}" == adguard ]]; then
    filter_array=LOGO_AGH; filter_tag=AGH
  else
    filter_array=LOGO_PIH; filter_tag=PIH
  fi
  if [[ "${1:-grande}" == mini ]]; then
    filter_array+='_MIN'
    render_logo "$filter_array" "$filter_tag"; L=( "${ASCII_OUT[@]}" )
    render_logo LOGO_UNB_MIN UNB; R=( "${ASCII_OUT[@]}" )
    hueco='               '                      # 15 espacios
    R=( "${R[@]}" "$hueco" )
  else
    render_logo "$filter_array" "$filter_tag"; L=( "${ASCII_OUT[@]}" )
    render_logo LOGO_UNB UNB; R=( "${ASCII_OUT[@]}" )
    # Unbound tiene dos filas menos: se centra para que no quede colgando.
    hueco='                              '        # 30 espacios
    R=( "$hueco" "${R[@]}" "$hueco" )
  fi
  BANNER_ROWS=()
  local i
  for i in "${!L[@]}"; do
    BANNER_ROWS+=( "${L[$i]}  ${R[$i]:-$hueco}" )
  done
}
# ── Disposición ────────────────────────────────────────────────────────────
# El panel se adapta a la ventana. Importa sobre todo el ANCHO: si el cuadro no
# cabe, el terminal parte cada fila por la mitad y el dibujo se deshace. El
# alto es menos grave — como mucho hay que subir para ver la cabecera.
#
# Tres tallas:
#   grande  logotipos de 30 columnas, menú a dos columnas
#   mini    los mismos logotipos reducidos a la mitad, 15 columnas
#   texto   sin dibujo, para ventanas pequeñas o teléfonos de pie
#
# Se puede forzar con NEXO_LOGO=grande|mini|no
term_dim() {          # $1 = lines|cols
  local v=''
  # `tput` es lo más fiable, pero necesita un TERM válido: por SSH o dentro de
  # cron no siempre lo hay y falla. Por eso hay dos suplentes detrás.
  v=$(tput "$1" 2>/dev/null) || v=''
  if [[ ! "$v" =~ ^[0-9]+$ ]]; then
    if [[ "$1" == lines ]]; then
      v=$(stty size 2>/dev/null | awk '{print $1}'); [[ "$v" =~ ^[0-9]+$ ]] || v="${LINES:-}"
    else
      v=$(stty size 2>/dev/null | awk '{print $2}'); [[ "$v" =~ ^[0-9]+$ ]] || v="${COLUMNS:-}"
    fi
  fi
  [[ "$v" =~ ^[0-9]+$ ]] && (( v > 0 )) || v=$( [[ "$1" == lines ]] && echo 24 || echo 80 )
  printf '%s' "$v"
}

LAYOUT=texto; MENU_COLS=1
elegir_layout() {
  local c l w
  c=$(term_dim cols); l=$(term_dim lines)
  # el cuadro necesita 6 columnas de margen: 2 de sangría, 2 bordes, 2 huecos
  w=$(( c - 6 )); (( w > 64 )) && w=64; (( w < 28 )) && w=28
  set_boxw "$w"
  # La opción más larga de cada pareja necesita 30 columnas. Con menos de 62
  # columnas interiores, dos columnas se pegaban entre sí y parecían una sola.
  MENU_COLS=1; (( BOXW >= 62 )) && MENU_COLS=2
  case "${NEXO_LOGO:-auto}" in
    grande) LAYOUT=grande; return ;;
    mini)   LAYOUT=mini;   return ;;
    no|0)   LAYOUT=texto;  return ;;
  esac
  if   (( BOXW >= 62 && l >= 56 )); then LAYOUT=grande
  elif (( BOXW >= 34 && l >= 32 )); then LAYOUT=mini
  else                                   LAYOUT=texto
  fi
}

# Longitud visible de una cadena: sin los códigos de color, que ocupan bytes
# pero no se ven. Todo en bash puro — la versión anterior lanzaba sed+tr+wc+tr
# por cada llamada, y el panel hace unas 30 por redibujado: 120 procesos cada
# vez que se pinta el menú, que en una Raspberry se nota.
vislen() {
  local s="$1" out=''
  while [[ "$s" == *$'\033['* ]]; do
    out+="${s%%$'\033['*}"
    s="${s#*$'\033['}"
    s="${s#*m}"
  done
  out+="$s"
  # Sin locale UTF-8 bash cuenta BYTES, así que se quitan los de continuación
  # (10xxxxxx) y de cada carácter multibyte queda solo el primero.
  (( UTF8_OK )) || out="${out//[$'\x80'-$'\xbf']/}"
  printf '%s' "${#out}"
}
# La línea se construye repitiendo la cadena: `tr` trabaja por bytes y
# convertiría un '─' de 3 bytes en tres caracteres rotos.
HLINE=''
set_boxw() {
  BOXW=$1
  HLINE=''
  local _i
  for ((_i=0; _i<BOXW+2; _i++)); do HLINE+="$HZ"; done
}
set_boxw "$BOXW"
hline()  { printf '%s' "$HLINE"; }
btop()   { printf '  %s%s%s%s%s\n' "$LIN" "$TL" "$(hline)" "$TR" "$NC"; }
bsep()   { printf '  %s%s%s%s%s\n' "$LIN" "$LT" "$(hline)" "$RT" "$NC"; }
bbot()   { printf '  %s%s%s%s%s\n' "$LIN" "$BL" "$(hline)" "$BR" "$NC"; }
repeat_char() {  # $1 carácter · $2 cantidad
  local out='' i
  for (( i=0; i<$2; i++ )); do out+="$1"; done
  printf '%s' "$out"
}
# Si el contenido excede el ancho, el relleno saldría negativo y printf fallaría
# rompiendo el cuadro. Con nombres de host o de distro largos pasa de verdad,
# así que se recorta y se marca con '…'.
brow() {
  local t="${1:-}" l pad
  l=$(vislen "$t")
  if (( l > BOXW )); then
    # Recorte a ciegas sobre la cadena con color: se corta por caracteres y se
    # recalcula, para no partir una secuencia ANSI por la mitad.
    while (( l > BOXW - 1 )) && [[ -n "$t" ]]; do t="${t%?}"; l=$(vislen "$t"); done
    t+="…"; l=$(( l + 1 ))
  fi
  pad=$(( BOXW - l )); (( pad < 0 )) && pad=0
  # El ${NC} final va siempre: si el recorte se ha comido el reset de una
  # secuencia de color, el color se derramaría sobre el borde y las filas
  # siguientes. Como no ocupa ancho visible, no descuadra nada.
  printf '  %s%s%s %s%*s %s%s%s\n' "$LIN" "$VT" "$NC" "$t$NC" "$pad" '' "$LIN" "$VT" "$NC"
}
# Rellena hasta un ancho contando caracteres visibles. `printf %-*s` no sirve:
# cuenta BYTES, y una "é" ocupa dos, así que las columnas se descuadraban.
pad_to() {
  local t="$1" n="$2" l
  l=$(vislen "$t"); (( n -= l )); (( n < 0 )) && n=0
  printf '%s%*s' "$t" "$n" ''
}
# Una opción del menú: el número es lo que se teclea, así que va en blanco y
# destacado; la etiqueta en texto normal; el valor actual, si lo hay, apagado.
# Enseñar el valor ahí ahorra entrar solo para mirarlo.
mi() {   # $1 número · $2 etiqueta · $3 valor (opcional)
  local s
  printf -v s '%s[%2s]%s %s%s%s %s%s%s' \
    "$NUM" "$1" "$NC" "$LIN" "$ARROW" "$NC" "$TXT" "$2" "$NC"
  [[ -n "${3:-}" ]] && s+=" ${VAL}${3}${NC}"
  printf '%s' "$s"
}
# Cabecera de sección: título corto y una guía fina hasta el borde. La línea
# mantiene la estructura visible sin llenar el panel de cajas y colores.
sec() {  # $1 icono · $2 color · $3 título
  local label fill n
  label="${2}${1}${NC} ${BLD}${2}${3}${NC}"
  n=$(( BOXW - $(vislen "$label") - 2 )); (( n < 0 )) && n=0
  fill=$(repeat_char "$SHZ" "$n")
  brow "$label ${LIN}$fill${NC}"
}
# Pinta los elementos de un menú en una o dos columnas según quepa.
menu_items() {
  local -a it=("$@")
  local i w lw rw
  if (( MENU_COLS >= 2 )); then
    w=$(( (BOXW - 3) / 2 ))
    for (( i=0; i<${#it[@]}; i+=2 )); do
      if (( i+1 < ${#it[@]} )); then
        # Segunda defensa para etiquetas futuras: si una pareja crece, baja a
        # dos filas en lugar de invadir silenciosamente la columna vecina.
        lw=$(vislen "${it[i]}"); rw=$(vislen "${it[i+1]}")
        if (( lw <= w && rw <= w )); then
          brow "  $(pad_to "${it[i]}" "$w")${it[i+1]}"
        else
          brow "  ${it[i]}"; brow "  ${it[i+1]}"
        fi
      else
        brow "  ${it[i]}"
      fi
    done
  else
    for i in "${!it[@]}"; do brow "  ${it[i]}"; done
  fi
}

# Fila centrada dentro del cuadro, para los banners.
bcenter() {
  local t="${1:-}" l pad
  l=$(vislen "$t"); pad=$(( (BOXW - l) / 2 )); (( pad < 0 )) && pad=0
  brow "$(printf '%*s%s' "$pad" '' "$t")"
}
banner_rows() { printf '%s\n' "${BANNER_ROWS[@]}"; }
# Cabecera compartida por el panel y la portada. Así el banner no es un adorno
# separado: logos, nombre, versión y lema forman una sola identidad visual.
draw_brand_header() {
  local r filter_name filter_col
  filter_name=$(engine_name); filter_col=$(engine_color)
  case "$LAYOUT" in
    grande|mini)
      build_banner "$LAYOUT"
      while IFS= read -r r; do bcenter "$r"; done < <(banner_rows) ;;
    *)
      brow '' ;;
  esac
  bcenter "${filter_col}${BLD}${filter_name}${NC} ${LIN}${BULLET}${NC} ${UB}${BLD}Unbound${NC} ${LIN}${BULLET}${NC} ${TS}Tailscale${NC}"
  bcenter "${BLD}${TXT}nexo-dns${NC} ${MUT}v$NEXO_VERSION${NC}"
  bcenter "${MUT}Privado ${LIN}${BULLET}${NC} ${MUT}filtrado ${LIN}${BULLET}${NC} ${MUT}recursivo${NC}"
  [[ "$LAYOUT" == texto ]] && brow ''
}

# Portada a pantalla completa: se usa al instalar y con `nexo-dns.sh banner`.
splash() {
  elegir_layout
  echo
  btop
  draw_brand_header
  bbot
  echo
}

# Una insignia compacta de servicio: semántica en el punto y marca en el nombre.
service_badge() {  # $1 estado on|off|na · $2 color · $3 nombre · $4 valor
  local mark state_col
  case "$1" in
    on)  mark="$DOT";     state_col="$GRN" ;;
    off) mark="×";     state_col="$RED" ;;
    *)   mark="$DOT_OFF"; state_col="$MUT" ;;
  esac
  printf '%s%s%s %s%s%s%s' "$state_col" "$mark" "$NC" \
    "$2" "$3" "$NC" "${4:+ ${VAL}$4${NC}}"
}

info() { echo "${BLU}[i]${NC} $*"; }
ok()   { echo "${GRN}[✓]${NC} $*"; }
warn() { echo "${YEL}[!]${NC} $*"; }
err()  { echo "${RED}[✗]${NC} $*"; }
step() { local accent; accent=$(engine_color); echo; echo "${accent}══${NC} ${BLD}${TXT}$*${NC}"; }
pause(){ [[ -t 0 ]] || return 0; echo; read -rp "  ${DIM}Enter para continuar...${NC} " _ || true; }
ask()  { local p="$1" d="${2:-}" r; read -rp "  $p " r || true; echo "${r:-$d}"; }
yes_no(){ local r; r=$(ask "$1 [s/N]"); [[ "$r" =~ ^[sSyY]$ ]]; }

clear_screen() { clear 2>/dev/null || printf '\033[2J\033[H'; }

# ══════════════════════════════════════════════════════════ requisitos ═════════
need() { command -v "$1" >/dev/null 2>&1; }
require_root() {
  [[ $EUID -eq 0 ]] || {
    err "Hace falta root. Ejecuta: sudo bash $0 ${*:-}"
    exit 1
  }
}

# Evita dos instalaciones o dos paneles modificando los mismos ficheros a la
# vez. `status`, `health` y `security` siguen disponibles mientras tanto.
acquire_lock() {
  need flock || { err "Falta flock. No se permiten cambios sin bloqueo"; exit 1; }
  exec 9>/run/lock/nexo-dns.lock || {
    err "No se pudo crear el bloqueo de ejecución"
    exit 1
  }
  if ! flock -n 9; then
    err "Ya hay otra instancia de nexo-dns realizando cambios"
    exit 1
  fi
  if [[ -L "$FW_GUARD" || -e "$FW_GUARD" ]]; then
    err "Hay una recuperación del cortafuegos pendiente. Revisa $FW_GUARD y nexo-fw-*.timer"
    exit 1
  fi
}

# `dig +short` escribe ";; communications error ..." por STDOUT (BIND 9.20), no
# por stderr, así que 2>/dev/null no basta: hay que descartar las líneas ';;'.
# Sin esto, el estado mostraba el error crudo donde debía ir la IP.
dig_short() { dig +short "$@" 2>/dev/null | grep -v '^;;' | head -1; }

valid_dns_name() {
  local name=${1%.} label='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
  if [[ "${2:-}" == SVCB || "${2:-}" == HTTPS ]]; then
    label="($label|_[A-Za-z0-9]([A-Za-z0-9-]{0,60}[A-Za-z0-9])?)"
  fi
  [[ ${#name} -le 253 && "$name" =~ ^$label(\.$label)+$ ]]
}

dns_query() {
  local server=$1 port=$2 name=$3 type=$4
  shift 4
  LC_ALL=C dig -r +time=3 +tries=1 +noall +comments +answer +stats \
    "@$server" -p "$port" -q "$name" -t "$type" "$@"
}

dns_rcode() {
  awk -F 'status: ' '/^;; ->>HEADER<<-/ && NF > 1 {split($2, fields, /[^A-Z0-9]/); print fields[1]; exit}'
}

dns_answer_has_record() {
  awk -v type="$1" -v public_only="${2:-0}" '
    $0 !~ /^;/ && $3=="IN" && $4==type && NF>=5 {
      if (type=="A" && ($5 !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ || $5=="0.0.0.0" || $5 ~ /^127\./)) next
      if (type=="A" && public_only) {
        split($5, octet, ".")
        if (octet[1]==0 || octet[1]==10 || octet[1]>=224 ||
            (octet[1]==100 && octet[2]>=64 && octet[2]<=127) ||
            (octet[1]==169 && octet[2]==254) ||
            (octet[1]==172 && octet[2]>=16 && octet[2]<=31) ||
            (octet[1]==192 && octet[2]==168)) next
      }
      if (type=="AAAA" && ($5 !~ /^[0-9a-fA-F:.]+$/ || $5 !~ /:/ || $5=="::" || $5=="::1")) next
      found=1
    }
    END {exit !found}'
}

# ══════════════════════════════════════════════════════ detección de SO ════════
OS_ID=""; OS_NAME=""; MODEL=""
detect_os() {
  # Se lee en subshells a propósito: /etc/os-release define VERSION, NAME e ID,
  # y un `source` directo pisaría variables nuestras.
  if [[ -r /etc/os-release ]]; then
    OS_ID=$(   . /etc/os-release 2>/dev/null; printf '%s' "${ID:-desconocido}" )
    OS_NAME=$( . /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-${NAME:-desconocido}}" )
  else
    OS_ID=desconocido; OS_NAME=desconocido
  fi
  if [[ -r /proc/device-tree/model ]]; then
    MODEL=$(tr -d '\0' < /proc/device-tree/model)
  elif [[ -r /sys/devices/virtual/dmi/id/product_name ]]; then
    MODEL=$(cat /sys/devices/virtual/dmi/id/product_name 2>/dev/null)
  fi
  [[ -z "$MODEL" ]] && MODEL="genérico"
  case "$OS_ID" in
    raspbian|debian|ubuntu|linuxmint|pop) : ;;
    *) warn "SO no probado ($OS_NAME). Está pensado para Debian, Ubuntu y Raspberry Pi OS." ;;
  esac
}

cpu_temp() {
  if need vcgencmd; then vcgencmd measure_temp 2>/dev/null | cut -d= -f2
  elif [[ -r /sys/class/thermal/thermal_zone0/temp ]]; then
    awk '{printf "%.1f°C\n", $1/1000}' /sys/class/thermal/thermal_zone0/temp
  fi
}

# ══════════════════════════════════════════ ¿máquina en casa o VPS pública? ════
# No es un detalle cosmético: cambia cuál es el consejo correcto y cuál es el
# riesgo. En casa el DNS se reparte por el DHCP del router y el peor caso es
# quedarte sin internet. En una VPS no hay DHCP que tocar, y en cambio aparece
# un riesgo que en casa no existe: dejar un resolver recursivo abierto al
# mundo. Los resolvers abiertos se usan para amplificar ataques DDoS — una
# consulta de 60 bytes devuelve 4 KB — y acabas con la VPS suspendida por abuso.
IS_VPS=0; PLATFORM=""
detect_platform() {
  local virt vendor
  # Detecta el hardware y después comprueba las direcciones, incluida IPv6.
  if [[ -r /proc/device-tree/model ]]; then
    PLATFORM="$MODEL"; IS_VPS=0
  else
  vendor=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null || true)
  case "$vendor" in
    *Amazon*)       PLATFORM="Amazon EC2"   ; IS_VPS=1 ;;
    *DigitalOcean*) PLATFORM="DigitalOcean" ; IS_VPS=1 ;;
    *Google*)       PLATFORM="Google Cloud" ; IS_VPS=1 ;;
    *Hetzner*)      PLATFORM="Hetzner"      ; IS_VPS=1 ;;
    *Vultr*)        PLATFORM="Vultr"        ; IS_VPS=1 ;;
    *Microsoft*)    PLATFORM="Azure"        ; IS_VPS=1 ;;
    *OVH*|*Oracle*) PLATFORM="$vendor"      ; IS_VPS=1 ;;
    *Scaleway*|*Linode*|*Akamai*) PLATFORM="$vendor"; IS_VPS=1 ;;
    *)
      virt=$(systemd-detect-virt 2>/dev/null) || virt=none
      if [[ "$virt" != none ]]; then PLATFORM="virtualizado ($virt)"; IS_VPS=1
      else PLATFORM="${MODEL:-hardware físico}"; IS_VPS=0; fi ;;
  esac
  fi
  # Una IP pública directa en la interfaz zanja la duda: esto da a internet.
  local a
  while read -r a; do
    [[ -n "$a" ]] && ! is_private_ip "$a" && IS_VPS=1
  done < <(ip -o -4 addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}')
  # Una Pi también puede tener IPv6 pública; el hardware no determina exposición.
  if ip -o -6 addr show scope global 2>/dev/null | awk '{print $4}' | grep -Eq '^[23][0-9a-fA-F]{3}:'; then
    IS_VPS=1
  fi
  return 0
}

is_private_ip() {
  case "$1" in
    10.*|192.168.*|127.*|169.254.*) return 0 ;;
    172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;  # CGNAT/tailnet
    *) return 1 ;;
  esac
}

# ══════════════════════════════════════ systemd-resolved: el choque de Ubuntu ══
# En Ubuntu, systemd-resolved abre un stub en 127.0.0.53:53 y Pi-hole no puede
# arrancar. Hay que desactivar solo el stub, no el servicio entero.
resolved_conflicts() {
  systemctl is-active --quiet systemd-resolved 2>/dev/null || return 1
  ss -tulpnH 2>/dev/null | grep -q '127.0.0.53:53' || return 1
  return 0
}

fix_resolved() {
  local dropin=${1:-/etc/systemd/resolved.conf.d/no-stub.conf} resolv_conf=${2:-/etc/resolv.conf}
  step "Liberando el puerto 53 de systemd-resolved"
  mkdir -p -- "$(dirname -- "$dropin")" || return 1
  cat > "$dropin" <<'EOF' || return 1
# Cede el puerto 53 a Pi-hole. systemd-resolved sigue funcionando como
# resolvedor local para el propio sistema, solo deja de abrir el stub.
[Resolve]
DNSStubListener=no
EOF
  # /etc/resolv.conf apunta al stub; hay que llevarlo al fichero real.
  if [[ -L "$resolv_conf" ]] && [[ "$(readlink -f "$resolv_conf")" == *stub-resolv.conf ]]; then
    ln -sfn -- /run/systemd/resolve/resolv.conf "$resolv_conf" || return 1
    ok "/etc/resolv.conf reapuntado fuera del stub"
  fi
  if ! systemctl restart systemd-resolved || ! systemctl is-active --quiet systemd-resolved; then
    err "systemd-resolved no quedó activo"; return 1
  fi
  if resolved_conflicts; then
    err "El puerto 53 sigue ocupado por systemd-resolved"
    return 1
  fi
  ok "Puerto 53 libre"
}

# ═════════════════════════════════════════════════ Pi-hole v5 / v6 ═════════════
PH_MAJOR=0
detect_pihole() {
  need pihole || { PH_MAJOR=0; return; }
  if [[ -f "$PIHOLE_TOML" ]] && pihole-FTL --config dns.port >/dev/null 2>&1; then
    PH_MAJOR=6
  elif [[ -f /etc/pihole/setupVars.conf ]]; then
    PH_MAJOR=5
  else
    PH_MAJOR=6
  fi
}

ph_get() { [[ $PH_MAJOR -ge 6 ]] && pihole-FTL --config "$1" 2>/dev/null; }
ph_set() {
  local k="$1" v="$2"
  if [[ $PH_MAJOR -lt 6 ]]; then warn "Pi-hole v5: '$k' hay que cambiarlo desde el panel web"; return 1; fi
  if pihole-FTL --config "$k" "$v" >/dev/null 2>&1; then
    ok "$k = $(pihole-FTL --config "$k" 2>/dev/null)"
  else
    warn "No se pudo fijar $k"; return 1
  fi
}

# ═══════════════════════════════════════════════════════ AdGuard Home ══════════
AGH_PRESENT=0; AGH_VER=""; AGH_READY=0
agh_has_admin() {
  # El YAML generado por AdGuard usa listas con guiones a nivel de la clave.
  # Se acepta también el formato indentado del ejemplo oficial.
  awk '
    function scalar(s) {
      sub(/^[^:]*:[[:space:]]*/, "", s)
      sub(/[[:space:]]+#.*$/, "", s)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
      if (s ~ /^".*"$/ || (substr(s, 1, 1) == q && substr(s, length(s)) == q))
        s = substr(s, 2, length(s) - 2)
      return s
    }
    function finish() {
      if (user) {
        count++
        if (name == "" || name == "~" || name == "null" ||
            password !~ /^\$2[aby]\$[0-9][0-9]\$[.\/A-Za-z0-9]+$/ ||
            length(password) != 60 || substr(password, 5, 2) + 0 < 4 ||
            substr(password, 5, 2) + 0 > 31)
          invalid = 1
      }
      user = 0
    }
    BEGIN { q = sprintf("%c", 39) }
    /^users:[[:space:]]*(#.*)?$/ { finish(); inusers = 1; next }
    /^[A-Za-z_][A-Za-z0-9_]*:/ { finish(); inusers = 0; next }
    !inusers { next }
    /^[ ]*(-[ ]+|[ ]+)(name|password):/ {
      if ($0 ~ /^[ ]*-/) { finish(); user = 1; name = ""; password = "" }
      if ($0 ~ /^[ ]*(-[ ]+|[ ]+)name:/) name = scalar($0)
      else password = scalar($0)
    }
    END { finish(); exit !(count > 0 && !invalid) }
  ' "$AGH_YAML"
}

detect_adguard() {
  AGH_PRESENT=0; AGH_VER=""; AGH_READY=0
  [[ -x "$AGH_BIN" ]] || return 0
  AGH_PRESENT=1
  AGH_VER=$("$AGH_BIN" --version 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1)
  # El asistente web es quien crea el usuario admin. Hasta pasar por él, el YAML
  # no tiene bloque `users:` y AdGuard sigue en modo instalación escuchando solo
  # en el 3000: está vivo pero no resuelve ni filtra nada.
  if [[ -f "$AGH_YAML" ]] && agh_has_admin; then
    AGH_READY=1
  fi
  return 0
}

agh_setup_unit() {
  printf '%s\n' '# Gestionado por Nexo DNS: asistente local de AdGuard' \
    '[Unit]' "ConditionPathExists=!$AGH_SETUP_DROPIN"
}

agh_setup_owned() {
  [[ -f "$AGH_SETUP_DROPIN" && ! -L "$AGH_SETUP_DROPIN" ]] &&
    cmp -s "$AGH_SETUP_DROPIN" <(agh_setup_unit)
}

agh_setup_effective() {
  local loaded conditions
  loaded=$(systemctl show --property=DropInPaths --value "$AGH_SVC") || return 1
  [[ " $loaded " == *" $AGH_SETUP_DROPIN "* ]] || {
    err "Systemd no cargó la protección de AdGuard; revisa sus drop-ins"
    return 1
  }
  conditions=$(busctl --system get-property org.freedesktop.systemd1 \
    /org/freedesktop/systemd1/unit/AdGuardHome_2eservice org.freedesktop.systemd1.Unit Conditions) || return 1
  [[ "$conditions" == *"\"ConditionPathExists\" false true \"$AGH_SETUP_DROPIN\" "* ]] || {
    err "Systemd no conservó la condición que impide arrancar AdGuard"
    return 1
  }
  ! systemctl is-active --quiet "$AGH_SVC" || {
    err "AdGuard ya está activo sin haber terminado la configuración"
    return 1
  }
}

agh_prepare_setup() {
  local staged
  if [[ -e "$AGH_SETUP_DROPIN" || -L "$AGH_SETUP_DROPIN" ]]; then
    agh_setup_owned || { err "No se reemplaza el drop-in ajeno: $AGH_SETUP_DROPIN"; return 1; }
  else
    mkdir -p -- "${AGH_SETUP_DROPIN%/*}" || return 1
    staged=$(mktemp "$AGH_SETUP_DROPIN.XXXXXXXX") || return 1
    if ! agh_setup_unit > "$staged" || ! mv -nT -- "$staged" "$AGH_SETUP_DROPIN"; then
      rm -f -- "$staged"
      return 1
    fi
    rm -f -- "$staged"
    agh_setup_owned || return 1
  fi
  systemctl daemon-reload || { err "No se pudo cargar la protección del asistente de AdGuard"; return 1; }
  if systemctl cat "$AGH_SVC" >/dev/null 2>&1; then
    agh_setup_effective || return 1
  fi
}

agh_stop_setup() {
  if systemctl cat "$AGH_SETUP_SVC" >/dev/null 2>&1; then
    systemctl stop "$AGH_SETUP_SVC" || return 1
  fi
}

agh_setup_socket_local() {
  local pid sockets
  pid=$(systemctl show --property=MainPID --value "$AGH_SETUP_SVC") || return 1
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  sockets=$(ss -ltnpH) || return 1
  # Solo el puerto web importa: el asistente puede abrir otros sockets (p. ej.
  # el 53), pero el 3000 debe quedar exclusivamente en loopback.
  awk -v pid="$pid" '
    $0 ~ ("pid=" pid "[,)]") {
      n=split($4, a, ":")
      if (a[n] == "3000") {
        web=1
        if ($4 != "127.0.0.1:3000") exposed=1
      }
    }
    END { exit !(web && !exposed) }
  ' <<<"$sockets"
}

dns_prepare_adguard_setup() {
  detect_adguard
  if (( AGH_READY )); then
    if agh_setup_owned; then
      txn_agh_setup=1
      agh_stop_setup || return 1
    fi
    return 0
  fi
  txn_agh_setup=1
  txn_agh_fresh=1
  dns_touch_service "$AGH_SVC" "$AGH_YAML"
  if systemctl cat "$AGH_SVC" >/dev/null 2>&1; then
    systemctl stop "$AGH_SVC" || return 1
  fi
  agh_prepare_setup && agh_stop_setup || return 1
  if [[ -e "$AGH_YAML" || -L "$AGH_YAML" ]]; then
    err "AdGuard tiene un YAML sin credenciales válidas; no se sobrescribe. Revisa $AGH_YAML"
    return 1
  fi
}

agh_remove_setup() {
  [[ -e "$AGH_SETUP_DROPIN" || -L "$AGH_SETUP_DROPIN" ]] || return 0
  agh_setup_owned || { err "No se retira el drop-in ajeno: $AGH_SETUP_DROPIN"; return 1; }
  rm -- "$AGH_SETUP_DROPIN" || return 1
  if ! systemctl daemon-reload; then
    agh_prepare_setup || warn "No se pudo recargar el drop-in del asistente"
    return 1
  fi
}

# Editor mínimo del YAML de AdGuard. No se usa `yq` a propósito: no está en
# Debian ni en Ubuntu, y meter una dependencia nueva para tocar ocho claves no
# compensa. El fichero es plano y de indentación fija (2 espacios por nivel),
# así que basta localizar el bloque de primer nivel y sustituir dentro.
#   $1 bloque · $2 clave · $3... líneas de reemplazo YA indentadas
agh_put() {
  local blk="$1" key="$2"; shift 2
  local repl; repl=$(printf '%s\n' "$@")
  [[ -f "$AGH_YAML" ]] || { err "No existe $AGH_YAML"; return 1; }
  local path tmp
  path=$(realpath -e -- "$AGH_YAML") || return 1
  tmp=$(mktemp "$path.XXXXXX") || return 1
  cp -p -- "$path" "$tmp" || { rm -f -- "$tmp"; return 1; }
  awk -v blk="$blk" -v key="$key" -v repl="$repl" '
    {
      if ($0 ~ /^[A-Za-z_][A-Za-z0-9_]*:/) {
        if (inblk && !done) { print repl; done=1 }
        inblk = ($0 ~ "^" blk ":[[:space:]]*(#.*)?$") ? 1 : 0
        skip=0; print; next
      }
      if (inblk && !done && $0 ~ "^  " key ":") {
        print repl; done=1; skip=1; next   # skip: tragar la lista o mapa viejo
      }
      if (skip) { if ($0 ~ /^    |^  -([[:space:]]|$)/) next; skip=0 }
      print
    }
    END {
      if (inblk && !done) { print repl; done=1 }
      if (!done) exit 1
    }
  ' "$path" > "$tmp" && mv -fT -- "$tmp" "$path" && return 0
  rm -f -- "$tmp"
  err "No se pudo editar el bloque $blk del YAML de AdGuard"
  return 1
}

agh_set() { agh_put "$1" "$2" "  $2: $3"; }
agh_set_list() {
  local blk="$1" key="$2"; shift 2
  local lines=("  $key:") i
  for i in "$@"; do lines+=("    - $i"); done
  agh_put "$blk" "$key" "${lines[@]}"
}
agh_get() {   # $1 bloque · $2 clave
  [[ -f "$AGH_YAML" ]] || return 1
  awk -v blk="$1" -v key="$2" '
    /^[A-Za-z_][A-Za-z0-9_]*:/ { inblk = ($0 ~ "^" blk ":") ? 1 : 0; next }
    inblk && $0 ~ "^  " key ":" {
      sub("^  " key ":[[:space:]]*", "")
      if ($0 ~ /^#/) $0=""
      sub(/[[:space:]]+#.*$/, ""); sub(/[[:space:]]+$/, ""); print; exit
    }
  ' "$AGH_YAML"
}

# AdGuard escribe los escalares de texto entre comillas («0.0.0.0:3000») y
# `agh_set` también. Leerlas sin normalizar deja el valor con la comilla final,
# que no es un puerto: el lector lo descarta en silencio y el firewall deja de
# cubrir el panel. Se quita una sola capa de comillas, nunca más.
agh_scalar() {
  local value="$1"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  if (( ${#value} >= 2 )); then
    case "$value" in
      \"*\") value="${value:1:${#value}-2}" ;;
      \'*\') value="${value:1:${#value}-2}" ;;
    esac
    # Se recorta también por dentro: para un puerto, «"  3000  "» es 3000.
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
  fi
  printf '%s' "$value"
}

# Puerto efectivo de una clave de AdGuard: acepta 3000, «:3000»,
# «0.0.0.0:3000» y «[::]:3000», con o sin comillas. Falla si no es un puerto
# válido para que quien llama decida entre detenerse o usar un respaldo.
agh_port() {   # $1 bloque · $2 clave
  local raw port
  raw=$(agh_get "$1" "$2") || return 1
  raw=$(agh_scalar "$raw")
  if [[ "$raw" == *"]"* ]]; then
    port=${raw##*]}
  elif [[ "$raw" == *:* ]]; then
    port=${raw##*:}
  else
    port=$raw
  fi
  port=${port#:}
  valid_port "$port" || return 1
  printf '%s' "$((10#$port))"
}

agh_block_list() {   # igual que agh_get pero para claves lista, una por línea
  [[ -f "$AGH_YAML" ]] || return 1
  awk -v blk="$1" -v key="$2" '
    /^[A-Za-z_][A-Za-z0-9_]*:/ { inblk = ($0 ~ "^" blk ":") ? 1 : 0; inkey=0; next }
    !inblk { next }
    $0 ~ "^  " key ":" { inkey=1; next }
    inkey {
      if ($0 ~ /^  (  )?- /) { sub(/^  (  )?- /, ""); print; next }
      if ($0 ~ /^  /) { inkey=0 }
    }
  ' "$AGH_YAML"
}

# ══════════════════════════════════════════════════════ motor de filtrado ══════
# ENGINE decide a quién se configura, se consulta y se muestra. Los dos motores
# pueden convivir instalados, pero solo uno puede quedarse el puerto 53.
ENGINE=""
valid_engine() { [[ "$1" == "pihole" || "$1" == "adguard" ]]; }

# `banner` no pide root ni sondea servicios, pero sí debe enseñar la marca del
# motor elegido. NEXO_ENGINE sirve para previsualizar ambas variantes; sin él se
# lee únicamente la clave ENGINE de la configuración, tratándola como datos.
load_banner_engine() {
  local requested="${NEXO_ENGINE:-}" key value
  if [[ -n "$requested" ]]; then
    valid_engine "$requested" || { err "NEXO_ENGINE debe ser pihole o adguard"; return 1; }
    ENGINE="$requested"
    return 0
  fi
  ENGINE=""
  if [[ -r "$CONF" ]]; then
    while IFS='=' read -r key value; do
      if [[ "$key" == ENGINE ]] && valid_engine "$value"; then
        ENGINE="$value"
        break
      fi
    done < <(conf_assignments "$CONF")
  fi
  valid_engine "$ENGINE" || ENGINE=pihole
}

detect_engine() {
  detect_pihole; detect_adguard
  # Si hay elección guardada y ese motor sigue instalado, se respeta.
  case "$ENGINE" in
    pihole)  (( PH_MAJOR > 0 )) && return 0 ;;
    adguard) (( AGH_PRESENT ))  && return 0 ;;
  esac
  # Si no, manda la realidad: quien tenga cogido el 53.
  local holder
  holder=$(ss -tulpnH 2>/dev/null | awk '{n=split($5,a,":"); if(a[n]=="53") print}')
  if   grep -q 'AdGuardHome' <<<"$holder"; then ENGINE=adguard
  elif grep -q 'pihole-FTL'  <<<"$holder"; then ENGINE=pihole
  elif (( AGH_PRESENT ));                  then ENGINE=adguard
  else                                          ENGINE=pihole
  fi
  return 0
}

engine_name()  { [[ "$ENGINE" == adguard ]] && echo "AdGuard Home" || echo "Pi-hole"; }
engine_short() { [[ "$ENGINE" == adguard ]] && echo "AdGuard"      || echo "Pi-hole"; }
engine_color() { [[ "$ENGINE" == adguard ]] && echo "$AG"          || echo "$PH"; }
engine_svc()   { [[ "$ENGINE" == adguard ]] && echo "$AGH_SVC"     || echo "pihole-FTL"; }
other_engine() { [[ "$ENGINE" == adguard ]] && echo "pihole"       || echo "adguard"; }
engine_installed() {
  case "${1:-$ENGINE}" in
    adguard) (( AGH_PRESENT )) ;;
    *)       (( PH_MAJOR > 0 )) ;;
  esac
}
# ¿Está el motor listo para configurarse? Con AdGuard no basta el servicio: sin
# pasar el asistente está vivo pero sin hacer DNS.
engine_ready() {
  if [[ "$ENGINE" == adguard ]]; then (( AGH_PRESENT && AGH_READY )); else (( PH_MAJOR >= 6 )); fi
}

# ══════════════════════════════════════════════════ config persistente ═════════
LISTEN_IP=""; PIHOLE_PORT=53; UNBOUND_PORT=5335; WEB_PORT=80

conf_assignments() {
  awk '{
    sub(/#.*/, "")
    if (!match($0, /^[[:space:]]*[A-Za-z_][A-Za-z_0-9]*[[:space:]]*=/)) next
    key = substr($0, 1, RLENGTH - 1)
    value = substr($0, RLENGTH + 1)
    gsub(/[[:space:]]/, "", key)
    sub(/^[[:space:]]+/, "", value)
    sub(/[[:space:]]+$/, "", value)
    print key "=" value
  }' "$1"
}

load_conf() {
  # Solo se aceptan las cuatro claves que escribe save_conf. Antes se hacía
  # `source` del fichero completo: un contenido manipulado se ejecutaría como
  # root al abrir el panel.
  if [[ -f "$CONF" ]]; then
    local key value
    while IFS='=' read -r key value; do
      case "$key" in
        LISTEN_IP)    valid_ip "$value"     && LISTEN_IP="$value" ;;
        PIHOLE_PORT)  valid_port "$value"   && PIHOLE_PORT="$value" ;;
        UNBOUND_PORT) valid_port "$value"   && UNBOUND_PORT="$value" ;;
        WEB_PORT)     valid_port "$value"   && WEB_PORT="$value" ;;
        # ENGINE entra con validador propio, igual que el resto: solo dos
        # valores posibles. Un fichero manipulado no puede colar otra cosa.
        ENGINE)       valid_engine "$value" && ENGINE="$value" ;;
      esac
    done < <(conf_assignments "$CONF")
  fi
  [[ -z "$LISTEN_IP" ]] && LISTEN_IP=$(ip -4 -br addr show scope global 2>/dev/null | awk 'NR==1{sub(/\/.*/,"",$3); print $3}')
  if [[ -f "$UNBOUND_CONF" ]]; then
    local p; p=$(grep -oP '^\s*port:\s*\K[0-9]+' "$UNBOUND_CONF" 2>/dev/null | head -1)
    valid_port "$p" && UNBOUND_PORT="$((10#$p))"
  fi
  detect_engine
  # PIHOLE_PORT conserva el nombre aunque el filtro sea AdGuard: es el puerto
  # DNS del motor activo, y renombrarlo obligaría a tocar el fichero de
  # configuración y las dos docenas de sitios que ya lo usan.
  if [[ "$ENGINE" == adguard ]] && (( AGH_PRESENT )); then
    local ap aw
    ap=$(agh_port dns port) && PIHOLE_PORT="$ap"
    # http.address es "0.0.0.0:3000": el puerto va tras los dos puntos, y la
    # comilla final se descarta en agh_port.
    aw=$(agh_port http address) && WEB_PORT="$aw"
  elif [[ $PH_MAJOR -ge 6 ]]; then
    local q w
    q=$(ph_get dns.port);        [[ "$q" =~ ^[0-9]+$ ]] && PIHOLE_PORT="$q"
    w=$(ph_get webserver.port); w=${w%%,*}; w=${w##*:}; w=${w//\"/}; w=${w#+}
    w=${w%%[^0-9]*}; valid_port "$w" && WEB_PORT="$w"
  fi
}

save_conf() {
  local path="$CONF" tmp
  if [[ -e "$CONF" ]]; then path=$(realpath -e -- "$CONF") || return 1; fi
  tmp=$(mktemp "$path.XXXXXX") || return 1
  if cat > "$tmp" <<EOF
# Generado por nexo-dns.sh v$NEXO_VERSION — $(date '+%Y-%m-%d %H:%M')
ENGINE=$ENGINE
LISTEN_IP=$LISTEN_IP
PIHOLE_PORT=$PIHOLE_PORT
UNBOUND_PORT=$UNBOUND_PORT
WEB_PORT=$WEB_PORT
EOF
  then
    chmod 644 "$tmp" && mv -fT -- "$tmp" "$path" && return 0
  fi
  rm -f -- "$tmp"
  return 1
}

# Identifica los archivos esperados sin interpretar rutas de un manifiesto.
backup_digest() (
  cd -- "$1" || exit 1
  local name
  [[ ! -L firewall && ! -L network-profile ]] || exit 1
  # Mantener el formato de las copias DNS sin perfil de red.
  if [[ -e network-profile ]]; then
    [[ -f network-profile ]] && sha256sum -- network-profile || exit 1
  fi
  for name in "${UNBOUND_CONF##*/}" "${PIHOLE_TOML##*/}" "${AGH_YAML##*/}" "${CONF##*/}" .previous \
              firewall/{complete,rollback.nft,active,enabled,FW_NFT,FW_UNIT,FW_NFTABLES_LOAD,FW_NFTABLES_DROPIN}; do
    [[ ! -L "$name" ]] || exit 1
    if [[ -e "$name" ]]; then
      [[ -f "$name" ]] && sha256sum -- "$name" || exit 1
    else
      printf 'ausente  %s\n' "$name"
    fi
  done
)

backup_seal() {
  touch "$1/.nexo-v2" && backup_digest "$1" > "$1/.hashes.tmp" &&
    mv -fT -- "$1/.hashes.tmp" "$1/.nexo-dns-backup"
}

# Si hay un corte entre stop y la copia, el respaldo inicial puede estar obsoleto.
backup_begin_stop() {
  touch "$1/.capturing" && sync -f "$1"
}

# Publicar la última configuración completa antes de editar el archivo activo.
backup_after_stop() {
  local folder="$1" source="$2" tmp="$1/.after-stop.tmp"
  if [[ "$source" == "$AGH_YAML" ]]; then tmp="$folder/port-after-stop.yaml"; fi
  cp -p -- "$source" "$tmp" &&
    mv -fT -- "$tmp" "$folder/${source##*/}" &&
    backup_seal "$folder" && sync -f "$folder" &&
    rm -f -- "$folder/.capturing" && sync -f "$folder"
}

backup_valid() {
  local manifest="$1/.nexo-dns-backup"
  [[ -s "$manifest" && -f "$manifest" && ! -L "$manifest" ]] &&
    backup_digest "$1" | cmp -s - "$manifest"
}

backup_finish() {
  # /etc, /opt y la copia en /var pueden estar en sistemas de archivos distintos.
  sync && rm -f -- "$1/.pending" && sync -f "$1" ||
    { err "No se pudo confirmar el cierre de la copia $1"; return 1; }
}

dns_pending() {
  local path
  for path in "$BACKUP_ROOT"/*/.pending; do
    [[ -f "$path" ]] || continue
    path=${path%/*}
    if [[ ! -L "$path" && ${path##*/} =~ ^[0-9]{8}-[0-9]{6}[.][A-Za-z0-9]{6}$ ]]; then
      printf '%s\n' "${path##*/}"
    fi
  done
}

backup_now() {
  local d f
  install -d -m 700 "$BACKUP_ROOT" || return 1
  d=$(mktemp -d "$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S).XXXXXX") || return 1
  for f in "$UNBOUND_CONF" "$PIHOLE_TOML" "$AGH_YAML" "$CONF"; do
    [[ -e "$f" || -L "$f" ]] || continue
    if [[ ! -f "$f" ]] || ! cp -p -- "$f" "$d/"; then
      rm -f -- "$d/"*
      rmdir -- "$d"
      return 1
    fi
  done
  backup_seal "$d" || return 1
  echo "$d"
}

backup_dirs() {
  [[ -d "$BACKUP_ROOT" && ! -L "$BACKUP_ROOT" ]] || return 1
  find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %f\0' |
    LC_ALL=C sort -z -k1,1nr -k2,2r | cut -z -d ' ' -f2-
}

backup_paths() {
  local kind="$1" pattern marker entry dir
  case "$kind" in
    dns) pattern='^[0-9]{8}-[0-9]{6}[.][A-Za-z0-9]{6}$'; marker=.nexo-dns-backup ;;
    firewall) pattern='^firewall[.][A-Za-z0-9]{8}$'; marker=complete ;;
    *) return 1 ;;
  esac
  backup_dirs |
    while IFS= read -r -d '' entry; do
      [[ "$entry" =~ $pattern ]] || continue
      dir="$BACKUP_ROOT/$entry"
      [[ -f "$dir/$marker" && ! -L "$dir/$marker" ]] || continue
      if [[ "$kind" == firewall ]]; then
        [[ -f "$dir/rollback.nft" && ! -L "$dir/rollback.nft" ]] || continue
      fi
      printf '%s\n' "$entry"
    done
}

backup_prune() {
  local kind="$1" keep="$2" paths entry retained=1
  paths=$(backup_paths "$kind") || return 1
  while IFS= read -r entry; do
    [[ -n "$entry" && "$BACKUP_ROOT/$entry" != "$keep" ]] || continue
    [[ ! -e "$BACKUP_ROOT/$entry/.pending" ]] || continue
    if (( retained < 10 )); then
      retained=$((retained+1))
    else
      rm -rf --one-file-system -- "${BACKUP_ROOT:?}/${entry:?}" || return 1
    fi
  done <<<"$paths"
}

# ══════════════════════════════════════════════════════════ validaciones ═══════
valid_port() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
valid_ip() {
  [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  awk -F. '{for(i=1;i<=4;i++) if($i>255) exit 1}' <<<"$1"
}
# ¿Hay alguien escuchando en ese puerto que no sea el proceso que esperamos?
# Se compara el último campo tras los ':' en lugar de usar una regex: la
# dirección local puede ser 0.0.0.0:53, [::]:53 o 127.0.0.53%lo:53, y un
# patrón como ":53$" con anclaje pasado por -v a awk no es portable.
port_taken_by_other() {
  local port="$1" allow="$2"
  ss -tulpnH 2>/dev/null \
    | awk -v p="$port" '{ n = split($5, a, ":"); if (a[n] == p) print }' \
    | grep -qv "$allow"
}

RAM_MB=0; CORES=1; THREADS=1; MSG=32m; RRSET=64m; KEYC=8m; NEG=2m; SLABS=1
detect_hw() {
  RAM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
  CORES=$(nproc --all)
  if   (( RAM_MB <= 1100 )); then THREADS=2; MSG=32m;  RRSET=64m;  KEYC=8m;  NEG=2m
  elif (( RAM_MB <= 2200 )); then THREADS=2; MSG=48m;  RRSET=96m;  KEYC=16m; NEG=4m
  elif (( RAM_MB <= 4400 )); then THREADS=4; MSG=64m;  RRSET=128m; KEYC=32m; NEG=4m
  else                            THREADS=4; MSG=128m; RRSET=256m; KEYC=64m; NEG=8m
  fi
  (( THREADS > CORES )) && THREADS=$CORES
  SLABS=1; while (( SLABS < THREADS )); do SLABS=$(( SLABS * 2 )); done
}

# ═════════════════════════════════════════════════════ CONFIG DE UNBOUND ═══════
OPT_REFERRAL=""; OPT_MIN_TTL=""
PERF_SECONDS=300

unbound_min_ttl() {
  local value max=${1:-300}
  value=$(awk -v max="$max" '$1=="cache-min-ttl:" && $2 ~ /^[0-9]+$/ && $2<=max {value=$2+0; found=1} END {if (found) print value}' \
    "$UNBOUND_CONF" 2>/dev/null) || value=""
  printf '%s\n' "${value:-$max}"
}

parse_optimize_args() {
  while (( $# )); do
    case "$1:${2:-}" in
      --referral:standard) OPT_REFERRAL=no ;;
      --referral:extra) OPT_REFERRAL=yes ;;
      --min-ttl:*)
        if [[ "${2:-}" =~ ^[0-9]{1,3}$ ]] && (( 10#$2 <= 300 )); then
          OPT_MIN_TTL=$((10#$2))
        else
          err "--min-ttl requiere segundos entre 0 y 300" >&2; return 2
        fi ;;
      *) err "Uso: optimize [--referral standard|extra] [--min-ttl 0..300]" >&2; return 2 ;;
    esac
    shift 2
  done
}

parse_perf_args() {
  PERF_SECONDS=300
  while (( $# )); do
    case "$1" in
      --seconds)
        [[ "${2:-}" =~ ^[0-9]+$ ]] && (( 10#${2:-0} >= 10 && 10#${2:-0} <= 900 )) \
          || { err "--seconds requiere un valor entre 10 y 900" >&2; return 2; }
        PERF_SECONDS=$((10#$2)); shift 2 ;;
      *) err "Uso: perf [--seconds 10..900]" >&2; return 2 ;;
    esac
  done
}

find_root_hints() {
  local f
  for f in /usr/share/dns/root.hints /var/lib/unbound/root.hints /etc/unbound/root.hints; do
    [[ -s "$f" ]] && { echo "$f"; return; }
  done
  if [[ "${1:-}" == preview ]]; then return 0; fi
  mkdir -p /var/lib/unbound
  if curl -fsSL --retry 3 --connect-timeout 10 --max-time 60 \
     -o /var/lib/unbound/root.hints.new https://www.internic.net/domain/named.root 2>/dev/null \
     && grep -q 'A.ROOT-SERVERS.NET' /var/lib/unbound/root.hints.new; then
    mv /var/lib/unbound/root.hints.new /var/lib/unbound/root.hints
    chown unbound:unbound /var/lib/unbound/root.hints 2>/dev/null || true
    echo /var/lib/unbound/root.hints
    return
  fi
  # Sin fichero y sin descarga, devolver la ruta igualmente dejaba en la config
  # un  root-hints: "/var/lib/unbound/root.hints"  que no existe. Unbound se
  # niega a arrancar y el instalador moría con un error que no señalaba a esto.
  # Unbound trae las direcciones de los servidores raíz compiladas dentro, así
  # que omitir la directiva es correcto: solo se pierde poder actualizarlas
  # sin actualizar el paquete.
  rm -f /var/lib/unbound/root.hints.new
  echo ""
}

write_unbound_conf() {
  local output="${1:-$UNBOUND_CONF}" mode="${2:-apply}"
  detect_hw
  local hints hints_line referral="" min_ttl
  if [[ -r "$UNBOUND_CONF" ]]; then
    referral=$(awk '$1=="harden-referral-path:" && $2 ~ /^(yes|no)$/ {value=$2} END {print value}' "$UNBOUND_CONF")
  fi
  # Perfil por defecto: estándar. Medido en una Pi 3B con DNSSEC y 40 dominios
  # fríos, `extra` envió 1.727 consultas salientes frente a 275 (6,3×) y subió
  # la mediana de 171 a 214 ms, sin mejora de latencia. Se conserva el valor
  # que ya tenga la configuración: una instalación existente no cambia sola.
  referral=${OPT_REFERRAL:-${referral:-no}}
  min_ttl=${OPT_MIN_TTL:-$(unbound_min_ttl)}
  hints=$(find_root_hints "$mode")
  if [[ -n "$hints" ]]; then
    hints_line="    root-hints: \"$hints\""
  else
    hints_line='    # sin root.hints: se usan los servidores raíz que Unbound trae dentro'
    if [[ "$mode" != preview ]]; then warn "No hay fichero root.hints y no se ha podido descargar; se usan los internos"; fi
  fi
  local anchor_line='    auto-trust-anchor-file: "/var/lib/unbound/root.key"'
  if grep -rqs 'auto-trust-anchor-file' /etc/unbound/unbound.conf.d/ \
       --exclude="$(basename "$UNBOUND_CONF")" 2>/dev/null; then
    anchor_line='    # auto-trust-anchor-file ya lo declara otro fichero de unbound.conf.d/'
  fi

  cat > "$output" <<EOF || return 1
###############################################################################
#  Unbound como resolver recursivo para Pi-hole
#  Generado por nexo-dns.sh v$NEXO_VERSION el $(date '+%Y-%m-%d %H:%M')
#  $MODEL · $OS_NAME · ${RAM_MB} MB RAM · ${CORES} núcleos
#  NO editar a mano: usa  sudo bash nexo-dns.sh  → Reoptimizar
###############################################################################
server:
    ### Escucha ###############################################################
    # Solo localhost: quien pregunta es Pi-hole, en la misma máquina. Fijarlo
    # evita acabar exponiendo un resolver recursivo abierto sin querer.
    interface: 127.0.0.1
    interface-automatic: no
    port: $UNBOUND_PORT
    do-ip4: yes
    do-ip6: no
    prefer-ip6: no
    do-udp: yes
    do-tcp: yes
    access-control: 0.0.0.0/0 refuse
    access-control: 127.0.0.0/8 allow

    ### Identidad #############################################################
    verbosity: 0
    hide-identity: yes
    hide-version: yes
    # Con chroot activo, root.key y root.hints quedarían fuera de la jaula.
    chroot: ""

    ### Endurecimiento ########################################################
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    # Perfil de referrals. El estándar mantiene DNSSEC con validator e
    # iterator; el extra añade consultas de infraestructura y es experimental.
    harden-referral-path: $referral
    harden-algo-downgrade: no
    unwanted-reply-threshold: 10000000
    # Responde NXDOMAIN desde caché con NSEC ya validados: menos tráfico fuera.
    aggressive-nsec: yes
    # 0x20 encoding DESACTIVADO a propósito: bastantes autoritativos y CDNs no
    # preservan mayúsculas y devuelven SERVFAIL intermitentes. Con DNSSEC
    # validando, el anti-spoofing extra no compensa la rotura.
    use-caps-for-id: no

    ### Anti DNS-rebinding ####################################################
    # Un dominio público jamás debe resolver a una IP de tu red interna.
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: 169.254.0.0/16
    private-address: fd00::/8
    private-address: fe80::/10
    private-address: ::ffff:0:0/96
    # 100.64.0.0/10 (CGNAT/Tailscale) NO se bloquea: rompería el split-DNS de
    # quien apunte un dominio público a una IP del tailnet.

    ### Privacidad ############################################################
    qname-minimisation: yes
    qname-minimisation-strict: no
    rrset-roundrobin: yes
    minimal-responses: yes
    # Sin subnetcache: ECS filtra tu subred a los autoritativos y además
    # desactiva prefetch y serve-expired para ese tráfico.
    module-config: "validator iterator"

    ### Rendimiento ###########################################################
    num-threads: $THREADS
    so-reuseport: yes
    msg-cache-size: $MSG
    rrset-cache-size: $RRSET
    key-cache-size: $KEYC
    neg-cache-size: $NEG
    msg-cache-slabs: $SLABS
    rrset-cache-slabs: $SLABS
    infra-cache-slabs: $SLABS
    key-cache-slabs: $SLABS
    so-rcvbuf: 1m
    so-sndbuf: 1m
    edns-buffer-size: 1232
    prefetch: yes
    prefetch-key: yes
    # Guarda a quién preguntar y cuánto tarda: acelera las consultas frías.
    infra-host-ttl: 900
    infra-cache-numhosts: 10000

    ### TTLs ##################################################################
    # El suelo de 300 s favorece la caché, pero puede retrasar cambios de IP
    # en sitios con TTL bajo. Usa --min-ttl 0 si prefieres respetar ese TTL.
    cache-min-ttl: $min_ttl
    cache-max-ttl: 86400
    serve-expired: yes
    serve-expired-ttl: 3600
    # Si la entrada caducó, el cliente espera como mucho 300 ms un refresco;
    # pasado ese tiempo recibe la respuesta vieja y el refresco sigue detrás.
    serve-expired-client-timeout: 300
    serve-expired-reply-ttl: 30

    ### Raíz y DNSSEC #########################################################
$hints_line
$anchor_line

# Zona raíz local (RFC 8806), en memoria. Unbound la obtiene y refresca
# por AXFR; hasta que esté disponible usa la recursión normal.
auth-zone:
    name: "."
    master: 192.0.47.132
    master: 192.0.32.132
    for-downstream: no
    for-upstream: yes
    fallback-enabled: yes

remote-control:
    control-enable: yes
    control-interface: /run/unbound.ctl
EOF
  if [[ "$mode" == preview ]]; then return 0; fi
  chmod 644 "$UNBOUND_CONF" || return 1
  prune_unsupported
}

unbound_reload_if_compatible() {
  local previous="$1" before after
  [[ -r "$previous" ]] && need unbound-control && need timeout && systemctl is-active --quiet unbound || return 1
  # Una diferencia en escucha, cachés, hilos o cualquier otra directiva exige
  # reinicio. Solo se ignoran comentarios y estas dos opciones del perfil.
  local omit='/^[[:space:]]*(#|$)/d; /^[[:space:]]*(harden-referral-path|cache-min-ttl):/d'
  before=$(sed -E "$omit" "$previous") && after=$(sed -E "$omit" "$UNBOUND_CONF") || return 1
  [[ -n "$before" && "$before" == "$after" ]] || return 1
  timeout 8 unbound-control reload_keep_cache
}

prune_unsupported() {
  local tries=0 out bad
  while ! unbound-checkconf >/dev/null 2>&1; do
    (( ++tries > 15 )) && { err "No consigo dejar la config válida"; return 1; }
    out=$(unbound-checkconf 2>&1 || true)
    bad=$(grep -oE "unknown keyword '[^']+'" <<<"$out" | head -1 | sed "s/unknown keyword '//;s/'//")
    if [[ -z "$bad" ]] || ! grep -qE "^[[:space:]]*${bad}:" "$UNBOUND_CONF"; then
      err "unbound-checkconf falla por algo ajeno a este fichero:"
      sed 's/^/    /' <<<"$out"; return 1
    fi
    warn "Tu Unbound no soporta '$bad' — se elimina"
    case "$bad" in
      master|for-upstream|for-downstream|fallback-enabled)
        # No dejar habilitada una zona raíz con un comportamiento parcial.
        if grep -q '^auth-zone:' "$UNBOUND_CONF"; then bad=auth-zone; fi ;;
    esac
    if grep -qE "^${bad}:" "$UNBOUND_CONF"; then
      # Cláusula entera (auth-zone, remote-control...): fuera ella y todas sus
      # opciones indentadas; borrar solo la cabecera dejaría huérfanas que
      # romperían la siguiente validación.
      awk -v clause="$bad" '
        $0 ~ "^" clause ":" {skip=1; next}
        skip && /^[^[:space:]#]/ {skip=0}
        !skip {print}
      ' "$UNBOUND_CONF" > "$UNBOUND_CONF.prune" && mv "$UNBOUND_CONF.prune" "$UNBOUND_CONF"
    else
      sed -i "/^[[:space:]]*${bad}:/d" "$UNBOUND_CONF"
    fi
  done
  return 0
}

# Unbound puede aceptar conexiones antes de completar la primera resolución
# recursiva con DNSSEC. Cada consulta tiene su propio límite en dns_query.
dns_wait_ready() {
  local svc="$1" port="$2" attempts="$3" i delay=1 deadline=$((SECONDS+90))
  # AdGuard puede seguir cargando filtros después de que systemd indique activo.
  if [[ "$svc" == "$AGH_SVC" ]]; then attempts=25; fi
  for ((i=1; i<=attempts; i++)); do
    systemctl is-active --quiet "$svc" && dns_healthy "$port" && return 0
    if (( i < attempts )); then
      if [[ "$svc" == "$AGH_SVC" ]] && (( i <= 4 )); then delay=$i; fi
      (( SECONDS + delay < deadline )) || return 1
      sleep "$delay"
    fi
  done
  return 1
}

# Una avería de red también puede producir SERVFAIL. El control con CD debe resolver.
dnssec_check() {
  local port="$1" answer
  if ! answer=$(dns_query 127.0.0.1 "$port" cloudflare.com A +dnssec +adflag +nocdflag 2>/dev/null) ||
     [[ $(dns_rcode <<<"$answer") != NOERROR ]] || ! dns_answer_has_record A 1 <<<"$answer" ||
     ! grep -qE '^;; flags:[^;]*[[:space:]]ad([[:space:]]|;)' <<<"$answer"; then
    err "DNSSEC sin confirmar: falta una respuesta validada de Unbound"
    return 1
  fi
  ok "firma válida aceptada (flag ad)"
  if ! answer=$(dns_query 127.0.0.1 "$port" dnssec-failed.org A +dnssec +nocdflag 2>/dev/null) ||
     [[ $(dns_rcode <<<"$answer") != SERVFAIL ]]; then
    err "DNSSEC sin confirmar: se esperaba SERVFAIL en dnssec-failed.org"
    return 1
  fi
  if ! answer=$(dns_query 127.0.0.1 "$port" dnssec-failed.org A +dnssec +cdflag 2>/dev/null) ||
     [[ $(dns_rcode <<<"$answer") != NOERROR ]] || ! dns_answer_has_record A 1 <<<"$answer"; then
    err "DNSSEC sin confirmar: el control +cdflag tampoco resolvió"
    return 1
  fi
  ok "dnssec-failed.org rechazado con validación y resuelto con +cdflag"
}

apply_unbound() {
  if ! unbound-checkconf >/dev/null 2>&1; then
    err "Configuración inválida:"; unbound-checkconf 2>&1 | sed 's/^/    /'
    return 1
  fi
  if [[ "${1:-}" == optimize && -n "${txn_dir:-}" ]] &&
      unbound_reload_if_compatible "$txn_dir/${UNBOUND_CONF##*/}"; then
    info "Recarga compatible de Unbound con conservación de caché"
  else
    systemctl restart unbound || return 1
  fi
  dns_wait_ready unbound "$UNBOUND_PORT" 8 \
    || { err "Unbound no resuelve en el puerto $UNBOUND_PORT"; return 1; }

  if ! dnssec_check "$UNBOUND_PORT"; then
    err "Se revierte para no dejar activo un resolver sin validación comprobada"
    return 1
  fi
  ok "Unbound activo en 127.0.0.1#$UNBOUND_PORT"
}

configure_pihole() {
  detect_pihole
  [[ $PH_MAJOR -eq 0 ]] && { warn "Pi-hole no instalado"; return 1; }
  if [[ $PH_MAJOR -lt 6 ]]; then
    warn "Detectado Pi-hole v$PH_MAJOR. Este script está hecho para v6."
    warn "En el panel web pon como DNS upstream:  127.0.0.1#$UNBOUND_PORT"
    return 1
  fi
  local failed=0
  ph_set dns.upstreams "[ \"127.0.0.1#$UNBOUND_PORT\" ]" || failed=1
  ph_set dns.dnssec false        || failed=1  # Unbound ya valida
  ph_set dns.domainNeeded true   || failed=1  # no mandar fuera nombres sin dominio
  ph_set dns.bogusPriv true      || failed=1  # ni PTR de rangos privados
  ph_set dns.EDNS0ECS false      || failed=1  # no filtrar la subred con ECS
  if (( failed )); then
    err "No se pudieron aplicar todos los ajustes de Pi-hole"
    return 1
  fi
  systemctl restart pihole-FTL 2>/dev/null || {
    err "Pi-hole no se pudo reiniciar"
    return 1
  }
  sleep 2
  systemctl is-active --quiet pihole-FTL || {
    err "Pi-hole no quedó activo después de configurarlo"
    return 1
  }
  local upstream pid setting
  upstream=$(ph_get dns.upstreams) || return 1
  upstream=${upstream//[[:space:]]/}
  if [[ "$upstream" != "[\"127.0.0.1#$UNBOUND_PORT\"]" && "$upstream" != "[127.0.0.1#$UNBOUND_PORT]" ]]; then
    err "Pi-hole no tiene a Unbound como único upstream"; return 1
  fi
  pid=$(systemctl show -p MainPID --value pihole-FTL 2>/dev/null) || pid=""
  if [[ "$pid" =~ ^[1-9][0-9]*$ && -r "/proc/$pid/environ" ]]; then
    while IFS= read -r -d '' setting; do
      case "$setting" in
        "FTLCONF_dns_upstreams=127.0.0.1#$UNBOUND_PORT") ;;
        FTLCONF_dns_upstreams=*) err "El entorno del servicio Pi-hole redefine sus upstreams"; return 1 ;;
      esac
    done < "/proc/$pid/environ"
  fi
  return 0
}

agh_validate_config() {
  "$AGH_BIN" --check-config --no-check-update --no-permcheck \
    --config "${1:-$AGH_YAML}" --work-dir "${2:-$AGH_DIR}" >/dev/null 2>&1 || {
    err "AdGuard Home rechazó el YAML"
    return 1
  }
}

agh_no_client_upstreams() {
  # No borrar reglas del usuario. Si hay upstreams por cliente, hay que
  # resolverlos explícitamente antes de garantizar un único resolver local.
  awk '
    { sub(/[[:space:]]+#.*$/, ""); sub(/[[:space:]]+$/, "") }
    /^[^[:space:]#-]/ {
      section=($0 ~ /^["\047]?clients["\047]?[[:space:]]*:/)
      if (section && $0 !~ /:[[:space:]]*(\{\}|null|~)?$/) unsafe=1
      next
    }
    section && /^[[:space:]]+(-[[:space:]]+)?["\047]?upstreams["\047]?[[:space:]]*:/ {
      sub(/^[^:]*:[[:space:]]*/, "")
      if ($0 !~ /^(\[[[:space:]]*\]|null|~)$/) unsafe=1
    }
    END {exit unsafe}
  ' "$AGH_YAML"
}

# AdGuard escribe al parar. La copia previa al stop puede estar desactualizada.
agh_stop_snapshot() {
  if [[ -n "${txn_dir:-}" && ! -f "$txn_dir/after-wizard.yaml" ]]; then
    backup_begin_stop "$txn_dir" || return 1
  fi
  systemctl stop "$AGH_SVC" || return 1
  [[ -n "${txn_dir:-}" ]] || return 0
  if [[ ! -f "$txn_dir/after-wizard.yaml" ]]; then
    backup_after_stop "$txn_dir" "$AGH_YAML" || return 1
  fi
  dns_touch_service "$AGH_SVC" "$AGH_YAML"
}

agh_profile_limits() {
  # Caché en bytes (AdGuard no acepta sufijos), con la misma escala que la de
  # Unbound. Ojo: medido en una Pi con 46 clientes, el conjunto de trabajo real
  # cabe en 2 MB, así que esto va sobrado a propósito y no hay que agrandarlo.
  if   (( RAM_MB <= 600  )); then cache=2097152
  elif (( RAM_MB <= 2200 )); then cache=8388608
  elif (( RAM_MB <= 4400 )); then cache=16777216
  else cache=33554432
  fi
  # El límite por cliente solo tiene sentido de cara a internet: en una LAN un
  # móvil sincronizando dispara ráfagas legítimas y 20 q/s las corta. En una VPS
  # es justo lo que impide que te usen de amplificador.
  rl=0; if (( IS_VPS )); then rl=20; fi
}

configure_adguard() {
  detect_adguard; detect_hw
  (( AGH_PRESENT )) || { warn "AdGuard Home no está instalado"; return 1; }
  if (( ! AGH_READY )); then
    warn "AdGuard está instalado pero sin pasar el asistente web."
    warn "Usa «Alta de AdGuard Home» en Nexo DNS para continuar con el asistente local."
    return 1
  fi
  if ! agh_no_client_upstreams; then
    err "AdGuard tiene upstreams por cliente. Revísalos antes de aplicar el upstream único"
    return 1
  fi
  if (( RAM_MB <= 700 )); then
    warn "Solo ${RAM_MB} MB de RAM. AdGuard es un binario Go y gasta 100-150 MB;"
    warn "con Unbound al lado va justo. Pi-hole pesa bastante menos aquí."
  fi

  local cache rl
  agh_profile_limits
  # AdGuard escribe el YAML al parar. Toda edición va después del stop.
  if agh_setup_owned; then agh_stop_setup || return 1; fi
  agh_stop_snapshot || return 1

  # Validar y migrar solo una copia con el propio binario instalado.
  local target work result=0
  target=$(realpath -e -- "$AGH_YAML") || return 1
  work=$(mktemp -d) || return 1
  cp -p -- "$target" "$work/AdGuardHome.yaml" &&
    AGH_YAML="$work/AdGuardHome.yaml" agh_build_profile "$work" "$cache" "$rl" &&
    fw_replace_file "$work/AdGuardHome.yaml" "$target" || result=1
  rm -rf -- "$work"
  (( result == 0 )) || return 1

  agh_remove_setup || return 1
  systemctl start "$AGH_SVC" 2>/dev/null || {
    err "AdGuard Home no se pudo arrancar tras configurarlo"
    return 1
  }
  sleep 3
  systemctl is-active --quiet "$AGH_SVC" || return 1
  ok "AdGuard apuntando a Unbound 127.0.0.1:$UNBOUND_PORT"
  echo "     caché $((cache/1048576)) MB · límite por cliente $rl consultas/s (0 sin límite)"
}

agh_build_profile() {
  local failed=0 cache="$2" rl="$3"
  local -a lan_addresses=()
  agh_lan_addresses lan_addresses || return 1
  agh_validate_config "$AGH_YAML" "$1" && agh_has_admin && agh_no_client_upstreams || return 1
  local web
  web=$(agh_port http address) || { err "No se reconoce http.address de AdGuard"; return 1; }
  valid_port "$PIHOLE_PORT" && valid_port "$UNBOUND_PORT" &&
    [[ "$PIHOLE_PORT" != "$UNBOUND_PORT" && "$web" != "$PIHOLE_PORT" && "$web" != "$UNBOUND_PORT" ]] ||
    { err "Puertos incompatibles entre DNS, web y Unbound"; return 1; }
  if [[ "${txn_agh_fresh:-0}" == 1 && "${setup_mode:-1}" == 1 ]]; then
    agh_set_list dns bind_hosts 127.0.0.1 "${lan_addresses[@]}" || return 1
    agh_set http address "127.0.0.1:$WEB_PORT" || return 1
  else
    local address
    for address in 127.0.0.1 "${lan_addresses[@]}"; do
      agh_ensure_bind "$address" || return 1
    done
  fi
  if [[ ${optimize_filter:-0} == 1 || ${txn_agh_fresh:-0} == 1 ]]; then
    local block=filtering
    if ! grep -q '^filtering:' "$AGH_YAML"; then
      [[ -n $(agh_get dns filtering_enabled) ]] || { err "Esquema de filtrado desconocido"; return 1; }
      block=dns
    fi
    agh_set "$block" protection_enabled true && agh_set "$block" filtering_enabled true || return 1
    if [[ -n $(agh_get dns cache_enabled) ]]; then agh_set dns cache_enabled true || return 1; fi
  fi
  agh_set_list dns upstream_dns "127.0.0.1:$UNBOUND_PORT" || failed=1
  agh_set dns upstream_dns_file '""' || failed=1
  # Sin bootstrap ni fallback: el upstream es una IP local, no hay nada que
  # resolver para llegar a él. Un respaldo público sería una puerta trasera que
  # se saltaría a Unbound —y al filtrado— en cuanto Unbound tosiera.
  agh_put dns bootstrap_dns "  bootstrap_dns: []" || failed=1
  agh_put dns fallback_dns  "  fallback_dns: []"  || failed=1
  agh_set dns enable_dnssec false     || failed=1   # ya valida Unbound
  agh_set dns cache_size "$cache"     || failed=1
  # El suelo nuevo de Unbound no cambia el margen histórico de AdGuard.
  local min_ttl; min_ttl=$(unbound_min_ttl 120)
  agh_set dns cache_ttl_min "$min_ttl" || failed=1
  agh_set dns cache_ttl_max 86400     || failed=1
  agh_set dns cache_optimistic true   || failed=1   # equivale a serve-expired
  agh_set dns refuse_any true         || failed=1   # ANY amplifica x54
  agh_set dns ratelimit "$rl"         || failed=1
  agh_put dns edns_client_subnet \
      "  edns_client_subnet:" \
      "    custom_ip: \"\"" \
      "    enabled: false" \
      "    use_custom: false" || failed=1
  agh_set dns use_private_ptr_resolvers false || failed=1
  agh_put dns local_ptr_upstreams "  local_ptr_upstreams: []" || failed=1
  agh_set dns port "$PIHOLE_PORT"       || failed=1

  if (( failed )); then
    err "No se pudieron aplicar todos los ajustes de AdGuard Home"
    return 1
  fi
  agh_validate_config "$AGH_YAML" "$1" && agh_has_admin
}

# Solo alias RFC1918 de la misma interfaz y subred que la IP seleccionada.
agh_lan_addresses() {
  local -n addresses=$1
  local routes result
  addresses=()
  case "$LISTEN_IP" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) ;;
    *) return 0 ;;
  esac
  routes=$(ip -o -4 addr show scope global) || return 1
  result=$(python3 -I -c '
import ipaddress, sys
ip = ipaddress.IPv4Address(sys.argv[1])
rows = [(p[0], ipaddress.IPv4Interface(p[3])) for p in map(str.split, sys.stdin)
        if len(p) >= 4 and p[2] == "inet"]
dev, net = next(((d, a.network) for d, a in rows if ip == a.ip), (None, None))
if not dev:
    sys.exit("IP LAN ausente de las interfaces locales")
private = [ipaddress.ip_network(c) for c in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
print(" ".join(str(a.ip) for d, a in rows if d == dev and a.ip in net
               and any(a.ip in n for n in private)), end="")
' "$LISTEN_IP" <<<"$routes") || return 1
  read -r -a addresses <<<"$result" && (( ${#addresses[@]} > 0 ))
}

dns_verify_lan() {
  local -a lan=()
  local addr transport answer
  agh_lan_addresses lan || return 1
  for addr in "${lan[@]}"; do
    for transport in +notcp +tcp; do
      answer=$(dns_query "$addr" "$PIHOLE_PORT" example.com A "$transport" +ignore) &&
        [[ $(dns_rcode <<<"$answer") == NOERROR ]] &&
        dns_answer_has_record A 1 <<<"$answer" ||
        { err "Falló la consulta $transport a $addr:$PIHOLE_PORT"; return 1; }
    done
    ok "DNS UDP y TCP en $addr:$PIHOLE_PORT"
  done
}

agh_ensure_bind() {
  # Conservar interfaces, orden y comentarios. Nunca ampliar a 0.0.0.0.
  local inline hosts host
  inline=$(agh_get dns bind_hosts) || return 1
  if [[ -n "$inline" ]]; then
    [[ "$inline" == \[*\] ]] || return 1
    hosts=${inline:1:${#inline}-2}
    hosts=${hosts//,/$'\n'}
  else
    hosts=$(agh_block_list dns bind_hosts) || return 1
  fi
  [[ -n "$hosts" ]] || { err "No se reconoce dns.bind_hosts"; return 1; }
  while IFS= read -r host; do
    host=$(agh_scalar "${host%%#*}")
    case "$host" in "$1"|0.0.0.0) return 0 ;; esac
  done <<<"$hosts"
  if [[ -n "$inline" ]]; then
    agh_set dns bind_hosts "[$1, ${inline:1}"
  else
    # Insertar con el mismo nivel de sangría del primer elemento.
    local line
    line=$(awk '/^[_a-zA-Z]/ { dns=($0 ~ /^dns:/); found=0 }
      dns && /^  bind_hosts:/ { found=1; next }
      found && /^  (  )?- / { print NR; exit }
      found && /^  [a-z]/ { exit }' "$AGH_YAML")
    [[ -n "$line" ]] && sed -i "${line}s/^\( *- \)/\1${1}\n\1/" "$AGH_YAML"
  fi
}

# Punto único: quien llame no necesita saber qué motor hay debajo.
configure_engine() {
  if [[ "$ENGINE" == adguard ]]; then configure_adguard; else configure_pihole; fi
}

# Deja el 53 libre parando y DESHABILITANDO el servicio que lo tenga. Solo
# pararlo no basta: volvería en el siguiente arranque a pelearse por el puerto
# con el motor que acabas de poner.
stop_engine_svc() {
  local svc="$1"
  systemctl cat "$svc" >/dev/null 2>&1 || return 0
  if [[ "$svc" == "$AGH_SVC" && -f "$AGH_YAML" ]]; then
    agh_stop_snapshot || return 1
  else
    systemctl stop "$svc" || return 1
  fi
  systemctl disable "$svc" >/dev/null 2>&1
}

# El subproceso aísla las variables de configuración. El menú las vuelve a
# leer del disco después de cada operación.
dns_transaction() (
  local services="$1" action="$2"; shift 2
  local txn_filter_port="$PIHOLE_PORT" txn_filter_ip="$LISTEN_IP" txn_filter_svc
  local txn_unbound_port="$UNBOUND_PORT"
  txn_filter_svc=$(engine_svc)
  local txn_dir txn_fw=0 txn_fw_changed=0 txn_conf_changed=0 txn_keep_new=0 txn_agh_setup=0 txn_agh_fresh=0
  local txn_resolved=0 resolved_dropin=/etc/systemd/resolved.conf.d/no-stub.conf
  local resolver_conf=/etc/resolv.conf svc
  local -A txn_enabled=() txn_active=() txn_services=() txn_files=()
  local pending
  pending=$(dns_pending)
  if [[ -n "$pending" ]]; then
    err "Revisa la transacción DNS pendiente antes de continuar. Copia: $pending"
    exit 1
  fi
  txn_dir=$(backup_now) || { err "No se pudo guardar una copia previa"; exit 1; }
  info "Copia en $txn_dir"
  for svc in $services; do
    txn_enabled[$svc]=$(systemctl is-enabled "$svc" 2>/dev/null) || true
    txn_active[$svc]=0
    if systemctl is-active --quiet "$svc"; then txn_active[$svc]=1; fi
  done
  if fw_active; then
    mkdir "$txn_dir/firewall" && fw_snapshot "$txn_dir/firewall" || exit 1
    txn_fw=1
  elif [[ -e "$FW_NFT" || -e "$FW_UNIT" || -e "$FW_NFTABLES_DROPIN" ]]; then
    err "El firewall de Nexo está configurado, pero falta su tabla activa. Reaplica el firewall antes de cambiar servicios"
    exit 1
  fi
  # Datos, nunca código. La marca sobrevive a SIGKILL y al reinicio.
  {
    printf '%s %s %s %s %s %s\n' "$action" "$ENGINE" "$txn_filter_port" "$txn_unbound_port" "${txn_filter_ip:--}" "$txn_fw"
    for svc in $services; do
      printf '%s %s %s\n' "$svc" "${txn_active[$svc]}" "${txn_enabled[$svc]:-not-found}"
    done
  } > "$txn_dir/.previous" || exit 1
  # La copia en caliente de AdGuard no sirve para recuperar un corte previo al stop.
  if [[ "$ENGINE" == adguard && "${txn_active[$AGH_SVC]:-0}" == 1 ]]; then
    backup_begin_stop "$txn_dir" || exit 1
  fi
  backup_seal "$txn_dir" && touch "$txn_dir/.pending" && sync -f "$txn_dir" || exit 1
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  trap 'rc=$?; trap "" INT TERM HUP; if (( rc == 0 )) || dns_rollback; then
    backup_finish "$txn_dir" || exit 1
  fi; exit "$rc"' EXIT
  "$action" "$@"
  local rc=$?
  if (( rc == 0 )); then
    backup_prune dns "$txn_dir" || warn "No se pudo completar la retención de copias DNS"
  fi
  exit "$rc"
)

dns_restore_file() {
  local path="$1" previous="$2"
  if [[ -f "$previous" ]]; then
    cp -p -- "$previous" "$path"
  else
    rm -f -- "$path"
  fi
}

dns_restore_enable() {
  local svc="$1" before="$2" current
  systemctl cat "$svc" >/dev/null 2>&1 || return 0
  current=$(systemctl is-enabled "$svc" 2>/dev/null) || true
  [[ "$current" == "$before" ]] && return 0
  case "$current" in
    masked) systemctl unmask "$svc" || return 1 ;;
    masked-runtime) systemctl unmask --runtime "$svc" || return 1 ;;
    enabled) systemctl disable "$svc" || return 1 ;;
    enabled-runtime) systemctl disable --runtime "$svc" || return 1 ;;
  esac
  case "$before" in
    enabled) systemctl enable "$svc" ;;
    enabled-runtime) systemctl enable --runtime "$svc" ;;
    masked) systemctl mask "$svc" ;;
    masked-runtime) systemctl mask --runtime "$svc" ;;
    ''|not-found|disabled|static|indirect|generated|transient) return 0 ;;
    *) return 1 ;;
  esac
}

dns_rollback() {
  local svc path failed=0 firewall_ok=1
  if (( txn_agh_setup )); then
    agh_stop_setup || failed=1
  fi
  for svc in pihole-FTL "$AGH_SVC" unbound; do
    # Stop cancela un auto-restart pendiente, aunque aún no marque active.
    if [[ -v txn_services[$svc] ]] && systemctl cat "$svc" >/dev/null 2>&1; then
      systemctl stop "$svc" || failed=1
    fi
  done
  if (( failed )); then
    err "Reversión incompleta: no se detuvieron todos los servicios. Se mantienen las reglas actuales. Copia en $txn_dir"
    return 1
  fi
  for path in "$UNBOUND_CONF" "$PIHOLE_TOML" "$AGH_YAML"; do
    [[ -v txn_files[$path] ]] || continue
    if [[ "$path" == "$AGH_YAML" && -f "$txn_dir/after-wizard.yaml" ]]; then
      dns_restore_file "$path" "$txn_dir/after-wizard.yaml" || failed=1
      continue
    fi
    if (( txn_keep_new )) && [[ "$path" != "$UNBOUND_CONF" && ! -f "$txn_dir/${path##*/}" ]]; then
      # Se conservan las credenciales y ajustes recién creados por un asistente.
      continue
    fi
    dns_restore_file "$path" "$txn_dir/${path##*/}" || failed=1
  done
  if (( txn_conf_changed )); then
    dns_restore_file "$CONF" "$txn_dir/${CONF##*/}" || failed=1
  fi
  if (( txn_resolved )); then
    dns_restore_file "$resolved_dropin" "$txn_dir/resolved-stub" || failed=1
    if [[ -L "$txn_dir/resolv-link" ]]; then
      cp -aT -- "$txn_dir/resolv-link" "$resolver_conf" || failed=1
    fi
  fi
  if (( txn_agh_setup )); then
    if (( ! txn_agh_fresh && txn_active[$AGH_SVC] )); then
      # Un drop-in residual impediría reactivar un AdGuard ya configurado.
      agh_remove_setup || failed=1
    else
      agh_prepare_setup || failed=1
    fi
  fi
  if (( failed )); then
    err "Reversión incompleta: no se restauró toda la configuración. Se mantienen las reglas actuales. Copia en $txn_dir"
    return 1
  fi
  if (( txn_resolved )) && ! systemctl restart systemd-resolved; then
    err "Reversión incompleta: no arrancó systemd-resolved. Se mantienen las reglas actuales. Copia en $txn_dir"
    return 1
  fi
  if (( txn_fw_changed )) && ! fw_restore_snapshot "$txn_dir/firewall"; then
    failed=1; firewall_ok=0
    err "El filtro se queda detenido hasta recuperar las reglas de protección"
  fi
  for svc in unbound pihole-FTL "$AGH_SVC"; do
    [[ -v txn_services[$svc] ]] || continue
    if [[ "$svc" == "$AGH_SVC" ]] && (( txn_agh_fresh )); then
      # No se reactiva una instalación pendiente aunque conservara credenciales.
      if systemctl cat "$svc" >/dev/null 2>&1; then
        systemctl disable "$svc" || failed=1
      fi
      continue
    fi
    dns_restore_enable "$svc" "${txn_enabled[$svc]}" || failed=1
    if (( txn_active[$svc] )) && { (( firewall_ok )) || [[ "$svc" == unbound ]]; }; then
      systemctl start "$svc" || failed=1
    fi
  done
  if (( ! failed )) && [[ -v txn_services[unbound] && ${txn_active[unbound]:-0} == 1 ]]; then
    if ! dns_wait_ready unbound "$txn_unbound_port" 8; then
      err "No se confirmó Unbound en el puerto anterior $txn_unbound_port"
      failed=1
    fi
  fi
  # Un servicio de tipo simple puede estar activo antes de abrir sus sockets.
  if (( ! failed )) && [[ -v txn_services[$txn_filter_svc] && ${txn_active[$txn_filter_svc]:-0} == 1 ]]; then
    local PIHOLE_PORT="$txn_filter_port" LISTEN_IP="$txn_filter_ip"
    dns_wait_ready "$txn_filter_svc" "$PIHOLE_PORT" 5 || failed=1
    if (( ! failed )); then dns_verify_lan || failed=1; fi
    if (( failed )); then err "No se confirmó el DNS anterior en el puerto $PIHOLE_PORT"; fi
  fi
  if (( failed )); then
    err "Reversión incompleta. Revisa los servicios y la copia en $txn_dir"
    return 1
  else
    warn "Se restauró el estado anterior"
  fi
}

# Reutiliza la reversión de Nexo solo en operaciones de configuración conocidas.
# Altas, cambio de motor y asistente pueden haber creado credenciales nuevas.
dns_recover() (
  local id="$1" action saved_engine txn_filter_port txn_unbound_port txn_filter_ip txn_fw_changed
  local txn_filter_svc txn_dir="$BACKUP_ROOT/$1" svc active enabled path target
  local txn_agh_setup=0 txn_agh_fresh=0 txn_keep_new=0 txn_resolved=0 txn_conf_changed=1
  local -A txn_enabled=() txn_active=() txn_services=() txn_files=()
  [[ "$id" =~ ^[0-9]{8}-[0-9]{6}[.][A-Za-z0-9]{6}$ && ! -L "$txn_dir" &&
     ! -L "$BACKUP_ROOT" && ! -e "$txn_dir/after-wizard.yaml" && ! -L "$txn_dir/after-wizard.yaml" &&
     -f "$txn_dir/.pending" && ! -L "$txn_dir/.pending" ]] || { err "Copia pendiente no válida"; exit 1; }
  backup_valid "$txn_dir" || { err "No se confirmó la integridad de la copia"; exit 1; }
  if [[ -e "$txn_dir/.capturing" || -L "$txn_dir/.capturing" ]]; then
    err "Copia interrumpida antes de confirmar la configuración del servicio. Revisa la configuración actual antes de restaurar"
    exit 1
  fi
  if [[ -e "$txn_dir/network-profile" ]]; then
    err "Recuperación manual desde consola. Revisa NetworkManager y el filtro en $txn_dir"
    exit 1
  fi
  {
    read -r action saved_engine txn_filter_port txn_unbound_port txn_filter_ip txn_fw_changed || exit 1
    while read -r svc active enabled; do
      case "$svc" in unbound|pihole-FTL|AdGuardHome) ;; *) exit 1 ;; esac
      [[ "$active" =~ ^[01]$ && "$enabled" =~ ^[a-z-]+$ ]] || exit 1
      txn_active[$svc]=$active; txn_enabled[$svc]=$enabled; txn_services[$svc]=1
    done
  } < "$txn_dir/.previous"
  case "$action" in
    dns_change_filter_port|dns_change_unbound|dns_change_web_port|dns_optimize|dns_restore_engine_backup|dns_add_adguard_lists) ;;
    *) err "Revisión manual necesaria. Conserva la copia $txn_dir y los datos del asistente"; exit 1 ;;
  esac
  [[ "$saved_engine" == "$ENGINE" && "$txn_fw_changed" =~ ^[01]$ ]] &&
    valid_port "$txn_filter_port" && valid_port "$txn_unbound_port" || exit 1
  if [[ "$txn_filter_ip" == - ]]; then txn_filter_ip=""; else valid_ip "$txn_filter_ip" || exit 1; fi
  txn_filter_svc=$(engine_svc)
  [[ -v txn_services[$txn_filter_svc] ]] || exit 1
  target="$PIHOLE_TOML"
  if [[ "$ENGINE" == adguard ]]; then target="$AGH_YAML"; fi
  txn_files[$target]=1
  if [[ -v txn_services[unbound] ]]; then txn_files[$UNBOUND_CONF]=1; fi
  for path in "$CONF" "${!txn_files[@]}"; do
    [[ -f "$txn_dir/${path##*/}" && ! -L "$path" ]] || { err "Revisa manualmente $path"; exit 1; }
  done
  if (( txn_fw_changed )); then
    [[ -f "$txn_dir/firewall/complete" ]] && nft -c -f "$txn_dir/firewall/rollback.nft" || exit 1
  elif fw_active; then
    err "El estado del cortafuegos ha cambiado. Revisa la copia antes de continuar"
    exit 1
  fi
  warn "Se recuperarán $action, los servicios afectados, los ajustes y las reglas guardadas en $txn_dir"
  yes_no "¿Restaurar el estado anterior? Se interrumpirá el DNS" || exit 1
  dns_rollback && backup_finish "$txn_dir"
)

dns_touch_service() {
  txn_services[$1]=1
  if [[ -n "${2:-}" ]]; then txn_files[$2]=1; fi
}

dns_touch_engine() {
  if [[ "$ENGINE" == adguard ]]; then
    dns_touch_service "$AGH_SVC"
    # Si estaba activo, la copia restaurable se registra tras agh_stop_snapshot.
    if (( ! txn_active[$AGH_SVC] )); then txn_files[$AGH_YAML]=1; fi
  else
    dns_touch_service pihole-FTL "$PIHOLE_TOML"
  fi
}

dns_restore_activity() {
  local svc
  for svc in "$@"; do
    if [[ -v txn_services[$svc] ]] && (( ! txn_active[$svc] )); then
      systemctl stop "$svc" || return 1
    fi
  done
}

dns_save_conf() {
  txn_conf_changed=1
  save_conf
}

dns_apply_engine() {
  dns_touch_engine
  configure_engine || return 1
  dns_verify_engine "$PIHOLE_PORT"
}

dns_verify_engine() {
  local port="$1"
  if ! dns_wait_ready "$(engine_svc)" "$port" 5; then
    err "$(engine_name) no resuelve en el puerto $port"
    return 1
  fi
}

dns_prepare_firewall_port() {
  (( txn_fw )) || return 0
  txn_fw_changed=1
  fw_prepare_port_change "$@"
}

dns_finish_firewall() {
  (( txn_fw_changed )) || return 0
  install_firewall_quiet
}

dns_prepare_engine_firewall() {
  (( txn_fw )) || return 0
  local target="$1" ENGINE="$ENGINE" FW_PENDING_TCP="" FW_PENDING_UDP=""
  if [[ "$target" == adguard && ! -f "$AGH_YAML" ]]; then
    # Asistente todavía sin configurar: no existe http.address que leer. Se
    # cubren el 3000 y los puertos habituales hasta que termine.
    if [[ "${setup_mode:-1}" == 1 ]]; then
      FW_PENDING_TCP="$WEB_PORT"
    else
      FW_PENDING_TCP="3000,80,443,8080,8443"
    fi
  else
    # Los puertos deben calcularse con el motor DESTINO. Con el anterior, un
    # cambio Pi-hole → AdGuard preparaba el firewall del que se va y dejaba el
    # panel del nuevo sin cubrir hasta el paso final.
    ENGINE="$target"
    engine_fw_ports || return 1
    FW_PENDING_TCP="$FW_TCP"; FW_PENDING_UDP="$FW_UDP"
  fi
  txn_fw_changed=1
  install_firewall_quiet prepare
}

dns_prepare_resolved() {
  [[ "$PIHOLE_PORT" == 53 ]] && resolved_conflicts || return 0
  warn "systemd-resolved está ocupando el puerto 53."
  yes_no "¿Desactivo solo el stub de systemd-resolved?" || return 1
  if [[ -e "$resolved_dropin" ]]; then
    cp -p -- "$resolved_dropin" "$txn_dir/resolved-stub" || return 1
  fi
  if [[ -L "$resolver_conf" ]]; then
    cp -a -- "$resolver_conf" "$txn_dir/resolv-link" || return 1
  fi
  txn_resolved=1
  fix_resolved "$resolved_dropin" "$resolver_conf"
}

dns_read_engine_web_port() {
  local address
  if [[ "$ENGINE" == adguard ]]; then
    # Sin http.address legible se conserva WEB_PORT, como antes: el firewall
    # cubre los puertos habituales y una activación ya aplicada no se rompe.
    address=$(agh_port http address) || return 0
    WEB_PORT="$address"
    return 0
  fi
  address=$(ph_get webserver.port) || return 1
  address=${address%%,*}
  address=${address##*:}
  address=${address//\"/}
  address=${address#+}
  address=${address%%[^0-9]*}
  if valid_port "$address"; then WEB_PORT="$((10#$address))"; fi
}

# Las URLs y los SHA-256 se revisan juntos (docs/integridad-instaladores.md).
installer_pin() {
  case "$1" in
    pihole) printf '%s %s\n' \
      'https://raw.githubusercontent.com/pi-hole/pi-hole/f961c0b318cbfdb2e3e628e2f60c35952a915968/automated%20install/basic-install.sh' \
      '755d4fe51cdfa29352df9e172f950acbe4da1d0a497ed9f3ba6e72c4c4bc29ba' ;;
    adguard) printf '%s %s\n' \
      'https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/7c3f460f922741e5482748d1cfa09d2bee9623f1/scripts/install.sh' \
      '717e17eebc6e1c2a116c693d0bce15b69b2c99a105879db0abdbba25c34f0697' ;;
    tailscale) printf '%s %s\n' \
      'https://raw.githubusercontent.com/tailscale/tailscale/6384c5362f1e90bed038436d28f586fb14d2954b/scripts/installer.sh' \
      '361bef21cb4bd5d6a5d09d00863231dec9da07a0d17a8cd9f39bc55e62628558' ;;
    *) return 1 ;;
  esac
}

fetch_and_run_installer() (   # $1 proveedor · $2... argumentos
  local provider="$1" url expected f hash
  shift
  if ! IFS=' ' read -r url expected < <(installer_pin "$provider") ||
     [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]]; then
    err "No hay un instalador aprobado para $provider"
    return 1
  fi
  f=$(mktemp) || { err "No se pudo crear un fichero temporal"; return 1; }
  trap 'rm -f -- "$f"' EXIT
  if ! curl --disable --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 \
       --connect-timeout 10 --max-time 120 -o "$f" "$url"; then
    err "No se pudo descargar el instalador de $provider"
    return 1
  fi
  if ! hash=$(sha256sum < "$f") || [[ "${hash%% *}" != "$expected" ]]; then
    err "Falló la verificación SHA-256 del instalador de $provider"
    return 1
  fi
  if ! bash -n -- "$f"; then
    err "El instalador de $provider tiene errores de sintaxis"
    return 1
  fi
  info "SHA-256 verificado para $provider: $expected"
  bash -- "$f" "$@"
)

agh_choose_setup() {
  # El modo local del llamador se usa también al preparar el firewall.
  local preferred=2
  local -a lan=()
  if [[ -e "$AGH_YAML" || -L "$AGH_YAML" ]]; then
    err "YAML existente sin administrador verificable. Revisa $AGH_YAML. No se sobrescribe."
    pause; return 1
  fi
  info "Falta crear el administrador. El asistente solo escucha en 127.0.0.1:3000."
  if need python3 && agh_lan_addresses lan && (( ${#lan[@]} )); then
    preferred=1
    info "1) Crear administrador aquí (terminal, contraseña oculta, panel web local)"
  else
    info "El alta por terminal requiere Python 3 y una IPv4 privada local."
  fi
  info "2) Asistente web local por túnel SSH"
  info "0) Cancelar"
  setup_mode=$(ask "Alta [$preferred]:" "$preferred")
  case "$setup_mode" in
    1) [[ "$preferred" == 1 ]] || { err "Alta por terminal no disponible"; pause; return 1; } ;;
    2) info "Ten preparada otra terminal para el túnel SSH." ;;
    *) setup_mode=0 ;;
  esac
}

install_adguard() {
  local setup_mode=1
  clear_screen; step "Instalar AdGuard Home"
  detect_adguard; detect_pihole
  if (( AGH_PRESENT && AGH_READY )) && ! agh_setup_owned; then
    ok "AdGuard Home ya está instalado${AGH_VER:+ ($AGH_VER)}"
    pause; return 0
  fi
  if (( ! AGH_PRESENT )); then
    info "Se instalará AdGuard Home en $AGH_DIR con el instalador oficial."
  else
    info "AdGuard Home ya está instalado. Se reutilizará el binario."
  fi
  if (( ! AGH_READY )); then
    agh_choose_setup || return 1
    [[ "$setup_mode" != 0 ]] || return 0
    warn "Durante el alta se interrumpe el DNS. DNS $PIHOLE_PORT · web $WEB_PORT."
  fi
  if (( PH_MAJOR > 0 )); then
    warn "Pi-hole está instalado y solo uno de los dos puede tener el puerto 53."
    warn "Pi-hole NO se desinstala: se para y se deshabilita, y puedes volver"
    warn "a él cuando quieras desde el panel."
    echo
  fi
  yes_no "¿Continuar y activar AdGuard Home con Unbound?" || { info "Cancelado"; pause; return 0; }
  local result=0
  dns_transaction "unbound pihole-FTL $AGH_SVC" dns_install_adguard || result=$?
  pause
  return "$result"
}

dns_install_adguard() {
  dns_prepare_adguard_setup || return 1
  dns_prepare_engine_firewall adguard && dns_prepare_resolved || return 1
  ENGINE=adguard
  dns_install_filter || return 1
  dns_activate_engine || return 1
  ok "AdGuard Home listo"
  agh_panel_address
  echo "  DNS       : $LISTEN_IP:$PIHOLE_PORT → Unbound 127.0.0.1#$UNBOUND_PORT"
}

agh_panel_address() {
  local address
  address=$(agh_get http address) || return 1
  address=$(agh_scalar "$address")
  echo "  Panel web : http://${address/0.0.0.0:/$LISTEN_IP:}"
  if [[ "$address" == 127.0.0.1:* ]]; then
    info "Desde tu PC: ssh -N -L 127.0.0.1:8300:127.0.0.1:$WEB_PORT usuario@$LISTEN_IP"
    info "Abre http://127.0.0.1:8300 con el túnel activo."
  fi
}

agh_terminal_setup() { agh_local_api setup; }

agh_local_api() {
  local action="$1" service="$AGH_SVC" web
  case "$action" in
    setup) service="$AGH_SETUP_SVC"; web="$WEB_PORT" ;;
    refresh|status)
      web=$(agh_port http address) || { err "No se reconoce el puerto web de AdGuard"; return 1; }
      systemctl is-active --quiet "$service" || { err "AdGuard no está activo"; return 1; } ;;
    *) return 2 ;;
  esac
  # Solo se guarda el resumen numérico. Contraseña en el terminal, nunca en argv ni en disco.
  python3 -I - "$PIHOLE_PORT" "$web" "$service" "$action" /run/nexo-dns-adguard-lists.json <<'PY'
import base64, getpass, http.client, json, os, re, subprocess, sys, tempfile, time, warnings
from datetime import datetime, timedelta, timezone

warnings.simplefilter("error", getpass.GetPassWarning)
dns_port, web, service, action, report = sys.argv[1:]
port = 3000 if action == "setup" else int(web)
host = "127.0.0.1"


def request(method, path, data=None):
    conn = http.client.HTTPConnection(host, port, timeout=20)
    try:
        conn.connect()
        # Comprobar el extremo servidor de cada conexión antes de enviar datos.
        pid = subprocess.check_output(["systemctl", "show", "--property=MainPID", "--value",
                                       service], text=True, timeout=5).strip()
        peer = "%s:%d" % (host, conn.sock.getsockname()[1])
        sockets = subprocess.check_output(["ss", "-tnpH"], text=True, timeout=5)
        if not pid.isdecimal() or int(pid) <= 0 or not any(
            row[3:5] == ["%s:%d" % (host, port), peer] and re.search(r"pid=" + pid + r"[,)]", line)
            for line in sockets.splitlines() for row in [line.replace("[::ffff:127.0.0.1]", host).split()]
        ):
            sys.exit("No se pudo autenticar el proceso local de AdGuard.")
        headers = {"Content-Type": "application/json"}
        if action != "setup":
            headers["Authorization"] = "Basic " + base64.b64encode((user + ":" + password).encode()).decode()
        conn.request(method, "/control/" + path, json.dumps(data).encode() if data is not None else None, headers)
        response = conn.getresponse()
        if response.status != 200:
            sys.exit("AdGuard respondió HTTP %d. Operación sin verificar." % response.status)
        if action == "setup":
            return
        raw = response.read(1048577)
        if len(raw) > 1048576:
            raise ValueError
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError
        return result
    finally:
        conn.close()


def number(value):
    if type(value) is not int or value < 0:
        raise ValueError
    return value


def lists():
    status = request("GET", "filtering/status")
    rows = status["filters"]
    if not isinstance(rows, list):
        raise ValueError
    hours = number(status["interval"])
    now = datetime.now(timezone.utc)
    active = stale = unknown = rules = last = 0
    for entry in rows:
        if type(entry["enabled"]) is not bool:
            raise ValueError
        if not entry["enabled"]:
            continue
        active += 1
        rules += number(entry["rules_count"])
        try:
            stamp = re.sub(r"\.(\d+)", lambda m: "." + m[1][:6].ljust(6, "0"), entry["last_updated"])
            when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            if not when.tzinfo or when.year < 1970 or when > now:
                raise ValueError
            last = max(last, int(when.timestamp()))
            if hours and now - when > timedelta(hours=hours):
                stale += 1
        except (KeyError, TypeError, ValueError, OverflowError):
            unknown += 1
    return dict(active=active, disabled=len(rows) - active, stale=stale, unknown=unknown,
                rules=rules, latest=last, checked=int(time.time()), interval=hours)


def publish(summary):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(report))
    try:
        with os.fdopen(fd, "w") as dest:
            json.dump(summary, dest)
        os.replace(tmp, report)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


lists_verified = False
try:
    if action != "setup":
        # Una lectura fallida no debe dejar vigente un informe anterior.
        try:
            os.unlink(report)
        except FileNotFoundError:
            pass
    print("Usuario administrador: ", end="", flush=True)
    with open("/dev/tty", encoding="utf-8") as tty:
        user = tty.readline().strip()
    password = getpass.getpass("Contraseña de AdGuard: ")
    if not user or ":" in user or not password:
        sys.exit("Se requieren usuario y contraseña en la terminal local.")
    if action == "setup":
        if password != getpass.getpass("Repite la contraseña: "):
            sys.exit("Las contraseñas no coinciden.")
        request("POST", "install/configure", {"username": user, "password": password, "language": "es",
                "dns": {"ip": host, "port": int(dns_port)}, "web": {"ip": host, "port": int(web)}})
    else:
        before = after = lists()
        if action == "refresh":
            reply = request("POST", "filtering/refresh", {"whitelist": False, "force": False})
            updated = number(reply["updated"])
            after = lists()
            print("Actualizadas: %d" % updated if updated else "Sin cambios informados por AdGuard")
            print("Reglas activas según la API: %d → %d" % (before["rules"], after["rules"]))
        print("Activas: {active} · Desactivadas: {disabled} · Fuera de intervalo: {stale} · Sin fecha: {unknown}".format(**after))
        try:
            publish(after)
            lists_verified = True
        except OSError:
            print("No se pudo guardar el resumen para el panel.")
        if action == "status":
            stats = request("GET", "stats")
            print("Ventana de AdGuard · Consultas: %d · Bloqueadas: %d" %
                  (number(stats["num_dns_queries"]), number(stats["num_blocked_filtering"])))
except (Exception, KeyboardInterrupt):
    sys.exit("Operación sin verificar. Comprueba la terminal y la API local de AdGuard.")
finally:
    if action != "setup" and not lists_verified:
        try:
            publish({"failed": int(time.time())})
        except OSError:
            pass
PY
}

dns_adguard_wizard() {
  if (( AGH_READY )); then return 0; fi
  agh_setup_owned && agh_setup_effective || { err "No está preparada la protección del asistente de AdGuard"; return 1; }
  if [[ -e "$AGH_YAML" || -L "$AGH_YAML" ]]; then
    err "El asistente necesita partir sin $AGH_YAML; no se sobrescribe"
    return 1
  fi
  if [[ "${setup_mode:-1}" == 1 ]]; then
    local -a initial_lan=()
    agh_lan_addresses initial_lan && (( ${#initial_lan[@]} )) ||
      { err "Para el alta automática selecciona una IP privada de la LAN (opción 6)"; return 1; }
  fi
  if [[ "$PIHOLE_PORT" == "$UNBOUND_PORT" || "$PIHOLE_PORT" == "$WEB_PORT" ||
        "$WEB_PORT" == "$UNBOUND_PORT" || "$PIHOLE_PORT" == 3000 ]] ||
     port_taken_by_other 3000 '^$' || port_taken_by_other "$PIHOLE_PORT" '^$' ||
     port_taken_by_other "$WEB_PORT" '^$'; then
    err "Conflicto entre los puertos DNS, Unbound, web o asistente (3000)"
    return 1
  fi
  systemd-run --unit="$AGH_SETUP_SVC" --collect --property=Type=exec \
    --property=RuntimeMaxSec=30min \
    --working-directory="$AGH_DIR" "$AGH_BIN" -w "$AGH_DIR" -c "$AGH_YAML" \
    --web-addr 127.0.0.1:3000 || return 1
  local attempt
  for (( attempt=0; attempt<10; attempt++ )); do
    agh_setup_socket_local && break
    sleep 1
  done
  (( attempt < 10 )) || { err "No se verificó la escucha local del asistente"; return 1; }
  if [[ "${setup_mode:-1}" == 1 ]]; then
    step "Crear administrador de AdGuard en esta terminal"
    agh_terminal_setup || return 1
  else
    step "Asistente web de AdGuard"
    echo "    1) En el servidor, abre http://127.0.0.1:3000"
    echo "       Desde tu PC, abre primero este túnel (ajusta usuario y servidor):"
    echo "       ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:3000:127.0.0.1:3000 usuario@$LISTEN_IP"
    echo "       Después abre http://127.0.0.1:3000 en el navegador de tu PC."
    echo "    2) Escoge la escucha DNS y el puerto $PIHOLE_PORT"
    echo "    3) Escoge el puerto web $WEB_PORT y crea tu usuario"
    echo "    Por seguridad el asistente se detiene solo a los 30 minutos."
    yes_no "¿Terminaste el asistente y creaste el usuario?" || return 1
  fi
  agh_stop_setup || return 1
  detect_adguard
  if (( ! AGH_READY )); then
    err "AdGuard aún no tiene un usuario con credenciales válidas"
    return 1
  fi
  if ! cp -p -- "$AGH_YAML" "$txn_dir/after-wizard.yaml"; then
    unset 'txn_files[$AGH_YAML]'
    rm -f -- "$txn_dir/after-wizard.yaml"
    return 1
  fi
}

# ═════════════════════════════════════════════════════════ CAMBIO DE MOTOR ═════
switch_engine() {
  clear_screen; step "Cambiar motor de filtrado"
  detect_pihole; detect_adguard
  local target cur_n tgt_n prev="$ENGINE"
  target=$(other_engine); cur_n=$(engine_name)
  ENGINE="$target"; tgt_n=$(engine_name); ENGINE="$prev"

  echo "  Ahora mismo    : ${BLD}$cur_n${NC}"
  echo "  Se cambiaría a : ${BLD}$tgt_n${NC}"
  echo
  if [[ "$target" == adguard ]] && (( ! AGH_PRESENT || ! AGH_READY )); then
    info "Continuamos con la opción 18 para instalar o completar AdGuard Home."
    install_adguard
    return $?
  fi
  if ! engine_installed "$target"; then
    err "$tgt_n no está instalado."
    echo "  Instálalo con:  ${BLD}sudo bash $0 install${NC}"
    pause; return 1
  fi
  warn "Los dos comparten el puerto $PIHOLE_PORT, así que el actual se para y se"
  warn "deshabilita. No se desinstala nada y se puede volver cuando quieras."
  echo
  yes_no "¿Cambiar a $tgt_n?" || return 0

  local result=0
  dns_transaction "unbound pihole-FTL $AGH_SVC" dns_switch_engine "$target" || result=$?
  pause
  return "$result"
}

dns_switch_engine() {
  local target="$1" old_svc
  dns_prepare_engine_firewall "$target" || return 1
  old_svc=$(engine_svc)
  dns_touch_service "$old_svc"
  stop_engine_svc "$old_svc" || return 1
  ENGINE="$target"
  if [[ "$target" == adguard ]] && agh_setup_owned; then
    # La activación retira la protección antes de guardar la configuración.
    txn_agh_setup=1
  fi
  dns_activate_engine || return 1
  ok "Motor activo: $(engine_name)"
}

dns_activate_engine() {
  if [[ $(systemctl is-enabled unbound 2>/dev/null) != enabled ]]; then
    dns_touch_service unbound
    systemctl enable unbound && [[ $(systemctl is-enabled unbound) == enabled ]] || return 1
  fi
  if ! systemctl is-active --quiet unbound; then
    dns_touch_service unbound
    systemctl start unbound || return 1
  fi
  # Pi-hole necesita fijar dns.port antes de que configure_engine lo reinicie.
  dns_touch_engine
  if [[ "$ENGINE" == pihole ]]; then ph_set dns.port "$PIHOLE_PORT" || return 1; fi
  dns_apply_engine || return 1
  dns_read_engine_web_port || return 1
  local active other=pihole-FTL
  active=$(engine_svc)
  [[ "$ENGINE" == adguard ]] || other="$AGH_SVC"
  systemctl enable "$active" && [[ $(systemctl is-enabled "$active") == enabled ]] || return 1
  if systemctl is-active --quiet "$other" || [[ $(systemctl is-enabled "$other" 2>/dev/null) == enabled ]]; then
    err "El motor anterior sigue activo o habilitado: $other"
    return 1
  fi
  dns_healthy "$UNBOUND_PORT" || { err "Unbound no resuelve en $UNBOUND_PORT"; return 1; }
  dns_finish_firewall && dns_verify_lan && dns_save_conf
}

sysctl_dns_matches() {
  local value
  value=$(sysctl -n net.core.rmem_max) && [[ "$value" == 4194304 ]] &&
    value=$(sysctl -n net.core.wmem_max) && [[ "$value" == 4194304 ]] &&
    value=$(sysctl -n net.core.netdev_max_backlog) && [[ "$value" == 2048 ]]
}

sysctl_dns_profile() {
  cat <<'EOF'
# Buffers UDP para Unbound.
net.core.rmem_max = 4194304
net.core.wmem_max = 4194304
net.core.netdev_max_backlog = 2048
EOF
}

sysctl_dns_current() {
  [[ -f "$SYSCTL_DNS" && ! -L "$SYSCTL_DNS" ]] &&
    sysctl_dns_profile | cmp -s - "$SYSCTL_DNS" && sysctl_dns_matches
}

apply_sysctl_dns() {
  local tmp
  tmp=$(mktemp "$SYSCTL_DNS.XXXXXX") || return 1
  sysctl_dns_profile > "$tmp" || { rm -f -- "$tmp"; return 1; }
  if ! chmod 644 "$tmp" || ! mv -fT -- "$tmp" "$SYSCTL_DNS"; then
    rm -f -- "$tmp"
    return 1
  fi
  sysctl -q -p "$SYSCTL_DNS" && sysctl_dns_matches
}

# ══════════════════════════════════════════════════════════ INSTALACIÓN ════════
install_menu_shortcuts() {
  local directory="${1:-/usr/local/bin}" source="${2:-${BASH_SOURCE[0]}}"
  local target="$directory/menu" alias_path="$directory/menú" staged alias_created=0
  if [[ ! -f "$source" ]]; then
    err "Para instalar el menú, ejecuta nexo-dns.sh desde un archivo local"
    return 1
  fi
  if [[ -e "$target" || -L "$target" ]]; then
    if [[ ! -f "$target" || -L "$target" || $(stat -c '%u' -- "$target") != "$EUID" ]] ||
       [[ $(sed -n '2p' "$target") != '# Gestionado por Nexo DNS como comando de menú.' ]]; then
      err "Ya existe un comando ajeno a Nexo DNS en $target"
      return 1
    fi
  fi
  if [[ -e "$alias_path" || -L "$alias_path" ]]; then
    if [[ ! -L "$alias_path" || $(stat -c '%u' -- "$alias_path") != "$EUID" ||
          $(readlink -- "$alias_path") != menu ]]; then
      err "Ya existe un comando ajeno a Nexo DNS en $alias_path"
      return 1
    fi
  fi
  [[ -d "$directory" ]] || install -d -- "$directory" || return 1
  staged=$(mktemp "$directory/.nexo-menu.XXXXXXXX") || return 1
  if ! install -m 0755 -- "$source" "$staged" || ! bash -n "$staged"; then
    rm -f -- "$staged"
    return 1
  fi
  if [[ ! -L "$alias_path" ]]; then
    if ! ln -sT -- menu "$alias_path"; then
      rm -f -- "$staged"
      return 1
    fi
    alias_created=1
  fi
  if ! mv -fT -- "$staged" "$target"; then
    rm -f -- "$staged"
    if (( alias_created )); then rm -f -- "$alias_path"; fi
    return 1
  fi
  if [[ "$directory" == /usr/local/bin ]] &&
     { [[ $(type -P menu) != "$target" ]] || [[ $(type -P menú) != "$alias_path" ]]; }; then
    warn "Abre el panel con sudo /usr/local/bin/menu si otro comando tiene prioridad"
  else
    ok "Panel disponible con sudo menú o sudo menu"
  fi
}

do_install() {
  clear_screen; splash
  step "Instalación del DNS privado"
  detect_os; detect_hw; detect_platform; detect_engine

  # El filtro se elige aquí, antes que nada: es lo que cambia todo lo demás.
  # Si ya hay uno instalado se propone ese, para no romper lo que hay.
  echo
  echo "  ${BLD}¿Qué filtro quieres?${NC} Unbound va detrás de los dos por igual."
  echo "    ${NUM}1${NC}) ${PH}Pi-hole${NC}       — más listas, panel clásico, gravity"
  echo "    ${NUM}2${NC}) ${AG}AdGuard Home${NC}  — DNS cifrado propio, reglas por cliente"
  echo
  local pick def=1 target setup_mode=1
  [[ "$ENGINE" == adguard ]] && def=2
  pick=$(ask "Opción [1-2]:" "$def")
  case "$pick" in
    2) target=adguard ;;
    *) target=pihole ;;
  esac
  if [[ "$target" == adguard ]] && (( ! AGH_READY )); then
    agh_choose_setup || return 1
    [[ "$setup_mode" != 0 ]] || return 0
  fi
  local ENAME ECOLOR
  ENAME=$(ENGINE="$target" engine_name); ECOLOR=$(ENGINE="$target" engine_color)

  echo
  echo "  Sistema : $OS_NAME"
  echo "  Equipo  : $MODEL · ${RAM_MB} MB · $CORES núcleos"
  echo "  Entorno : $PLATFORM"
  echo "  IP      : $LISTEN_IP"
  echo "  Filtro  : $ECOLOR${ENAME}${NC}"
  echo "  Puertos : DNS $PIHOLE_PORT · Unbound $UNBOUND_PORT · Web $WEB_PORT"
  if (( IS_VPS )); then
    echo
    warn "Esto es una máquina expuesta a internet, no una Raspberry en casa."
    warn "Al terminar hay que cerrar el DNS al mundo, o cualquiera podrá usarlo"
    warn "para amplificar ataques. Se ofrecerá al final."
  fi
  echo
  yes_no "¿Continuar?" || { info "Cancelado"; pause; return; }

  local result=0
  dns_transaction "unbound pihole-FTL $AGH_SVC" dns_install "$target" || result=$?
  if (( result != 0 )); then pause; return "$result"; fi
  load_conf
  apply_sysctl_dns || { warn "DNS instalado. No se pudo comprobar sysctl"; result=1; }
  install_menu_shortcuts /usr/local/bin "${BASH_SOURCE[0]}" || warn "Puedes abrir el panel con sudo bash $0"

  if (( IS_VPS )); then
    step "Cerrar el DNS a internet"
    warn "En una VPS no hay router al que apuntar: se llega por Tailscale."
    warn "Y hay que cerrar el 53 al mundo antes de que lo encuentre un escáner."
    echo
    if ! fw_active; then
      if yes_no "¿Pongo el cortafuegos ahora? (recomendado)"; then
        install_firewall || return 1
      fi
    else
      ok "El cortafuegos de nexo-dns ya está puesto"
    fi
    echo
    info "Para usarlo desde tus equipos:"
    echo "    1) ${BLD}sudo bash $0${NC} → Tailscale → Instalar, y luego ${BLD}sudo tailscale up${NC}"
    echo "    2) En login.tailscale.com/admin/dns pon esta máquina como"
    echo "       nameserver global y marca «Override local DNS»"
  else
    warn "En el DHCP de tu router pon $LISTEN_IP como único DNS para los clientes."
  fi
  pause
  return "$result"
}

dns_install() {
  local target="$1"
  step "1/4 · Paquetes"
  dns_touch_service unbound
  apt-get update -y || warn "apt-get update falló, sigo"
  apt-get install -y unbound dnsutils curl ca-certificates ethtool \
    || { err "No se pudieron instalar los paquetes"; return 1; }
  ok "Paquetes listos"

  step "2/4 · Unbound"
  dns_touch_service unbound "$UNBOUND_CONF"
  write_unbound_conf && apply_unbound || return 1

  step "3/4 · Preparar el filtro"
  if [[ "$target" == adguard ]]; then dns_prepare_adguard_setup || return 1; fi
  dns_prepare_engine_firewall "$target" && dns_prepare_resolved || return 1
  ENGINE="$target"
  dns_install_filter || return 1

  step "4/4 · Enlazar $(engine_name) con Unbound"
  systemctl enable unbound && dns_activate_engine || return 1
  ok "Instalación terminada"
  if [[ "$ENGINE" == adguard ]]; then
    agh_panel_address
  else
    echo "  Panel web : http://$LISTEN_IP:$WEB_PORT/admin"
  fi
  echo "  DNS       : $LISTEN_IP:$PIHOLE_PORT → Unbound 127.0.0.1#$UNBOUND_PORT"
}

dns_install_filter() {
  local other_svc=pihole-FTL
  if [[ "$ENGINE" == pihole ]]; then other_svc="$AGH_SVC"; fi
  txn_keep_new=1
  if [[ "$ENGINE" == adguard ]]; then
    dns_touch_engine
    if (( ! AGH_PRESENT )); then
      # El instalador registra e intenta iniciar la unidad. La condición la
      # mantiene inactiva mientras existe el drop-in, incluso tras reiniciar.
      agh_setup_owned || return 1
      fetch_and_run_installer adguard -v || { err "Falló la instalación de AdGuard Home"; return 1; }
      detect_adguard
    fi
    (( AGH_PRESENT )) || { err "No aparece el binario de AdGuard Home"; return 1; }
  fi
  # El instalador necesita resolver nombres. Mantener el DNS anterior hasta
  # tener el binario, con la unidad nueva bloqueada por el drop-in.
  if systemctl cat "$other_svc" >/dev/null 2>&1; then
    dns_touch_service "$other_svc"
    stop_engine_svc "$other_svc" || return 1
  fi
  if [[ "$ENGINE" == adguard ]]; then
    dns_adguard_wizard
  else
    if ! need pihole; then
      warn "El instalador oficial de Pi-hole es interactivo."
      dns_touch_engine
      fetch_and_run_installer pihole || { err "Falló la instalación de Pi-hole"; return 1; }
    fi
    detect_pihole
    (( PH_MAJOR >= 6 )) || { err "Se necesita Pi-hole v6"; return 1; }
  fi
}

# ═══════════════════════════════════════════════════════ CAMBIO DE PUERTOS ═════
change_unbound_port() {
  clear_screen; step "Puerto de Unbound"
  echo "  Actual: ${BLD}$UNBOUND_PORT${NC}   ·   $(engine_name) usa el $PIHOLE_PORT"
  local np result=0
  np=$(ask "Nuevo puerto para Unbound:")
  valid_port "$np" || { err "Puerto inválido"; pause; return 1; }
  dns_transaction "unbound $(engine_svc)" dns_change_unbound "$((10#$np))" || result=$?
  pause
  return "$result"
}

# Solo admitimos el destino único que gestiona Nexo. Una lista especial, un
# fichero o un destino por cliente exigen revisar el perfil por separado.
agh_target_line() {
  valid_port "$1" && agh_no_client_upstreams || return 1
  # Solo la forma de bloque que escribe AdGuard. Una línea en blanco o un
  # comentario no terminan una lista. Ante claves repetidas no se toca el YAML.
  awk -v target="127.0.0.1:$1" '
    /^[[:space:]]*(#|$)/ { next }
    { sub(/[[:space:]]+#.*$/, ""); sub(/[[:space:]]+$/, "") }
    /^[^[:space:]-]/ {
      dns=($0=="dns:"); if (dns) sections++
      if (!dns && $0 ~ /^["\047]?dns["\047]?[[:space:]]*:/) bad=1
      key=""; next
    }
    !dns { next }
    /^  [^[:space:]-]/ {
      if ($0 !~ /^  [a-zA-Z_][a-zA-Z_0-9]*:/) bad=1
      key=$1
      if (key=="upstream_dns:" && (++up>1 || NF!=1)) bad=1
      if (key=="fallback_dns:" && (++fb>1 || $0 !~ /^  fallback_dns:([ ]*\[\])?$/)) bad=1
      if (key=="upstream_dns_file:" && (++file>1 || $0 !~ /^  upstream_dns_file:([ ]*(""|\047\047))?$/)) bad=1
      next
    }
    key=="fallback_dns:" || key=="upstream_dns_file:" { bad=1 }
    key=="upstream_dns:" {
      if (line || $0 !~ /^  (  )?- +/) bad=1
      sub(/^  (  )?- +/, "")
      if ($0!=target && $0!="\"" target "\"" && $0!="\047" target "\047") bad=1
      line=NR
    }
    END { if (bad || sections!=1 || !line) exit 1; print line }
  ' "$AGH_YAML"
}

agh_local_target() { agh_target_line "$1" >/dev/null; }

# El validador puede migrar el YAML y escribir en su directorio de trabajo.
agh_replace_checked() {
  local staged="$1" target="$2" validation_dir="$txn_dir/validate-adguard"
  mkdir -- "$validation_dir" &&
    cp -p -- "$staged" "$validation_dir/AdGuardHome.yaml" &&
    AGH_YAML="$validation_dir/AdGuardHome.yaml" agh_validate_config "$validation_dir/AdGuardHome.yaml" "$validation_dir" || return 1
  dns_touch_service "$AGH_SVC" "$AGH_YAML"
  fw_replace_file "$staged" "$target"
}

agh_change_upstream_port() {
  local old="$1" target line staged="$txn_dir/upstream.yaml"
  dns_touch_engine
  agh_stop_snapshot && line=$(agh_target_line "$old") ||
    { err "No se pudo confirmar el destino local al detener AdGuard"; return 1; }
  target=$(realpath -e -- "$AGH_YAML") && cp -p -- "$target" "$staged" &&
    sed "${line}s/127[.]0[.]0[.]1:$old/127.0.0.1:$UNBOUND_PORT/" "$target" > "$staged" &&
    AGH_YAML="$staged" agh_local_target "$UNBOUND_PORT" &&
    agh_replace_checked "$staged" "$target" &&
    systemctl start "$AGH_SVC" && dns_verify_engine "$PIHOLE_PORT"
}

dns_change_unbound() {
  local np="$1" src="${2:-}" old="$UNBOUND_PORT" svc
  svc=$(engine_svc)
  if [[ "$np" != "$old" ]]; then
    if [[ "$np" == "$PIHOLE_PORT" || "$np" == "$WEB_PORT" ]] || port_taken_by_other "$np" unbound; then
      err "El puerto $np ya está ocupado"
      return 1
    fi
    if ! engine_ready && systemctl is-active --quiet "$svc"; then
      err "El filtro está activo pero Nexo no puede actualizar su upstream"
      return 1
    fi
    if [[ "$ENGINE" == adguard ]] && engine_ready && ! agh_local_target "$old"; then
      err "AdGuard no usa exclusivamente el Unbound local anterior. Revisa sus destinos antes de cambiar el puerto."
      return 1
    fi
    dns_prepare_firewall_port "$np" udp || return 1
  fi
  dns_touch_service unbound "$UNBOUND_CONF"
  if [[ -n "$src" ]]; then
    cp -p -- "$src" "$UNBOUND_CONF" || return 1
  else
    sed -i --follow-symlinks -E "s/^([[:space:]]*)port:.*/\1port: $np/" "$UNBOUND_CONF" || return 1
  fi
  UNBOUND_PORT="$np"
  apply_unbound || return 1
  if [[ "$np" != "$old" ]] && engine_ready; then
    if [[ "$ENGINE" == adguard ]]; then agh_change_upstream_port "$old" || return 1
    else dns_apply_engine || return 1; fi
  fi
  dns_finish_firewall || return 1
  if (( txn_active[$svc] )); then dns_verify_lan || return 1; fi
  dns_restore_activity "$svc" unbound && dns_save_conf || return 1
  ok "Unbound configurado en 127.0.0.1#$np"
}

# Fija el puerto DNS en el motor activo y lo reinicia. AdGuard reescribe su
# YAML al salir, así que hay que pararlo antes de tocarlo; Pi-hole lo acepta en
# caliente.
engine_set_dns_port() {
  local p="$1"
  if [[ "$ENGINE" == adguard ]]; then
    local target staged="$txn_dir/dns-port.yaml"
    agh_stop_snapshot && target=$(realpath -e -- "$AGH_YAML") && cp -p -- "$target" "$staged" &&
      AGH_YAML="$staged" agh_set dns port "$p" && agh_replace_checked "$staged" "$target" || return 1
    systemctl start "$AGH_SVC" 2>/dev/null || return 1
  else
    ph_set dns.port "$p" || return 1
    systemctl restart pihole-FTL 2>/dev/null || return 1
  fi
}

change_pihole_port() {
  local ENAME; ENAME=$(engine_name)
  clear_screen; step "Puerto DNS de $ENAME"
  engine_ready || { err "$ENAME no está listo"; pause; return 1; }
  echo "  Actual: ${BLD}$PIHOLE_PORT${NC}   ·   Unbound usa el $UNBOUND_PORT"
  echo
  warn "Fuera del 53, los clientes NO lo encontrarán solos: casi ningún router"
  warn "ni sistema operativo deja indicar un puerto DNS distinto del 53."
  local np; np=$(ask "Nuevo puerto DNS para $ENAME:")
  valid_port "$np" || { err "Puerto inválido"; pause; return 1; }
  np="$((10#$np))"
  [[ "$np" != "$UNBOUND_PORT" && "$np" != "$WEB_PORT" ]] \
    || { err "Chocaría con Unbound o el panel"; pause; return 1; }
  if port_taken_by_other "$np" "$(engine_svc)"; then
    err "El puerto $np ya está ocupado:"; ss -tulpn 2>/dev/null | grep ":$np " | sed 's/^/    /'
    pause; return 1
  fi
  local result=0
  dns_transaction "$(engine_svc)" dns_change_filter_port "$np" || result=$?
  pause
  return "$result"
}

dns_change_filter_port() {
  local np="$1"
  dns_prepare_firewall_port "$np" udp || return 1
  dns_touch_engine
  engine_set_dns_port "$np" || { err "No se pudo aplicar el cambio"; return 1; }
  sleep 3
  dns_verify_engine "$np" || return 1
  PIHOLE_PORT="$np"
  dns_finish_firewall && dns_verify_lan && dns_restore_activity "$(engine_svc)" && dns_save_conf || return 1
  ok "$(engine_name) configurado para el puerto $np"
}

change_web_port() {
  clear_screen; step "Puerto del panel web"
  engine_ready || { err "$(engine_name) no está listo"; pause; return 1; }
  echo "  Actual: ${BLD}$WEB_PORT${NC}"
  local np; np=$(ask "Nuevo puerto web:")
  valid_port "$np" || { err "Puerto inválido"; pause; return 1; }
  np="$((10#$np))"
  [[ "$np" == "$PIHOLE_PORT" || "$np" == "$UNBOUND_PORT" ]] && {
    err "Ese puerto ya lo usa el DNS"; pause; return 1; }
  local svc result=0
  svc=$(engine_svc)
  if port_taken_by_other "$np" "$svc"; then
    err "El puerto $np ya está ocupado"
    pause; return 1
  fi
  dns_transaction "$svc" dns_change_web_port "$np" || result=$?
  pause
  return "$result"
}

dns_change_web_port() {
  local np="$1" svc cur new suffix=""
  svc=$(engine_svc)
  dns_prepare_firewall_port "$np" tcp || return 1
  dns_touch_engine
  if [[ "$ENGINE" == adguard ]]; then
    agh_stop_snapshot || return 1
    cur=$(agh_get http address) || return 1
    cur=$(agh_scalar "$cur")
    if [[ "$cur" != *:* ]] || ! valid_port "${cur##*:}"; then
      err "No se pudo leer la dirección HTTP de AdGuard"
      return 1
    fi
    new="${cur%:*}:$np"
    agh_set http address "\"$new\"" && \
      agh_validate_config && systemctl start "$svc" || return 1
  else
    cur=$(ph_get webserver.port) || return 1
    cur=${cur//\"/}
    new=$(awk -v old="$WEB_PORT" -v new="$np" 'BEGIN {
      n = split(ARGV[1], parts, ",")
      for (i = 1; i <= n; i++) {
        p = parts[i]; gsub(/^[[:space:]]+|[[:space:]]+$/, "", p)
        rest = p; sub(/^.*:/, "", rest)
        pre = substr(p, 1, length(p) - length(rest))
        if (rest ~ /^\+/) { pre = pre "+"; sub(/^\+/, "", rest) }
        if (rest !~ /^[0-9]+[ors]*$/) exit 1
        if (rest + 0 == old && rest !~ /s/) {
          sub(/^[0-9]+/, new, rest); changed = 1
        } else if (rest + 0 == new) exit 1
        out = out (i == 1 ? "" : ",") pre rest
      }
      if (!changed) exit 1
      print out
    }' "$cur") || { err "No se pudo sustituir el puerto HTTP sin afectar a las demás escuchas"; return 1; }
    ph_set webserver.port "$new" && systemctl restart "$svc" || return 1
    suffix="/admin"
  fi
  sleep 3
  if ! ss -tlnpH 2>/dev/null | awk -v p="$np" -v svc="$svc" '
    { n=split($4,a,":"); if (a[n]==p && index($0, "\"" svc "\"")) found=1 }
    END { exit !found }
  '; then
    err "$(engine_name) no escucha por TCP en el puerto $np"
    return 1
  fi
  dns_verify_engine "$PIHOLE_PORT" || return 1
  WEB_PORT="$np"
  dns_finish_firewall && dns_restore_activity "$svc" && dns_save_conf || return 1
  if [[ "$ENGINE" == adguard ]]; then
    ok "Panel de AdGuard configurado en $new. Comprueba el túnel y los proxies antes de cerrar tu sesión"
  else
    ok "Panel configurado en http://$LISTEN_IP:$np$suffix"
  fi
}

# ═════════════════════════════════════════════════════════ CAMBIO DE IP ════════
detect_net_stack() {
  if need nmcli && systemctl is-active --quiet NetworkManager 2>/dev/null; then echo nm
  elif [[ -d /etc/netplan ]] && systemctl is-active --quiet systemd-networkd 2>/dev/null; then echo netplan
  elif [[ -f /etc/network/interfaces ]]; then echo ifupdown
  else echo desconocido; fi
}

# Seleccionar por UUID y limitar los cambios al perfil que realmente gobierna
# la ruta por defecto. Las consolas virtuales de la VM también son válidas.
network_default_ipv4() {
  local routes
  routes=$(ip -4 route show default) || return 1
  [[ "$routes" != *$'\n'* ]] || return 1
  [[ "$routes" =~ ^default[[:space:]]via[[:space:]]([0-9.]+)[[:space:]]dev[[:space:]]([a-zA-Z0-9_.-]+)([[:space:]]|$) ]] || return 1
  printf '%s %s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
}

ip_active_addresses() {
  local observed
  observed=$(ip -o -4 addr show dev "$1" scope global) || return 1
  awk '$3=="inet" {print $4}' <<<"$observed" | sort
}

ip_profile_matches() {
  local expected observed stored
  expected=$(tr ',' '\n' <<<"$1" | sort)
  observed=$(ip_active_addresses "$ip_dev") || return 1
  stored=$(nmcli -g ipv4.addresses con show uuid "$ip_uuid") || return 1
  [[ "${stored//[[:space:]]/}" == "$1" && "$observed" == "$expected" ]] &&
    [[ $(network_default_ipv4) == "$ip_gateway $ip_dev" ]]
}

ip_plan_addresses() {
  python3 -I -c '
import ipaddress as ip
import sys

old, new, gateway = map(ip.IPv4Address, sys.argv[1:4])
interfaces = [ip.IPv4Interface(item) for item in sys.argv[4].split(",")]
lan = [item for item in interfaces if item.ip == old]
private = [ip.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
if len(lan) != 1 or not any(lan[0].network.subnet_of(net) for net in private):
    sys.exit("La IP actual debe pertenecer a una subred privada estática")
net = lan[0].network
if gateway not in net or new not in net or new in (gateway, net.network_address, net.broadcast_address):
    sys.exit("La IP nueva debe ser un host de la misma subred y distinta del gateway")
if any(new == item.ip for item in interfaces) or any(new == ip.IPv4Interface(item).ip for item in sys.argv[5].split()):
    sys.exit("La dirección ya está asignada localmente")
print(",".join(f"{new}/{item.network.prefixlen}" if item.ip == old else str(item) for item in interfaces))
' "$@"
}

ip_adguard_candidate() {
  # Solo se edita dns.bind_hosts. Preservar la sintaxis y el resto del YAML.
  python3 -I - "$AGH_YAML" "$1" "$2" "$3" <<'PY'
import re
import sys
from pathlib import Path

source, target = map(Path, sys.argv[1:3])
old, new = sys.argv[3:]
text = source.read_text(encoding="utf-8")
dns = re.search(r"(?m)^dns:[ \t]*(?:#[^\n]*)?\n((?:[ \t#][^\n]*\n|\n)*)", text)
if not dns:
    sys.exit("No se reconoce la sección dns")
key = re.search(r"(?m)^  bind_hosts:[ \t]*(.*?)$", dns[1])
if not key:
    sys.exit("No se reconoce dns.bind_hosts")
inline = re.fullmatch(r"(\[[^]\n]*\])[ \t]*(?:#.*)?", key[1])
if inline:
    start, end = key.span(1)
    entries = inline[1][1:-1].split(",")
    scalar = re.compile(r"^([ \t]*)(['\"]?)([0-9A-Fa-f:.]+)(\2)([ \t]*)$")
elif not key[1] or key[1].startswith("#"):
    start = key.end() + 1
    block = re.match(r"(?:[ \t]{2,4}- [^\n]*\n|[ \t]*#[^\n]*\n|\n)+", dns[1][start:])
    if not block:
        sys.exit("Lista dns.bind_hosts vacía o no admitida")
    end = start + block.end()
    entries = block[0].splitlines(keepends=True)
    scalar = re.compile(r"^([ \t]{2,4}-[ \t]+)(['\"]?)([0-9A-Fa-f:.]+)(\2)([ \t]*(?:#[^\n]*)?\n)$")
else:
    sys.exit("Formato dns.bind_hosts no admitido")

seen = set()
for index, entry in enumerate(entries):
    if not inline and (not entry.strip() or entry.lstrip().startswith("#")):
        continue
    value = scalar.fullmatch(entry)
    if not value:
        sys.exit("Entrada de dns.bind_hosts no admitida")
    address = value[3]
    seen.add(address)
    if address == old:
        entries[index] = value[1] + value[2] + new + value[4] + value[5]
if old not in seen and "0.0.0.0" not in seen:
    sys.exit("La IP anterior no aparece en dns.bind_hosts")
if old in seen and new in seen:
    sys.exit("La IP nueva ya aparece en dns.bind_hosts")
replacement = "[" + ",".join(entries) + "]" + key[1][inline.end(1):] if inline else "".join(entries)
start += dns.start(1)
end += dns.start(1)
target.write_text(text[:start] + replacement + text[end:], encoding="utf-8")
PY
}

ip_apply_profile() {
  nmcli --wait 15 con mod uuid "$ip_uuid" ipv4.addresses "$1" &&
    nmcli --wait 35 con up uuid "$ip_uuid" ifname "$ip_dev" &&
    ip_profile_matches "$1"
}

ip_change_rollback() {
  local failed=0 agh_restored=1
  if (( ip_agh_changed )); then
    systemctl stop "$AGH_SVC" &&
      dns_restore_file "$AGH_YAML" "$ip_backup/${AGH_YAML##*/}" || { failed=1; agh_restored=0; }
  fi
  if (( ip_profile_changed )); then ip_apply_profile "$ip_previous" || failed=1; fi
  if (( ip_agh_stopped && agh_restored )); then systemctl start "$AGH_SVC" || failed=1; fi
  if (( ip_conf_changed )); then dns_restore_file "$CONF" "$ip_backup/${CONF##*/}" || failed=1; fi
  local LISTEN_IP="$ip_old"
  if (( ! failed )); then dns_wait_ready "$ip_service" "$PIHOLE_PORT" 5 && dns_verify_lan || failed=1; fi
  if (( failed )); then
    err "Reversión incompleta. Usa la consola y la copia en $ip_backup"
    return 1
  fi
  warn "Se restauró la IP anterior y se comprobó el DNS"
}

change_ip() {
  local rc=0
  apply_ip_change || rc=$?
  pause
  return "$rc"
}

apply_ip_change() (
  clear_screen; step "IP del servidor"
  local console pending
  pending=$(dns_pending)
  if [[ -n "$pending" ]]; then
    err "Revisa el cambio pendiente antes de modificar la IP. Copia: $pending"
    return 1
  fi
  console=$(tty) || { err "Se requiere una consola local"; return 1; }
  if [[ -n "${SSH_CONNECTION:-}${SSH_CLIENT:-}${SSH_TTY:-}" ||
        ! "$console" =~ ^/dev/(tty[0-9]+|ttyS[0-9]+|ttyAMA[0-9]+|hvc[0-9]+|xvc[0-9]+|console)$ ]]; then
    err "Cambia la IP desde la consola física o virtual del servidor"
    return 1
  fi
  local ip_gateway ip_dev ip_uuid connection route
  [[ $(detect_net_stack) == nm ]] || { err "Esta operación necesita NetworkManager activo"; return 1; }
  route=$(network_default_ipv4) || { err "Se requiere una única ruta IPv4 por defecto con gateway"; return 1; }
  read -r ip_gateway ip_dev <<<"$route"
  connection=$(nmcli -g UUID,DEVICE con show --active) || return 1
  ip_uuid=$(awk -F: -v dev="$ip_dev" '$2==dev {print $1}' <<<"$connection")
  if [[ ! "$ip_uuid" =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ||
        $(nmcli -g connection.type con show uuid "$ip_uuid") != 802-3-ethernet ||
        $(nmcli -g ipv4.method con show uuid "$ip_uuid") != manual ||
        $(nmcli -g ipv4.gateway con show uuid "$ip_uuid") != "$ip_gateway" ]]; then
    err "Se requiere un perfil Ethernet estático que gestione el gateway activo"
    return 1
  fi

  local ip_old="$LISTEN_IP" ip_new ip_previous ip_next assigned ip_service web
  ip_previous=$(nmcli -g ipv4.addresses con show uuid "$ip_uuid") || return 1
  ip_previous="${ip_previous//[[:space:]]/}"
  ip_profile_matches "$ip_previous" || { err "Las IP efectivas y las del perfil difieren"; return 1; }
  ip_service=$(engine_svc)
  if [[ -L "$CONF" || -L "$AGH_YAML" ]] || ! systemctl is-active --quiet "$ip_service" ||
     ! dns_verify_lan; then
    err "Se necesita el filtro activo, DNS funcional y archivos locales de configuración"
    return 1
  fi
  if [[ "$ENGINE" == adguard ]]; then
    web=$(agh_get http address) || return 1
    web=$(agh_scalar "$web")
    if [[ -z "$web" || "$web" == "$ip_old:"* ]]; then
      err "El panel de AdGuard necesita una dirección compatible con el cambio"
      return 1
    fi
  fi
  info "Perfil $ip_uuid sobre $ip_dev. IPv4 actuales: $ip_previous"
  ip_new=$(ask "Nueva IP de la misma subred:")
  valid_ip "$ip_new" || { err "IP inválida"; return 1; }
  assigned=$(ip -o -4 addr show | awk '$3=="inet" {print $4}') || return 1
  ip_next=$(ip_plan_addresses "$ip_old" "$ip_new" "$ip_gateway" "$ip_previous" "$assigned") || return 1
  need arping || { err "Instala iputils-arping para comprobar conflictos en la LAN"; return 1; }
  info "IPv4 propuestas: $ip_next · gateway: $ip_gateway"
  warn "Puede interrumpir la LAN y el DNS mientras se activa el perfil. Revisa las reservas DHCP y las referencias a $ip_old."
  [[ $(ask "Escribe SI para aplicar:") == SI ]] || { info "Cancelado"; return 0; }
  ip_profile_matches "$ip_previous" || { err "El perfil cambió después de la vista previa"; return 1; }
  arping -D -q -c 2 -w 3 -I "$ip_dev" "$ip_new" || { err "No se pudo descartar un conflicto ARP"; return 1; }

  local ip_backup ip_profile_changed=0 ip_agh_changed=0 ip_agh_stopped=0 ip_conf_changed=0
  ip_backup=$(backup_now) || { err "No se pudo guardar el respaldo"; return 1; }
  printf 'UUID=%s\nDEVICE=%s\nIPV4_ADDRESSES=%s\n' "$ip_uuid" "$ip_dev" "$ip_previous" > "$ip_backup/network-profile" || return 1
  info "Copia en $ip_backup"
  if [[ "$ENGINE" == adguard ]]; then
    ip_adguard_candidate "$ip_backup/candidate.yaml" "$ip_old" "$ip_new" || return 1
  fi
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  backup_seal "$ip_backup" && touch "$ip_backup/.pending" && sync -f "$ip_backup" ||
    { err "No se pudo asegurar la copia de red en $ip_backup"; return 1; }
  # No retirar la marca si falló la reversión. Un corte exige revisión local.
  trap 'rc=$?; trap "" INT TERM HUP
    if (( rc == 0 )) || ip_change_rollback; then
      backup_finish "$ip_backup" || exit 1
    fi
    exit "$rc"' EXIT

  # AdGuard Home guarda el YAML al parar. Capturar y editar esa última versión.
  if [[ "$ENGINE" == adguard ]] && ! cmp -s "$AGH_YAML" "$ip_backup/candidate.yaml"; then
    backup_begin_stop "$ip_backup" || return 1
    ip_agh_stopped=1
    systemctl stop "$AGH_SVC" &&
      backup_after_stop "$ip_backup" "$AGH_YAML" &&
      ip_adguard_candidate "$ip_backup/candidate.yaml" "$ip_old" "$ip_new" &&
      agh_validate_config "$ip_backup/candidate.yaml" || return 1
    ip_agh_changed=1
    cat "$ip_backup/candidate.yaml" > "$AGH_YAML" || return 1
  fi

  ip_profile_changed=1
  ip_apply_profile "$ip_next" || { err "No se verificó la activación del perfil IPv4"; return 1; }
  if (( ip_agh_stopped )); then systemctl start "$AGH_SVC" || return 1; fi
  LISTEN_IP="$ip_new"
  dns_wait_ready "$ip_service" "$PIHOLE_PORT" 5 && dns_verify_lan || return 1
  ip_conf_changed=1
  save_conf || return 1
  ok "Guardado y comprobado: $LISTEN_IP"
)

# ══════════════════════════════════════════════════════════ TAILSCALE ══════════
install_tailscale() {
  clear_screen; step "Instalar Tailscale"
  if need tailscale; then
    ok "Ya instalado: $(tailscale version 2>/dev/null | head -1)"
  else
    info "Descargando el instalador oficial de Tailscale..."
    fetch_and_run_installer tailscale || { err "Falló la instalación"; pause; return 1; }
    ok "Tailscale instalado"
  fi
  echo
  info "Vincular esta máquina requiere abrir una URL e iniciar sesión."
  info "Ejecútalo tú cuando quieras:"
  echo "    ${BLD}sudo tailscale up${NC}"
  echo "  o, si quieres que además sirva de salida a internet:"
  echo "    ${BLD}sudo tailscale up --advertise-exit-node${NC}"
  pause
}

# Compara versiones tipo 1.98.8 >= 1.54
ver_ge() { [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" == "$2" ]]; }

TS_GRO_UNIT=/etc/systemd/system/tailscale-udp-gro.service
TS_FORWARD_CONF=/etc/sysctl.d/99-tailscale.conf

tailscale_local_prefs() {
  tailscale debug prefs | python3 -I -c '
import json, sys
try:
    prefs = json.load(sys.stdin)
    dns, routes = prefs["CorpDNS"], prefs.get("AdvertiseRoutes")
except (ValueError, KeyError, TypeError):
    sys.exit("Preferencias de Tailscale no reconocidas")
if type(dns) is not bool or (routes is not None and not isinstance(routes, list)):
    sys.exit("Preferencias de Tailscale no reconocidas")
print(str(dns).lower(), int(bool(routes)))
'
}

tailscale_gro_state() {
  local features
  features=$(ethtool -k "$1") || return 1
  awk '
    $1=="rx-udp-gro-forwarding:" && NF==2 && $2~/^(on|off)$/ { forward=$2 }
    $1=="rx-gro-list:" && NF==2 && $2~/^(on|off)$/ { list=$2 }
    END { if (forward && list) print forward, list; else exit 1 }
  ' <<<"$features"
}

tailscale_set_forwarding() {
  sysctl -q -w "net.ipv4.ip_forward=$1" "net.ipv6.conf.all.forwarding=$2" &&
    [[ $(sysctl -n net.ipv4.ip_forward) == "$1" &&
       $(sysctl -n net.ipv6.conf.all.forwarding) == "$2" ]]
}

tailscale_restore() {
  local backup="$1" failed=0 dev forward list v4 v6
  if [[ -f "$backup/gro.before" ]]; then
    read -r dev forward list < "$backup/gro.before" || return 1
    if [[ ! "$dev" =~ ^[a-zA-Z0-9_.-]+$ ||
          ! "$forward" =~ ^(on|off)$ || ! "$list" =~ ^(on|off)$ ]]; then return 1; fi
    if [[ -e "$TS_GRO_UNIT" || -L "$TS_GRO_UNIT" ]]; then
      if [[ -L "$TS_GRO_UNIT" ]] || ! cmp -s "$backup/unit" "$TS_GRO_UNIT" ||
         ! systemctl disable --now "${TS_GRO_UNIT##*/}" ||
         ! rm -- "$TS_GRO_UNIT"; then
        failed=1
      fi
    fi
    systemctl daemon-reload || failed=1
    if (( ! failed )); then
      ethtool -K "$dev" rx-udp-gro-forwarding "$forward" rx-gro-list "$list" &&
        [[ $(tailscale_gro_state "$dev") == "$forward $list" ]] || failed=1
    fi
  fi
  if [[ -f "$backup/forward.before" ]]; then
    read -r v4 v6 < "$backup/forward.before" || return 1
    if [[ ! "$v4" =~ ^[01]$ || ! "$v6" =~ ^[01]$ ]]; then return 1; fi
    if [[ -e "$TS_FORWARD_CONF" || -L "$TS_FORWARD_CONF" ]]; then
      if [[ -L "$TS_FORWARD_CONF" ]] || ! cmp -s "$backup/sysctl" "$TS_FORWARD_CONF" ||
         ! rm -- "$TS_FORWARD_CONF"; then
        failed=1
      else
        tailscale_set_forwarding "$v4" "$v6" || failed=1
      fi
    else
      tailscale_set_forwarding "$v4" "$v6" || failed=1
    fi
  fi
  if [[ -f "$backup/dns.before" ]]; then
    local dns prefs
    read -r dns < "$backup/dns.before" || return 1
    [[ "$dns" == true || "$dns" == false ]] || return 1
    tailscale set "--accept-dns=$dns" &&
      prefs=$(tailscale_local_prefs) && [[ "${prefs%% *}" == "$dns" ]] || failed=1
  fi
  if (( failed )); then
    err "Reversión incompleta. Estado anterior en $backup"
    return 1
  fi
  sync || { err "No se pudo confirmar la restauración. Se conserva $backup"; return 1; }
  rm -f -- "$backup"/{node,dns.before,forward.before,gro.before,sysctl,unit} &&
    rmdir -- "$backup" || return 1
  ok "Se restauraron los ajustes de Tailscale"
}

optimize_tailscale() {
  local rc=0
  apply_tailscale_optimization || rc=$?
  pause
  return "$rc"
}

apply_tailscale_optimization() (
  clear_screen; step "Optimizar Tailscale"
  need tailscale || { err "Tailscale no está instalado"; return 1; }
  tailscale status >/dev/null 2>&1 || { err "No se pudo consultar la sesión de Tailscale"; return 1; }

  local tsip tsver kver prefs corp routing choice backup="$BACKUP_ROOT/tailscale-optimization"
  tsip=$(tailscale ip -4) && valid_ip "$tsip" ||
    { err "No se pudo identificar la IPv4 del nodo Tailscale"; return 1; }
  info "IP del nodo Tailscale: $tsip"
  if [[ -e "$backup" || -L "$backup" ]]; then
    if [[ -L "$backup" || ! -f "$backup/node" || $(<"$backup/node") != "$tsip" ]]; then
      err "Verifica la copia previa en $backup antes de continuar"
      return 1
    fi
    info "Hay una copia de los ajustes anteriores en $backup"
    [[ $(ask "Escribe REVERTIR para restaurarla:") == REVERTIR ]] || return 0
    tailscale_restore "$backup"
    return $?
  fi

  prefs=$(tailscale_local_prefs) || { err "No se pudieron leer las preferencias de Tailscale"; return 1; }
  read -r corp routing <<<"$prefs"
  tsver=$(tailscale version 2>/dev/null | sed -nE '1s/^([0-9]+\.[0-9]+\.[0-9]+).*/\1/p')
  kver=$(uname -r | sed -nE 's/^([0-9]+\.[0-9]+).*/\1/p')
  info "Vista previa · Tailscale ${tsver:-?} · kernel ${kver:-?}"
  if [[ "$corp" == true ]]; then
    info "accept-dns: true → false. Si este nodo usa DNS o dominios del tailnet, su resolución puede cambiar"
  else
    info "accept-dns: false (sin cambios)"
  fi

  local v4="" v6="" enable_forward=0 route dev="" gro="" ethbin=""
  if (( routing )); then
    if [[ ! -e "$TS_FORWARD_CONF" && ! -L "$TS_FORWARD_CONF" ]]; then
      v4=$(sysctl -n net.ipv4.ip_forward 2>/dev/null) || v4=""
      v6=$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null) || v6=""
      if [[ "$v4" =~ ^[01]$ && "$v6" =~ ^[01]$ && "$v4 $v6" != "1 1" ]]; then
        enable_forward=1
        info "Reenvío IPv4/IPv6: $v4/$v6 → 1/1, persistente en $TS_FORWARD_CONF"
      fi
    fi
    if ver_ge "${tsver:-0}" 1.54 && ver_ge "${kver:-0}" 6.2 &&
       need ethtool && [[ ! -e "$TS_GRO_UNIT" && ! -L "$TS_GRO_UNIT" ]] &&
       ! systemctl cat "${TS_GRO_UNIT##*/}" >/dev/null 2>&1 &&
       route=$(network_default_ipv4); then
      dev=${route##* }
      ethbin=$(command -v ethtool)
      if [[ "$ethbin" =~ ^/[a-zA-Z0-9_./-]+$ ]]; then gro=$(tailscale_gro_state "$dev") || gro=""; fi
      if [[ "$gro" == "on off" ]]; then gro=""; fi
      if [[ -n "$gro" ]]; then
        info "UDP GRO en $dev: $gro → on off, persistente con ${TS_GRO_UNIT##*/}"
      fi
    fi
  fi
  if (( ! enable_forward )); then info "Reenvío IPv4/IPv6: sin cambios"; fi
  if [[ -z "$gro" ]]; then info "UDP GRO: sin cambios"; fi

  if [[ "$ENGINE" == adguard ]]; then check_adguard_tailnet "$tsip"; else check_pihole_tailnet; fi
  if [[ "$corp" == false && -z "$gro" ]] && (( ! enable_forward )); then return 0; fi

  choice=$(ask "Escribe APLICAR para confirmar los cambios:")
  [[ "$choice" == APLICAR ]] || { info "Cancelado"; return 0; }
  [[ $(tailscale_local_prefs) == "$prefs" &&
     $(tailscale ip -4) == "$tsip" ]] || { err "Cambió el estado de Tailscale. Repite la vista previa"; return 1; }
  [[ ! -L "$BACKUP_ROOT" ]] &&
    ( umask 077; mkdir -p -- "$BACKUP_ROOT" && mkdir -- "$backup" &&
      printf '%s\n' "$tsip" > "$backup/node" ) || return 1
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  trap 'rc=$?; trap "" INT TERM HUP; if (( rc != 0 )); then tailscale_restore "$backup"; fi; exit "$rc"' EXIT

  if [[ "$corp" == true ]]; then
    printf '%s\n' "$corp" > "$backup/dns.before" &&
      sync -f "$backup" &&
      tailscale set --accept-dns=false || return 1
    prefs=$(tailscale_local_prefs) && [[ "${prefs%% *}" == false ]] || return 1
  fi

  if (( enable_forward )); then
    [[ $(sysctl -n net.ipv4.ip_forward) == "$v4" &&
       $(sysctl -n net.ipv6.conf.all.forwarding) == "$v6" ]] || return 1
    printf '%s\n' 'net.ipv4.ip_forward = 1' 'net.ipv6.conf.all.forwarding = 1' > "$backup/sysctl" &&
      printf '%s %s\n' "$v4" "$v6" > "$backup/forward.before" &&
      sync -f "$backup" &&
      ( set -o noclobber; cat "$backup/sysctl" > "$TS_FORWARD_CONF" ) &&
      tailscale_set_forwarding 1 1 || return 1
  fi

  if [[ -n "$gro" ]]; then
    [[ $(network_default_ipv4) == "$route" &&
       $(tailscale_gro_state "$dev") == "$gro" ]] || return 1
    cat > "$backup/unit" <<EOF
[Unit]
Description=UDP GRO forwarding para Tailscale
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$ethbin -K $dev rx-udp-gro-forwarding on rx-gro-list off

[Install]
WantedBy=multi-user.target
EOF
    [[ -s "$backup/unit" ]] &&
      printf '%s %s\n' "$dev" "$gro" > "$backup/gro.before" &&
      sync -f "$backup" &&
      ( set -o noclobber; cat "$backup/unit" > "$TS_GRO_UNIT" ) &&
      systemctl daemon-reload && systemctl enable --now "${TS_GRO_UNIT##*/}" &&
      systemctl is-enabled --quiet "${TS_GRO_UNIT##*/}" &&
      [[ $(tailscale_gro_state "$dev") == "on off" ]] || return 1
  fi
  ok "Ajustes comprobados. Usa REVERTIR en esta opción para restaurar la copia"
)

check_adguard_tailnet() {
  local tsip="$1" tsip6 hosts host raw covers=0 wildcard=0
  tsip6=$(tailscale ip -6 2>/dev/null | head -1)
  hosts=$(agh_block_list dns bind_hosts) || hosts=""
  if [[ -z "$hosts" ]]; then
    raw=$(agh_get dns bind_hosts) || raw=""
    if [[ "$raw" == \[*\] ]]; then
      raw=${raw:1:-1}; hosts=${raw//,/$'\n'}
    fi
  fi
  while IFS= read -r host; do
    host=${host%%[[:space:]]#*}
    host=$(agh_scalar "$host")
    case "$host" in
      0.0.0.0) wildcard=1; [[ -z "$tsip" ]] || covers=1 ;;
      ::) wildcard=1; [[ -z "$tsip6" ]] || covers=1 ;;
      '') ;;
      *) [[ "$host" != "$tsip" && "$host" != "$tsip6" ]] || covers=1 ;;
    esac
  done <<<"$hosts"
  if (( wildcard && IS_VPS )) && ! fw_active; then
    err "AdGuard escucha en todas las direcciones de una máquina pública ($PLATFORM) sin cortafuegos."
    warn "Si el puerto $PIHOLE_PORT está abierto, puede actuar como resolver DNS abierto."
    info "Comprueba el acceso de rescate y prueba el cortafuegos con sudo menu firewall"
  fi
  if (( covers )); then
    ok "AdGuard está configurado para atender al tailnet"
  else
    warn "AdGuard no tiene una escucha del tailnet comprobada en dns.bind_hosts."
    info "Revisa dns.bind_hosts y añade la IP del tailnet conservando las direcciones que usas."
  fi
}

check_pihole_tailnet() {
  local lm
  lm=$(ph_get dns.listeningMode) || lm=""
  if [[ "$lm" == "ALL" ]]; then
    info "Pi-hole tiene listeningMode=ALL. Revisa el acceso desde el tailnet y la LAN."
    if (( IS_VPS )) && ! fw_active; then
      warn "Pi-hole puede aceptar consultas externas desde esta máquina pública"
    fi
  elif [[ -n "$lm" ]]; then
    info "Pi-hole tiene listeningMode=$lm. Comprueba el acceso del tailnet desde otro nodo."
  fi
}

# ═══════════════════════════════════════════════════════ AJUSTES DE RED ════════
network_tuning() {
  clear_screen; step "Ajustes de red (TCP)"
  echo
  echo "  ${BLD}BBR y el DNS${NC}"
  echo "  BBR es control de congestión de ${BLD}TCP${NC}. El DNS va prácticamente todo"
  echo "  por ${BLD}UDP${NC}, así que ${RED}BBR no acelera las consultas DNS${NC}."
  echo
  echo "  Sí mejora: descargas, streaming y el tráfico que pase por esta máquina"
  echo "  si hace de exit node de Tailscale."
  echo
  echo "  Lo que sí acelera el DNS ya está puesto: caché dimensionada, prefetch,"
  echo "  serve-expired y los buffers UDP del kernel."
  echo
  echo "  Congestión actual: ${BLD}$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)${NC}"
  echo "  Disponibles: $(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null)"
  echo
  echo "    1) Activar BBR + fq"
  echo "    2) Volver a cubic"
  echo "    0) Volver"
  local o; o=$(ask "Opción:")
  case "$o" in
    1)
      grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null || modprobe tcp_bbr 2>/dev/null || true
      if grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
        cat > /etc/sysctl.d/99-nexo-bbr.conf <<'EOF'
# BBR mejora el rendimiento TCP (descargas, streaming, exit node).
# NO afecta al DNS, que es UDP.
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
        # Que sobreviva al reinicio si va como módulo
        echo tcp_bbr > /etc/modules-load.d/bbr.conf
        sysctl -q --system 2>/dev/null || true
        ok "BBR activo: $(sysctl -n net.ipv4.tcp_congestion_control)"
      else
        err "Tu kernel no trae BBR"
      fi ;;
    2) rm -f /etc/sysctl.d/99-nexo-bbr.conf /etc/modules-load.d/bbr.conf
       sysctl -w net.ipv4.tcp_congestion_control=cubic >/dev/null 2>&1
       ok "Vuelto a cubic" ;;
  esac
  pause
}

# ════════════════════════════════════════════════ PRECALENTADO DE CACHÉ ════════
prewarm_agh_pairs() {
  local top=$1 days=$2 path
  local -a logs=()
  for path in "$AGH_LOG.1" "$AGH_LOG"; do
    [[ -f "$path" && -r "$path" ]] && logs+=("$path")
  done
  (( ${#logs[@]} )) || return 0
  # Limitar bytes leídos incluso si hay una línea incompleta o un log gigante.
  tail -q -c 8388608 -- "${logs[@]}" | python3 -c '
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
import re
import sys

limit, days = map(int, sys.argv[1:])
now = datetime.now(timezone.utc)
start = now - timedelta(days=days)
pairs = Counter()
for line in sys.stdin.buffer:
    try:
        row = json.loads(line)
        if not isinstance(row, dict):
            continue
        result = row.get("Result") or {}
        if not isinstance(result, dict) or result.get("IsFiltered") or row.get("IsFiltered"):
            continue
        raw_time = row["T"].replace("Z", "+00:00")
        raw_time = re.sub(r"\.(\d+)", lambda match: "." + match[1][:6].ljust(6, "0"), raw_time)
        stamp = datetime.fromisoformat(raw_time)
        name, rrtype = row["QH"], row["QT"]
        if stamp.tzinfo is None or not start <= stamp <= now or not isinstance(name, str):
            continue
        if rrtype in ("A", "AAAA", "HTTPS", "SVCB") and not any(char.isspace() or char == "|" for char in name):
            pairs[name.rstrip(".").lower(), rrtype] += 1
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        continue
for (name, rrtype), _ in sorted(pairs.items(), key=lambda item: (-item[1], item[0]))[:limit]:
    print(f"{name}|{rrtype}")
' "$top" "$days"
}

prewarm_cache() {
  local top=${1:-100} days=${2:-7} engine port pairs name type answer status
  local warmed=0 negative=0 failed=0 skipped=0 discarded=0 deadline=$((SECONDS + 90))
  if ! [[ "$top" =~ ^[1-9][0-9]{0,2}$ && "$days" =~ ^[1-9][0-9]?$ ]] || (( top > 250 || days > 30 )); then
    echo 'Precalentado: se espera un máximo de 1–250 pares y 1–30 días' >&2; return 2
  fi
  engine=$(awk -F= '$1=="ENGINE" && $2 ~ /^(pihole|adguard)$/ {engine=$2} END {print engine}' "$CONF" 2>/dev/null) || engine=""
  if [[ -z "$engine" ]]; then
    if systemctl is-active --quiet pihole-FTL && ! systemctl is-active --quiet "$AGH_SVC"; then engine=pihole
    elif systemctl is-active --quiet "$AGH_SVC" && ! systemctl is-active --quiet pihole-FTL; then engine=adguard
    else echo 'No se pudo identificar un único motor activo' >&2; return 1; fi
  fi
  port=$(awk '$1=="port:" {print $2; exit}' "$UNBOUND_CONF" 2>/dev/null) || port=""
  port=${port:-5335}
  valid_port "$port" || { echo 'Puerto de Unbound inválido' >&2; return 1; }
  if [[ "$engine" == pihole ]]; then
    systemctl is-active --quiet pihole-FTL || { echo 'El motor Pi-hole está inactivo' >&2; return 1; }
    [[ -r "$FTL_DB" ]] || { echo 'Sin historial de Pi-hole'; return 0; }
    pairs=$(pihole-FTL sqlite3 "$FTL_DB" "
      SELECT COALESCE(d.domain, CASE WHEN typeof(q.domain)='text' THEN q.domain END) AS name,
        CASE q.type WHEN 1 THEN 'A' WHEN 2 THEN 'AAAA' WHEN 15 THEN 'SVCB' WHEN 16 THEN 'HTTPS' END AS rrtype
      FROM query_storage q LEFT JOIN domain_by_id d ON typeof(q.domain)='integer' AND q.domain=d.id
      WHERE q.timestamp > strftime('%s','now','-$days days') AND q.status IN (2,3,17) AND q.type IN (1,2,15,16)
      GROUP BY name, rrtype ORDER BY COUNT(*) DESC, name, rrtype LIMIT $top;") || return 1
  else
    systemctl is-active --quiet "$AGH_SVC" || { echo 'El motor AdGuard está inactivo' >&2; return 1; }
    pairs=$(prewarm_agh_pairs "$top" "$days") || return 1
  fi
  [[ -n "$pairs" ]] || { echo "Sin historial utilizable de $engine"; return 0; }
  while IFS='|' read -r name type; do
    case "$type" in A|AAAA|HTTPS|SVCB) ;; *) discarded=$((discarded+1)); continue ;; esac
    valid_dns_name "$name" "$type" || { discarded=$((discarded+1)); continue; }
    name=${name%.}
    case "${name,,}" in *.local|*.lan|*.home.arpa|*.localhost|*.internal) discarded=$((discarded+1)); continue ;; esac
    if (( SECONDS >= deadline )); then skipped=$((skipped + 1)); continue; fi
    if answer=$(dns_query 127.0.0.1 "$port" "$name" "$type"); then
      status=$(dns_rcode <<<"$answer")
      case "$status" in
        NOERROR)
          if dns_answer_has_record "$type" <<<"$answer"; then warmed=$((warmed + 1))
          else negative=$((negative + 1)); fi ;;
        NXDOMAIN) negative=$((negative + 1)) ;;
        *) failed=$((failed + 1)) ;;
      esac
    else
      failed=$((failed + 1))
    fi
    sleep 0.15
  done <<<"$pairs"
  printf 'precalentados: %d  negativos: %d  fallidos: %d  diferidos: %d  descartados: %d (%s, puerto %s)\n' \
    "$warmed" "$negative" "$failed" "$skipped" "$discarded" "$engine" "$port"
  (( failed == 0 ))
}

render_prewarm_script() {
  printf '#!/usr/bin/env bash\nset -uo pipefail\nCONF=%q\nAGH_LOG=%q\nAGH_SVC=%q\nFTL_DB=%q\nUNBOUND_CONF=%q\n' \
    "$CONF" "$AGH_LOG" "$AGH_SVC" "$FTL_DB" "$UNBOUND_CONF"
  declare -f valid_port valid_dns_name dns_query dns_rcode dns_answer_has_record prewarm_agh_pairs prewarm_cache
  printf 'prewarm_cache "$@"\n'
}

install_prewarm() {
  clear_screen; step "Precalentado de caché"
  echo
  echo "  Prepara hasta 100 pares de dominio y tipo del historial del motor activo."
  echo "  Consulta a Unbound cada media hora y tras el arranque, con tiempo acotado."
  echo
  engine_ready || { warn "Necesita $(engine_name) funcionando"; pause; return; }
  yes_no "¿Instalar?" || return

  if [[ "$ENGINE" == adguard ]] && ! need python3; then
    err "El precalentado de AdGuard requiere python3"; pause; return 1
  fi
  local runner
  runner=$(mktemp /usr/local/bin/.dns-prewarm.XXXXXX) || return 1
  if ! (render_prewarm_script > "$runner" && bash -n "$runner" && chmod 755 "$runner" && mv -f "$runner" /usr/local/bin/dns-prewarm.sh); then
    rm -f -- "$runner"; err "No se pudo escribir el precalentador"; pause; return 1
  fi

  cat > /etc/systemd/system/dns-prewarm.service <<'EOF' || return 1
[Unit]
Description=Precalienta la cache de Unbound con los dominios mas usados
After=unbound.service pihole-FTL.service AdGuardHome.service
Wants=unbound.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/dns-prewarm.sh 100 7
TimeoutStartSec=2min
Nice=15
IOSchedulingClass=idle
EOF
  cat > /etc/systemd/system/dns-prewarm.timer <<'EOF' || return 1
[Unit]
Description=Precalentado periodico de la cache DNS

[Timer]
OnBootSec=3min
OnUnitActiveSec=30min
RandomizedDelaySec=2min

[Install]
WantedBy=timers.target
EOF
  if ! (systemctl daemon-reload && systemctl enable --now dns-prewarm.timer); then
    err "No se pudo activar el temporizador"; pause; return 1
  fi
  ok "Instalado y activado"
  info "Primera pasada en marcha (tarda un par de minutos)..."
  systemctl start --no-block dns-prewarm.service || { err "No se pudo iniciar la primera pasada"; pause; return 1; }
  pause
}

# ═══════════════════════════════════════════════════════ LISTAS DE BLOQUEO ═════
# Paquete original compartido. Las alternativas Adblock se eligen una por una.
LISTAS_RECOMENDADAS=(
  "https://big.oisd.nl/|OISD Big - equilibrada, pocos falsos positivos"
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt|HaGeZi Multi - muy buena calidad"
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt|HaGeZi Threat Intelligence - malware y phishing"
  "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt|AdGuard DNS filter"
)

LISTAS_OPCIONALES=(
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt|HaGeZi Light - anuncios y rastreo, alternativa ligera a Multi"
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/fake.txt|HaGeZi Fake - tiendas falsas y estafas"
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.lgwebos.txt|HaGeZi LG webOS - telemetría del televisor"
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/gambling.txt|HaGeZi Gambling - apuestas (lista grande)"
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/nsfw.txt|HaGeZi NSFW - contenido adulto"
)

# Añade una lista al bloque `filters:` del YAML de AdGuard. El id solo tiene
# que ser único; AdGuard usa el epoch para lo mismo.
agh_add_filter() {   # $1 copia del YAML · $2 url · $3 nombre
  local file="$1" url="$2" name="$3" id tmp rc
  id=$(date +%s) || return 1
  while grep -Eq "^[[:space:]]+id:[[:space:]]*$id([[:space:]]*(#.*)?)$" "$file"; do
    id=$(( id + 1 ))
  done
  tmp=$(mktemp "$file.XXXXXX") || return 1
  cp -p -- "$file" "$tmp" || { rm -f -- "$tmp"; return 1; }
  awk -v url="$url" -v name="$name" -v id="$id" '
    function quote(value, q) {
      q=sprintf("%c", 39)
      gsub(q, q q, value)
      return q value q
    }
    function emit() {
      print indent "- enabled: true"; print indent "  url: " quote(url)
      print indent "  name: " quote(name); print indent "  id: " id
    }
    {
      if ($0 ~ /^[A-Za-z_][A-Za-z0-9_]*:/) {
        if (inblk) emit()
        inblk=0
        if ($0 ~ /^filters:/) {
          if (found || $0 !~ /^filters:[[:space:]]*(\[\][[:space:]]*)?(#.*)?$/) {
            invalid=1; exit
          }
          found=1; inblk=1
          sub(/\[\][[:space:]]*/, "")
        }
      } else if (inblk) {
        if ($0 ~ /^ *-[[:space:]]/) indent=substr($0, 1, index($0, "-")-1)
        if ($0 ~ /^[[:space:]]*(-[[:space:]]+)?url:/) {
          value=$0
          sub(/^[[:space:]]*(-[[:space:]]+)?url:[[:space:]]*/, "", value)
          sub(/[[:space:]]+#.*$/, "", value)
          sub(/[[:space:]]+$/, "", value)
          if (value == url || value == quote(url) || value == "\"" url "\"") {
            duplicate=1; exit
          }
        }
      }
      print
    }
    END {
      if (invalid) exit 1
      if (duplicate) exit 2
      if (!found) print "filters:"
      if (inblk || !found) emit()
    }
  ' "$file" > "$tmp"
  rc=$?
  if (( rc == 0 )) && mv -fT -- "$tmp" "$file"; then return 0; fi
  rm -f -- "$tmp"
  if (( rc == 2 )); then return 2; fi
  return 1
}

choose_blocklists() {
  local -n choices=$2
  choices=("${LISTAS_RECOMENDADAS[@]}")
  if [[ "$1" == 3 ]]; then
    local i pick
    choices+=("${LISTAS_OPCIONALES[@]}")
    for i in "${!choices[@]}"; do
      printf '    %d) %s\n' "$((i+1))" "${choices[i]##*|}"
    done
    info "Las generales se solapan. Prueba una cada vez para identificar falsos positivos."
    info "Los filtros temáticos pueden afectar a toda la red y pueden bloquear servicios legítimos."
    pick=$(ask "Número de lista (0 para volver):")
    [[ "$pick" =~ ^[1-9][0-9]?$ ]] && (( pick <= ${#choices[@]} )) || return 1
    choices=("${choices[pick-1]}")
    echo "  ${choices[0]%%|*}"
    yes_no "¿Añadir ${choices[0]##*|}?" || return 1
  fi
}

# Comprueba primero la copia en caliente. Tras parar se revalida la definitiva.
agh_lists_needed() (
  local tmp entry rc
  tmp=$(mktemp) || return 1
  trap 'rm -f -- "$tmp"' EXIT
  cp -- "$AGH_YAML" "$tmp" || return 1
  for entry in "$@"; do
    rc=0
    agh_add_filter "$tmp" "${entry%%|*}" "${entry##*|}" || rc=$?
    if (( rc != 2 )); then return "$rc"; fi
  done
  return 2
)

dns_add_adguard_lists() {
  local target staged snapshot entry url name result
  local -a added_names=()
  staged="$txn_dir/adguard-lists.yaml"
  backup_begin_stop "$txn_dir" || return 1
  dns_touch_service "$AGH_SVC"
  systemctl stop "$AGH_SVC" || return 1
  target=$(realpath -e -- "$AGH_YAML") || return 1
  # AdGuard puede escribir ajustes al detenerse. Conserva esa versión.
  snapshot="$txn_dir/${AGH_YAML##*/}"
  backup_after_stop "$txn_dir" "$AGH_YAML" && cp -p -- "$snapshot" "$staged" || return 1
  for entry in "$@"; do
    url="${entry%%|*}"; name="${entry##*|}"
    result=0
    agh_add_filter "$staged" "$url" "$name" || result=$?
    case "$result" in
      0) added_names+=("$name") ;;
      2) info "Ya estaba: $name" ;;
      *) err "No se pudo añadir: $name"; return 1 ;;
    esac
  done
  if (( ${#added_names[@]} )); then
    agh_replace_checked "$staged" "$target" || return 1
  fi
  if (( txn_active[$AGH_SVC] )); then
    systemctl start "$AGH_SVC" || return 1
    sleep 3
    dns_verify_engine "$PIHOLE_PORT" || return 1
  fi
  if (( ${#added_names[@]} )); then
    for name in "${added_names[@]}"; do ok "$name"; done
    ok "${#added_names[@]} lista(s) añadidas"
  else
    info "No había ninguna nueva que añadir"
  fi
}

manage_lists_adguard() {
  echo "  Listas de AdGuard:"
  awk '
    function emit() {
      if (url != "") printf "    · [%s] %s\n", enabled, name == "" ? url : name
      name = url = ""; enabled = "?"
    }
    /^[A-Za-z_][A-Za-z_0-9]*:/ { emit(); active = ($0 ~ /^filters:/); next }
    !active { next }
    /^[[:space:]]*-[[:space:]]+/ { emit(); sub(/^[[:space:]]*-[[:space:]]+/, "") }
    {
      sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "")
      key = $0; sub(/:.*/, "", key)
      sub(/^[^:]+:[[:space:]]*/, "")
      if ($0 ~ /^".*"$/ || $0 ~ /^\047.*\047$/) $0 = substr($0, 2, length($0) - 2)
      if (key == "url") url = $0
      if (key == "name") name = $0
      if (key == "enabled") enabled = $0 == "true" ? "on" : ($0 == "false" ? "off" : "?")
    }
    END { emit() }
  ' \
    "$AGH_YAML" 2>/dev/null || true
  echo
  echo "    1) Añadir paquete original (OISD Big, Multi, Threat Intelligence y AdGuard DNS)"
  echo "    2) Reiniciar AdGuard y comprobar DNS"
  echo "    3) Elegir una lista del catálogo"
  echo "    4) Actualizar listas por la API local, sin reiniciar"
  echo "    5) Consultar listas y estadísticas por la API local"
  echo "    0) Volver"
  local o; o=$(ask "Opción:")
  case "$o" in
    1|3)
      local -a selected
      choose_blocklists "$o" selected || return 0
      local rc=0
      agh_lists_needed "${selected[@]}" || rc=$?
      if (( rc == 2 )); then info "No había ninguna nueva que añadir"; return 0; fi
      (( rc == 0 )) || { err "No se pudieron comprobar las listas"; return 1; }
      dns_transaction "$AGH_SVC" dns_add_adguard_lists "${selected[@]}" || {
        err "No se pudieron aplicar las listas de AdGuard"
        return 1
      }
      ;;
    2)
      yes_no "¿Reiniciar AdGuard? Se interrumpirá el DNS brevemente." || return 0
      systemctl restart "$AGH_SVC" || { err "No se pudo reiniciar AdGuard"; return 1; }
      dns_verify_engine "$PIHOLE_PORT" && dns_verify_lan || return 1
      ok "AdGuard reiniciado y DNS comprobado" ;;
    4)
      yes_no "¿Solicitar la actualización normal de las listas activas?" || return 0
      agh_local_api refresh && dns_verify_engine "$PIHOLE_PORT" && dns_verify_lan ;;
    5) agh_local_api status ;;
    *) : ;;
  esac
}

pihole_insert_adlist() {
  local db="$1" address="$2" comment="$3"
  local pattern='^https?://([[:alnum:]][[:alnum:].-]*|\[[[:xdigit:]:]+\])(:([0-9]+))?([/?#][^[:space:][:cntrl:]]*)?$'
  [[ "$address" =~ $pattern ]] || return 2
  local port="${BASH_REMATCH[3]}"
  [[ -z "$port" ]] || valid_port "$port" || return 2
  address=${address//\'/\'\'}
  comment=${comment//\'/\'\'}
  pihole-FTL sqlite3 "$db" \
    "INSERT OR IGNORE INTO adlist (address, comment) VALUES ('$address','$comment'); SELECT changes();" 2>/dev/null || return 1
}

manage_lists() {
  clear_screen; step "Listas de bloqueo · $(engine_name)"
  if [[ "$ENGINE" == adguard ]]; then
    (( AGH_READY )) || { err "AdGuard no está listo (falta el asistente web)"; pause; return; }
    local result=0
    manage_lists_adguard || result=$?
    pause; return "$result"
  fi
  manage_lists_pihole /etc/pihole/gravity.db
}

manage_lists_pihole() {
  local db="$1" n
  [[ -r "$db" ]] || { err "Pi-hole no está instalado (falta gravity.db)"; pause; return; }
  n=$(pihole-FTL sqlite3 "$db" 'SELECT COUNT(*) FROM gravity;' 2>/dev/null)
  echo "  Dominios bloqueados ahora mismo: ${BLD}${n:-?}${NC}"
  echo
  pihole-FTL sqlite3 "$db" \
    "SELECT '  ' || CASE enabled WHEN 1 THEN '[on] ' ELSE '[off]' END || ' ' || COALESCE(NULLIF(comment,''),address) FROM adlist;" 2>/dev/null
  echo
  echo "    1) Añadir paquete original (OISD Big, Multi, Threat Intelligence y AdGuard DNS)"
  echo "    2) Actualizar gravity ahora"
  echo "    3) Elegir una lista del catálogo"
  echo "    0) Volver"
  local o; o=$(ask "Opción:")
  case "$o" in
    1|3)
      local e a c added=0 rc
      local -a selected
      choose_blocklists "$o" selected || return 0
      for e in "${selected[@]}"; do
        a="${e%%|*}"; c="${e##*|}"
        rc=0
        # changes() distingue una inserción de una URL duplicada.
        n=$(pihole_insert_adlist "$db" "$a" "$c") || rc=$?
        if (( rc )); then
          if (( rc == 2 )); then warn "URL de lista inválida: $a"
          else warn "No se pudo añadir: $c"; fi
          continue
        fi
        if [[ "$n" == "1" ]]; then ok "$c"; added=$((added+1))
        else info "${DIM}ya estaba:${NC} $c"; fi
      done
      echo
      (( added == 0 )) && { info "No había ninguna nueva que añadir"; pause; return; }
      yes_no "¿Actualizar gravity ahora? (tarda unos minutos)" && pihole updateGravity
      ;;
    2) pihole updateGravity ;;
  esac
  pause
}

# ══════════════════════════════════════════════════════════════ ESTADO ═════════
show_root_zone_status() {
  local zones status='no se pudo comprobar'
  if need unbound-control && need timeout && zones=$(timeout 2 unbound-control list_auth_zones 2>/dev/null); then
    # El control puede listar también RPZ u otras zonas. Solo interesa «.».
    status=$(LC_ALL=C awk '
      NF == 0 {next}
      $1 !~ /\.$/ {bad=1; next}
      {
        if ($2 == "serial" && $3 ~ /^[0-9]+$/) {
          value="cargada · serial " $3
          if ($4 == "since" && $5 ~ /^[0-9]+$/ && length($6) == 19 &&
              $6 ~ /^[0-9]+-[0-9]+-[0-9]+T[0-9]+:[0-9]+:[0-9]+$/)
            value=value " · desde " $6
        } else if ($2 == "no" && $3 == "serial") value="pendiente de carga"
        else if ($2 == "expired") value="caducada"
        else {bad=1; next}
        if ($1 == ".") root=value
      }
      END {
        if (bad) print "no se pudo comprobar"
        else if (root != "") print root
        else print "no configurada"
      }
    ' <<<"$zones") || status='no se pudo comprobar'
  fi
  printf '    Zona raíz local: %s\n' "$status"
}

status_service_state() {
  if systemctl is-active --quiet "$1" 2>/dev/null; then printf active
  elif systemctl cat "$1" >/dev/null 2>&1; then printf inactive
  else printf not_installed; fi
}

status_dns_sample() {
  local name="$1" port="$2"
  shift 2
  dig_short "$@" "$name" @127.0.0.1 -p "$port" || :
}

status_json() {
  need python3 || { err "status --json necesita python3" >&2; return 2; }
  local service filter unbound block pending_dns=0 pending_fw=0
  local -a services=() lan=()
  [[ -z $(dns_pending) ]] || pending_dns=1
  if [[ -e "$FW_GUARD" || -L "$FW_GUARD" ]]; then pending_fw=1; fi
  agh_lan_addresses lan 2>/dev/null || lan=()
  for service in unbound pihole-FTL "$AGH_SVC" tailscaled; do
    services+=("$service" "$(status_service_state "$service")")
  done
  unbound=$(status_dns_sample google.com "$UNBOUND_PORT" -r +time=2 +tries=1)
  filter=$(status_dns_sample google.com "$PIHOLE_PORT" -r +time=2 +tries=1)
  block=$(status_dns_sample doubleclick.net "$PIHOLE_PORT" -r +time=1 +tries=1)
  python3 - "$ENGINE" "$LISTEN_IP" "$PIHOLE_PORT" "$UNBOUND_PORT" "$WEB_PORT" \
    "$filter" "$unbound" "$block" "$pending_dns" "$pending_fw" "${lan[*]}" "${services[@]}" <<'PY'
import json
import sys

engine, ip, dns_port, unbound_port, web_port, filtered, unbound, block = sys.argv[1:9]
pending_dns, pending_fw, addresses = sys.argv[9:12]
services = sys.argv[12:]
print(json.dumps({
    "schema_version": 1,
    "engine": engine,
    "listen_ip": ip or None,
    "lan_addresses": addresses.split()[:8],
    "pending": {"dns": pending_dns == "1", "firewall": pending_fw == "1"},
    "ports": {"filter_dns": int(dns_port), "unbound": int(unbound_port), "web": int(web_port)},
    "services": dict(zip(services[::2], services[1::2])),
    "resolution": {"filter_dns": filtered or None, "unbound": unbound or None,
                   "block_probe": block or None},
}))
PY
}

show_status() {
  clear_screen; step "Estado"
  detect_os; detect_hw; detect_platform
  echo "  Sistema  : $OS_NAME"
  echo "  Equipo   : $MODEL · ${RAM_MB} MB · $CORES núcleos"
  echo "  Entorno  : $PLATFORM$( (( IS_VPS )) && printf ' %s' "${YEL}· expuesto a internet${NC}" )"
  local EC EN EVER; EC=$(engine_color); EN=$(engine_name)
  [[ "$ENGINE" == adguard ]] && EVER="${AGH_VER:-?}" || EVER="v${PH_MAJOR}"
  echo "  IP       : $LISTEN_IP     ${EC}${EN}${NC} ${EVER}"
  echo "  Puertos  : ${EC}${EN}${NC} $PIHOLE_PORT · ${UB}Unbound${NC} $UNBOUND_PORT · Web $WEB_PORT"
  if [[ "$ENGINE" == adguard ]] && (( ! AGH_READY )); then
    echo "  ${YEL}!${NC} AdGuard sin terminar el asistente. Revisa la opción 18 y el túnel SSH"
  fi
  echo
  local s col
  for s in unbound pihole-FTL "$AGH_SVC" tailscaled; do
    case "$s" in
      unbound)     col="$UB"  ;;
      pihole-FTL)  col="$PH"  ;;
      "$AGH_SVC")  col="$AG"  ;;
      *)           col="$TS"  ;;
    esac
    case "$(status_service_state "$s")" in
      active) echo "  ${GRN}${DOT}${NC} ${col}${s}${NC}" ;;
      inactive) echo "  ${RED}${DOT}${NC} ${col}${s}${NC} (parado)" ;;
      *) echo "  ${DIM}${DOT} $s (no instalado)${NC}" ;;
    esac
  done
  echo
  echo "  ${BLD}Resolución${NC}"
  local r1 r2 bl
  r2=$(status_dns_sample google.com "$UNBOUND_PORT" +time=3)
  r1=$(status_dns_sample google.com "$PIHOLE_PORT" +time=3)
  bl=$(status_dns_sample doubleclick.net "$PIHOLE_PORT")
  echo "    ${UB}Unbound${NC} :$UNBOUND_PORT → ${r2:-${RED}sin respuesta${NC}}"
  echo "    ${EC}${EN}${NC} :$PIHOLE_PORT → ${r1:-${RED}sin respuesta${NC}}"
  echo "    ${PHD}Bloqueo${NC}       → ${bl:-(vacío)}"
  show_root_zone_status
  show_fw_trust_status
  if need unbound-control; then
    local st q h
    st=$(unbound-control stats_noreset 2>/dev/null)
    q=$(awk -F= '/^total.num.queries=/{print $2}' <<<"$st")
    h=$(awk -F= '/^total.num.cachehits=/{print $2}' <<<"$st")
    if [[ -n "${q:-}" && "${q:-0}" -gt 0 ]]; then
      echo
      echo "  ${BLD}${UBC}Caché de Unbound${NC}"
      awk -v h="${h:-0}" -v q="$q" 'BEGIN{printf "    %d consultas · %d aciertos (%.1f%%)\n", q, h, (h/q)*100}'
      echo "    recursión media: $(awk -F= '/^total.recursion.time.avg=/{print $2}' <<<"$st")s"
    fi
  fi
  if need tailscale && tailscale status >/dev/null 2>&1; then
    echo; echo "  ${BLD}Tailscale${NC}  $(tailscale ip -4 2>/dev/null | head -1)"
    tailscale status 2>/dev/null | head -4 | sed 's/^/    /'
  fi
  echo; echo "  ${BLD}Recursos${NC}"
  free -m | awk 'NR==2{printf "    RAM: %d/%d MB · %d disponibles\n", $3, $2, $7}'
  echo "    Carga: $(cut -d' ' -f1-3 /proc/loadavg)"
  local t; t=$(cpu_temp); [[ -n "$t" ]] && echo "    Temp : $t"
  pause
}

agh_recent_activity() {
  python3 -I - "$AGH_LOG" <<'PY'
import ipaddress, json, os, sys

try:
    with open(sys.argv[1], "rb") as source:
        end = source.seek(0, os.SEEK_END)
        offset = max(0, end - 4 * 1024 * 1024)
        source.seek(offset)
        rows = source.read(end - offset).splitlines()
except OSError:
    sys.exit(1)
partial = bool(offset) or len(rows) > 20000
clients = set()
count = 0
for row in rows[-20000:]:
    if not row.strip():
        continue
    try:
        ip = json.loads(row)["IP"]
        if not isinstance(ip, str):
            raise ValueError
        clients.add(ipaddress.ip_address(ip))
        count += 1
    except (ValueError, KeyError, TypeError, RecursionError):
        partial = True
if partial and not count:
    sys.exit(1)
suffix = "+" if partial else ""
print(str(count) + suffix, str(len(clients)) + suffix)
PY
}

health_check() {
  clear_screen; step "Chequeo con pruebas reales"
  local fails=0 d o s t
  echo "  ${BLD}Resolución${NC}"
  for d in wikipedia.org github.com amazon.es unam.mx; do
    o=$(dns_query 127.0.0.1 "$PIHOLE_PORT" "$d" A 2>/dev/null) || o=""
    s=$(dns_rcode <<<"$o")
    t=$(grep -oE 'Query time: [0-9]+' <<<"$o" | head -1 | awk '{print $3}')
    if [[ "$s" == "NOERROR" ]] && dns_answer_has_record A 1 <<<"$o"; then
      printf "    ${GRN}✓${NC} %-18s %s ms\n" "$d" "${t:-?}"
    else printf "    ${RED}✗${NC} %-18s %s\n" "$d" "${s:-sin respuesta} · sin A utilizable"; fails=$((fails+1)); fi
  done
  echo; echo "  ${BLD}DNSSEC${NC}"
  dnssec_check "$UNBOUND_PORT" || fails=$((fails+1))
  show_root_zone_status
  echo; echo "  ${BLD}Filtrado${NC}"
  for d in doubleclick.net googleadservices.com; do
    o=$(dns_query 127.0.0.1 "$PIHOLE_PORT" "$d" A 2>/dev/null) || o=""
    s=$(dns_rcode <<<"$o")
    case "$s" in
      NOERROR)
        if awk '$3=="IN" && $4=="A" && ($5=="0.0.0.0" || $5 ~ /^127\./) {found=1} END {exit !found}' <<<"$o"; then
          echo "    ${GRN}✓${NC} $d bloqueado (respuesta sintética)"
        elif dns_answer_has_record A 1 <<<"$o"; then
          echo "    ${YEL}!${NC} $d obtuvo un registro A"
        else echo "    ${YEL}!${NC} $d sin registro A · bloqueo sin confirmar"; fi ;;
      NXDOMAIN|REFUSED) echo "    ${YEL}!${NC} $d → $s · bloqueo sin confirmar" ;;
      *) echo "    ${RED}✗${NC} $d → ${s:-sin respuesta}"; fails=$((fails+1)) ;;
    esac
  done

  # ── ¿Lo está usando alguien? ──
  # El fallo más común no es la config: es que el router siga repartiendo
  # su propio DNS y este servidor esté de adorno.
  echo; echo "  ${BLD}¿Lo usa alguien?${NC}"
  local qn="" cl=""
  if [[ "$ENGINE" == adguard ]]; then
    if [[ -f "$AGH_LOG" && -r "$AGH_LOG" ]] && read -r qn cl < <(agh_recent_activity); then
      echo "    $qn consultas recientes de $cl cliente(s) · + indica una muestra parcial"
    else
      warn "AdGuard sin datos de consultas verificables"
    fi
  elif [[ -r "$FTL_DB" ]]; then
    qn=$(pihole-FTL sqlite3 "$FTL_DB" "SELECT COUNT(*) FROM query_storage WHERE timestamp > strftime('%s','now','-1 day');" 2>/dev/null) || qn=""
    cl=$(pihole-FTL sqlite3 "$FTL_DB" "SELECT COUNT(DISTINCT client) FROM query_storage WHERE timestamp > strftime('%s','now','-1 day');" 2>/dev/null) || cl=""
    if [[ "$qn" =~ ^[0-9]+$ && "$cl" =~ ^[0-9]+$ ]]; then
      echo "    $qn consultas de $cl cliente(s) en 24 h"
    else
      warn "Pi-hole sin datos de consultas verificables"
    fi
  fi
  if [[ "$qn" =~ ^[0-9]+$ && "$cl" =~ ^[0-9]+$ ]]; then
    if (( cl <= 2 )); then
      echo "    ${YEL}!${NC} Muy pocos clientes."
      if (( IS_VPS )); then
        echo "      ${DIM}En una VPS los equipos entran por Tailscale: revisa que${NC}"
        echo "      ${DIM}esté marcado «Override local DNS» en el panel del tailnet.${NC}"
      else
        echo "      ${DIM}Una casa normal tiene 5-20 aparatos. Revisa el DHCP del${NC}"
        echo "      ${DIM}router: debe repartir $LISTEN_IP como ÚNICO DNS. Un${NC}"
        echo "      ${DIM}secundario público salta el filtrado.${NC}"
      fi
    else
      echo "    ${GRN}✓${NC} La red lo está usando"
    fi
  fi

  # ── Exposición ──
  # En una máquina pública esto importa más que cualquier prueba de resolución:
  # un resolver abierto no se nota hasta que llega el aviso de abuso.
  if (( IS_VPS )); then
    echo; echo "  ${BLD}Exposición${NC}"
    # El equivalente de listeningMode en AdGuard es bind_hosts: si incluye
    # 0.0.0.0 está escuchando en todo, igual que ALL en Pi-hole.
    local lm abierto=0
    if [[ "$ENGINE" == adguard ]]; then
      if agh_block_list dns bind_hosts 2>/dev/null | grep -q '0\.0\.0\.0'; then
        lm="bind_hosts=0.0.0.0"; abierto=1
      else
        lm="bind_hosts acotado"
      fi
    else
      lm="listeningMode=$(ph_get dns.listeningMode)"
      [[ "$lm" == "listeningMode=ALL" ]] && abierto=1
    fi
    if fw_active; then
      echo "    ${GRN}✓${NC} cortafuegos de nexo-dns activo"
    elif (( abierto )); then
      echo "    ${RED}✗${NC} $lm sin cortafuegos: resolver DNS ABIERTO"
      echo "      ${DIM}panel → Seguridad → cortafuegos${NC}"
      fails=$((fails+1))
    else
      echo "    ${YEL}!${NC} sin cortafuegos, pero $lm limita el alcance"
      echo "      ${DIM}aun así conviene cerrarlo: panel → Seguridad${NC}"
    fi
  fi

  echo
  (( fails == 0 )) && ok "Pruebas DNS correctas" || err "$fails prueba(s) fallidas"
  info "Para revisar el cortafuegos y SSH, ejecuta sudo menu audit"
  pause
  (( fails == 0 ))
}

# Los percentiles se calculan por nearest-rank. Con 1–19 muestras el p95
# coincide con el máximo y con 1–99 el p99 también: son límites del método,
# no una prueba de estabilidad. Cero muestras no permiten interpretar ninguno.
bench_sample_warnings() {
  local samples=${1:-0} muestras="muestras cronometradas"
  (( samples == 1 )) && muestras="muestra cronometrada"
  BENCH_SAMPLE_WARNINGS=()
  if (( samples == 0 )); then
    BENCH_SAMPLE_WARNINGS+=("Sin muestras cronometradas: no hay percentiles interpretables.")
  else
    if (( samples <= 19 )); then
      BENCH_SAMPLE_WARNINGS+=("$samples $muestras: con nearest-rank p95 es el máximo (1–19); a partir de 20 el rango ya no obliga a la posición máxima, pero un empate aún puede igualarlo y no garantiza estabilidad.")
    fi
    if (( samples <= 99 )); then
      BENCH_SAMPLE_WARNINGS+=("$samples $muestras: con nearest-rank p99 es el máximo (1–99); a partir de 100 el rango ya no obliga a la posición máxima, pero un empate aún puede igualarlo y no garantiza estabilidad.")
    fi
  fi
}

# Convierte los avisos en un array JSON sin abrir una subshell: el resultado
# queda en BENCH_JSON_WARNINGS. Solo se añaden comillas y comas entre items.
bench_json_warnings() {
  local item
  BENCH_JSON_WARNINGS=""
  for item; do
    item=${item//\\/\\\\}
    item=${item//\"/\\\"}
    BENCH_JSON_WARNINGS+="${BENCH_JSON_WARNINGS:+,}\"$item\""
  done
}

# `dig` mide el intercambio DNS. El primer pase refleja la caché que ya
# existe y las repeticiones permiten observar el comportamiento en caliente.
BENCH_PAIRS=('example.com A' 'wikipedia.org A' 'cloudflare.com AAAA' 'iana.org A')

# Una observación por consulta, sin registrar el dominio ni la respuesta.
bench_observe() {
  local server=$1 port=$2 pair=$3 units=$4 deadline=$5
  local name=${pair% *} type=${pair##* } answer outcome=other duration=- stale=0 unit=msec
  local -a flags=()
  if (( SECONDS >= deadline )); then echo 'skipped - 0'; return; fi
  if [[ "$units" == us ]]; then unit=usec; flags=(-u); fi
  if answer=$(dns_query "$server" "$port" "$name" "$type" "${flags[@]}" 2>/dev/null); then
    if grep -Eq '^;{1,2}[[:space:]]+EDE: (3|19)([[:space:]]|$)' <<<"$answer"; then stale=1; fi
    case "$(dns_rcode <<<"$answer")" in
      NOERROR)
        if dns_answer_has_record "$type" <<<"$answer"; then
          duration=$(awk -v unit="$unit" '/^;; Query time: [0-9]+ / && $5==unit {print $4; exit}' <<<"$answer")
          if [[ "$duration" =~ ^[0-9]+$ ]]; then outcome=noerror; else duration=-; fi
        else outcome=nodata; fi ;;
      NXDOMAIN) outcome=nxdomain ;;
      SERVFAIL) outcome=servfail ;;
    esac
  elif [[ $? == 9 ]]; then outcome=timeout; fi
  printf '%s %s %d\n' "$outcome" "$duration" "$stale"
  sleep 0.10
}

bench_phase() {
  local json=$1 layer=$2 server=$3 port=$4 phase=$5 rounds=$6 units=$7; shift 7
  local round pair deadline=$((SECONDS + 60))
  local -a observations=()
  for (( round=0; round<rounds; round++ )); do
    for pair; do
      observations+=("$(bench_observe "$server" "$port" "$pair" "$units" "$deadline")")
    done
  done
  bench_report "$json" "$layer" "$server" "$port" "$phase" "$units" "${observations[@]}"
}

bench_report() {
  local json=$1 layer=$2 server=$3 port=$4 phase=$5 units=$6; shift 6
  local observation outcome duration stale maximum=-
  local total=0 noerror=0 nodata=0 nxdomain=0 servfail=0 timeout=0 other=0 ede_stale=0
  local skipped=0 p50=null p95=null p99=null
  local -a times=()
  for observation; do
    read -r outcome duration stale <<<"$observation"
    if [[ "$outcome" == skipped ]]; then skipped=$((skipped + 1)); continue; fi
    total=$((total + 1))
    [[ "$stale" == 1 ]] && ede_stale=$((ede_stale + 1))
    case "$outcome" in
      noerror) times+=("$duration"); noerror=$((noerror + 1)) ;;
      nodata) nodata=$((nodata + 1)) ;;
      nxdomain) nxdomain=$((nxdomain + 1)) ;;
      servfail) servfail=$((servfail + 1)) ;;
      timeout) timeout=$((timeout + 1)) ;;
      *) other=$((other + 1)) ;;
    esac
  done
  if (( noerror )); then
    read -r p50 p95 p99 maximum < <(printf '%s\n' "${times[@]}" | sort -n | awk '
      {values[NR]=$1} END {print values[int((NR*50+99)/100)], values[int((NR*95+99)/100)], values[int((NR*99+99)/100)], values[NR]}')
  fi
  local -a notes=()
  local warnings_json="" note
  bench_sample_warnings "$noerror"
  (( ${#BENCH_SAMPLE_WARNINGS[@]} )) && notes=("${BENCH_SAMPLE_WARNINGS[@]}")
  if (( ${#notes[@]} )); then
    bench_json_warnings "${notes[@]}"
    warnings_json=$BENCH_JSON_WARNINGS
  fi
  if (( json )); then
    printf '{"layer":"%s","server":"%s","port":%s,"phase":"%s","queries":%s,"noerror":%s,"nodata":%s,"nxdomain":%s,"servfail":%s,"timeout":%s,"other":%s,"skipped":%s,"timed_samples":%s,"ede_stale":%s,"p50_%s":%s,"p95_%s":%s,"p99_%s":%s,"warnings":[%s]}' \
      "$layer" "$server" "$port" "$phase" "$total" "$noerror" "$nodata" "$nxdomain" "$servfail" "$timeout" "$other" "$skipped" \
      "$noerror" "$ede_stale" "$units" "$p50" "$units" "$p95" "$units" "$p99" "$warnings_json"
  else
    if [[ "${paired_perf:-0}" == 1 ]]; then
      printf '%s · %s · %s/%s útiles · máximo %s %s' "$layer" "$phase" "$noerror" "$total" "$maximum" "$units"
      if (( noerror >= 20 )); then printf ' · p50 %s · p95 %s %s' "$p50" "$p95" "$units"; fi
      if (( noerror >= 100 )); then printf ' · p99 %s %s' "$p99" "$units"; fi
      echo
    else
      printf '%s %s:%s · %s · %s/%s útiles · p50/p95/p99 %s/%s/%s %s\n' \
        "$layer" "$server" "$port" "$phase" "$noerror" "$total" "${p50/null/-}" "${p95/null/-}" "${p99/null/-}" "$units"
    fi
    printf '  NODATA/bloqueo=%s NXDOMAIN=%s SERVFAIL=%s sin respuesta=%s otros=%s omitidas=%s marcadas vencidas por EDE=%s\n' \
      "$nodata" "$nxdomain" "$servfail" "$timeout" "$other" "$skipped" "$ede_stale"
    if (( ${#notes[@]} )); then
      for note in "${notes[@]}"; do warn "$note"; done
    fi
  fi
  (( noerror > 0 ))
}

bench_dns() {
  local json=0 rounds=2 corpus="" selection=both server=127.0.0.1 units=ms
  local filter_port=$PIHOLE_PORT unbound_port=$UNBOUND_PORT
  local line name type extra layer phase port samples result failed=0
  local -a pairs=() layers=(filter unbound) results=()
  while (( $# )); do
    case "$1" in
      --json) json=1; shift; continue ;;
      --microseconds) units=us; shift; continue ;;
      --names) corpus=${2:-} ;;
      --layer) selection=${2:-} ;;
      --samples) rounds=${2:-} ;;
      --server) server=${2:-} ;;
      --filter-port) filter_port=${2:-} ;;
      --unbound-port) unbound_port=${2:-} ;;
      *) err "Opción desconocida de bench: $1" >&2; return 2 ;;
    esac
    [[ -n "${2:-}" && "$2" != --* ]] || { err "Falta el valor de $1" >&2; return 2; }
    shift 2
  done
  case "$selection" in filter|unbound) layers=("$selection") ;; both) ;; *) err "--layer espera filter, unbound o both" >&2; return 2 ;; esac
  [[ "$rounds" =~ ^([1-9]|10)$ ]] || { err "--samples espera de 1 a 10" >&2; return 2; }
  if ! valid_ip "$server" && ! [[ "$server" =~ ^[0-9A-Fa-f:]+$ && "$server" == *:* ]]; then
    err "--server espera una dirección IPv4 o IPv6" >&2; return 2
  fi
  if ! valid_port "$filter_port" || ! valid_port "$unbound_port"; then err "Puerto de DNS inválido" >&2; return 2; fi
  need dig || { err "bench requiere dig (paquete dnsutils)" >&2; return 1; }
  if [[ -n "$corpus" ]]; then
    [[ -f "$corpus" && -r "$corpus" ]] || { err "No se puede leer el corpus" >&2; return 2; }
    while IFS= read -r line || [[ -n "$line" ]]; do
      read -r name type extra <<<"${line%$'\r'}"
      [[ -z "$name" || "$name" == '#'* ]] && continue
      type=${type:-A}
      if ! valid_dns_name "$name" "$type" || ! [[ "$type" =~ ^(A|AAAA|HTTPS|SVCB)$ && -z "$extra" ]]; then
        err "Corpus inválido. Usa un dominio y opcionalmente A, AAAA, HTTPS o SVCB por línea" >&2; return 2
      fi
      pairs+=("$name $type")
      (( ${#pairs[@]} <= 50 )) || { err "El corpus admite hasta 50 pares" >&2; return 2; }
    done < "$corpus"
  else
    pairs=("${BENCH_PAIRS[@]}")
  fi
  (( ${#pairs[@]} )) || { err "El corpus no contiene consultas" >&2; return 2; }
  local -a global_warnings=("first_pass usa la caché existente; no es una medición en frío.")
  if (( ${#layers[@]} > 1 )); then
    global_warnings+=("Se miden ambas capas: el filtro va primero y, si reenvía a Unbound, puede calentar su caché; unbound/first_pass no es una medición en frío.")
  fi
  if (( ! json )); then
    info "${global_warnings[0]} repeat repite las mismas consultas."
    (( ${#global_warnings[@]} > 1 )) && warn "${global_warnings[1]}"
  fi
  for layer in "${layers[@]}"; do
    if [[ "$layer" == filter ]]; then port=$((10#$filter_port)); else port=$((10#$unbound_port)); fi
    for phase in first_pass repeat; do
      samples=1; [[ "$phase" != repeat ]] || samples=$rounds
      result=$(bench_phase "$json" "$layer" "$server" "$port" "$phase" "$samples" "$units" "${pairs[@]}") || failed=1
      if (( json )); then results+=("$result"); else printf '%s\n' "$result"; fi
    done
  done
  if (( json )); then
    local warnings_json=""
    bench_json_warnings "${global_warnings[@]}"
    warnings_json=$BENCH_JSON_WARNINGS
    (IFS=,; printf '{"version":"%s","cache_flushed":false,"pairs":%d,"results":[%s],"warnings":[%s]}\n' \
      "$NEXO_VERSION" "${#pairs[@]}" "${results[*]}" "$warnings_json")
  fi
  (( failed == 0 ))
}

# Resume una ventana emitida por debug.performance de Pi-hole FTL. Solo acepta
# el formato numérico conocido; una línea incompleta nunca se presenta como una
# medición válida.
pihole_perf_parse() {
  local line cache_seen=0 paths_seen=0 queries=0 hits=0 misses=0 hit_rate=""
  local calls avg maximum slow name path_output="" blocking_slow=0
  local cache_re='^.*FTL cache stats: ([0-9]+) queries, ([0-9]+) hits \(([0-9]+([.][0-9]+)?)%\), ([0-9]+) misses \(([0-9]+([.][0-9]+)?)%\)$'
  local empty_cache_re='^.*FTL cache stats: no queries in last 5 minutes$'
  local path_re='^.*Query perf \[(.*)\]: ([0-9]+) calls, avg ([0-9]+([.][0-9]+)?) us, max ([0-9]+([.][0-9]+)?) us, ([0-9]+) slow \(>1ms, ([0-9]+([.][0-9]+)?)%\)$'
  local no_calls_re='^.*Query perf \[(.*)\]: no calls in last 5 minutes$'
  declare -A seen=()
  while IFS= read -r line; do
    if [[ "$line" == *'FTL cache stats:'* ]]; then
      if [[ "$line" =~ $cache_re ]]; then
        cache_seen=$((cache_seen + 1))
        queries=${BASH_REMATCH[1]}; hits=${BASH_REMATCH[2]}
        hit_rate=${BASH_REMATCH[3]}; misses=${BASH_REMATCH[5]}
      elif [[ "$line" =~ $empty_cache_re ]]; then
        cache_seen=$((cache_seen + 1)); queries=0; hits=0; misses=0; hit_rate="0.0"
      else
        warn "Evidencia insuficiente: métricas de caché mal formadas"
        return 1
      fi
    elif [[ "$line" == *'Query perf ['* ]]; then
      if [[ "$line" =~ $no_calls_re ]]; then
        name=${BASH_REMATCH[1]}; calls=""
      elif [[ "$line" =~ $path_re ]]; then
        name=${BASH_REMATCH[1]}; calls=${BASH_REMATCH[2]}
        avg=${BASH_REMATCH[3]}; maximum=${BASH_REMATCH[5]}
        slow=${BASH_REMATCH[7]}
      else
        warn "Evidencia insuficiente: métricas de ruta mal formadas"
        return 1
      fi
      case "$name" in
        'new_query (total under lock)'|findClientID|findDomainID|\
        'check_blocking (primary path)'|'reply (total under lock)'|\
        'check_blocking -> allowlist (miss path)'|\
        'check_blocking -> denylist/gravity (miss path)'|\
        'check_blocking (CNAME path, per-hop)'|\
        'check_domain_blocked -> exact denylist'|\
        'check_domain_blocked -> gravity+antigravity'|\
        'check_domain_blocked -> regex denylist') ;;
        *) warn "Evidencia insuficiente: ruta de rendimiento desconocida"; return 1 ;;
      esac
      [[ -z "${seen[$name]+x}" ]] \
        || { warn "Evidencia insuficiente: ruta de rendimiento duplicada"; return 1; }
      seen["$name"]=1; paths_seen=$((paths_seen + 1))
      if [[ -n "$calls" ]]; then
        path_output+="    $name · $calls llamadas · media $avg µs · máximo $maximum µs · $slow "
        [[ "$slow" == 1 ]] && path_output+="operación lenta" || path_output+="operaciones lentas"
        path_output+=$'\n'
        if [[ "$name" == check_blocking* || "$name" == check_domain_blocked* ]] && (( 10#$slow > 0 )); then
          blocking_slow=1
        fi
      fi
    fi
  done
  if (( cache_seen != 1 || paths_seen != 11 || queries != hits + misses )); then
    warn "Evidencia insuficiente: falta una ventana completa de Pi-hole FTL"
    return 1
  fi
  echo "  Pi-hole FTL: $queries consultas · caché $hit_rate% ($hits aciertos, $misses fallos)"
  printf '%s' "$path_output"
  if (( queries == 0 )); then
    warn "La ventana fue completa, pero no hubo consultas suficientes para evaluar el bloqueo"
  elif (( blocking_slow == 0 )); then
    ok "No se observaron rutas de bloqueo por encima de 1 ms"
  else
    warn "Alguna ruta de bloqueo superó 1 ms; las filas son mediciones anidadas y no se suman"
  fi
}

pihole_perf_last_window() {
  awk '
    /FTL cache stats:/ { block++; content = "" }
    block { content = content $0 ORS }
    END { printf "%s", content }
  '
}

# El subshell limita las trampas y garantiza restauración incluso si la
# recolección, el parser o bench fallan.
pihole_perf_diagnostic() (
  local seconds=${1:-300} previous restore_needed=0 inode bytes current_inode current_bytes
  local tmp="" window="" required restored
  pihole_perf_cleanup() {
    local exit_rc=$1
    trap - EXIT INT TERM
    if (( restore_needed )); then
      if ! ph_set debug.performance "$previous" >/dev/null 2>&1; then
        err "No se pudo restaurar debug.performance=$previous" >&2
        exit_rc=1
      else
        restored=$(ph_get debug.performance 2>/dev/null) || restored=""
        restored=${restored//[[:space:]]/}
        if [[ "$restored" != "$previous" ]]; then
          err "No se pudo comprobar la restauración de debug.performance" >&2
          exit_rc=1
        fi
      fi
    fi
    [[ -z "$tmp" ]] || rm -f -- "$tmp"
    [[ -z "$window" ]] || rm -f -- "$window"
    exit "$exit_rc"
  }
  pihole_perf_refresh_slice() {
    current_inode=$(stat -c '%i' -- "$FTL_LOG") || return 1
    current_bytes=$(stat -c '%s' -- "$FTL_LOG") || return 1
    if [[ "$current_inode" != "$inode" || "$current_bytes" -lt "$bytes" ]]; then
      warn "Evidencia insuficiente: el registro de Pi-hole rotó durante la medición"
      return 1
    fi
    tail -c "+$((bytes + 1))" -- "$FTL_LOG" > "$tmp"
  }
  pihole_perf_wait_for_dumps() {
    local target=$1 timeout=$2 waited=0 count
    while (( waited <= timeout )); do
      pihole_perf_refresh_slice || return 1
      count=$(grep -c 'FTL cache stats:' "$tmp" || true)
      if (( count >= target )); then
        sleep 1 || return 1
        pihole_perf_refresh_slice
        return $?
      fi
      sleep 1 || return 1
      waited=$((waited + 1))
    done
    return 1
  }
  [[ "$ENGINE" == pihole ]] || { err "El diagnóstico perf solo está disponible con Pi-hole"; return 1; }
  (( PH_MAJOR >= 6 )) || { err "El diagnóstico perf requiere Pi-hole v6"; return 1; }
  [[ "$seconds" =~ ^[0-9]+$ ]] && (( seconds >= 10 && seconds <= 900 )) \
    || { err "La ventana debe estar entre 10 y 900 segundos"; return 2; }
  [[ -f "$FTL_LOG" && -r "$FTL_LOG" ]] \
    || { err "No se puede leer $FTL_LOG"; return 1; }
  previous=$(ph_get debug.performance) || { err "No se pudo leer debug.performance"; return 1; }
  previous=${previous//[[:space:]]/}
  [[ "$previous" == true || "$previous" == false ]] \
    || { err "Valor inesperado de debug.performance"; return 1; }
  inode=$(stat -c '%i' -- "$FTL_LOG") || return 1
  bytes=$(stat -c '%s' -- "$FTL_LOG") || return 1
  trap 'pihole_perf_cleanup $?' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  tmp=$(mktemp) || return 1
  window=$(mktemp) || return 1
  if [[ "$previous" == false ]]; then
    restore_needed=1
    ph_set debug.performance true >/dev/null || return 1
    restored=$(ph_get debug.performance) || return 1
    restored=${restored//[[:space:]]/}
    [[ "$restored" == true ]] || { err "Pi-hole no activó debug.performance"; return 1; }
  fi
  required=1; [[ "$previous" == false ]] && required=2
  info "Midiendo una ventana completa de Pi-hole; puede tardar entre cinco y diez minutos"
  if ! pihole_perf_wait_for_dumps "$required" "$((seconds * required + 10))"; then
    warn "Evidencia insuficiente: Pi-hole no completó una ventana de cinco minutos"
    return 1
  fi
  pihole_perf_last_window < "$tmp" > "$window" || return 1
  pihole_perf_parse < "$window" || return 1
  echo
  info "Latencia observada sin vaciar la caché"
  bench_dns --samples 3 --microseconds
)

perf_diagnostic() {
  local seconds="$1"
  if [[ "$ENGINE" == pihole ]]; then pihole_perf_diagnostic "$seconds"; return $?; fi
  [[ "$ENGINE" == adguard ]] && systemctl is-active --quiet "$AGH_SVC" &&
    systemctl is-active --quiet unbound || { err "Revisa el motor y Unbound"; return 1; }
  valid_port "$PIHOLE_PORT" && valid_port "$UNBOUND_PORT" && need dig || return 1
  local paired_perf=1 deadline=$((SECONDS + seconds)) failed=0 round phase pair count=0
  local -a filter=() resolver=()
  info "AdGuard y Unbound · mismo corpus, orden alterno, caché existente"
  info "Primera pasada y cinco repeticiones. Límite de inicio de consultas: $seconds s."
  for phase in "primera pasada" "repeticiones"; do
    filter=(); resolver=()
    local rounds=1
    [[ "$phase" == repeticiones ]] && rounds=5
    for (( round=0; round<rounds; round++ )); do
      for pair in "${BENCH_PAIRS[@]}"; do
        if (( count % 2 == 0 )); then
          filter+=("$(bench_observe 127.0.0.1 "$PIHOLE_PORT" "$pair" us "$deadline")")
          resolver+=("$(bench_observe 127.0.0.1 "$UNBOUND_PORT" "$pair" us "$deadline")")
        else
          resolver+=("$(bench_observe 127.0.0.1 "$UNBOUND_PORT" "$pair" us "$deadline")")
          filter+=("$(bench_observe 127.0.0.1 "$PIHOLE_PORT" "$pair" us "$deadline")")
        fi
        count=$((count + 1))
      done
    done
    bench_report 0 AdGuard 127.0.0.1 "$PIHOLE_PORT" "$phase" us "${filter[@]}" || failed=1
    bench_report 0 Unbound 127.0.0.1 "$UNBOUND_PORT" "$phase" us "${resolver[@]}" || failed=1
  done
  return "$failed"
}

# Genera el mismo perfil en copias privadas. No descarga root hints, recarga
# servicios ni muestra el YAML, que puede contener credenciales y URLs privadas.
agh_optimize_preview() (
  local tmp cache rl optimize_filter=1 key current proposed prior target web
  tmp=$(mktemp -d) || return 1
  trap 'rm -rf -- "$tmp"' EXIT
  target="$tmp/AdGuardHome.yaml"
  agh_profile_limits
  write_unbound_conf "$tmp/unbound.conf" preview &&
    cp -p -- "$AGH_YAML" "$target" &&
    AGH_YAML="$target" UNBOUND_CONF="$tmp/unbound.conf" agh_build_profile "$tmp" "$cache" "$rl" ||
    { err "No se pudo comprobar el perfil en la copia temporal"; return 1; }
  info "Vista previa · actual → propuesto. Para cambiar solo el puerto de Unbound, usa la opción 3."
  web=$(agh_port http address) || return 1
  printf '    DNS %s → %s · Web %s → %s · Unbound %s → %s\n' \
    "$(agh_port dns port || echo '?')" "$PIHOLE_PORT" "$web" "$web" "$UNBOUND_PORT" "$UNBOUND_PORT"
  prior="personalizado o sin verificar"
  if agh_local_target "$UNBOUND_PORT"; then prior="127.0.0.1:$UNBOUND_PORT"; fi
  printf '    Destino DNS  %s → 127.0.0.1:%s\n' "$prior" "$UNBOUND_PORT"
  for key in cache_size cache_ttl_min cache_ttl_max cache_optimistic ratelimit; do
    current=$(agh_get dns "$key") || return 1
    proposed=$(AGH_YAML="$target" agh_get dns "$key") || return 1
    [[ "$current" =~ ^([0-9]+|true|false)$ ]] || current="?"
    [[ "$proposed" =~ ^([0-9]+|true|false)$ ]] || return 1
    printf '    %-19s %s → %s\n' "$key" "$current" "$proposed"
  done
  for key in cache-min-ttl harden-referral-path num-threads msg-cache-size rrset-cache-size; do
    current=$(awk -v key="$key:" '$1 == key {print $2; exit}' "$UNBOUND_CONF" 2>/dev/null)
    proposed=$(awk -v key="$key:" '$1 == key {print $2; exit}' "$tmp/unbound.conf") || return 1
    [[ "$current" =~ ^([0-9]+[kKmMgG]?|yes|no)$ ]] || current="?"
    printf '    %-19s %s → %s\n' "$key" "$current" "$proposed"
  done
  if cmp -s "$AGH_YAML" "$target" && systemctl is-active --quiet unbound &&
     sed -E '/^[[:space:]]*(#|$)/d' "$UNBOUND_CONF" > "$tmp/current" &&
     sed -E '/^[[:space:]]*(#|$)/d' "$tmp/unbound.conf" | cmp -s - "$tmp/current"; then
    return 2
  fi
  return 0
)

do_optimize() {
  local ENAME result=0 preview=0; ENAME=$(engine_name)
  clear_screen; step "Reoptimizar Unbound + $ENAME"
  detect_os; detect_hw; detect_platform; detect_engine
  ENAME=$(engine_name)
  if [[ "$ENGINE" == adguard ]]; then
    if (( ! AGH_READY )); then install_adguard; return $?; fi
    if ! systemctl is-active --quiet "$AGH_SVC" || systemctl is-active --quiet pihole-FTL; then
      err "Revisa el motor activo antes de reoptimizar. Usa la opción 17 para cambiarlo."
      pause; return 1
    fi
    agh_optimize_preview || preview=$?
    if (( preview == 2 )); then
      if sysctl_dns_current; then
        ok "Sin cambios en el perfil. Se conservan los servicios en ejecución."
        pause; return 0
      fi
      info "Sin cambios en el perfil DNS. Solo quedan los ajustes sysctl del sistema."
      yes_no "¿Aplicar y verificar únicamente los ajustes sysctl?" || return 0
      if apply_sysctl_dns; then ok "Ajustes sysctl comprobados"
      else warn "Ajustes sysctl sin confirmar"; result=1; fi
      pause; return "$result"
    elif (( preview )); then pause; return 1; fi
    info "AdGuard ${AGH_VER:-local} · se conservan las interfaces."
    info "Se activarán caché, protección y filtrado por listas. Se añade escucha local si falta."
    warn "Unbound sustituye los upstreams, bootstrap, fallback y PTR externos."
  fi
  echo "  Se dimensiona para: $MODEL · ${RAM_MB} MB · $CORES núcleos"
  echo "  → Unbound: num-threads=$THREADS · msg-cache=$MSG · rrset-cache=$RRSET"
  echo "  → Filtro : $(engine_color)${ENAME}${NC} apuntando a 127.0.0.1#$UNBOUND_PORT"
  echo
  yes_no "¿Continuar?" || return 0
  engine_ready || { err "$ENAME no está listo"; pause; return 1; }
  dns_transaction "unbound $(engine_svc)" dns_optimize || result=$?
  if (( result == 0 )); then
    if apply_sysctl_dns; then
      ok "Optimización aplicada"
    else
      warn "DNS aplicado. Ajustes sysctl sin confirmar"
      result=1
    fi
  fi
  pause
  return "$result"
}

dns_optimize() {
  local optimize_filter=1
  local svc; svc=$(engine_svc)
  dns_touch_service unbound "$UNBOUND_CONF"
  write_unbound_conf && apply_unbound optimize && dns_apply_engine || return 1
  if [[ "$ENGINE" == adguard ]]; then
    dns_verify_lan && agh_port http address >/dev/null && dns_read_engine_web_port || return 1
  fi
  dns_restore_activity "$svc" unbound && dns_save_conf
}

dns_restore_engine_backup() {
  local folder="$1" svc target src saved_conf saved_engine np backup_web ports pending
  local FW_PENDING_TCP="" FW_PENDING_UDP=""
  svc=$(engine_svc)
  if [[ "$ENGINE" == adguard ]]; then target="$AGH_YAML"; else target="$PIHOLE_TOML"; fi
  src="$folder/${target##*/}"; saved_conf="$folder/${CONF##*/}"
  [[ -f "$src" && ! -L "$src" && -f "$saved_conf" && ! -L "$saved_conf" ]] || return 1
  saved_engine=$(conf_assignments "$saved_conf" | awk -F= '$1=="ENGINE" {e=$2} END {print e}') || return 1
  [[ -z "$saved_engine" || "$saved_engine" == "$ENGINE" ]] ||
    { err "La copia pertenece a otro motor de filtrado"; return 1; }
  if (( IS_VPS && ! txn_fw )); then
    err "Activa el cortafuegos de Nexo antes de restaurar el motor en una máquina pública"
    return 1
  fi
  if [[ "$ENGINE" == adguard ]]; then
    local validation_dir="$txn_dir/validate-adguard"
    mkdir -- "$validation_dir" &&
      cp -p -- "$src" "$validation_dir/AdGuardHome.yaml" &&
      agh_validate_config "$validation_dir/AdGuardHome.yaml" "$validation_dir" || return 1
    np=$(AGH_YAML="$src" agh_port dns port) &&
      backup_web=$(AGH_YAML="$src" agh_port http address) || {
      err "No se pudieron validar los puertos DNS y web de la copia de AdGuard"
      return 1
    }
  else
    ports=$(pihole_backup_ports "$src") || return 1
    IFS=$'\t' read -r np backup_web <<<"$ports"
  fi
  valid_port "$np" || { err "Puerto DNS inválido en la copia"; return 1; }
  np=$((10#$np))
  pending=$(
    PIHOLE_PORT="$np"
    if [[ "$ENGINE" == adguard ]]; then
      WEB_PORT="$backup_web"; AGH_YAML="$src"
    else
      ph_get() { printf '%s\n' "$backup_web"; }
    fi
    engine_fw_ports || exit 1
    printf '%s\t%s\n' "$FW_TCP" "$FW_UDP"
  ) || { err "No se pudieron validar los puertos de la copia"; return 1; }
  [[ "$np" != "$UNBOUND_PORT" ]] && ! port_taken_by_other "$np" "$svc" ||
    { err "El puerto DNS $np de la copia está ocupado"; return 1; }
  if (( txn_fw )); then
    IFS=$'\t' read -r FW_PENDING_TCP FW_PENDING_UDP <<<"$pending"
    txn_fw_changed=1
    install_firewall_quiet prepare || return 1
    FW_PENDING_TCP=""; FW_PENDING_UDP=""
  fi
  if [[ -f "$target" ]]; then backup_begin_stop "$txn_dir" || return 1; fi
  dns_touch_service "$svc"
  systemctl stop "$svc" || return 1
  if [[ -f "$target" ]]; then
    backup_after_stop "$txn_dir" "$target" || return 1
  fi
  dns_touch_service "$svc" "$target"
  target=$(realpath -m -- "$target") && fw_replace_file "$src" "$target" || return 1
  if [[ "$ENGINE" == pihole ]] && ! pihole-FTL dnsmasq-test >/dev/null 2>&1; then
    err "Pi-hole rechazó la configuración DNS de la copia"
    return 1
  fi
  systemctl start "$svc" || return 1
  sleep 3
  dns_verify_engine "$np" || return 1
  txn_conf_changed=1
  target=$(realpath -m -- "$CONF") && fw_replace_file "$saved_conf" "$target" || return 1
  load_conf
  dns_finish_firewall && dns_restore_activity "$svc" || return 1
  ok "Configuración de $(engine_name) restaurada"
}

pihole_backup_ports() {
  python3 - "$1" <<'PY'
import sys
try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib
    except ImportError:
        sys.exit("Para validar la copia de Pi-hole se necesita Python con tomllib o tomli.")

try:
    with open(sys.argv[1], "rb") as source:
        config = tomllib.load(source)
    dns = config.get("dns", {}).get("port", 53)
    web = config.get("webserver", {}).get("port", "")
    if type(dns) is not int or not isinstance(web, str) or any(c in web for c in "\r\n\t"):
        raise ValueError()
except (AttributeError, OSError, ValueError):
    sys.exit("No se pudo validar el TOML de la copia de Pi-hole.")
print(f"{dns}\t{web}")
PY
}

# La copia de Unbound sigue siendo útil si AdGuard nunca se detuvo.
backup_engine_available() {
  local folder="$1" engine_file="$2"
  [[ ! -e "$folder/.capturing" && ! -L "$folder/.capturing" &&
     -f "$folder/$engine_file" && ! -L "$folder/$engine_file" &&
     -f "$folder/${CONF##*/}" && ! -L "$folder/${CONF##*/}" ]]
}

backups_menu() {
  clear_screen; step "Copias de seguridad"
  local -a list=()
  local entry folder label unbound engine_file
  if [[ "$ENGINE" == adguard ]]; then engine_file="${AGH_YAML##*/}"; else engine_file="${PIHOLE_TOML##*/}"; fi
  while IFS= read -r -d '' entry; do
    folder="$BACKUP_ROOT/$entry"
    # Restaurar solo el filtro de un cambio de IP descoordinaría la red.
    [[ ! -e "$folder/network-profile" && ! -e "$folder/.pending" ]] || continue
    label=""
    unbound="$folder/${UNBOUND_CONF##*/}"
    if [[ -f "$unbound" && ! -L "$unbound" ]]; then label="Unbound"; fi
    if backup_engine_available "$folder" "$engine_file"; then
      label="${label:+$label, }$(engine_name)"
    fi
    [[ -n "$label" ]] || continue
    list+=("$folder")
    printf '    %2d) %q (%s)\n' "${#list[@]}" "$entry" "$label"
    if (( ${#list[@]} == 10 )); then break; fi
  done < <(backup_dirs)
  if (( ${#list[@]} == 0 )); then info "Todavía no hay copias para restaurar"; pause; return 0; fi
  echo "     0) Volver"
  echo
  local selected port result=0
  selected=$(ask "Selecciona una copia:")
  [[ "$selected" =~ ^[0-9]{1,2}$ ]] && (( 10#$selected >= 1 && 10#$selected <= ${#list[@]} )) || return 0
  folder=${list[$((10#$selected-1))]}
  if [[ -e "$folder/.nexo-v2" || -L "$folder/.nexo-v2" || -e "$folder/.previous" ||
        -s "$folder/.nexo-dns-backup" || -L "$folder/.nexo-dns-backup" ]]; then
    backup_valid "$folder" || { err "Falló la verificación de integridad de la copia"; pause; return 1; }
  else
    warn "Copia anterior sin huellas. Verifica su procedencia antes de restaurar"
  fi
  unbound="$folder/${UNBOUND_CONF##*/}"
  [[ ! -f "$unbound" || -L "$unbound" ]] || echo "    1) Restaurar Unbound"
  if backup_engine_available "$folder" "$engine_file"; then
    printf '    2) Restaurar %s y ajustes de Nexo\n' "$(engine_name)"
  fi
  echo "    0) Volver"
  case "$(ask 'Componente a restaurar:')" in
    1)
      [[ -f "$unbound" && ! -L "$unbound" ]] || return 1
      port=$(awk '$1=="port:" {print $2; exit}' "$unbound") || return 1
      if ! valid_port "$port" || ! unbound-checkconf "$unbound"; then
        err "Configuración de Unbound inválida en la copia"; pause; return 1
      fi
      yes_no "¿Restaurar Unbound y comprobar el puerto $port?" || return 0
      dns_transaction "unbound $(engine_svc)" dns_change_unbound "$((10#$port))" "$unbound" || result=$?
      ;;
    2)
      backup_engine_available "$folder" "$engine_file" || return 1
      yes_no "¿Restaurar $(engine_name) y los ajustes de Nexo?" || return 0
      dns_transaction "$(engine_svc)" dns_restore_engine_backup "$folder" || result=$?
      ;;
    *) return 0 ;;
  esac
  pause
  return "$result"
}

# ═══════════════════════════════════════════════════════════ SEGURIDAD ═════════
# Comparte resultados y contadores entre la salida humana y el contrato JSON.
audit_record() {
  local id="$1" state="$2" message="$3"
  case "$state" in
    fail) failures=$((failures+1)) ;;
    warn) warnings=$((warnings+1)) ;;
  esac
  if [[ "$format" == --json ]]; then
    records+=("$id" "$state" "$message")
  elif [[ "${4:-}" != quiet ]]; then
    case "$state" in
      pass) ok "$message" ;;
      fail) err "$message" ;;
      warn) warn "$message" ;;
      *) info "$message" ;;
    esac
  fi
}

# Examina las reglas de descarte que genera Nexo. Una coincidencia de puertos
# no demuestra el recorrido de los paquetes ni el orden de todas las reglas.
audit_firewall_rules() {
  local rules
  if ! rules=$(nft -nn list chain inet nexo_dns input 2>/dev/null) || [[ -z "$rules" ]]; then
    audit_record firewall_rules unknown "No se pudo leer la cadena de entrada de Nexo"
    return
  fi
  if ! grep -Eq 'type filter hook input ' <<<"$rules"; then
    audit_record firewall_rules fail "Falta la cadena de entrada de Nexo con su hook"
    return
  fi
  local FW_TCP="" FW_UDP="" FW_EXTRA=""
  if ! engine_fw_ports >/dev/null 2>&1; then
    audit_record firewall_rules unknown "No se pudieron determinar los puertos que debe proteger Nexo"
    return
  fi
  local missing
  missing=$(awk -v tcp="$FW_TCP" -v udp="$FW_UDP" '
    function required(proto,ports,    i,n,a) {
      n=split(ports,a,",")
      for(i=1;i<=n;i++) if (!found[proto,a[i]]) print proto "/" a[i]
    }
    $1 ~ /^(tcp|udp)$/ && $2=="dport" && $NF=="drop" {
      proto=$1
      sub(/^[[:space:]]*(tcp|udp)[[:space:]]+dport[[:space:]]+/, "")
      sub(/[[:space:]]+(counter.*|drop)$/, "")
      gsub(/[{}[:space:]]/,"")
      n=split($0,ports,",")
      for(i=1;i<=n;i++) if (ports[i] ~ /^[0-9]+$/) found[proto,ports[i]]=1
    }
    END {required("tcp",tcp); required("udp",udp)}
  ' <<<"$rules") || { audit_record firewall_rules unknown "Error al leer reglas"; return; }
  if [[ -n "$missing" ]]; then
    audit_record firewall_rules fail "Faltan descartes de Nexo para $(paste -sd, <<<"$missing")"
  else
    audit_record firewall_rules pass "La cadena de Nexo contiene los descartes de puertos esperados"
  fi
}

audit_adguard_http() {
  local result
  # Incluir proxies aunque el propio proceso solo escuche en localhost.
  result=$(awk -v port="$WEB_PORT" '
    $1=="tcp" {
      n=split($5,a,":")
      if (a[n]!=port) next
      host=$5; sub(/:[0-9]+$/, "", host)
      if (host!="127.0.0.1" && host!="[::1]" && host!="::1") outside=1
      else if (index($0,"\"AdGuardHome\",pid=")) local_web=1
    }
    END {print outside ? "warn" : (local_web ? "pass" : "unknown")}
  ' <<<"$1") || result=unknown
  case "$result" in
    warn) audit_record adguard_http warn "Escucha fuera de localhost en el puerto web de AdGuard ($WEB_PORT). Revisa el proxy y el cifrado" ;;
    pass) audit_record adguard_http pass "Solo se observa escucha local en el puerto HTTP de AdGuard" ;;
    *) audit_record adguard_http unknown "Escucha web de AdGuard sin verificar" ;;
  esac
}

security_audit() {
  local format="${1:-text}"
  local failures=0 warnings=0 value service sockets
  local -a records=()
  if [[ "$format" == --json ]]; then
    need python3 || { err "audit --json necesita python3" >&2; return 2; }
  else
    step "Auditoría de seguridad (solo lectura)"
  fi
  service=$(engine_svc)
  if systemctl is-active --quiet unbound && systemctl is-active --quiet "$service"; then
    audit_record dns_services pass "Servicios DNS activos"
  else audit_record dns_services fail "Algún servicio DNS no está activo"; fi
  if dns_healthy "$PIHOLE_PORT" && dns_healthy "$UNBOUND_PORT"; then
    audit_record dns_resolution pass "Filtro y Unbound responden con registros válidos"
  else audit_record dns_resolution fail "Resolución DNS fallida"; fi
  local configured automatic outside
  configured=$(unbound-checkconf -o interface 2>/dev/null) || configured=""
  automatic=$(unbound-checkconf -o interface-automatic 2>/dev/null) || automatic=""
  outside=$(awk '{for(i=1;i<=NF;i++) if ($i !~ /^(127[.]0[.]0[.]1|::1)(@[0-9]+)?$/) print $i}' <<<"$configured")
  if [[ "$automatic" == yes ]]; then
    audit_record unbound_config fail "Unbound tiene interface-automatic activo (escucha UDP fuera de loopback)"
  elif [[ -n "$outside" ]]; then
    audit_record unbound_config fail "Unbound tiene interfaces fuera de loopback: $(paste -sd, <<<"$outside")"
  elif [[ -z "$configured" || "$automatic" != no ]]; then
    audit_record unbound_config warn "Configuración de escucha de Unbound sin verificar"
  else
    audit_record unbound_config pass "Configuración de Unbound limitada a loopback" quiet
  fi
  sockets=$(ss -tulpnH 2>/dev/null) || sockets=""
  if [[ "$ENGINE" == adguard ]]; then audit_adguard_http "$sockets"; fi
  sockets=$(awk '$0 ~ /"unbound",pid=/ && $1 ~ /^(tcp|udp)$/ {print $1, $5}' <<<"$sockets")
  outside=$(awk 'NF >= 2 && $2 !~ /^(127[.]0[.]0[.]1|\[::1\]|::1):[0-9]+$/ {print $1 " " $2}' <<<"$sockets")
  if [[ -n "$outside" ]]; then
    audit_record unbound_sockets fail "Sockets de Unbound fuera de loopback: $(paste -sd, <<<"$outside")"
  elif ! grep -q '^tcp ' <<<"$sockets" || ! grep -q '^udp ' <<<"$sockets"; then
    audit_record unbound_sockets warn "Escucha efectiva de Unbound sin verificar en TCP y UDP"
  else
    audit_record unbound_sockets pass "Sockets TCP y UDP de Unbound limitados a loopback"
  fi
  value=$(dns_pending)
  if [[ -n "$value" ]]; then
    if [[ -e "$BACKUP_ROOT/$value/network-profile" ]]; then
      audit_record dns_pending warn "Cambio de IP en curso o interrumpido. Revisa NetworkManager y la copia $value desde consola"
    else
      audit_record dns_pending warn "Cambio en curso o interrumpido. Revisa las copias pendientes desde consola: $value"
    fi
  fi
  if [[ -L "$FW_GUARD" || -e "$FW_GUARD" ]]; then
    audit_record firewall_pending warn "Cambio de cortafuegos pendiente. Revisa la confirmación o el retorno"
  fi
  if fw_active; then
    audit_record firewall_loaded pass "Tabla de firewall propia cargada"
    audit_firewall_rules
    if systemctl is-enabled --quiet nexo-dns-firewall.service; then
      audit_record firewall_startup pass "Carga al arrancar habilitada"
    else audit_record firewall_startup warn "El firewall no está habilitado al arrancar"; fi
    local drift_fw rc_fw
    drift_fw=$(fw_trust_drift); rc_fw=$?
    case "$rc_fw" in
      0) audit_record firewall_trust pass "Las reglas coinciden con la política de confianza" ;;
      1) audit_record firewall_trust warn "Confianza desactualizada: $drift_fw"
         if [[ "$format" != --json ]]; then warn "Reaplica el firewall: sudo bash nexo-dns.sh firewall"; fi ;;
      *) audit_record firewall_trust unknown "No se pudo comparar la confianza del firewall con la política" ;;
    esac
    audit_record firewall_coverage warn "Presencia de tabla no demuestra cobertura: revisa HTTPS y prueba desde otra red"
  elif value=$(nft list tables 2>/dev/null) && ! grep -Eq '^table inet nexo_dns[[:space:]]*$' <<<"$value"; then
    audit_record firewall_loaded fail "No se encontró la tabla de Nexo. Revisa las demás protecciones de red"
  else
    audit_record firewall_loaded unknown "No se pudo verificar la tabla de Nexo"
  fi
  if need sshd; then
    value=$(sshd -T 2>/dev/null) || value=""
    if grep -q '^passwordauthentication yes$' <<<"$value"; then
      audit_record ssh_password warn "SSH permite contraseñas: migra a claves probadas antes de restringirlo"
    fi
    if grep -q '^kbdinteractiveauthentication yes$' <<<"$value"; then
      audit_record ssh_interactive warn "SSH admite autenticación interactiva. Revisa PAM y el segundo factor"
    fi
    if grep -q '^pubkeyauthentication no$' <<<"$value"; then
      audit_record ssh_pubkey warn "SSH tiene deshabilitado el acceso con clave pública"
    fi
    if grep -Eq '^permitrootlogin (yes|without-password|prohibit-password|forced-commands-only)$' <<<"$value"; then
      audit_record ssh_root warn "SSH no deshabilita por completo el acceso de root. Revisa las claves y restricciones aplicables"
    fi
    if [[ -z "$value" ]]; then
      audit_record ssh_config warn "No se pudo verificar SSH"
    else
      audit_record ssh_scope info "Configuración general de sshd. Comprueba las reglas Match para la sesión y prueba otra conexión por clave"
    fi
  else
    audit_record ssh_config unknown "No se encontró sshd para comprobar la configuración"
  fi
  if need apt; then
    value=$(apt list --upgradable 2>/dev/null | awk 'NR>1{n++} END{print n+0}')
    audit_record package_updates info "Paquetes actualizables según índices locales: $value (sin actualizar ni instalar)"
  fi
  audit_record external_checks info "No se prueban exploits ni DoS. Router, IPv6 pública y permisos Tailscale requieren verificación externa"
  if [[ "$format" == --json ]]; then
    python3 - "$ENGINE" "$failures" "$warnings" "${records[@]}" <<'PY' || return 2
import json
import sys

engine, failures, warnings = sys.argv[1:4]
records = sys.argv[4:]
checks = {key: {"state": state, "message": message}
          for key, state, message in zip(records[::3], records[1::3], records[2::3])}
print(json.dumps({
    "schema_version": 1, "engine": engine, "checks": checks,
    "summary": {"failures": int(failures), "warnings": int(warnings)},
}))
PY
  else
    info "Resultado: $failures fallo(s), $warnings advertencia(s). No equivale a una certificación de seguridad"
  fi
  (( failures == 0 ))
}

FW_NFT=/etc/nexo-dns-firewall.nft
FW_UNIT=/etc/systemd/system/nexo-dns-firewall.service
FW_NFTABLES_CONF=/etc/nftables.conf
FW_NFTABLES_LOAD=/etc/nexo-dns-nftables.conf
FW_NFTABLES_DROPIN=/etc/systemd/system/nftables.service.d/90-nexo-dns.conf
FW_TRUST_CONF=/etc/nexo-dns-trusted.conf
FW_PENDING_TCP=""; FW_PENDING_UDP=""
FW_GUARD=/run/nexo-dns-firewall.pending
FW_SECONDS=180

fw_prepare_port_change() {
  fw_active || return 0
  FW_PENDING_TCP="$1"
  [[ "$2" != udp ]] || FW_PENDING_UDP="$1"
  local result=0
  install_firewall_quiet || result=1
  FW_PENDING_TCP=""; FW_PENDING_UDP=""
  (( result == 0 )) || err "No se puede proteger el puerto nuevo: cambio cancelado"
  return "$result"
}

fw_active() { nft list table inet nexo_dns >/dev/null 2>&1; }

# Qué puertos hay que cerrar al mundo. Con Pi-hole son siempre los mismos tres.
# AdGuard puede levantar además DNS cifrado, y ahí está la trampa: cerrar solo
# el 53 deja el MISMO resolver contestando por 853 o 443, con el panel diciendo
# que está cerrado a internet.
#
# El 3000 solo se cierra si el asistente está a medias. Terminado, AdGuard mueve
# el panel al puerto elegido —que ya es WEB_PORT— y el 3000 deja de escuchar:
# cerrarlo siempre sería cerrar un puerto que no usa nadie.
FW_TCP=""; FW_UDP=""; FW_EXTRA=""
fw_port_list() {
  local p
  for p in "$@"; do
    valid_port "$p" || { err "Puerto de firewall inválido: $p" >&2; return 1; }
    printf '%s\n' "$((10#$p))"
  done | sort -nu | paste -sd, -
}

pihole_web_ports() {
  local raw token p
  raw=$(ph_get webserver.port)
  raw=${raw//\"/}
  if [[ -z "$raw" ]]; then
    # Sin lectura fiable, cubre puertos normales y de respaldo; no afirma detectarlos.
    printf '%s\n' "$WEB_PORT" 80 443 8080 8443
    return
  fi
  raw=${raw//,/ }
  for token in $raw; do
    # CivetWeb acepta +80, 80o, 443os, [::]:443s y dirección:puerto.
    token=${token##*:}
    if [[ "$token" =~ ^\+?([0-9]+)[ors]*$ ]]; then
      p=${BASH_REMATCH[1]}
      valid_port "$p" || return 1
      printf '%s\n' "$p"
    else
      err "Formato webserver.port no reconocido" >&2
      return 1
    fi
  done
}

engine_fw_ports() {
  FW_TCP="$PIHOLE_PORT, $UNBOUND_PORT, $WEB_PORT"
  FW_UDP="$PIHOLE_PORT, $UNBOUND_PORT"
  FW_EXTRA=""
  if [[ "$ENGINE" == pihole ]]; then
    local web p
    web=$(pihole_web_ports) || return 1
    local -a ports=("$PIHOLE_PORT" "$UNBOUND_PORT" "$WEB_PORT" 8080)
    while read -r p; do [[ -n "$p" ]] && ports+=("$p"); done <<<"$web"
    FW_TCP=$(fw_port_list "${ports[@]}") || return 1
    FW_UDP=$(fw_port_list "$PIHOLE_PORT" "$UNBOUND_PORT") || return 1
    FW_EXTRA="TCP $FW_TCP (incluye HTTPS y panel opcional 8080)"
    return 0
  fi
  if [[ "$ENGINE" != adguard || ! -f "$AGH_YAML" ]]; then
    err "No se puede leer la configuración del motor activo; no se aplica el firewall"
    return 1
  fi
  local agh_dns agh_web
  if agh_dns=$(agh_port dns port); then
    FW_UDP="$FW_UDP, $agh_dns"; FW_TCP="$FW_TCP, $agh_dns"
  fi
  if agh_web=$(agh_port http address); then
    FW_TCP="$FW_TCP, $agh_web"
  else
    # Un AdGuard configurado siempre escribe http.address. Si falta o no se
    # entiende, WEB_PORT puede ser el valor viejo: se avisa y se cubren los
    # puertos de panel habituales en vez de aplicar reglas incompletas. No se
    # aborta: abortar dejaría el firewall entero sin aplicar y todo abierto.
    warn "No se pudo leer el puerto del panel de AdGuard; se cubren 80, 3000, 8080 y 8443"
    FW_TCP="$FW_TCP, 80, 3000, 8080, 8443"
  fi

  local tcp="" udp="" https dot q dc p tls_enabled http3
  (( AGH_READY )) || tcp="3000"
  tls_enabled=$(agh_get tls enabled) || return 1
  http3=$(agh_get dns serve_http3) || return 1
  if ! [[ "${tls_enabled,,}" =~ ^(true|false)?$ && "${http3,,}" =~ ^(true|false)?$ ]]; then
    err "No se pudo verificar el estado de TLS o HTTP/3 de AdGuard"; return 1
  fi
  if [[ "${tls_enabled,,}" == true ]]; then
    https=$(agh_get tls port_https)
    dot=$(agh_get tls port_dns_over_tls)
    q=$(agh_get tls port_dns_over_quic)
    dc=$(agh_get tls port_dnscrypt)
    for p in "$https" "$dot" "$q" "$dc"; do
      [[ -z "$p" || "$p" =~ ^0+$ ]] || valid_port "$p" || {
        err "Puerto TLS de AdGuard inválido: $p"
        return 1
      }
    done
    if valid_port "$https"; then
      tcp="${tcp:+$tcp, }$https"
      [[ "${http3,,}" != true ]] || udp="$https"
    fi
    valid_port "$dot" && tcp="${tcp:+$tcp, }$dot"
    valid_port "$q" && udp="${udp:+$udp, }$q"
    if valid_port "$dc"; then
      tcp="${tcp:+$tcp, }$dc"; udp="${udp:+$udp, }$dc"
    fi
  fi
  [[ -n "$tcp" ]] && { FW_TCP="$FW_TCP, $tcp"; FW_EXTRA="TCP $tcp"; }
  [[ -n "$udp" ]] && { FW_UDP="$FW_UDP, $udp"; FW_EXTRA="${FW_EXTRA:+$FW_EXTRA · }UDP $udp"; }
  FW_TCP="$FW_TCP, 8080"
  local -a tports uports
  read -ra tports <<<"${FW_TCP//,/ }"
  read -ra uports <<<"${FW_UDP//,/ }"
  FW_TCP=$(fw_port_list "${tports[@]}") || return 1
  FW_UDP=$(fw_port_list "${uports[@]}") || return 1
  return 0
}

fw_trusted_networks() {
  # Lista explícita opcional, nunca source: un dato no puede ejecutar órdenes root.
  FW_V4=""; FW_V6="fe80::/10"
  local key value net addr prefix settings routes
  if [[ -f "$FW_TRUST_CONF" ]]; then
    settings=$(conf_assignments "$FW_TRUST_CONF") || return 1
    while IFS='=' read -r key value; do
      case "$key" in IPV4) FW_V4="$value" ;; IPV6) FW_V6="$value" ;; esac
    done <<<"$settings"
  else
    # La sustitución de proceso ocultaba el estado de ip: una lectura fallida
    # parecía una red sin LAN privada y el firewall podía excluir a los clientes.
    routes=$(ip -4 route show scope link 2>/dev/null) || {
      err "No se pudieron leer las rutas IPv4 conectadas"; return 1; }
    # Comprueba awk antes de consumir su salida, que puede estar incompleta.
    routes=$(awk '$2=="dev" && $3!="tailscale0" {print $1}' <<<"$routes") || {
      err "No se pudieron procesar las rutas IPv4 conectadas"; return 1; }
    while read -r net; do
      # ip route puede incluir destinos individuales de DHCP sin prefijo.
      # No son subredes conectadas y no deben añadir confianza implícita.
      if [[ "$net" != */* ]] && valid_ip "$net"; then continue; fi
      addr=${net%/*}
      is_private_ip "$addr" || continue
      [[ "$addr" == 100.* || "$addr" == 127.* ]] && continue
      FW_V4="${FW_V4:+$FW_V4, }$net"
    done <<<"$routes"
  fi
  local -a nets
  read -ra nets <<<"${FW_V4//,/ }"
  for net in "${nets[@]}"; do
    addr=${net%/*}; prefix=${net##*/}
    valid_ip "$addr" && [[ "$net" == */* && "$prefix" =~ ^[0-9]{1,2}$ ]] && (( 10#$prefix >= 1 && 10#$prefix <= 32 )) \
      || { err "Red IPv4 de confianza inválida"; return 1; }
  done
  read -ra nets <<<"${FW_V6//,/ }"
  for net in "${nets[@]}"; do
    [[ "$net" =~ ^[0-9a-fA-F:]+/[0-9]{1,3}$ ]] || { err "Red IPv6 de confianza inválida"; return 1; }
    prefix=${net##*/}
    (( 10#$prefix >= 1 && 10#$prefix <= 128 )) || return 1
  done
}

# ── Deriva de confianza ───────────────────────────────────────────────────────
# El firewall guarda los CIDR de la LAN en sus reglas. Si cambia el router o la
# subred, esas reglas siguen permitiendo la red vieja: el DNS deja de responder
# a los clientes y nada lo dice. Estas funciones comparan lo aplicado con lo
# conectado ahora. Solo leen: no modifican reglas ni servicios.

# Redes IPv4 conectadas con su dirección de origen, una por línea: «red<TAB>ip».
fw_connected_v4() {
  local routes
  routes=$(ip -4 route show scope link 2>/dev/null) || return 1
  awk '
    $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ && $2 == "dev" && $3 != "tailscale0" {
      net = $1; src = ""
      for (i = 4; i <= NF; i++) if ($i == "src") src = $(i + 1)
      print net "\t" src
    }' <<<"$routes"
}

# Red conectada que contiene la IP de escucha: la LAN principal de la casa.
fw_primary_v4() {
  local rows="$1" net src
  while IFS=$'\t' read -r net src; do
    [[ "$src" == "$LISTEN_IP" ]] && { printf '%s' "$net"; return 0; }
  done <<<"$rows"
  return 1
}

# Redes IPv4 que las reglas aplicadas dejan pasar. Necesita leer nft.
# nft imprime `ip saddr 10.0.0.0/8 accept` si hay un solo elemento y
# `ip saddr { ... }` si hay varios, a veces partido en varias líneas.
fw_rules_v4() { fw_rules_trusted ip "$@"; }

fw_rules_trusted() {
  local family="$1" rules
  if (( $# == 2 )); then rules="$2"
  else rules=$(nft list chain inet nexo_dns input 2>/dev/null) || return 1; fi
  awk -v family="$family" '
    BEGIN {
      field = "^[[:space:]]*" family " saddr[[:space:]]+"
      address = family == "ip" ? "[0-9]+[.][0-9.]+" : "[0-9a-fA-F]*:[0-9a-fA-F:]*"
      network = "^" address "(/[0-9]+)?$"
      prefix = family == "ip" ? "/32" : "/128"
    }
    {
      if ($0 ~ field) {
        rule = $0
        sub(field, "", rule)
      } else if (continued) {
        rule = rule " " $0
      } else next
      continued = (rule ~ /^\{/ && rule !~ /\}/)
      if (continued || !sub(/[[:space:]]+accept[[:space:]]*$/, "", rule)) next
      if (rule ~ /^\{.*\}$/) { sub(/^\{/, "", rule); sub(/\}$/, "", rule) }
      sub(/^[[:space:]]+/, "", rule)
      sub(/[[:space:]]+$/, "", rule)
      n = split(rule, parts, /[[:space:],]+/)
      for (i = 1; i <= n; i++) if (parts[i] !~ network) next
      for (i = 1; i <= n; i++) print parts[i] (parts[i] ~ /\// ? "" : prefix)
    }' <<<"$rules"
}

fw_explicit_trust_drift() {
  local rules_v4="$1" rules_v6
  need python3 || return 2
  rules_v6=$(fw_rules_trusted ip6 "$2") || return 2
  (
    fw_trusted_networks >/dev/null || exit 2
    python3 - "$FW_V4 $FW_V6" "$rules_v4 $rules_v6" <<'PY'
import ipaddress
import sys

def networks(text):
    items = [ipaddress.ip_network(item, strict=False)
             for item in text.replace(",", " ").split()]
    return {str(net) for version in (4, 6) for net in ipaddress.collapse_addresses(
        item for item in items if item.version == version)}

try:
    expected, active = map(networks, sys.argv[1:])
except ValueError:
    sys.exit(2)
extra = sorted(active - expected)
missing = sorted(expected - active)
if extra:
    print("redes no declaradas en las reglas: " + ", ".join(extra))
if missing:
    print("redes declaradas sin cubrir: " + ", ".join(missing))
sys.exit(int(bool(extra or missing)))
PY
    case "$?" in 0) exit 0 ;; 1) exit 1 ;; *) exit 2 ;; esac
  )
}

# 0 = sin deriva · 1 = deriva (imprime el motivo) · 2 = no se pudo comprobar.
fw_trust_drift() {
  local ruleset rules connected_rows connected net primary stale="" missing=""
  ruleset=$(nft list chain inet nexo_dns input 2>/dev/null) || return 2
  rules=$(fw_rules_v4 "$ruleset") || return 2
  if [[ -f "$FW_TRUST_CONF" ]]; then
    fw_explicit_trust_drift "$rules" "$ruleset"
    return $?
  fi
  connected_rows=$(fw_connected_v4) || return 2
  connected=$(cut -f1 <<<"$connected_rows")
  primary=$(fw_primary_v4 "$connected_rows") || primary=""
  while read -r net; do
    [[ -n "$net" ]] || continue
    if ! grep -Fxq -- "$net" <<<"$connected"; then
      stale="${stale:+$stale, }$net"
    fi
  done <<<"$rules"
  if [[ -n "$primary" ]] && ! grep -Fxq -- "$primary" <<<"$rules"; then missing="$primary"; fi
  [[ -n "$stale$missing" ]] || return 0
  local msg=""
  [[ -z "$stale" ]] || msg="las reglas confían en $stale, que ya no está conectada"
  [[ -z "$missing" ]] || msg="${msg:+$msg; }la red actual $missing no está cubierta"
  printf '%s' "$msg"
  return 1
}

show_fw_trust_status() {
  fw_active || return 0
  local drift rc
  drift=$(fw_trust_drift); rc=$?
  case "$rc" in
    0)  echo "    ${GRN}${DOT}${NC} Firewall : redes de confianza al día" ;;
    1)  echo "    ${YEL}!${NC} Firewall : $drift"
        echo "      ${DIM}Reaplica: sudo bash nexo-dns.sh firewall${NC}" ;;
    *)  echo "    ${DIM}${DOT} Firewall : no se pudo comparar la confianza${NC}" ;;
  esac
}

dns_healthy() {
  # Un registro nulo de bloqueo no verifica que el motor resuelva.
  local answer
  answer=$(dns_query 127.0.0.1 "$1" "${2:-example.com}" A 2>/dev/null) || return 1
  [[ $(dns_rcode <<<"$answer") == NOERROR ]] && dns_answer_has_record A 1 <<<"$answer"
}

# La IP pública se pregunta por DNS, no por HTTP: es una consulta normal a
# OpenDNS, sin cabeceras ni cookies, y encaja con lo que ya hace esta máquina.
public_ip() { dig +short +time=3 +tries=1 myip.opendns.com @resolver1.opendns.com 2>/dev/null | grep -v '^;;' | head -1; }

show_exposure() {
  clear_screen; step "Exposición a internet"
  detect_platform
  local pub lm
  echo "  Plataforma : ${BLD}$PLATFORM${NC}"
  echo "  IP local   : ${BLD}$LISTEN_IP${NC}"
  pub=$(public_ip)
  echo "  IP pública : ${BLD}${pub:-no se ha podido averiguar}${NC}"
  echo

  echo "  ${BLD}Quién está escuchando${NC}"
  ss -tulpnH 2>/dev/null \
    | awk '{ n=split($5,a,":"); p=a[n];
             if (p==53 || p==5335 || p==80 || p==443 || p==8080 ||
                 p==3000 || p==853 || p==784 || p==8853 || p==5443)
               print "    " $1 "  " $5 "  " $NF }' \
    | sort -u | sed 's/users:((//;s/))$//'
  echo

  # ── Lo que de verdad decide si eres un resolver abierto ──
  if [[ "$ENGINE" == adguard ]]; then
    echo "  ${BLD}Modo de escucha de AdGuard Home${NC}"
    local binds; binds=$(agh_block_list dns bind_hosts 2>/dev/null)
    if grep -q '0\.0\.0\.0' <<<"$binds"; then
      err "bind_hosts = 0.0.0.0 · responde a CUALQUIERA que pregunte"
      (( IS_VPS )) && {
        echo "      ${RED}Esto es un resolver DNS abierto en una máquina pública.${NC}"
        echo "      ${DIM}Se usa para amplificar ataques DDoS y acaba en suspensión${NC}"
        echo "      ${DIM}de la VPS por abuso. Ponle un cortafuegos (opción 2).${NC}"; }
    elif [[ -z "$binds" ]]; then
      warn "no he podido leer bind_hosts de $AGH_YAML"
    else
      ok "bind_hosts = $(tr '\n' ' ' <<<"$binds")· atado a direcciones concretas"
    fi
    # El 3000 del asistente y el DNS cifrado son la misma puerta por otro lado:
    # cerrar solo el 53 no basta con AdGuard.
    if [[ "$(agh_get tls enabled)" == "true" ]]; then
      warn "DNS cifrado activo: revisa también 853 (DoT), 443 (DoH), 784 (DoQ)"
      warn "y 5443 (DNSCrypt) además del $PIHOLE_PORT."
    fi
  else
    echo "  ${BLD}Modo de escucha de Pi-hole${NC}"
    lm=$(ph_get dns.listeningMode)
    case "$lm" in
      LOCAL)  ok "listeningMode=LOCAL · solo responde a tu propia subred" ;;
      ALL)    err "listeningMode=ALL · responde a CUALQUIERA que pregunte"
              (( IS_VPS )) && {
                echo "      ${RED}Esto es un resolver DNS abierto en una máquina pública.${NC}"
                echo "      ${DIM}Se usa para amplificar ataques DDoS y acaba en suspensión${NC}"
                echo "      ${DIM}de la VPS por abuso. Ponle un cortafuegos (opción 2).${NC}"; } ;;
      BIND|SINGLE) ok "listeningMode=$lm · atado a una interfaz concreta" ;;
      *)      warn "listeningMode=${lm:-desconocido}" ;;
    esac
  fi
  echo

  echo "  ${BLD}Cortafuegos${NC}"
  if ! need nft; then
    warn "nftables no está instalado"
  elif fw_active; then
    ok "Reglas de nexo-dns activas"
    nft list table inet nexo_dns 2>/dev/null | grep -E 'dport|saddr' | sed 's/^/      /'
  else
    if (( IS_VPS )); then
      warn "Sin reglas propias. En una VPS pública conviene poner el DNS"
      warn "a resguardo (opción 2)."
    else
      warn "Sin reglas propias: revisar router, IPv6, reenvíos y acceso por VPN"
    fi
  fi
  echo
  echo "  ${BLD}Acceso administrativo (diagnóstico, sin modificar SSH)${NC}"
  if need sshd; then
    sshd -T 2>/dev/null | awk '$1 ~ /^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|allowtcpforwarding|disableforwarding)$/ {print "    " $0}'
  fi
  warn "SSH y otros servicios no están restringidos por este firewall de DNS"
  info "Para administrar desde internet: Tailscale con permisos limitados o túnel SSH"
  info "No publiques el panel ni un DNS recursivo mediante reenvíos o DMZ"
  info "Una coincidencia CVE por versión requiere contrastar el paquete y parches de Debian"
  pause
}

install_firewall() {
  clear_screen; step "Cortafuegos del DNS"
  need nft || {
    warn "Hace falta nftables."
    yes_no "¿Lo instalo?" || { pause; return; }
    apt-get install -y nftables || { err "No se pudo instalar"; pause; return 1; }
  }
  engine_fw_ports || { pause; return 1; }
  fw_trusted_networks || { pause; return 1; }
  echo
  echo "  Se cierra el DNS ($PIHOLE_PORT) y el panel web ($WEB_PORT) a internet,"
  if [[ -n "$FW_EXTRA" ]]; then
    echo "  y además los puertos propios de AdGuard: ${BLD}${FW_EXTRA}${NC}"
    echo "  ${DIM}Cerrar solo el 53 dejaría el mismo resolver accesible por ahí.${NC}"
  fi
  echo "  dejándolos abiertos solo para:"
  echo "    · la propia máquina (loopback)"
  echo "    · IPv4 conectada o explícita: ${FW_V4:-ninguna}"
  echo "    · IPv6 explícita: ${FW_V6:-ninguna}"
  echo "    · interfaz tailscale0, sujeta a permisos del tailnet"
  echo
  echo "  La cadena filtra solo los puertos indicados. Comprueba otra sesión SSH,"
  echo "  las IP de la LAN y Tailscale antes de confirmar. Sin confirmación,"
  echo "  systemd recuperará las reglas anteriores en $FW_SECONDS segundos."
  echo
  yes_no "¿Aplicar?" || { pause; return; }
  local status
  install_firewall_quiet guarded || { status=$?; pause; return "$status"; }
  echo
  warn "Esto es el cortafuegos DEL SISTEMA. Si tu proveedor tiene además"
  warn "grupos de seguridad (AWS, Azure, GCP...), revísalos también: son"
  warn "una segunda puerta, por delante de esta."
  pause
}

fw_snapshot() {
  local dir="$1" item path tables service_state
  for item in FW_NFT FW_UNIT FW_NFTABLES_LOAD FW_NFTABLES_DROPIN; do
    path=${!item}
    if [[ -e "$path" || -L "$path" ]]; then
      [[ -f "$path" && ! -L "$path" ]] &&
        cp -a -- "$path" "$dir/$item" && cmp -s -- "$path" "$dir/$item" || return 1
    fi
  done
  service_state=$(systemctl show -p ActiveState -p UnitFileState nexo-dns-firewall.service) || return 1
  if grep -Fxq 'ActiveState=active' <<<"$service_state"; then
    touch "$dir/active" || return 1
  elif ! grep -Eq '^ActiveState=(inactive|failed)$' <<<"$service_state"; then
    return 1
  fi
  if grep -Fxq 'UnitFileState=enabled' <<<"$service_state"; then
    touch "$dir/enabled" || return 1
  elif ! grep -Eq '^UnitFileState=(disabled)?$' <<<"$service_state"; then
    return 1
  fi
  tables=$(nft -n list tables) || return 1
  printf 'table inet nexo_dns\ndelete table inet nexo_dns\n' > "$dir/rollback.nft" || return 1
  if grep -Fxq 'table inet nexo_dns' <<<"$tables"; then
    nft -n list table inet nexo_dns >> "$dir/rollback.nft" || return 1
  fi
  nft -c -f "$dir/rollback.nft" || return 1
  touch "$dir/complete"
}

fw_replace_file() {
  local source="$1" target="$2" temp
  temp=$(mktemp "$target.XXXXXXXX") || return 1
  if cp -a -- "$source" "$temp" && cmp -s -- "$source" "$temp" && mv -fT -- "$temp" "$target"; then
    return 0
  fi
  rm -f -- "$temp"
  return 1
}

fw_restore_snapshot() {
  local dir="$1" item path result=0
  [[ -f "$dir/complete" && -s "$dir/rollback.nft" ]] || return 1
  if [[ ! -f "$dir/active" ]]; then
    systemctl stop nexo-dns-firewall.service >/dev/null 2>&1 ||
      { systemctl is-active --quiet nexo-dns-firewall.service && result=1; }
  fi
  if [[ ! -f "$dir/enabled" ]] && systemctl is-enabled --quiet nexo-dns-firewall.service; then
    systemctl disable nexo-dns-firewall.service >/dev/null || result=1
  fi
  for item in FW_NFTABLES_DROPIN FW_NFTABLES_LOAD FW_UNIT FW_NFT; do
    path=${!item}
    if [[ -f "$dir/$item" ]]; then
      fw_replace_file "$dir/$item" "$path" || result=1
    else
      rm -f -- "$path" || result=1
    fi
  done
  systemctl daemon-reload || result=1
  if [[ -f "$dir/enabled" ]] && ! systemctl is-enabled --quiet nexo-dns-firewall.service; then
    systemctl enable nexo-dns-firewall.service >/dev/null || result=1
  fi
  if [[ -f "$dir/active" ]] && ! systemctl is-active --quiet nexo-dns-firewall.service; then
    systemctl start nexo-dns-firewall.service >/dev/null || result=1
  fi
  nft -f "$dir/rollback.nft" || result=1
  if (( result )); then err "RESTAURACIÓN INCOMPLETA: respaldo en $dir"; fi
  return "$result"
}

fw_nftables_compatible() {
  local nftbin="$1" expected="$2" details
  details=$(systemctl show -p ExecStart -p ExecReload -p ExecStop -p ExecStartPre \
    -p ExecStartPost -p ExecStopPost nftables.service) || return 1
  awk -v nft="$nftbin" -v native="$FW_NFTABLES_CONF" -v managed="$FW_NFTABLES_LOAD" \
      -v expected="$expected" '
    /^Exec(Start|Reload|Stop)=\{/ {
      if (gsub(/argv\[\]=/, "&") != 1 || $0 !~ / ; ignore_errors=no ; /) bad=1
      split($0, field, " ; ")
      command=field[2]
      sub(/^argv\[\]=/, "", command)
      # Los paquetes pueden usar /sbin o /usr/sbin según usrmerge.
      sub(/^\/sbin\/nft /, "/usr/sbin/nft ", command)
      if ($0 ~ /^ExecStart=/) start=command
      else if ($0 ~ /^ExecReload=/) reload=command
      else stop=command
    }
    /^Exec(StartPre|StartPost|StopPost)=.+/ {bad=1}
    END {
      sub(/^\/sbin\/nft$/, "/usr/sbin/nft", nft)
      if (bad || start != reload || (stop != "" && stop != nft " flush ruleset")) exit 1
      if (start == nft " -f " managed && stop == "") exit 0
      exit !(expected == "any" && start == nft " -f " native)
    }' <<<"$details"
}

# El temporizador y la sesión usan el mismo cerrojo breve. El bloqueo general
# del menú sigue tomado durante la pregunta, pero no impide el retorno local.
fw_guard_restore() (
  local dir="$1"
  exec 8>"$dir/lock" && flock 8 || return 1
  [[ "$(readlink "$FW_GUARD")" == "$dir" ]] || return 0
  if [[ -f "$dir/persisting" ]]; then
    fw_restore_snapshot "$dir" || return 1
  else
    nft -f "$dir/rollback.nft" || return 1
  fi
  printf 'restored\n' > "$dir/result" && unlink "$FW_GUARD"
)

# OnBootSec usa CLOCK_MONOTONIC. El vencimiento no se desplaza al recargar
# systemd ni al ajustar el reloj de pared durante la prueba.
fw_guard_now() {
  python3 -I -c 'import time; print(int(time.monotonic()))'
}

fw_guard_arm() (
  local dir="$1" unit="$2" deadline="$3"
  exec 8>"$dir/lock" && flock 8 || return 1
  # El recuperador no necesita el menú instalado, la red ni el SSH original.
  {
    printf '%s\n' 'set -uo pipefail' 'PATH=/usr/sbin:/usr/bin:/sbin:/bin'
    printf '%s\n' 'err() { echo "$*" >&2; }'
    declare -p FW_NFT FW_UNIT FW_NFTABLES_LOAD FW_NFTABLES_DROPIN FW_GUARD
    declare -f fw_replace_file fw_restore_snapshot fw_guard_restore
    printf 'fw_guard_restore %q\n' "$dir"
  } > "$dir/return.sh" || return 1
  bash -n "$dir/return.sh" &&
    systemd-run --quiet --unit="$unit" --on-boot="${deadline}s" \
      --timer-property=AccuracySec=1s --property=Type=oneshot \
      --property=Restart=on-failure --property=RestartSec=10s \
      /bin/bash "$dir/return.sh" &&
    systemctl is-active --quiet "$unit.timer" &&
    ln -sT "$dir" "$FW_GUARD" || return 1
  nft -f "$dir/candidate.nft" &&
    nft -s -nn list table inet nexo_dns > "$dir/applied"
)

fw_guard_confirm() (
  local dir="$1" unit="$2" deadline="$3" elapsed
  exec 8>"$dir/lock" && flock 8 || return 1
  [[ "$(readlink "$FW_GUARD")" == "$dir" ]] &&
    systemctl is-active --quiet "$unit.timer" &&
    nft -s -nn list table inet nexo_dns | cmp -s - "$dir/applied" || return 1
  elapsed=$(fw_guard_now) || return 1
  (( elapsed + 5 < deadline )) || return 1
  touch "$dir/persisting" && fw_persist "$dir" &&
    dns_healthy "$PIHOLE_PORT" &&
    nft -s -nn list table inet nexo_dns | cmp -s - "$dir/applied" || return 1
  elapsed=$(fw_guard_now) || return 1
  (( elapsed < deadline )) &&
    printf 'accepted\n' > "$dir/result" && unlink "$FW_GUARD"
)

fw_guarded_apply() {
  local dir="$1" unit="nexo-fw-${1##*.}" elapsed deadline answer code status=1
  code=${dir##*.}
  elapsed=$(fw_guard_now) || { err "Se requiere Python 3 para comprobar el plazo"; return 1; }
  deadline=$(( elapsed + FW_SECONDS ))
  if fw_guard_arm "$dir" "$unit" "$deadline" && dns_healthy "$PIHOLE_PORT" &&
      elapsed=$(fw_guard_now) && (( elapsed < deadline )); then
    info "Prueba temporal · $unit.timer · copia $dir"
    echo "  Verifica DNS desde otro equipo y vuelve a entrar por SSH."
    echo "  Para conservar las reglas escribe CONFIRMAR $code. Enter revierte."
    if read -r -t "$((deadline - elapsed))" answer && [[ "$answer" == "CONFIRMAR $code" ]] &&
        fw_guard_confirm "$dir" "$unit" "$deadline"; then
      status=0
    fi
  fi
  if (( status )); then
    fw_guard_restore "$dir" || {
      err "Retorno pendiente. Revisa journalctl -u $unit.service y $dir"
      exit 1
    }
    err "Prueba sin confirmar. No se conservan las reglas nuevas."
  fi
  systemctl stop "$unit.timer" >/dev/null 2>&1 || true
  return "$status"
}

fw_persist() {
  local bk="$1" nftbin
  nftbin=$(command -v nft) || return 1
  fw_replace_file "$bk/candidate.nft" "$FW_NFT" &&
    fw_replace_file "$bk/candidate.service" "$FW_UNIT" &&
    fw_replace_file "$bk/nftables-load.conf" "$FW_NFTABLES_LOAD" &&
    fw_replace_file "$bk/nftables-dropin.conf" "$FW_NFTABLES_DROPIN" &&
    systemctl enable --no-reload nexo-dns-firewall.service &&
    systemctl daemon-reload && fw_nftables_compatible "$nftbin" managed &&
    systemctl start nexo-dns-firewall.service &&
    systemctl is-active --quiet nexo-dns-firewall.service &&
    systemctl is-enabled --quiet nexo-dns-firewall.service && fw_active
}

# La generación de reglas, sin preguntas ni pausas. La usa el menú y también el
# cambio de motor, que tiene que rehacerlas con los puertos del filtro nuevo:
# el fichero .nft lleva los números escritos dentro, así que si no se regenera
# se queda cerrando los del motor anterior.
install_firewall_quiet() {
  need nft || return 1
  engine_fw_ports || return 1
  local -a tcp_ports udp_ports
  read -ra tcp_ports <<<"${FW_TCP//,/ } ${FW_PENDING_TCP//,/ }"
  read -ra udp_ports <<<"${FW_UDP//,/ } ${FW_PENDING_UDP//,/ }"
  FW_TCP=$(fw_port_list "${tcp_ports[@]}") || return 1
  FW_UDP=$(fw_port_list "${udp_ports[@]}") || return 1
  fw_trusted_networks || return 1
  # Evita cerrar un SSH que el usuario haya movido a un puerto del panel.
  local sshport
  while read -r sshport; do
    case ",$FW_TCP," in *",$sshport,"*) err "Puerto $sshport compartido con SSH: corrige el conflicto antes"; return 1 ;; esac
  done < <({ printf '22\n'; sshd -T 2>/dev/null | awk '$1=="port" {print $2}'; } | sort -u)
  local prepare=0
  [[ "${1:-}" != prepare ]] || prepare=1
  (( prepare )) || dns_healthy "$PIHOLE_PORT" || { err "El DNS ya falla antes del cambio; no se modifica el firewall"; return 1; }
  install -d -m 700 "$BACKUP_ROOT" || return 1
  local bk candidate nftbin
  bk=$(mktemp -d "$BACKUP_ROOT/firewall.XXXXXXXX") || return 1
  candidate="$bk/candidate.nft"
  fw_snapshot "$bk" || { err "Respaldo del firewall incompleto: $bk. No se aplican cambios."; return 1; }
  nftbin=$(command -v nft) || return 1
  if ! fw_nftables_compatible "$nftbin" any ||
      { [[ -f "$FW_NFTABLES_DROPIN" ]] && ! grep -Fxq '# Gestionado por Nexo DNS' "$FW_NFTABLES_DROPIN"; }; then
    err "nftables.service tiene una configuración personalizada que no se puede integrar automáticamente"
    return 1
  fi

  # `table` antes de `delete` crea la tabla si no existe: así el delete nunca
  # falla en la primera ejecución y el fichero es idempotente.
  cat > "$candidate" <<EOF || return 1
#!/usr/sbin/nft -f
# Generado por nexo-dns.sh v$NEXO_VERSION el $(date '+%Y-%m-%d %H:%M')
# Cierra el DNS y el panel web a internet. No toca el SSH ni nada más.
table inet nexo_dns
delete table inet nexo_dns

table inet nexo_dns {
    chain input {
        type filter hook input priority -10; policy accept;
        iif lo accept
        iifname "tailscale0" accept
$( [[ -z "$FW_V4" ]] || printf '        ip saddr { %s } accept\n' "$FW_V4" )
$( [[ -z "$FW_V6" ]] || printf '        ip6 saddr { %s } accept\n' "$FW_V6" )
        udp dport { $FW_UDP } counter drop
        tcp dport { $FW_TCP } counter drop
    }
}
EOF
  chmod 600 "$candidate" || return 1

  cat > "$bk/candidate.service" <<EOF || return 1
[Unit]
Description=Cortafuegos del DNS de nexo-dns
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$nftbin -f $FW_NFT

[Install]
WantedBy=multi-user.target
EOF
  # Una sola transacción: el flush nativo y la tabla de Nexo se publican juntos.
  # El restart no vacía las tablas entre la fase Stop y la fase Start.
  cat > "$bk/nftables-dropin.conf" <<EOF || return 1
# Gestionado por Nexo DNS
[Service]
ExecStart=
ExecStart=$nftbin -f $FW_NFTABLES_LOAD
ExecReload=
ExecReload=$nftbin -f $FW_NFTABLES_LOAD
ExecStop=
EOF
  printf 'include "%s"\ninclude "%s"\n' "$FW_NFTABLES_CONF" "$FW_NFT" > "$bk/nftables-load.conf" || return 1
  printf 'include "%s"\ninclude "%s"\n' "$FW_NFTABLES_CONF" "$candidate" > "$bk/nftables-check.conf" || return 1
  chmod 644 "$bk/candidate.service" "$bk/nftables-dropin.conf" || return 1
  chmod 600 "$bk/nftables-load.conf" || return 1
  if ! nft -c -f "$candidate" || ! nft -c -f "$bk/nftables-check.conf"; then
    err "No se pudo validar la carga de nftables y Nexo DNS"
    return 1
  fi
  install -d -m 755 "$(dirname -- "$FW_NFTABLES_DROPIN")" || return 1
  if [[ "${1:-}" == guarded ]]; then
    fw_guarded_apply "$bk" || return 1
    ok "Reglas confirmadas y persistentes · TCP {$FW_TCP} · UDP {$FW_UDP}"
    backup_prune firewall "$bk" || warn "No se pudo completar la retención de copias del firewall"
    return 0
  fi
  nft -f "$candidate" || { err "No se pudieron cargar; se conserva el estado previo"; return 1; }
  if (( ! prepare )) && ! dns_healthy "$PIHOLE_PORT"; then
    err "El DNS falló: restaurando la tabla previa"
    nft -f "$bk/rollback.nft" || err "RESTAURACIÓN FALLIDA: usa $bk/rollback.nft desde consola"
    return 1
  fi
  if fw_persist "$bk" &&
      { (( prepare )) || dns_healthy "$PIHOLE_PORT"; }; then
    ok "Reglas cargadas · TCP {$FW_TCP} · UDP {$FW_UDP}"
    if (( prepare )); then info "Puertos protegidos para la transición. Respaldo: $bk"
    else ok "DNS comprobado; servicio activo y habilitado. Respaldo: $bk"; fi
    backup_prune firewall "$bk" || warn "No se pudo completar la retención de copias del firewall"
    return 0
  fi
  err "Falló la persistencia o la comprobación: restaurando el estado anterior"
  fw_restore_snapshot "$bk"
  return 1
}

remove_firewall() {
  clear_screen; step "Quitar el cortafuegos"
  fw_active || [[ -f "$FW_UNIT" || -f "$FW_NFTABLES_DROPIN" ]] || { info "No hay nada que quitar"; pause; return; }
  yes_no "¿Seguro? El DNS volverá a estar abierto a internet" || { pause; return; }
  if [[ -f "$FW_NFTABLES_DROPIN" ]]; then
    grep -Fxq '# Gestionado por Nexo DNS' "$FW_NFTABLES_DROPIN" || return 1
    rm -f -- "$FW_NFTABLES_DROPIN" || return 1
  fi
  if [[ -f "$FW_UNIT" ]]; then
    systemctl disable --now nexo-dns-firewall.service >/dev/null || return 1
  fi
  rm -f -- "$FW_UNIT" || return 1
  systemctl daemon-reload || return 1
  rm -f -- "$FW_NFT" "$FW_NFTABLES_LOAD" || return 1
  if fw_active; then nft delete table inet nexo_dns || return 1; fi
  ok "Reglas retiradas"
  pause
}

security_menu() {
  while true; do
    clear_screen; step "Seguridad"
    echo
    echo "    1) Ver exposición a internet"
    echo "    2) Probar y confirmar el cortafuegos DNS (retorno automático)"
    echo "    3) Quitar el cortafuegos"
    echo "    4) Auditoría de seguridad (solo lectura)"
    echo "    0) Volver"
    echo
    local o; o=$(ask "Opción:")
    case "$o" in
      1) show_exposure ;;
      2) install_firewall ;;
      3) remove_firewall ;;
      4) security_audit; pause ;;
      0|"") return ;;
    esac
  done
}

# ══════════════════════════════════════════════════════════════ PANEL ══════════
panel() {
  # Sin terminal, `read` devuelve vacío al instante y el menú giraría en un
  # bucle infinito quemando CPU. Pasa de verdad con `curl ... | sudo bash`.
  if [[ ! -t 0 ]]; then
    err "El panel necesita un terminal interactivo."
    echo "  Descarga el script y ejecútalo, en vez de pasarlo por una tubería:"
    echo "    ${BLD}curl -fsSLO https://raw.githubusercontent.com/Dark-admin/DNS-NEXUS/main/nexo-dns.sh${NC}"
    echo "    ${BLD}sudo bash nexo-dns.sh${NC}"
    echo "  O usa una orden directa:  ${BLD}status${NC} · ${BLD}health${NC} · ${BLD}install${NC} · ${BLD}optimize${NC}"
    exit 1
  fi
  while true; do
    load_conf; detect_os; detect_platform
    elegir_layout
    clear_screen
    local up_state ph_state ts_state ESHORT ECOL ESVC EOTHER
    ESHORT=$(engine_short); ECOL=$(engine_color); ESVC=$(engine_svc)
    EOTHER=$([[ "$ENGINE" == adguard ]] && echo "Pi-hole" || echo "AdGuard")
    systemctl is-active --quiet unbound 2>/dev/null && up_state=on || up_state=off
    systemctl is-active --quiet "$ESVC" 2>/dev/null && ph_state=on || ph_state=off
    if   systemctl is-active --quiet tailscaled 2>/dev/null; then ts_state=on
    elif need tailscale;                                     then ts_state=off
    else                                                          ts_state=na; fi

    echo
    btop
    draw_brand_header
    bsep
    if (( BOXW >= 50 )); then
      brow "$(service_badge "$ph_state" "$ECOL" "$ESHORT" ":$PIHOLE_PORT")   $(service_badge "$up_state" "$UB" Unbound ":$UNBOUND_PORT")   $(service_badge "$ts_state" "$TS" Tailscale '')"
    else
      brow "$(service_badge "$ph_state" "$ECOL" "$ESHORT" ":$PIHOLE_PORT")  $(service_badge "$up_state" "$UB" Unbound ":$UNBOUND_PORT")"
      brow "$(service_badge "$ts_state" "$TS" Tailscale '')"
    fi
    brow "${MUT}HOST${NC}  ${TXT}$(hostname)${NC} ${LIN}${BULLET}${NC} ${VAL}$LISTEN_IP${NC} ${LIN}${BULLET}${NC} ${MUT}$PLATFORM${NC}"
    if (( IS_VPS )); then
      if fw_active; then
        brow "${MUT}SEGURIDAD${NC}  ${GRN}${DOT} FIREWALL${NC} ${LIN}${BULLET}${NC} ${MUT}Verificar con auditoría${NC}"
      else
        brow "${MUT}SEGURIDAD${NC}  ${YEL}${I_SEC} ATENCIÓN${NC} ${LIN}${BULLET}${NC} ${YEL}Sin firewall propio${NC}"
      fi
    fi
    bsep
    sec "$I_EST" "$GRN" "ESTADO · CONSULTAS"
    menu_items "$(mi 1 'Ver estado')" "$(mi 2 'Chequeo real')"
    bsep
    sec "$I_CFG" "$(engine_color)" "DNS · AJUSTES"
    menu_items "$(mi 3 'Puerto Unbound' "$UNBOUND_PORT")" \
               "$(mi 4 "Puerto $ESHORT" "$PIHOLE_PORT")" \
               "$(mi 5 'Puerto web' "$WEB_PORT")" \
               "$(mi 6 'IP del servidor')" \
               "$(mi 7 "Reoptimizar $ESHORT")" \
               "$(mi 8 "Listas de $ESHORT")" \
               "$(mi 9 'Precalentar caché')"
    bsep
    sec "$I_SEC" "$YEL" "SEGURIDAD"
    menu_items "$(mi 10 'Auditoría y cortafuegos')"
    bsep
    sec "$I_TS" "$TS" "TAILSCALE"
    menu_items "$(mi 11 'Instalar')" "$(mi 12 'Optimizar')"
    bsep
    sec "$I_SYS" "$UB" "SISTEMA"
    menu_items "$(mi 13 'Red / BBR')" "$(mi 14 'Reiniciar servicios')" \
               "$(mi 15 'Copias / restaurar')" "$(mi 16 'Instalar todo')"
    bsep
    # Las opciones del motor van al final a propósito: así los números 1..16 no
    # se mueven de donde ya estaban documentados. La sección va en índigo porque
    # ESTADO ya usa verde y el de AdGuard no se distinguiría de él.
    sec "$I_CFG" "$UBN" "MOTOR"
    menu_items "$(mi 17 "Cambiar a $EOTHER")" "$(mi 18 'Alta de AdGuard Home')"
    bsep
    menu_items "$(mi 19 'Medir rendimiento')" "$(mi 0 'Salir')"
    brow "${MUT}Selecciona una opción y pulsa Enter${NC}"
    bbot
    echo
    local c; c=$(ask "$(engine_color)${ARROW}${NC} ${TXT}Opción${NC} ${UB}[0-19]${NC}")
    case "$c" in
      1)  show_status ;;
      2)  health_check ;;
      3)  change_unbound_port ;;
      4)  change_pihole_port ;;
      5)  change_web_port ;;
      6)  change_ip ;;
      7)  do_optimize ;;
      8)  manage_lists ;;
      9)  install_prewarm ;;
      10) security_menu ;;
      11) install_tailscale ;;
      12) optimize_tailscale ;;
      13) network_tuning ;;
      14) clear_screen
          warn "Reiniciar Unbound y $ESHORT interrumpe temporalmente el DNS"
          yes_no "¿Reiniciar ambos servicios?" || { info "Cancelado"; continue; }
          step "Reiniciando"
          systemctl restart unbound && ok "Unbound" || err "Unbound"
          sleep 1
          systemctl restart "$ESVC" && ok "$ESHORT" || err "$ESHORT"
          pause ;;
      15) backups_menu ;;
      16) do_install ;;
      17) switch_engine ;;
      18) install_adguard ;;
      19) clear_screen
          if [[ "$ENGINE" == adguard ]] || yes_no "¿Medir Pi-hole? Puede activar debug.performance temporalmente durante 5–10 minutos."; then
            perf_diagnostic 300
          fi
          pause ;;
      0)  echo; ok "Hasta luego"; exit 0 ;;
      *)  ;;
    esac
  done
}

# ═══════════════════════════════════════════════════════════════ MAIN ═════════
COMMAND="${1:-panel}"
diagnostic_json=0
case "$COMMAND" in
  upgrade)
    require_root "$@"
    shift
    if [[ ! -x /usr/local/sbin/nexo-upgrade ]]; then
      err "Primero instala la protección desde una copia revisada. Consulta docs/actualizacion.md"
      exit 1
    fi
    # El gestor toma el bloqueo de Nexo y el de la transacción.
    exec /usr/local/sbin/nexo-upgrade "$@"
    ;;
  -v|--version) echo "nexo-dns $NEXO_VERSION"; exit 0 ;;
  -h|--help)    sed -n '2,32p' "$0"; exit 0 ;;
  banner)       load_banner_engine || exit 1; splash; exit 0 ;;
  bench)        load_conf; shift; bench_dns "$@"; exit $? ;;
  optimize)     parse_optimize_args "${@:2}" || exit $? ;;
  perf)         parse_perf_args "${@:2}" || exit $? ;;
  status|audit)
    if (( $# > 1 )); then
      if (( $# == 2 )) && [[ "$2" == --json ]]; then diagnostic_json=1
      else err "Uso: $COMMAND [--json]" >&2; exit 2; fi
    fi
    ;;
  firewall)
    if (( $# > 1 )); then
      if [[ $# == 3 && "$2" == --timeout && "$3" =~ ^[1-9][0-9]{1,2}$ ]] &&
          (( $3 >= 60 && $3 <= 900 )); then FW_SECONDS="$3"
      else err "Uso: firewall [--timeout 60..900]"; exit 2; fi
    fi
    ;;
  recover) [[ $# == 2 ]] || { err "Uso: sudo menu recover ID"; exit 2; } ;;
  install|install-menu|health|security|engine|panel) ;;
  *) err "Orden desconocida: $COMMAND"; sed -n '2,32p' "$0"; exit 1 ;;
esac

if (( diagnostic_json )); then require_root "$COMMAND" --json >&2
else require_root "$COMMAND"; fi
case "$COMMAND" in
  # `engine` para y arranca servicios y reescribe la config: toma el bloqueo
  # igual que los demás, para que no se cruce con una instalación en curso.
  install|install-menu|optimize|perf|firewall|engine|panel|recover) acquire_lock ;;
esac
if [[ "$COMMAND" == install-menu ]]; then
  install_menu_shortcuts /usr/local/bin "${BASH_SOURCE[0]}"
  exit $?
fi
detect_os
detect_platform
load_conf

case "$COMMAND" in
  install)  do_install ;;
  status)   if (( diagnostic_json )); then status_json; else show_status; fi ;;
  health)   health_check ;;
  recover)  dns_recover "$2" ;;
  audit)    if (( diagnostic_json )); then security_audit --json; else security_audit; fi ;;
  perf)     perf_diagnostic "$PERF_SECONDS" ;;
  optimize) do_optimize ;;
  security) show_exposure ;;
  firewall) install_firewall ;;
  engine)   switch_engine ;;
  panel)    panel ;;
esac
