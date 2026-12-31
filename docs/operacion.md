# Guía de operación de DNS-NEXUS

[Volver al README](../README.md)

## Verificar la copia

En Linux, desde el clon, compara el SHA completo con el commit revisado y
comprueba que el árbol esté limpio. Si `git status` muestra cambios, detente
y revísalos. Ejecuta las pruebas sin privilegios con Make, Bash, Python 3.8+
y ShellCheck instalados.

```bash
git rev-parse HEAD
git status --short
sha256sum nexo-dns.sh dashboard.py
bash nexo-dns.sh --version
make check
```

Esta revisión indica `nexo-dns 4.9.2`. Las sumas locales permiten detectar
cambios posteriores, pero no autentican el origen. Conserva el SHA y las sumas
con tu respaldo. Instala desde el mismo árbol que verificaste.

Para actualizar, clona en una carpeta nueva y compara tus ajustes locales.
Para habilitar la [actualización protegida](actualizacion.md) de la aplicación
completa, sigue esa guía antes de cambiar el menú o el panel.
Conserva el script anterior y sigue los [pasos de actualización](../README.md#actualizar-desde-un-commit-revisado).
Si usas el panel, actualiza juntos `dashboard.py` y `assets/` desde el mismo
commit y reinicia el proceso con tus opciones habituales.

## Cambiar de motor y ajustar las listas

En el menú Bash, **17** cambia de motor. Si falta AdGuard Home o su
administrador, continúa en **18**. Confirma el cambio antes de interrumpir
Pi-hole. Si hay que descargar el instalador, el DNS anterior sigue activo
durante la descarga. Pi-hole queda instalado, detenido y deshabilitado tras
el cambio. La opción 17 permite volver a él.

Para el alta, elige **1** y crea el administrador desde la terminal. Hace
falta una terminal interactiva, Python 3 y una IPv4 privada local. El proceso
temporal escucha en 127.0.0.1:3000 durante un máximo de 30 minutos. El menú
comprueba quién atiende la conexión y usa la
[API de instalación de AdGuard Home](https://github.com/AdguardTeam/AdGuardHome/blob/master/openapi/openapi.yaml).
El panel web queda en localhost. Para abrirlo después desde otro equipo usa
el túnel que muestra el menú. El alta **2** conserva el asistente web por
SSH. Si ya existe un YAML sin administrador reconocible, revísalo antes de
reintentar. El menú evita sustituirlo.

**3** cambia el puerto de Unbound. AdGuard debe tener un único destino local
que coincida con el puerto anterior. Si hay un archivo de destinos, opciones
por cliente, un respaldo o una lista ambigua, revisa el perfil antes de volver
a intentarlo. La opción conserva las demás preferencias y comprueba el YAML
en una copia. **4** cambia el puerto del filtro. Ambas operaciones verifican
UDP y TCP en las direcciones privadas de la misma interfaz y subred, cuando
están disponibles. Un fallo de la prueba provoca la reversión.

**7** reoptimiza el motor seleccionado y Unbound. En AdGuard compara el perfil
actual con una copia temporal antes de pedir confirmación. Se muestran puertos,
destino local, TTL, caché, política de referencias y límite de consultas. Un
`?` indica un dato no reconocido. Cancelar conserva los archivos y servicios.
Si el perfil coincide, puede quedar una comprobación independiente de
`/etc/sysctl.d/99-nexo-dns.conf`. Un error de esos ajustes devuelve un código
distinto de cero e indica que el DNS ya se aplicó.

Al aceptar el nuevo perfil, en AdGuard activa
protección, filtrado y caché, ajusta límites según la RAM y el entorno,
y usa Unbound local como único upstream. Sustituye bootstrap, fallback,
archivo de upstreams y PTR externos. Revisa estos cambios antes de aceptar.
Las excepciones por cliente con upstreams propios impiden la operación.
El menú valida una copia con el binario instalado y conserva usuarios,
listas, reglas e interfaces explícitas. En una LAN privada incluye los
alias de la misma interfaz y subred. Comprueba UDP y TCP desde el servidor,
lo que no demuestra acceso desde otros equipos ni aislamiento desde Internet.
Ante fallo, revisa el resultado de la reversión y la ruta de copia mostrada.

En **8**, el paquete original sigue en **1** y la elección individual en **3**.
Con AdGuard, **2** pide confirmación para reiniciar el servicio y comprobar la
resolución. Para actualizar listas usa **4**. El menú consulta el estado antes
y después de solicitar la actualización normal de las listas de bloqueo
(`force=false`). Cero actualizaciones indica que AdGuard no informó cambios.
Una petición sin respuesta no garantiza que la operación se haya cancelado.
Consulta **5** antes de reintentar. Esta opción muestra el estado de las listas
y las estadísticas agregadas de la ventana configurada en AdGuard.

Las opciones **4** y **5** necesitan una terminal y la API HTTP de AdGuard en
127.0.0.1, en su puerto web efectivo. Se comprueba que el proceso de la conexión
pertenezca al servicio y se piden las credenciales solo para esa acción. El
panel puede leer un resumen numérico de hasta una hora en
`/run/nexo-dns-adguard-lists.json`. La contraseña no se guarda. Si la API local
está deshabilitada, mantén las restricciones de acceso y usa la interfaz que
ya tengas autorizada. El menú no reinicia AdGuard como alternativa automática.

Las cinco entradas adicionales del catálogo utilizan el
[formato Adblock de HaGeZi](https://github.com/hagezi/dns-blocklists) en
ambos motores. Prueba una lista cada vez y comprueba el registro de consultas.

| Lista | Uso y precaución |
| --- | --- |
| Light | Menor consumo. Se solapa con Multi y otras listas generales. |
| Fake | Tiendas y suscripciones fraudulentas. Puede solaparse con las de seguridad. |
| LG webOS | Telemetría de televisores LG. Comprueba las aplicaciones y los servicios del televisor. |
| Gambling | Apuestas. Es grande y puede aumentar el uso de memoria y disco. |
| NSFW | Dominios para adultos. Puede bloquear sitios mixtos y no garantiza control parental completo. |

## Construir y verificar el ZIP

Desde un clon de confianza, sustituye el valor de `sha` por los 40 caracteres
del commit revisado. Usa una carpeta de extracción que todavía no exista.

```bash
(
  set -eu
  sha=SHA_COMPLETO_REVISADO
  python3 tools/package.py "$sha" --extract prueba-492
  python3 tools/package.py "$sha" --verify dist/DNS-NEXUS-4.9.2.zip
  cd prueba-492/DNS-NEXUS-4.9.2
  make check
)
```

El primer comando de Python usa `git archive` y reemplaza el ZIP de esa
versión en `dist/`. El segundo contrasta un ZIP existente con el mismo
commit. Ambos imprimen su SHA256 tras comprobar la revisión, las rutas,
los bytes de cada archivo y los finales LF. Solo se incluyen archivos
registrados en ese commit. El ZIP contiene fuentes, pruebas, documentación,
recursos y licencias. Ejecuta el script con Bash, ya que la extracción
no requiere conservar permisos ejecutables. Consulta el
[ensayo de firma y verificación de la entrega](verificar-entrega.md).
La construcción local no firma el ZIP. Comprueba la firma de los archivos
publicados con las instrucciones de la entrega correspondiente.

## Cortafuegos

`sudo menu security` muestra los servicios expuestos. Con `sudo menu firewall`,
revisa los puertos y las redes antes de confirmar. La tabla `nexo_dns` de
nftables restringe puertos concretos. Mantén una política independiente para
SSH, otros servicios y las reglas del proveedor.

### Prueba con retorno automático

La opción **10 → 2** y `sudo menu firewall` prueban las reglas en memoria
durante 180 segundos. Puedes elegir entre 60 y 900 segundos, por ejemplo
`sudo menu firewall --timeout 300`. Ten acceso a la consola y conserva
la sesión inicial. La prueba requiere Python 3 y systemd. El plazo se fija
con el reloj monotónico antes de cargar las reglas y se mantiene durante
las recargas de systemd. El menú muestra la copia y la unidad.

1. Abre otra conexión SSH. Prueba cada IP del servidor desde la LAN con
   `dig @IP example.com A +notcp +ignore +tries=1` y
   `dig @IP example.com A +tcp +tries=1`. Exige NOERROR y una IP pública.
   Verifica el bloqueo conocido, Pi-hole y Unbound en su puerto local.
2. Si usas Tailscale, repite por la IP del túnel desde otro nodo autorizado.
   Comprueba también que una red sin permiso ya no recibe respuestas DNS.
3. Solo tras verificar todo, escribe **CONFIRMAR** seguido de un espacio y
   del código que muestra esa sesión. Deja margen para guardar las reglas y
   verificar el servicio. Enter, un código incorrecto o un error de DNS
   inician el retorno. Si pierdes la sesión sin confirmar, el temporizador
   recupera la tabla anterior al vencer. No depende de la conexión SSH.

El menú comprueba el DNS local. La conectividad de los clientes se verifica
desde esos clientes. El temporizador no vigila la red después de aceptar.
Hasta la confirmación se conserva en disco la configuración anterior.
Los cambios de motor conservan su propia transacción independiente.

Si el retorno falla, desde consola revisa `readlink /run/nexo-dns-firewall.pending`,
`systemctl list-timers --all 'nexo-fw-*'` y el diario de la unidad
`nexo-fw-CODIGO.service`. La copia privada contiene `rollback.nft` y
`return.sh`. No borres el marcador ni vacíes el conjunto global de reglas.
Compara `nft list table inet nexo_dns` con el estado previo y repite las
pruebas de los clientes antes de iniciar otro cambio.

### Redes de confianza

Por defecto se detectan subredes IPv4 privadas conectadas y se incluye
el prefijo IPv6 de enlace local `fe80::/10`. Si creas
`/etc/nexo-dns-trusted.conf`, incluye **todas** las redes IPv4 e IPv6
que quieras autorizar en lugar de la detección automática. Por ejemplo,
para una LAN que usa exactamente esta subred, el archivo contendría
`IPV4=192.168.1.0/24`. Si omites `IPV6`, se mantiene `fe80::/10`.
Revisa también los permisos de `tailscale0`.

Tras aplicar las reglas, prueba desde un cliente autorizado y otro fuera de
las redes permitidas. Repite las pruebas después de reiniciar. Consulta la
[política de confianza](decisions/confianza-del-firewall.md) y ejecuta
`sudo menu audit` si cambias de red o de puertos.

## Tailscale

Para usar el servidor desde fuera de la LAN, instala Tailscale con la opción
11 y conecta el servidor con `sudo tailscale up`. Comprueba que los clientes
autorizados puedan consultar la IP de Tailscale del filtro. Si la configuras
como único DNS global y activas *Override local DNS*, esos clientes dependerán
del servidor incluso fuera de casa.

## Copias y restauración

Ante una interrupción, consulta [cómo revisar y recuperar la transacción](recuperacion-dns.md).
Para los cambios de IP o de Tailscale sigue la [guía de red](cambios-red.md).

Los directorios de respaldo en `/var/backups/nexo-dns/` tienen permisos
privados (`0700`). El script usa un bloqueo para evitar cambios simultáneos.

Desde la opción **15** puedes seleccionar una copia y restaurar Unbound o la
configuración del motor activo junto con los ajustes de Nexo. La restauración
de Pi-hole necesita Python con el lector TOML `tomllib` (Python 3.11 o
posterior) o `tomli`. En una VPS, restaurar el motor exige que el cortafuegos de
Nexo esté activo para proteger los puertos de la copia.

Se conservan las diez copias DNS más recientes marcadas por Nexo y las diez
copias completas más recientes del cortafuegos. Las copias DNS anteriores a
la incorporación de esta marca siguen disponibles para restaurar. Los
directorios ajenos y los enlaces simbólicos quedan fuera de la rotación.

## Panel web

Para separar la recolección de datos del proceso HTTP, consulta el
[panel de solo lectura con usuario propio](panel-aislado.md). Las indicaciones
que siguen se refieren al modo directo.

El panel requiere Python 3.8+ y conserva los logotipos en `assets/` junto a
`dashboard.py`. En el servidor, crea una sola vez un archivo privado con
una línea `usuario:contraseña`. Si ya existe, conserva las credenciales.

```bash
sudo touch /etc/nexo-dashboard.auth
sudo chmod 600 /etc/nexo-dashboard.auth
sudo nano /etc/nexo-dashboard.auth
sudo python3 dashboard.py --auth-file /etc/nexo-dashboard.auth
```

Por defecto escucha en `127.0.0.1:8080` y permite solo lectura. Desde tu
equipo, abre un túnel y visita `http://127.0.0.1:8080` mientras esté activo.

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8080:127.0.0.1:8080 usuario@servidor
```

La autenticación básica no cifra el tráfico. Mantén la escucha local.
La opción `--allow-restart` habilita el reinicio de servicios y requiere
permisos para tomar el bloqueo compartido con el menú. Consulta las
[recomendaciones de seguridad](../SECURITY.md) antes de cambiar el acceso.

Muestra el filtro y Unbound por separado, sus puertos, la respuesta IPv4
de la prueba DNS y el origen de la información. Un proceso activo no confirma
que resuelva. Las listas configuradas pueden incluir entradas desactivadas.
Gravity cuenta entradas y AdGuard cuenta líneas de reglas en los archivos.

Los indicadores de puertos comprueban que el proceso esperado atienda TCP
y UDP en el destino local de las consultas (`127.0.0.1`). El filtro también
puede escuchar en todas las IPv4. Cuando faltan datos para identificar al
proceso, el panel muestra **Sin verificar**. El resultado de resolución se
muestra por separado. Estas pruebas no comprueban el acceso desde la LAN.

**Consultar auditoría** pausa el refresco y solicita `audit --json` al menú
instalado. El informe muestra fallos, advertencias y comprobaciones sin verificar.
Se reutiliza durante 60 segundos para el mismo motor. **Volver al estado DNS**
reanuda la vista normal. Si aparece **Auditoría sin verificar**, comprueba el
menú local con `sudo menu audit`. El panel no pide contraseñas de sudo ni
modifica permisos. Fuera de localhost, la auditoría requiere autenticación.

La opción 14 del menú interactivo pide confirmación antes de interrumpir
el DNS. Pulsa Enter para cancelar. El reinicio web sigue desactivado por defecto.

Usa `--refresh 30` para espaciar las actualizaciones (15, 30, 60 o 120 s).
Pausar solo afecta a esa pestaña. Actualizar reutiliza la instantánea durante
10 s. Instala el directorio `assets/` junto a `dashboard.py` para servir los
logotipos localmente. [Pi-hole](https://github.com/pi-hole/graphics/tree/6a48f16c62c3d22e52324ddb5cf8759d854a1523/Vortex)
incluye su [licencia MIT](../assets/Pi-hole-LICENSE.txt). El logotipo de
[Unbound](https://nlnetlabs.nl/static/logos/Unbound/unbound-logo-dark.svg)
procede de NLnet Labs.

## Diagnósticos en JSON

`sudo menú status --json` devuelve el motor activo, los puertos, el estado
de cada servicio y las muestras de resolución. Una muestra sin respuesta
aparece como `null`.

`sudo menú audit --json` devuelve comprobaciones con identificadores estables
en `checks` y los totales en `summary`. Cuando emite el JSON, devuelve el
código 0 si no hubo fallos o 1 si detectó un fallo. Ambas salidas requieren
`python3` e incluyen `schema_version: 1`. Los comandos sin `--json`
conservan la salida de texto.

Si falta la tabla propia en un listado correcto, `firewall_loaded` indica
`fail`. Si no se puede consultar la tabla ni confirmar su ausencia, indica
`unknown`. Revisa también estos estados aunque el código de salida sea 0.
La tabla de Nexo por sí sola no determina la exposición a Internet.
Si existe el marcador de cambio temporal, `firewall_pending` avisa de que
hay una confirmación o recuperación pendiente. Verifica el estado en el
servidor. El aviso no comprueba el temporizador ni confirma reglas.

## Rendimiento

### Diagnosticar el rendimiento del motor activo

```bash
sudo bash nexo-dns.sh perf
```

En AdGuard, `perf` y la opción **19** miden cuatro pares de nombre y tipo
en ambas capas. Alternan el primer destino de cada par, separan la primera
pasada de cinco repeticiones y muestran el número de respuestas útiles, el
máximo y los errores. Con 20 tiempos válidos se informa el p95. No se
vacían las cachés. `--seconds` limita el inicio de nuevas consultas entre 10
y 900 segundos. Si una capa no aporta ninguna muestra útil en una fase, el
comando termina con error.

Con Pi-hole, `perf` captura una ventana completa de cinco minutos. Puede tardar
entre cinco y diez minutos: si las métricas estaban apagadas, descarta primero
el corte parcial que FTL puede emitir al activarlas. Conserva el valor anterior
y lo restaura al salir, también ante un error o una interrupción. Después
muestra aciertos y fallos de caché, rutas de bloqueo que superaron 1 ms y una
medición separada del filtro y de Unbound.

No reinicia servicios, no vacía la caché y no cambia listas, firewall, puertos
ni ajustes de Unbound. Si el registro rota, está incompleto o no tiene métricas
válidas, informa que la evidencia es insuficiente y no recomienda cambios.

### Medir latencia DNS

```bash
bash nexo-dns.sh bench --json
bash nexo-dns.sh bench --json --layer filter --server 192.168.1.53 --filter-port 53
bash nexo-dns.sh bench --json --microseconds --layer unbound --unbound-port 5335 --names corpus.txt --samples 3
```

Para medir desde otro equipo de tu LAN, sustituye la IP del ejemplo por la de
tu filtro. El corpus admite hasta 50 pares `dominio tipo` con `A`, `AAAA`,
`HTTPS` o `SVCB`, uno por línea, incluso con finales de línea de Windows.
Admite nombres de servicio como `_dns.resolver.arpa. SVCB`.
`first_pass` usa la caché existente (no es una medición en frío) y `repeat`
repite el corpus. El comando informa p50, p95, p99, respuestas cronometradas,
fallos y muestras omitidas.
`--microseconds` requiere un `dig` que admita `-u`. En JSON usa
`p50_us`, `p95_us` y `p99_us`. Sin la opción, conserva los campos en milisegundos.
`ede_stale` cuenta las respuestas que el servidor marcó como vencidas con EDE
3 o 19. Un cero solo significa que no se observó esa marca.

Cada fase está acotada y deja la caché en servicio. Para medir en frío, usa
instancias nuevas en un entorno de pruebas. Al medir ambas capas, el filtro se
ejecuta primero y, si reenvía a Unbound, puede calentar su caché.
Para comparar capas, mide cada una por
separado.

Con menos de 20 muestras válidas, `p95` y `p99` coinciden con el máximo.
Con 20 a 99 muestras, `p99` sigue siendo el máximo. Sin muestras válidas,
los percentiles valen `null`. Revisa `warnings` en cada fase para interpretar
el tamaño de la muestra y en el objeto raíz para entender el orden de medición.

### Precalentado de caché

La opción **9** instala un temporizador que consulta a Unbound hasta 100 pares
de dominio y tipo del historial de tu motor activo. Empieza unos minutos
después de arrancar y vuelve a ejecutarse cada media hora con un pequeño
retardo aleatorio. Separa respuestas utilizables, negativas y fallidas. AdGuard
requiere `python3` para leer el historial. El precalentador reconoce los prefijos
de servicio de HTTPS y SVCB y descarta nombres inválidos o locales. Las consultas
filtradas por AdGuard se excluyen al obtener el historial. Para que una instalación
anterior reciba la corrección, vuelve a ejecutar **9**. El temporizador usa una
copia independiente del menú.

### Estado de la zona raíz local

`status` y `health` consultan a Unbound sin modificar sus datos y muestran si
la zona raíz local está cargada (con su serial), pendiente, caducada o no
configurada. Si el socket de control no está accesible, no está disponible el
comando o la respuesta no se reconoce, aparece «no se pudo comprobar».
El estado de la zona no sustituye las pruebas de resolución y DNSSEC de
`health` ni cambia por sí solo su código de salida.
