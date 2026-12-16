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

Espera `nexo-dns 4.8.0` en este candidato. Las sumas locales permiten detectar
cambios posteriores, pero no autentican el origen. Conserva el SHA y las sumas
con tu respaldo. Instala desde el mismo árbol que verificaste.

Para actualizar, clona en una carpeta nueva y compara tus ajustes locales.
Conserva el script anterior y sigue los [pasos de actualización](../README.md#actualizar-desde-un-commit-revisado).
Si usas el panel, actualiza juntos `dashboard.py` y `assets/` desde el mismo
commit y reinicia el proceso con tus opciones habituales.

### Construir y verificar el ZIP

Desde un clon de confianza, sustituye el valor de `sha` por los 40 caracteres
del commit revisado. Usa una carpeta de extracción que todavía no exista.

```bash
(
  set -eu
  sha=SHA_COMPLETO_REVISADO
  python3 tools/package.py "$sha" --extract prueba-480
  python3 tools/package.py "$sha" --verify dist/DNS-NEXUS-4.8.0.zip
  cd prueba-480/DNS-NEXUS-4.8.0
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
Este paquete de desarrollo sigue sin firma oficial.

## Cortafuegos

`sudo menu security` muestra los servicios expuestos. Con `sudo menu firewall`,
revisa los puertos y las redes antes de confirmar. La tabla `nexo_dns` de
nftables restringe puertos concretos. Mantén una política independiente para
SSH, otros servicios y las reglas del proveedor.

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

## Rendimiento

### Diagnosticar el rendimiento de Pi-hole

```bash
sudo bash nexo-dns.sh perf
```

`perf` captura una ventana completa de cinco minutos de Pi-hole. Puede tardar
entre cinco y diez minutos: si las métricas estaban apagadas, descarta primero
el corte parcial que FTL puede emitir al activarlas. Conserva el valor anterior
y lo restaura al salir, también ante un error o una interrupción. Después
muestra aciertos y fallos de caché, rutas de bloqueo que superaron 1 ms y una
medición separada del filtro y de Unbound.

No reinicia servicios, no vacía la caché y no cambia listas, firewall, puertos
ni ajustes de Unbound. Si el registro rota, está incompleto o no tiene métricas
válidas, informa que la evidencia es insuficiente y no recomienda cambios. El
comando solo aplica cuando Pi-hole es el motor activo.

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
requiere `python3` para leer el historial. Ejecuta de nuevo la opción **9** al
actualizar un precalentador de 4.4.

### Estado de la zona raíz local

`status` y `health` consultan a Unbound sin modificar sus datos y muestran si
la zona raíz local está cargada (con su serial), pendiente, caducada o no
configurada. Si el socket de control no está accesible, no está disponible el
comando o la respuesta no se reconoce, aparece «no se pudo comprobar».
El estado de la zona no sustituye las pruebas de resolución y DNSSEC de
`health` ni cambia por sí solo su código de salida.
