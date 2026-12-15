<div align="center">

<img src="assets/logo.svg" width="140" alt="logo">

# DNS-NEXUS

**DNS privado, filtrado y recursivo — en casa o en una VPS**

Pi-hole **o** AdGuard Home, + Unbound + Tailscale, en un solo script con panel de gestión.

![Bash](https://img.shields.io/badge/Bash-4EAA25?style=flat-square&logo=gnubash&logoColor=white)
![Pi-hole](https://img.shields.io/badge/Pi--hole%20v6-F60?style=flat-square&logo=pihole&logoColor=white)
![AdGuard Home](https://img.shields.io/badge/AdGuard%20Home-67B279?style=flat-square&logo=adguard&logoColor=white)
![Unbound](https://img.shields.io/badge/Unbound-2BC4DC?style=flat-square)
![Tailscale](https://img.shields.io/badge/Tailscale-242424?style=flat-square&logo=tailscale&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-brightgreen?style=flat-square)
[![CI](https://github.com/Dark-admin/DNS-NEXUS/actions/workflows/ci.yml/badge.svg)](https://github.com/Dark-admin/DNS-NEXUS/actions/workflows/ci.yml)

</div>

---

## Qué es

DNS-NEXUS continúa el proyecto `Dark-admin/pihole-unbound-manager`, conservando
su historial y licencia. Los comandos `nexo-dns.sh`, `menu` y las rutas de
configuración mantienen sus nombres para conservar la compatibilidad.

## Documentación

| Documento | Para qué |
|---|---|
| [Decisiones técnicas](docs/decisions/README.md) | Por qué el firewall, Unbound y el diagnóstico funcionan así |
| [Cambios](CHANGELOG.md) | Qué entró en cada versión |
| [Seguridad](SECURITY.md) | Cómo informar de una vulnerabilidad y cómo desplegar el panel |
| [Contribuir](CONTRIBUTING.md) | Entorno, comprobaciones y convenciones |


Un servidor DNS para tu casa que **bloquea publicidad y rastreo** y que
**resuelve por su cuenta** preguntando a los servidores raíz (Unbound), en vez de
delegar en Google o Cloudflare.

La diferencia importa: con un DNS público, ese proveedor ve **todos** los dominios
que visitas. Con un resolver recursivo propio, ningún actor tiene la foto completa.

El filtro lo eliges tú al instalar: **Pi-hole** o **AdGuard Home**. Unbound va
detrás de cualquiera de los dos y se configura con el mismo criterio en ambos.

`nexo-dns.sh` lo instala, lo afina para tu hardware y te deja un panel para
gestionarlo. Un solo fichero, sin dependencias más allá de lo que ya trae el sistema.

### Pi-hole o AdGuard Home

|  | Pi-hole | AdGuard Home |
|---|---|---|
| Listas | `gravity.db`, catálogos enormes | filtros propios, mismo formato |
| Cifrado hacia el cliente | no lo trae | DoH, DoT y DoQ de serie |
| Por dispositivo | reglas por cliente | perfiles y horarios por cliente |
| Instalación | interactiva, en el sistema | binario Go en `/opt`, asistente web |
| Peso en una Pi 3 | menor | 100-150 MB más |

Los dos pueden estar instalados a la vez, pero **solo uno puede tener el puerto
53**. La opción 17 del panel los alterna sin desinstalar nada.

## Instalación

### Validar el código antes de instalar

En Linux, desde la carpeta del repositorio y sin `sudo`:

```bash
bash -n nexo-dns.sh
bash -n tests/test_firewall_namespace.sh
python3 -m compileall -q dashboard.py tests tools
python3 -m unittest discover -s tests -v
shellcheck -S warning nexo-dns.sh tests/test_firewall_namespace.sh
```

Se necesitan Bash, Python 3.8 o posterior y ShellCheck. La CI también prueba
el firewall real en un namespace aislado y la instalación del menú en un
runner desechable. Estas pruebas no sustituyen una validación de despliegue
en el servidor de destino.

`make check` reúne las comprobaciones locales anteriores con un intérprete.
La CI prueba el ZIP extraído con Python 3.8 y 3.12 y añade los ensayos con
sudo descritos arriba. En Windows, la suite
omite las pruebas que dependen de permisos POSIX y enlaces simbólicos
(`tests/platform_support.py`); ejecútala en WSL o en un contenedor Linux antes
de dar un cambio por bueno.

### Instalar en Linux

Clona el repositorio completo y entra en la carpeta:

```bash
git clone https://github.com/Dark-admin/DNS-NEXUS.git
cd DNS-NEXUS
```

Esta revisión prepara **4.8.0**. El número de versión por sí solo no acredita
una publicación oficial. Antes de instalar, [verifica la copia](#verificar-la-copia).
Ejecuta la instalación en el servidor Linux de destino:

```bash
sudo bash nexo-dns.sh install
```

Lo primero que pregunta es cuál de los dos filtros quieres:

```
  ¿Qué filtro quieres? Unbound va detrás de los dos por igual.
    1) Pi-hole       — más listas, panel clásico, gravity
    2) AdGuard Home  — DNS cifrado propio, reglas por cliente
```

**AdGuard:** Nexo limita el asistente inicial a `127.0.0.1:3000` antes de
arrancar el instalador. Si usas un navegador en otro equipo, abre primero un
túnel SSH; sustituye `usuario@servidor` por tu acceso habitual:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:3000:127.0.0.1:3000 usuario@servidor
```

Abre `http://127.0.0.1:3000`, crea tus credenciales y vuelve a Nexo para
terminar. Si el navegador cambia de puerto al guardar, confirma el paso en
Nexo y usa después la dirección del panel que elegiste. Si cancelas, Nexo
restaura el filtro anterior y conserva la protección para un nuevo intento.
Si ya existe un YAML de AdGuard sin credenciales válidas, Nexo no lo
sobrescribe: detiene esa instancia incompleta e indica qué archivo revisar.

Después de instalarlo, abre el panel desde cualquier carpeta:

```bash
sudo menú
# Alternativa sin tilde
sudo menu
```

El instalador guarda una copia ejecutable en `/usr/local/bin/menu` y crea
`/usr/local/bin/menú`. Si ya tenías Nexo DNS instalado, ejecuta
`sudo bash nexo-dns.sh install-menu` desde la copia nueva para crear o
actualizar los accesos sin reinstalar el DNS. Si alguna de esas rutas ya
pertenece a otro programa, Nexo avisa y conserva el programa existente.
Si otro acceso tiene prioridad en tu `PATH`, usa `sudo /usr/local/bin/menu`.
El ZIP oficial de v4.5 publicado antes de este cambio carece de estos accesos.
También puedes abrir una copia del script directamente:

```bash
sudo bash nexo-dns.sh
```

### Actualizar desde un commit revisado

La etiqueta histórica `v4.7` es anterior al soporte JSON y a correcciones
que también se distribuyeron en revisiones de desarrollo identificadas como
`nexo-dns 4.7`. Conserva el SHA completo para distinguirlas. Evita usar esa
etiqueta para actualizar una copia posterior.

Prepara una copia nueva, sin reemplazar la que estás usando. Ejecuta este
bloque en Linux desde una carpeta donde todavía no exista `DNS-NEXUS-revision`:

```bash
(
  set -eu
  git clone --branch main --single-branch https://github.com/Dark-admin/DNS-NEXUS.git DNS-NEXUS-revision
  cd DNS-NEXUS-revision
  revision=$(git rev-parse HEAD)
  git checkout --detach "$revision"
  printf 'Commit preparado: %s\n' "$revision"
  bash -n nexo-dns.sh
  bash -n tests/test_firewall_namespace.sh
  python3 -m compileall -q dashboard.py tests tools
  python3 -m unittest discover -s tests -v
  shellcheck -S warning nexo-dns.sh tests/test_firewall_namespace.sh
)
```

Cada comprobación debe terminar correctamente. Comprueba además que la
[CI](https://github.com/Dark-admin/DNS-NEXUS/actions/workflows/ci.yml) corresponde
al **commit completo mostrado** y revisa sus cambios y omisiones antes de
instalarlo. Conserva ese identificador con tu respaldo; no hagas `git pull`
entre la validación y la instalación. Si tu copia actual contiene cambios
locales o una rama todavía no fusionada, compara ambos árboles antes de
sustituirla: `main` podría no incluir esos cambios.

Desde `DNS-NEXUS-revision`, guarda una copia de tu script instalado y ejecuta
`sudo bash nexo-dns.sh install-menu` para actualizar el acceso `sudo menú`.
Después, `sudo /usr/local/bin/menu audit` comprueba el estado. Conserva también
la carpeta anterior si ejecutabas el script directamente. El panel Python se
actualiza aparte, usando `dashboard.py` y la carpeta `assets/` del mismo commit
con tus opciones habituales. `install-menu` no lo instala ni reinicia.

### Verificar la copia

En el árbol revisado, antes de usar sudo, comprueba los archivos de trabajo
contra el commit identificado y registra las sumas de ambos programas:

```bash
git rev-parse HEAD
git diff --exit-code HEAD -- nexo-dns.sh dashboard.py assets/ &&
  sha256sum nexo-dns.sh dashboard.py &&
  bash nexo-dns.sh --version
```

Para este candidato se espera `nexo-dns 4.8.0`. La versión se declara en
`NEXO_VERSION` dentro del script. Tras instalarlo, `menu --version` y
`menú --version` deben coincidir incluso fuera del repositorio. El contrato
de `status --json` sigue en `schema_version: 1`.

Si distribuyes un ZIP, créalo desde el commit revisado. Para atribuir una
copia suelta a una revisión, contrasta los dos SHA256 con un registro fiable
del commit o un manifiesto autenticado que los vincule a su SHA completo.
Sin esa evidencia, registra **revisión desconocida**. Las sumas calculadas
localmente no autentican el origen. Este cambio aún no publica un ZIP firmado.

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
[ensayo de firma y verificación de la entrega](docs/verificar-entrega.md).
Este paquete de desarrollo sigue sin firma oficial.

### Comprobar el firewall

`sudo bash nexo-dns.sh firewall` muestra los puertos y redes que se protegerán
y solicita confirmación antes de actualizar el firewall.
Revisa las redes de confianza antes de aplicar: un cliente de otra subred
necesita una entrada explícita en `/etc/nexo-dns-trusted.conf`. Tras aplicar,
prueba desde un cliente permitido y uno no permitido; comprueba también la
carga después de reiniciar. No hace falta repetir `install` para actualizar
el panel o el firewall. Consulta [los cambios de 4.8.0](CHANGELOG.md).

## El panel

```
  ╭──────────────────────────────────────────────╮
  │       =++*=              =++=+ +=++=         │
  │        *++++=  ++*     ======= =======       │
  │         +*+**+==+      ======= =======       │
  │           +***#+       ======= =======       │
  │           +******      ======= =======       │
  │         +*******##*    ====++   ++====       │
  │       *####*===*####*  =+#%++   ++%#+=       │
  │       #####*   *#####   *%%%%%%%%%%%*        │
  │        *###*#**##***     +%%%%%%%%%+         │
  │          ********+          +%%%+            │
  │            +***+                             │
  │        Pi-hole • Unbound • Tailscale         │
  │               nexo-dns v4.8.0                │
  │        Privado • filtrado • recursivo        │
  ├──────────────────────────────────────────────┤
  │ ● Pi-hole :53    ● Unbound :5335             │
  │ ● Tailscale                                  │
  │ HOST  raspberrypi • 192.168.1.10 • hardware │
  ├──────────────────────────────────────────────┤
  │ ◆ ESTADO ─────────────────────────────────── │
  │   [ 1] › Ver estado                          │
  │   [ 2] › Chequeo real                        │
  ├──────────────────────────────────────────────┤
  │ ◇ DNS ────────────────────────────────────── │
  │   [ 3] › Puerto Unbound 5335                 │
  │   [ 4] › Puerto Pi-hole 53                   │
  │   [ 5] › Puerto web 80                       │
  │   [ 6] › IP del servidor                     │
  │   [ 7] › Reoptimizar Unbound                 │
  │   [ 8] › Listas de bloqueo                   │
  │   [ 9] › Precalentar caché                   │
  ├──────────────────────────────────────────────┤
  │ ▼ SEGURIDAD ──────────────────────────────── │
  │   [10] › Exposición y cortafuegos            │
  ├──────────────────────────────────────────────┤
  │ ▲ TAILSCALE ──────────────────────────────── │
  │   [11] › Instalar                            │
  │   [12] › Optimizar                           │
  ├──────────────────────────────────────────────┤
  │ ■ SISTEMA ────────────────────────────────── │
  │   [13] › Red / BBR                           │
  │   [14] › Reiniciar servicios                 │
  │   [15] › Copias / restaurar                  │
  │   [16] › Instalar todo                       │
  ├──────────────────────────────────────────────┤
  │ ◇ MOTOR ──────────────────────────────────── │
  │   [17] › Cambiar a AdGuard                   │
  │   [18] › Instalar AdGuard Home               │
  ├──────────────────────────────────────────────┤
  │   [ 0] › Salir                               │
  │ Selecciona una opción y pulsa Enter          │
  ╰──────────────────────────────────────────────╯
```

> Las opciones del motor van **al final a propósito**: así los números 1 al 16
> no se mueven de donde ya estaban. La sección va en índigo porque ESTADO ya
> usa verde y el de AdGuard no se distinguiría de él.
>
> La insignia, el color de la sección DNS y la flecha del prompt **siguen al
> filtro activo**: coral con Pi-hole, verde con AdGuard. Se ve cuál manda sin
> leer nada.

> Arriba, la talla mediana en una ventana de 50 columnas. El primer logo sigue
> al filtro activo: Pi-hole usa hojas verdes y frambuesa coral; AdGuard usa su
> escudo verde con una marca clara. Unbound conserva sus brazos cian y el galón
> índigo. Cambiar de motor no mueve el marco ni las columnas.

### Los logotipos

Arte ASCII al estilo de **screenfetch** y **neofetch**, empotrado en el script
como arrays de texto que se pueden editar a mano: son literalmente el dibujo.
La pareja visible siempre es **filtro activo + Unbound**; hay versiones grandes
y reducidas de Pi-hole, AdGuard Home y Unbound.

El carácter `@` es el **fondo** —el hueco del molinillo de Pi-hole, la
separación entre los brazos de Unbound— y no se pinta, igual que hace neofetch.
Para verlo dibujado, basta darle un color a `LOGO_BG`.

### El tema

El panel **no usa el color por defecto del terminal**. La paleta parte de los
los logotipos y se equilibra para fondo oscuro: Pi-hole aporta coral, granate y
verde; AdGuard aporta bosque, verde de marca y menta; Unbound aporta cian e
índigo. El resto se mantiene deliberadamente
neutro para que el color indique marca o estado, no decoración al azar.

| Color | Dónde |
|---|---|
| Coral, granate y verde | logo de Pi-hole y sección DNS |
| Bosque, verde y menta | escudo de AdGuard Home y sección DNS cuando está activo |
| Cian e índigo | logo de Unbound, valores y sección sistema |
| Verde, amarillo y rojo | estados correcto, atención y error |
| Gris frío | Tailscale y texto secundario |
| Pizarra | marco redondeado y guías de sección |
| Blanco | etiquetas y **números seleccionables** |

Los números aparecen como controles `[ 1] ›`, con el máximo contraste. Los
puertos y valores configurados se distinguen en cian suave, y las insignias de
servicio usan un punto semántico sin recolorear toda la línea. El banner, el
nombre, la versión y el lema comparten la misma cabecera tanto en el panel como
en `nexo-dns.sh banner`.

Las opciones van numeradas **del 1 al 18 en el orden en que se leen**. Antes la
16 salía entre la 9 y la 10 porque se añadió al final, y buscarla era un
ejercicio de paciencia.

La tercera línea de estado dice qué pasa, no solo si el servicio arranca:
`● Amazon EC2 · DNS cerrado a internet` en verde, o `▲ DNS abierto a internet`
en ámbar si no hay cortafuegos. Solo sale en máquinas expuestas.

### Se adapta a la ventana

Se mide el terminal en cada redibujado y se elige una de tres tallas. Lo que
manda es el **ancho**: si el cuadro no cabe, el terminal parte cada fila por la
mitad y el dibujo se deshace.

| Ventana | Qué sale |
|---|---|
| 68 columnas y 56 filas o más | Logotipos completos de 30 columnas, menú a dos columnas |
| 40 a 67 columnas | Logotipos reducidos de 15 columnas y menú a una columna |
| Menos de 40 | Sin dibujo y menú a una columna — **teléfono de pie** |

Los dibujos pequeños **salen del grande**: se promedia la densidad de cada
bloque de 2×2 y se vuelve a mapear a la misma rampa de caracteres. No son otro
dibujo, por eso se parecen.

Se puede forzar con `NEXO_LOGO=grande`, `mini` o `no`:

```bash
NEXO_LOGO=mini sudo -E bash nexo-dns.sh
```

También se puede previsualizar la identidad de cada motor sin root y sin tocar
servicios:

```bash
NEXO_ENGINE=adguard NEXO_LOGO=mini bash nexo-dns.sh banner
NEXO_ENGINE=pihole  NEXO_LOGO=mini bash nexo-dns.sh banner
```

El color se resuelve al arrancar según lo que soporte el terminal —truecolor,
256 colores, o ninguno— y respeta `NO_COLOR`. Al ser ASCII puro, los dibujos
funcionan igual en un terminal sin UTF-8; ahí los bordes pasan a `+ - |`.

## Órdenes directas

Sin abrir el panel, útiles para cron o scripts:

| Orden | Qué hace |
|---|---|
| `sudo bash nexo-dns.sh install` | Instalación completa |
| `sudo menú` / `sudo menu` | Abre el panel instalado |
| `sudo bash nexo-dns.sh install-menu` | Crea o actualiza el acceso al panel |
| `sudo bash nexo-dns.sh status` | Estado de servicios, caché y recursos |
| `sudo bash nexo-dns.sh health` | Chequeo con consultas reales |
| `sudo bash nexo-dns.sh perf` | Diagnóstico temporal de rendimiento de Pi-hole |
| `bash nexo-dns.sh bench --json` | Medición DNS por capa y fase |
| `sudo bash nexo-dns.sh optimize` | Reaplica la optimización de Unbound |
| `sudo bash nexo-dns.sh security` | Qué tienes expuesto a internet |
| `sudo bash nexo-dns.sh firewall` | Cierra el DNS y el panel al exterior |
| `sudo bash nexo-dns.sh engine` | Cambia entre Pi-hole y AdGuard Home |
| `bash nexo-dns.sh banner` | Portada; no necesita root |

## En una VPS

El script detecta si corre en una máquina doméstica o en una VPS pública
(Amazon EC2, DigitalOcean, Hetzner, Vultr, Azure, Google Cloud, OVH, Oracle,
Scaleway, Linode) y cambia lo que te cuenta y lo que comprueba.

**No es un detalle cosmético: el riesgo es otro.** En casa, detrás del router,
lo peor que pasa es quedarte sin internet. En una VPS con IP pública, un
Pi-hole que responda a cualquiera es un **resolver DNS abierto**: se usa para
amplificar ataques DDoS —una consulta de 60 bytes devuelve 4 KB— y acabas con
la máquina suspendida por abuso.

La opción **10** del panel:

- Enseña tu IP pública, todo lo que está escuchando y en qué interfaces
- Comprueba el `listeningMode` de Pi-hole, que es lo que de verdad decide si
  respondes al mundo entero o solo a tu subred
- Instala un cortafuegos con nftables que cierra el DNS y el panel web a
  fuentes no confiables, conservando loopback, las subredes IPv4 conectadas
  detectadas y la interfaz `tailscale0` (sujeta a los permisos de Tailscale).

En **4.4**, Pi-hole protege todos los puertos de `webserver.port`, incluyendo
HTTPS, IPv6, direcciones específicas y puertos alternativos. Si la lectura está
vacía, cubre además 80/443/8080/8443 y lo indica como cobertura de respaldo.
El puerto 8080 del panel Python opcional también queda restringido. Si cambias
su puerto, debes incluirlo expresamente en tu firewall general.

Para redes adicionales o IPv6 global de tu LAN, crea `/etc/nexo-dns-trusted.conf`
con las redes exactas que necesitas. El archivo se lee como datos, nunca se ejecuta:

```ini
IPV4=192.168.1.0/24
IPV6=fe80::/10
```

El tráfico IPv6 global no recibe confianza automática. Las direcciones ULA de
Tailscale entran por `tailscale0`; otras ULA necesitan autorización explícita.
No se confía automáticamente en todo `100.64.0.0/10`.

**Con AdGuard cierra además sus puertos propios**, y no es un detalle: si
activas DNS cifrado hay un resolver esperando en **853** (DoT), **443** (DoH),
**784** (DoQ) y **5443** (DNSCrypt). Cerrar solo el 53 dejaría el mismo servidor
accesible por otra puerta, con el panel diciendo que está cerrado a internet.

Los puertos cifrados se leen del YAML. Si `dns.serve_http3` está activo, el
puerto HTTPS también se protege por UDP. El 3000 del asistente se protege si
está a medias: al terminarlo AdGuard mueve el panel al puerto elegido y el 3000
deja de escuchar.

Al cambiar de motor las reglas **se regeneran solas**: el fichero `.nft` lleva
los números escritos dentro y si no, se quedaría cerrando los del anterior.
Al cambiar un puerto desde el panel con el firewall activo, primero se protege
el puerto propuesto. Si falla esa preparación, se cancela el cambio. Las reglas
anteriores se conservan junto al puerto nuevo hasta regenerar el firewall; así
una transición o reversión no abre un puerto a orígenes no confiables.

`sudo bash nexo-dns.sh audit` ejecuta un diagnóstico de solo lectura: servicios,
respuestas DNS reales, interfaces efectivas de Unbound, persistencia del firewall,
SSH y paquetes pendientes según los índices locales. No modifica SSH, instala
actualizaciones ni declara seguro un equipo solo porque haya una tabla cargada.

El cortafuegos tiene política `accept` y restringe únicamente los puertos DNS y
de administración del filtro. No es una protección general de SSH u otros
servicios. Rechaza colisiones con el puerto SSH detectado antes de aplicar.
Valida el candidato antes de cargarlo, respalda la tabla y archivos previos y
exige una respuesta DNS `NOERROR` con un registro A antes y después. Si falla,
restaura las reglas previas. Los respaldos privados quedan en
`/var/backups/nexo-dns/firewall.*`. Tras aplicar exige que el servicio esté activo
y habilitado; la comprobación posterior al reinicio se hace aparte.

Reaplica `sudo bash nexo-dns.sh firewall` al migrar de 4.4. Con la unidad
estándar de `nftables`, Nexo incluye sus reglas en el mismo lote que carga
`/etc/nftables.conf` al iniciar o recargar. Conserva ese archivo. Si la unidad
tiene órdenes de carga personalizadas, la migración se detiene y conserva la
configuración previa para que puedas integrarlas manualmente.

> Esto es el cortafuegos del sistema. Si tu proveedor tiene además grupos de
> seguridad (AWS, Azure, GCP), revísalos: son una segunda puerta por delante
> de esta.

## Qué optimiza, y por qué

La configuración de Unbound no es la de la guía oficial copiada tal cual. Cada
ajuste está ahí por una razón concreta:

| Ajuste | Motivo |
|---|---|
| `cache-min-ttl: 300` | Valor de Unbound cuando no hay uno guardado. Mantiene respuestas breves en caché durante más tiempo, a cambio de tardar más en ver cambios de IP. Se conserva el valor anterior, incluido `120`. Para cambiarlo, usa `optimize --min-ttl 300`; elige `0` para respetar TTL bajos. AdGuard conserva su límite anterior de 120 s. |
| `serve-expired-ttl: 3600` + `serve-expired-client-timeout: 300` | Si hay un registro caducado utilizable, Unbound espera hasta 300 ms por el refresco (antes 1,8 s) antes de devolverlo. No es un límite para consultas sin caché. |
| Zona raíz local (RFC 8806) | Unbound obtiene y refresca la zona por AXFR y la mantiene en memoria, sin que el instalador descargue ni sobrescriba archivos. Mientras no esté disponible, o si caduca, vuelve a consultar la raíz pública. No entrega delegaciones directamente a los clientes ni usa reenviadores DNS. |
| `use-caps-for-id: no` | El 0x20 encoding es anti-spoofing, pero bastantes autoritativos y CDNs no preservan mayúsculas y devuelven SERVFAIL intermitentes. Con DNSSEC validando no compensa. |
| `module-config: "validator iterator"` | Sin `subnetcache`. ECS filtra tu subred a los servidores autoritativos —justo lo contrario de para qué montas un recursivo— y además desactiva `prefetch` y `serve-expired` para ese tráfico. |
| `private-address` (RFC1918) | Anti DNS-rebinding: un dominio público jamás debe resolver a una IP de tu red interna. |
| `aggressive-nsec: yes` | Responde NXDOMAIN desde caché usando registros NSEC ya validados. Menos tráfico al exterior. |
| `interface: 127.0.0.1` + `access-control` | Explícito, para que sea imposible acabar exponiendo un resolver recursivo abierto. |
| Caché dimensionada por RAM | 32m/64m en equipos de 1 GB, hasta 128m/256m con más de 4 GB. Unbound reserva de forma perezosa, pero conviene no pasarse donde también corre `pihole-FTL`. |
| `net.core.rmem_max` | Sin subirlo, Unbound no puede aplicar `so-rcvbuf` y lo registra como error en cada arranque. |

En el lado de Pi-hole: `dnssec = false` (ya valida Unbound, hacerlo dos veces
gasta CPU), `domainNeeded` y `bogusPriv` activos, y `EDNS0ECS` desactivado.

Unbound sigue escuchando solo en localhost y conserva `minimal-responses`.
Esta mejora no cambia el tratamiento de consultas ANY en Unbound ni en el filtro.

## Precalentado de caché

La opción **9** instala un temporizador que consulta a Unbound hasta 100 pares
de dominio y tipo del historial de tu motor activo. Empieza unos minutos
después de arrancar y vuelve a ejecutarse cada media hora con un pequeño
retardo aleatorio. Separa respuestas utilizables, negativas y fallidas. AdGuard
requiere `python3` para leer el historial. Ejecuta de nuevo la opción **9** al
actualizar un precalentador de 4.4.

## Estado de la zona raíz local

`status` y `health` consultan a Unbound sin modificar sus datos y muestran si
la zona raíz local está cargada (con su serial), pendiente, caducada o no
configurada. Si el socket de control no está accesible, no está disponible el
comando o la respuesta no se reconoce, aparece «no se pudo comprobar».
El estado de la zona no sustituye las pruebas de resolución y DNSSEC de
`health` ni cambia por sí solo su código de salida.

## Diagnosticar el rendimiento de Pi-hole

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

## Medir latencia DNS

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
ejecuta primero y, si reenvía a Unbound, puede calentar su caché;
`unbound/first_pass` tampoco es frío. Para comparar capas, mide cada una por
separado.

Los percentiles son nearest-rank. Con 1–19 muestras cronometradas, `p95` y
`p99` coinciden con el máximo; con 20–99 solo `p99`. Llegar a 20 o 100 muestras
hace que el rango ya no obligue a tomar la posición máxima, pero el valor aún
puede igualar al máximo por empates: no garantiza estabilidad. Con cero muestras
no hay percentiles interpretables y `p50`, `p95` y `p99` valen `null`.

Cada fase incluye un array `warnings` con los avisos de su tamaño de muestra.
El objeto raíz incluye otro array `warnings` con la semántica de `first_pass` y
del orden de capas. Son campos aditivos: las claves, los valores, las unidades,
el orden de las consultas y los códigos de salida anteriores no cambian. En
consola, los avisos de tamaño de muestra se imprimen después de cada fase.

En laboratorio, `sudo bash nexo-dns.sh optimize --referral standard` deja que
Unbound use el comportamiento estándar de referrals, con DNSSEC activo.
`--referral extra` recupera el endurecimiento adicional de 4.4, que el manual
de Unbound marca como experimental. Medido en una Pi 3B con DNSSEC, 40 dominios
fríos y `extended-statistics`: `extra` envió 1.727 consultas salientes frente a
275 del estándar (6,3×) y subió la mediana de 171 a 214 ms, sin mejora de
latencia. Por eso **el perfil estándar es el valor por defecto de una
instalación nueva**; una configuración que ya diga `yes` lo conserva salvo que
pidas `--referral standard`. `--min-ttl 0`
respeta los TTL cortos del autoritativo; `--min-ttl 120` restaura el suelo de
4.4. Son controles para comparar perfiles, con un cambio por ensayo. Comprueba
los errores, la frescura y p95 antes de aplicar el perfil a la red. [Manual de Unbound](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html#unbound-conf-harden-referral-path)

Si el cambio es compatible, `optimize` recarga Unbound conservando su caché.
Cuando cambia la escucha, los tamaños de caché, los hilos o una directiva
fuera de los perfiles comparables, reinicia y vuelve a comprobar DNSSEC.

## Sobre BBR

**BBR no acelera el DNS.** Es un algoritmo de control de congestión de **TCP**, y
el DNS va prácticamente todo por **UDP**.

Está en la opción 13 porque sí mejora el tráfico TCP —descargas, streaming, y lo
que pase por la máquina si hace de exit node de Tailscale—, pero el panel lo
etiqueta como lo que es. Lo que sí acelera el DNS son la caché, `prefetch`,
`serve-expired` y los buffers UDP del kernel, todo ello ya aplicado.

## Tailscale

La opción **12** aplica tres cosas:

- **`--accept-dns=false`** en esta máquina. Si la Pi es el DNS del tailnet y
  además acepta el DNS del tailnet, se resuelve a sí misma en bucle.
- **UDP GRO forwarding** (`rx-udp-gro-forwarding on`, `rx-gro-list off`), la
  optimización que documenta Tailscale para exit nodes y subnet routers. Se
  comprueba antes que tengas **Tailscale ≥ 1.54 y kernel ≥ 6.2**: por debajo
  puede empeorar el rendimiento, así que se omite. Se persiste con una unidad
  systemd porque `ethtool` no sobrevive a un reinicio.
- **`ip_forward`** si la máquina anuncia exit node o rutas.

Para usar Pi-hole fuera de casa, en `login.tailscale.com/admin/dns` pon la IP del
tailnet como nameserver global y marca *Override local DNS*. Ten en cuenta que
eso hace que tus equipos dependan de esa máquina **siempre**, también con datos
móviles: si se apaga, se quedan sin DNS en cualquier sitio.

## Diagnósticos en JSON

`sudo menú status --json` devuelve el motor activo, los puertos, el estado
de cada servicio y las muestras de resolución. Una muestra sin respuesta
aparece como `null`.

`sudo menú audit --json` devuelve comprobaciones con identificadores estables
en `checks` y los totales en `summary`. Cuando emite el JSON, devuelve el
código 0 si no hubo fallos o 1 si detectó un fallo. Ambas salidas requieren
`python3` e incluyen `schema_version: 1`. Los comandos sin `--json`
conservan la salida de texto.

## Seguridad al aplicar cambios

Todo cambio sigue el mismo patrón:

1. Copia previa en `/var/backups/nexo-dns/<fecha>/`
2. Validación con `unbound-checkconf`
3. Reinicio del servicio
4. Verificación real: que resuelva, y que DNSSEC acepte una firma válida y
   **rechace** una rota
5. Si algo falla, **revierte solo** y te lo dice

Las directivas que tu versión de Unbound no soporte se detectan y se eliminan
automáticamente, en vez de dejar el servicio sin arrancar.

Los instaladores oficiales de AdGuard Home y Tailscale no se envían por tubería
al shell: se descargan a un temporal mediante HTTPS, se valida su sintaxis y el
contenido esperado, se muestra su SHA-256 y solo entonces se ejecutan.

Las copias quedan con permisos privados (`0700`) y el script bloquea una segunda
instancia que intente modificar la configuración al mismo tiempo. El fichero
`/etc/nexo-dns.conf` se analiza como datos: nunca se ejecuta con `source`.

Desde la opción **15** puedes seleccionar una copia y restaurar Unbound o la
configuración del motor activo junto con los ajustes de Nexo. La restauración
de Pi-hole necesita Python con el lector TOML `tomllib` (Python 3.11 o
posterior) o `tomli`. En una VPS, restaurar el motor exige que el cortafuegos de
Nexo esté activo para proteger los puertos de la copia.

Se conservan las diez copias DNS más recientes marcadas por Nexo y las diez
copias completas más recientes del cortafuegos. Las copias DNS anteriores a
la incorporación de esta marca siguen disponibles para restaurar. Los
directorios ajenos y los enlaces simbólicos quedan fuera de la rotación.

## El detector de "¿lo usa alguien?"

El fallo más común no es la configuración: es que el router siga repartiendo su
propio DNS y el servidor esté de adorno. El chequeo (opción 2) mira cuántos
clientes lo usan de verdad y avisa si son sospechosamente pocos.

Si te sale ese aviso en una máquina de casa, el arreglo está en el **DHCP de tu
router**: pon la IP de la Pi como **único** servidor DNS. Dejar uno público de
secundario hace que el filtrado se salte de forma intermitente y difícil de
diagnosticar.

En una VPS no hay DHCP que tocar, así que el aviso te manda al sitio correcto:
revisar que en el panel del tailnet esté marcado *Override local DNS*.

## Compatibilidad

| Sistema | Estado |
|---|---|
| Raspberry Pi OS (Debian 13) | Probado en Pi 3B |
| Debian 12 / 13 | Probado en contenedor |
| Debian 13 en VPS | Probado en Amazon EC2 t3.small |
| Ubuntu 20.04+ | Soportado — ver nota |

En **Ubuntu**, `systemd-resolved` ocupa el puerto 53 por defecto y Pi-hole no
podría arrancar. El instalador lo detecta y lo resuelve con un drop-in en
`/etc/systemd/resolved.conf.d/no-stub.conf`, desactivando solo el stub y
dejando el servicio funcionando para el resto del sistema.

El cambio de IP requiere **NetworkManager**. Con netplan o ifupdown el script se
niega y te indica dónde tocar, en vez de dejarte sin acceso a la máquina.

Pi-hole **v6**. Con v5 detecta la versión y avisa en lugar de romper cosas.

## Estado de las pruebas

Verificado ejecutándolo, no solo revisando el código.

**Sobre una VPS real** — Amazon EC2 t3.small, Debian 13, Pi-hole v6.4.3,
Unbound 1.22:

- `status`, `health`, `security` y `banner`
- `health` con consultas reales: DNSSEC aceptando firma válida y **rechazando
  una rota**, filtrado activo, y github.com resolviendo normal
- Detección de plataforma e inventario de exposición
- El cortafuegos **cargado y retirado en caliente**, comprobando que ni el SSH
  ni la resolución se caen
- La instalación de Tailscale (opción 11), que completó correctamente

**El panel**, capturando la salida real y reconstruyéndola a imagen para
comprobarla, no a ojo:

- Seis tamaños de ventana, de 32×24 —teléfono de pie— a 80×60
- Truecolor, 256 colores, `NO_COLOR`, sin UTF-8 y `TERM=dumb`
- Los tres valores de `NEXO_LOGO`
- Que el despacho de las opciones renumeradas lleva a donde dice

**Lo demás:** dimensionado por RAM, generación y validación de config, arranque
real del servicio, **rollback automático**, rechazo de puertos en conflicto e
inválidos, cambio de puerto aplicado y persistido, degradación correcta sin
Pi-hole instalado. Cada cambio se comprueba además en GitHub Actions con
`bash -n`, `shellcheck -S warning`, compilación de Python y pruebas de seguridad
del panel. La versión 4.4 amplía la suite a 40 pruebas de regresión: HTTP,
credenciales, puertos y confianza del firewall, respuestas DNS y TUI. Se conserva
la comprobación de ambas marcas, los tres tamaños, los cortes responsive y la
prohibición de enviar instaladores remotos directamente al shell. Otra prueba
usa nftables real y tráfico TCP/UDP dentro de namespaces aislados; comprueba
bloqueo, idempotencia y restauración. En esa prueba se simulan systemd y la
resolución DNS; no equivale a comprobar el arranque real de un servidor.

**Sin probar en vivo:** la instalación de Pi-hole de cero, la ruta de
`systemd-resolved` en un Ubuntu real y el cambio de IP. Llevan copia de
seguridad y reversión, pero si puedes, pruébalas antes en una máquina de
repuesto.

## Panel web (opcional)

`dashboard.py` es un panel **web** de solo lectura, aparte del TUI:

```bash
sudo install -m 600 /dev/null /etc/nexo-dashboard.auth
sudo nano /etc/nexo-dashboard.auth
# Escribe una sola línea usuario:contraseña y guarda.
sudo python3 dashboard.py --port 8080 --auth-file /etc/nexo-dashboard.auth
```

Muestra el filtro y Unbound por separado, sus puertos, la respuesta IPv4
de la prueba DNS y el origen de la información. Un proceso activo no confirma
que resuelva. Las listas configuradas pueden incluir entradas desactivadas.
Gravity cuenta entradas y AdGuard cuenta líneas de reglas en los archivos.

Usa `--refresh 30` para espaciar las actualizaciones (15, 30, 60 o 120 s).
Pausar solo afecta a esa pestaña. Actualizar reutiliza la instantánea durante
10 s. Instala el directorio `assets/` junto a `dashboard.py` para servir los
logotipos localmente. [Pi-hole](https://github.com/pi-hole/graphics/tree/6a48f16c62c3d22e52324ddb5cf8759d854a1523/Vortex)
incluye su [licencia MIT](assets/Pi-hole-LICENSE.txt). El logotipo de
[Unbound](https://nlnetlabs.nl/static/logos/Unbound/unbound-logo-dark.svg)
procede de NLnet Labs. Ambas marcas identifican sus respectivos servicios.

El panel es de
solo lectura por defecto; `--allow-restart` habilita explícitamente el botón y
la acción de reinicio. Cada reinicio toma primero el bloqueo `/run/lock/nexo-dns.lock`,
compartido con el TUI y otras instancias del panel. Si está ocupado o el
proceso no puede abrirlo, devuelve HTTP 503 sin reiniciar servicios. Para usar
`--allow-restart`, ejecuta el panel con los permisos del ejemplo (`sudo`);
el modo de solo lectura no necesita acceder a ese bloqueo.

Por defecto escucha solo en `127.0.0.1`; una escucha en
una IP de red **exige autenticación** (`--auth-file` o `--auth`). Si se intenta abrir fuera
de localhost sin contraseña, el panel se niega a arrancar. Existe
`--allow-unauthenticated` para laboratorios aislados, pero no se recomienda.
Una escucha global en `0.0.0.0` o `::` exige también `--allowed-host` con cada
nombre o IP autorizado para acceder. Una escucha en una IP concreta permite
esa IP; puedes añadir nombres con la misma opción. Esto ayuda a evitar DNS
rebinding y rechaza solicitudes con un Host inesperado.
Si el proxy conserva un puerto externo distinto al del panel, autoriza la
autoridad exacta, por ejemplo `--allowed-host panel.example:8443`. El panel
comparte un estado reciente entre visitas para evitar repetir las mismas
consultas a servicios, listas e historial por cada navegador.

Con el menú actualizado, el panel usa `status --json` para obtener el motor
activo, los puertos, el estado de los servicios y las muestras DNS en una sola
lectura. Ante un menú antiguo, un error de permisos o una salida incompatible,
el panel obtiene esos datos mediante las comprobaciones locales.

Basic Auth autentica, pero no cifra el tráfico. Para administrarlo desde fuera
de la máquina, puedes conservar la escucha local y usar un túnel SSH:

```bash
# Desde tu equipo; cambia usuario y servidor por los tuyos.
ssh -N -L 8080:127.0.0.1:8080 usuario@servidor
# Abre http://127.0.0.1:8080 en tu navegador.
```

También puedes enlazarlo a la IP de Tailscale con autenticación y permisos
limitados, o colocarlo detrás de un proxy HTTPS privado. El
panel también escapa los datos procedentes de las listas, protege el reinicio
contra peticiones de otros sitios y envía cabeceras de seguridad al navegador.

Usa preferentemente `--auth-file /ruta/privada/auth` con un archivo regular del
usuario que ejecuta el panel, permisos 600 y una línea `usuario:contraseña`.
Evita pasar contraseñas en argumentos de procesos o historial de comandos.
`--auth` permanece por compatibilidad. Se admiten credenciales UTF-8.

El servidor limita a 16 conexiones concurrentes y aplica un timeout de lectura
de cinco segundos. Esto reduce el consumo de recursos, pero no convierte
`http.server` en un servidor apto para publicar directamente en internet.
Mantén el panel en loopback y usa un túnel SSH o un acceso autenticado por
Tailscale; revisa los permisos del tailnet. Para un servicio público, necesitas
un servidor de producción, HTTPS y límites de solicitudes, además del firewall.

Referencias: [Python HTTP server](https://docs.python.org/3/library/http.server.html),
[Pi-hole webserver.port](https://docs.pi-hole.net/ftldns/configfile/#port-1),
[Tailscale y netfilter](https://tailscale.com/kb/1294/firewall-mode),
[Unbound](https://www.nlnetlabs.nl/documentation/unbound/unbound.conf/).

## Desinstalar los añadidos

```bash
sudo systemctl disable --now dns-prewarm.timer tailscale-udp-gro.service
sudo rm -f /etc/systemd/system/dns-prewarm.{service,timer} \
           /etc/systemd/system/tailscale-udp-gro.service \
           /usr/local/bin/dns-prewarm.sh \
           /etc/sysctl.d/99-nexo-dns.conf /etc/sysctl.d/99-nexo-bbr.conf
sudo systemctl daemon-reload
```

Esto no toca Pi-hole ni Unbound, solo lo que añade este script.

## Requisitos

- Raspberry Pi OS, Debian 11+ o Ubuntu 20.04+
- `systemd`, `bash`, `curl`, `dnsutils`, `iproute2`
- Root
- Python 3.8+ para `dashboard.py` y para el precalentador con AdGuard Home

---

<div align="center"><sub>Creado por <b>nexo</b> · MIT</sub></div>
