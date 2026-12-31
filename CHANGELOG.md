# Cambios

## 4.9.2

### Menú y validación DNS

- Cambiar el puerto de Unbound conserva la configuración personalizada de
  AdGuard. Los cambios de puerto del filtro comprueban UDP y TCP en cada
  dirección LAN del servidor antes de confirmar la transacción.
- El chequeo y la aplicación de Unbound contrastan el rechazo de la firma
  rota con la misma consulta sin validación. Un fallo de red deja la
  comprobación sin confirmar.
- La opción 7 muestra los cambios de AdGuard y Unbound antes de aplicarlos.
  Si el perfil coincide, evita reinicios. Los ajustes del sistema se cargan
  por separado desde el archivo propio y se comprueban tras aplicarlos.
- La opción 8 actualiza listas por la API local sin reiniciar, reconoce URLs
  ya inscritas aunque sean el primer campo y comprueba el DNS si se solicita
  un reinicio explícito.
- La opción 19 y `perf` comparan AdGuard y Unbound con consultas alternas.
  El precalentador acepta nombres de servicio HTTPS y SVCB e informa descartes.

### Panel y entrega

- La portada distingue UDP y TCP por dirección, avisos de cambios pendientes,
  antigüedad de la auditoría y estado de las listas. Las consultas de AdGuard
  se cuentan exclusivamente con datos de ese motor. Una muestra incompleta
  deja de producir un porcentaje exacto.
- Se reutilizan los recuentos de listas intactas. El recolector conserva el
  índice privado por separado y permite forzar un recuento.
- El gestor de actualización exige servicios activos y respuestas válidas de
  ambas capas, además de las seis verificaciones del panel. Se incluye un
  procedimiento para actualizar la copia instalada de 4.9.0 y 4.9.1.

## 4.9.1

- El panel separa el estado DNS de la auditoría de seguridad, verifica el
  propietario de los puertos y ofrece un modo de solo lectura con usuario propio.
- El menú comprueba la integridad de los instaladores oficiales, pide
  confirmación al reiniciar y permite revisar y revertir ajustes de Tailscale.
- El cambio de IPv4 comprueba el perfil de NetworkManager y las respuestas
  del filtro. Una interrupción deja una marca para revisión desde consola.
- Las copias DNS nuevas incluyen huellas. La recuperación asistida rechaza
  capturas incompletas de AdGuard y conserva los ajustes guardados al parar.
- La publicación requiere un ensayo firmado de reversión vinculado al
  commit y al ZIP de 4.9.1.

## 4.9.0 — 2026-12-26

### Cortafuegos

- La opción 10 → 2 y `menu firewall` aplican primero una prueba temporal.
  Si falta confirmación, systemd restaura la tabla anterior de Nexo.
  El plazo predeterminado es de 180 segundos.

### Actualización protegida

- El comando opcional `menu upgrade` protege el menú, el panel y sus recursos
  con reversión local por fallo o vencimiento y recuperación al arrancar.
- Se admite exportar y restaurar esos archivos con una huella de confianza.
  La guía incluye el cifrado con age en un segundo equipo.

### Gestión de filtros

- El instalador y el menú permiten crear el administrador de AdGuard Home
  por terminal o mediante el asistente local por SSH.
- El cambio de motor y la reoptimización de AdGuard comprueban el DNS en
  las IPv4 de la LAN. La reversión conserva los ajustes guardados al parar.
- La opción 8 permite elegir listas adicionales para ambos filtros.

### Verificación de la entrega

- La entrega requiere evidencia de reversión de la versión 4.9.0 vinculada
  al commit y al ZIP definitivos. Se rechazan los informes de 4.8.0.

## 4.8.0 — sin publicar

### Preparación de la entrega

- El flujo comprueba un informe de reversión firmado por el laboratorio,
  con el SHA y ZIP exactos, cinco fases y dos reinicios distintos.
- Antes de invocar a Cosign se cotejan el ZIP, las sumas y el manifiesto
  con Git y con la huella retenida por el trabajo de validación.
- Añade un ensayo sin red, un manifiesto con SHA256 por archivo y un
  verificador con identidad de GitHub Actions, etiqueta y SHA explícitos.
- Separa la validación, la firma OIDC y el borrador manual. No se habilita
  la promoción automática a una publicación pública.

### Empaquetado y pruebas

- Genera y verifica un ZIP desde el SHA completo de un commit. La CI ejecuta
  las pruebas sobre extracciones nuevas, incluidos el cortafuegos aislado y
  el menú instalado. La firma y la publicación se harán por separado.

### Identidad y compatibilidad

- El menú declara 4.8.0 en el propio script y funciona sin Git ni archivos
  de versión externos. Las portadas y ambos accesos se validan contra esa
  declaración. La CI contrasta las etiquetas de versión con el script.
- Se mantiene el esquema JSON 1. La CI prueba el panel y el menú en ambos
  sentidos con la revisión 4.7 de desarrollo `d3bae3e` que ya incluía JSON.
- Se documenta cómo identificar una copia por commit y SHA256. La firma de una
  entrega queda pendiente.

### Cambios acumulados desde la etiqueta v4.7

- El panel web distingue el estado del servicio de la respuesta DNS, muestra
  los puertos y permite pausar o ajustar la actualización con `--refresh`.
  Sirve los logotipos desde `assets/` y distingue métricas ausentes de ceros.
- El menú mejora el contraste e identifica servicios inactivos sin depender
  del color. El instalador explicita las rutas de los accesos del menú.
- La detección de subredes conectadas descarta rutas individuales de DHCP
  sin prefijo para que no impidan aplicar el cortafuegos.
- La migración conservó el historial de `Dark-admin/pihole-unbound-manager`,
  los comandos y las rutas de configuración. Inicialmente mantuvo la versión 4.7.
- Actualiza el repositorio de instalación, la insignia CI y la ayuda de
  descarga para usar `Dark-admin/DNS-NEXUS`.
- Amplía la validación de CI a la sintaxis del ensayo Bash del firewall y
  a la compilación de todos los módulos Python de pruebas.
- Actualiza las acciones oficiales de CI a Node.js 24 y las fija por commit
  para evitar cambios implícitos en etiquetas móviles.
- Organiza el repositorio para contribuir: `CONTRIBUTING.md`, plantillas de
  incidencia y de PR, Dependabot para las acciones y `make check` con el mismo
  umbral de ShellCheck que la CI.
- Añade un índice y una plantilla de decisiones técnicas en `docs/decisions/`.
- La suite omite en Windows, con motivo explícito, las pruebas que dependen de
  permisos POSIX, enlaces simbólicos o semántica de sockets; en Linux se
  ejecutan todas.
- El README gana un índice de documentación y prepara la actualización desde
  un commit de `main` identificado y validado. Advierte que la etiqueta histórica
  `v4.7` no contiene las correcciones posteriores y que un manifiesto generado
  localmente no autentica el origen de una descarga.
- Rendimiento del panel: colorear el logotipo ya no lanza un subproceso por
  carácter. El banner grande pasa de 30 s a 2,3 s en Windows/MSYS y alivia cada
  redibujado en la Raspberry; la salida es idéntica byte a byte.
- `bench` advierte en consola y JSON que `first_pass` no es una medición en
  frío, que el filtro puede calentar Unbound al medir ambas capas y que p95 y
  p99 con 1–19 muestras, o p99 con 20–99, coinciden con el máximo. A partir de
  20/100 el rango no obliga a la posición máxima, pero un empate aún puede
  igualarlo. Añade arrays `warnings` aditivos sin cambiar claves, unidades ni
  códigos de salida.

## 4.7

- Añade `perf`, un diagnóstico temporal de cinco minutos para Pi-hole FTL que
  informa caché, rutas de bloqueo lentas y latencia por capa. Conserva y
  restaura `debug.performance`, no reinicia servicios ni aplica ajustes.

## 4.6

- Instala accesos seguros `sudo menu` y `sudo menú` sin reemplazar programas
  ajenos y permite actualizar esos accesos sin reinstalar el DNS.
- Sirve una copia local de la zona raíz durante la recursión, conserva una
  ruta de respaldo por referrals y muestra su estado en los diagnósticos.
- Endurece los cambios a AdGuard: limita el asistente inicial a loopback,
  valida sus listas, conserva el firewall al revertir y protege el puerto real
  del panel antes de cambiar de motor.
- Amplía `bench` con microsegundos, recuentos EDE de respuestas caducadas y un
  corpus que incluye CRLF, SVCB y HTTPS.
- Las instalaciones nuevas usan referrals estándar; las existentes conservan
  su preferencia de zona raíz local.
- `audit` detecta si las redes de confianza del firewall dejaron de cubrir las
  rutas activas y distingue una lectura fallida de una configuración vacía.

## 4.5

- El cambio de motor, los cambios de puerto y las restauraciones comprueban
  la configuración final y recuperan el estado previo ante errores.
- AdGuard se configura con un único upstream local. El firewall cubre el
  puerto HTTPS por UDP si HTTP/3 está activo y verifica su integración con
  la recarga del servicio `nftables` estándar.
- `health` distingue respuestas de bloqueo de fallos de DNS. El precalentado
  usa el historial del motor activo, separa tipos de registro y comprueba el
  código de respuesta DNS.
- `bench --json` separa primer pase y repeticiones por capa, con percentiles y
  recuento de errores. `optimize` admite perfiles explícitos de referrals y
  TTL mínimo para ensayos comparativos con DNSSEC activo. Intenta recargar sin
  vaciar la caché de Unbound cuando la configuración lo permite.
- El panel web comparte una instantánea de estado entre visitas, valida el
  upstream y las interfaces de escucha con más rigor, y aplica un plazo de
  lectura HTTP por conexión. La ventana de clientes de AdGuard se basa en
  timestamps y la lectura del historial está acotada.

## 4.4

- Firewall: incluye todos los puertos HTTP/HTTPS de Pi-hole y los puertos
  cifrados de AdGuard Home. Valida puertos, protege el puerto nuevo antes de
  cambiarlo y rechaza conflictos con SSH.
- Confianza: limita el acceso predeterminado a las redes privadas conectadas,
  loopback, IPv6 link-local y la interfaz Tailscale. Otras redes requieren
  configuración explícita en `/etc/nexo-dns-trusted.conf`.
- Aplicación: valida y carga reglas de forma atómica, conserva tablas ajenas,
  comprueba respuestas DNS reales y restaura el estado previo ante fallos.
  Guarda copias privadas y configura la carga del firewall antes de la red.
- Auditoría: comando `audit` y opción en Seguridad para revisar servicios,
  Unbound, firewall, SSH y paquetes pendientes sin cambiar la configuración.
- Panel web: solo lectura por defecto, reinicios explícitos, archivo privado
  para credenciales, validación de Host, defensa CSRF y escape de datos HTML.
  Limita conexiones y tiempo de lectura. Debe permanecer en una red privada.
- Instalador: detecta exposición IPv6 también en una Raspberry y evita
  interpolar nombres de conexiones de red en órdenes privilegiadas.
- Verificación: amplía las regresiones Python/Bash y añade tráfico real de
  firewall en namespaces aislados a GitHub Actions.

Actualizar el archivo del script no aplica reglas ni actualiza los paquetes
del sistema. Sigue la sección de actualización del README. Este firewall
protege DNS y paneles; SSH, NTP y otros servicios necesitan su propia política.
