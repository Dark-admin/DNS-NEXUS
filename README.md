<p align="center"><img src="assets/logo.svg" width="100" alt=""></p>

# DNS-NEXUS

DNS-NEXUS instala y administra un servidor DNS para tu red local o privada.
Elige **Pi-hole v6** o **AdGuard Home** para bloquear dominios de publicidad
y rastreo. **Unbound** resuelve las consultas permitidas y valida DNSSEC.

Por defecto, tus dispositivos consultan al filtro en el puerto 53. El filtro
envía las consultas que necesita resolver a Unbound en `127.0.0.1:5335`.
Puedes gestionar el servidor desde la terminal y consultar su estado en un
[panel web opcional](docs/operacion.md#panel-web).

## Antes de instalar

- Usa Debian, Ubuntu o Raspberry Pi OS con Bash, systemd, APT, Git, iproute2
  y acceso a `sudo`. El instalador descarga paquetes y configura servicios.
- Reserva una IP estable para el servidor y guarda una copia de tu configuración DNS.
- En una VPS, restringe el acceso al DNS y a los paneles desde el proveedor
  **antes de instalar**. Puedes conectar los clientes por Tailscale.

## Instalación

Esta revisión indica **4.9.2**. Comprueba el commit y las
[entregas publicadas](https://github.com/Dark-admin/DNS-NEXUS/releases)
antes de instalar o actualizar.

```bash
git clone https://github.com/Dark-admin/DNS-NEXUS.git
cd DNS-NEXUS
git rev-parse HEAD
bash nexo-dns.sh --version
```

[Verifica la copia](docs/operacion.md#verificar-la-copia) y revisa la
[CI](https://github.com/Dark-admin/DNS-NEXUS/actions/workflows/ci.yml)
del mismo commit. Desde esa carpeta, inicia el instalador interactivo.

```bash
sudo bash nexo-dns.sh install
```

Elige el filtro y confirma la IP y los puertos. Si **AdGuard Home** necesita
un administrador, puedes crearlo en la terminal con contraseña oculta (1)
o usar el asistente web local (2). El alta en terminal requiere Python 3
y una IPv4 privada local. Sin ella se ofrece el asistente web.

Para la opción 2, abre `http://127.0.0.1:3000` y vuelve a la terminal al
terminar. Desde otro equipo, abre primero este túnel con tu usuario y servidor.

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:3000:127.0.0.1:3000 usuario@servidor
```

## Comprobar el servicio

```bash
sudo bash nexo-dns.sh health
sudo bash nexo-dns.sh audit
```

Comprueba que el filtro y Unbound resuelven consultas y que DNSSEC acepta
firmas válidas y rechaza las inválidas. Revisa los avisos de la auditoría.
Si usas el cortafuegos de Nexo, el archivo `/etc/nexo-dns-trusted.conf`
**sustituye** la detección automática de redes. [Revisa qué redes permitir](docs/operacion.md#cortafuegos).

1. Desde un cliente con `dig`, ejecuta `dig @192.168.1.53 example.org` con la IP
   de tu servidor. Busca `status: NOERROR` y una respuesta de tipo `A`.
2. En una LAN, configura el DHCP del router para anunciar la IP del filtro
   como DNS y renueva la concesión del cliente. Para una red privada remota,
   sigue la [guía de Tailscale](docs/operacion.md#tailscale).
3. Ejecuta `dig example.org` sin indicar el servidor. Comprueba en el registro
   del filtro que recibió la consulta del cliente.

## Administración

Abre el menú con `sudo menu` o `sudo menú`. Si el instalador detectó un
conflicto con otro programa, usa `sudo bash nexo-dns.sh` desde el repositorio.
Los diagnósticos `status --json` y `audit --json` requieren Python 3.
En el panel, **6 de 6** corresponde a las verificaciones DNS. Para revisar
los avisos de cortafuegos y SSH, usa **Consultar auditoría** o `sudo menu audit`.
Consulta el [alcance de la auditoría del panel](docs/decisions/003-auditoria-del-panel.md).
Para probar los cambios en Linux, revisa la [administración segura y recuperación](docs/recuperacion-dns.md),
el [panel de solo lectura](docs/panel-aislado.md), los [cambios de red](docs/cambios-red.md)
y la [verificación de los instaladores](docs/integridad-instaladores.md).

| Tarea | Comando u opción |
|---|---|
| Consultar servicios, puertos y muestras DNS | `sudo menu status --json` |
| Revisar la exposición de los servicios | `sudo menu security` |
| Probar y confirmar reglas con [retorno automático](docs/operacion.md#prueba-con-retorno-automático) | `sudo menu firewall` |
| Medir la latencia del filtro y de Unbound | `menu bench --json` |
| Diagnosticar el rendimiento del motor activo | Opción 19 o `sudo menu perf` |
| Previsualizar la reoptimización de AdGuard y Unbound | Opción 7 |
| Actualizar listas de AdGuard sin reiniciar | Opción 8 → 4 |
| Consultar listas y estadísticas de AdGuard | Opción 8 → 5 |
| Instalar Tailscale | Opción 11 |
| Restaurar una copia de configuración | Opción 15 |
| Revisar y recuperar una transacción DNS interrumpida | `sudo menu recover ID` |
| Cambiar de filtro | Opción 17 |

### Diagnosticar el rendimiento del motor activo

La opción **19** y `sudo menu perf` eligen el diagnóstico del motor activo.
Con AdGuard, se alternan las consultas al filtro y a Unbound sin modificar
los servicios. La portada separa las pruebas locales por UDP y TCP del
acceso desde otro equipo. Los cambios pendientes se muestran por separado.

Con Pi-hole activo, `sudo menu perf` mide la caché y los tiempos de bloqueo.
Reserva entre 5 y 10 minutos. [Consulta cómo interpretar los resultados](docs/operacion.md#rendimiento).

### Actualizar desde un commit revisado

Si ya instalaste el gestor 4.9.0 o 4.9.1, revisa primero
[cómo actualizar el gestor](docs/actualizacion.md#actualizar-el-gestor-de-490-o-491).
Si ya usas el menú y el panel local como servicio de systemd, consulta la
[actualización protegida](docs/actualizacion.md). Permite volver a la versión
anterior si falla el panel, se corta SSH antes de confirmar o se interrumpe el
arranque. Incluye un procedimiento para guardar una copia cifrada fuera del equipo.

Guarda una copia del menú actual. Desde una copia nueva y verificada, ejecuta
`sudo bash nexo-dns.sh install-menu` y comprueba el resultado con
`sudo /usr/local/bin/menu audit`. Este paso actualiza los accesos del menú.
El [panel web](docs/operacion.md#panel-web) se actualiza por separado.

## Documentación

[Guía de operación](docs/operacion.md) · [Verificación de entregas](docs/verificar-entrega.md) ·
[Decisiones técnicas](docs/decisions/README.md) · [Cambios](CHANGELOG.md) ·
[Seguridad](SECURITY.md) · [Contribuir](CONTRIBUTING.md) · [Licencia MIT](LICENSE)
