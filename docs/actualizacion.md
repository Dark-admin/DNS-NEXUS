# Actualizar el menú y el panel con reversión automática

[Operación](operacion.md) · [Inicio](../README.md)

Esta vía opcional cubre una instalación **ya funcional** con el comando de Nexo
`/usr/local/bin/menu`, el enlace relativo `menú → menu` y el servicio habilitado
`dns-nexus-panel.service`. El panel debe ejecutar
`/usr/local/share/nexo-dns/dashboard.py`, tener al lado los cuatro archivos de
`assets/`, responder en `127.0.0.1:8080` en modo de solo lectura sin autenticación
HTTP y pasar 6/6 comprobaciones. Conserva tus restricciones de acceso. Si la
instalación difiere, mantén su configuración y revisa la compatibilidad antes
de adoptar este método.

El gestor actualiza esos seis archivos. Mantiene el motor DNS elegido y las
unidades, credenciales, listas, reglas y puertos existentes. La opción 15 sigue
destinada a las configuraciones DNS. La actualización simple con `install-menu`
queda fuera de esta protección. Las dos IP de un mismo servidor dejan de
responder si se apaga. Prepara acceso por consola y una ventana de mantenimiento.

## Preparación inicial

Requiere Linux con systemd, Python 3.8+ en `/usr/bin/python3`, Bash, curl y
GNU coreutils. Revisa el SHA, las pruebas y las diferencias con tu instalación
como indica la [guía de operación](operacion.md). Prepara en Linux un directorio
nuevo bajo `/root` con el árbol verificado, propiedad de root y sin escritura
para grupo u otros. No ejecutes código obtenido de una fuente sin verificar.
En estos ejemplos la carpeta se llama `/root/nexo-candidato`.

```bash
sudo /usr/bin/python3 -I /root/nexo-candidato/tools/upgrade.py install
sudo /usr/local/sbin/nexo-upgrade status
```

El instalador deja la herramienta independiente del menú en
`/usr/local/sbin/nexo-upgrade`, una unidad `nexo-upgrade-boot.service` y
`dns-nexus-panel.service.d/10-nexo-upgrade.conf` en `/etc/systemd/system/`.
El panel requiere la unidad y espera su finalización. No se modifica la unidad
del filtro. El instalador rechaza destinos con contenido diferente. El propio
gestor y sus unidades quedan fuera de la transacción y de la copia exportada.

## Actualizar el gestor de 4.9.0 o 4.9.1

Si el gestor ya está instalado, comprueba que no haya una operación pendiente
y usa el árbol de 4.9.2 previamente verificado bajo `/root`. Las versiones 4.9.0
y 4.9.1 publicaron el mismo gestor. Este paso reconoce su SHA-256, rechaza un
archivo personalizado y conserva una copia en
`/var/backups/nexo-deploy/guard-<sha256>.py`. Es independiente de `apply`.
El comando se puede repetir con el mismo gestor instalado.

```bash
sudo /usr/local/sbin/nexo-upgrade status
sudo /usr/bin/python3 -I /root/nexo-candidato/tools/upgrade.py update-guard
sudo /usr/local/sbin/nexo-upgrade status
```

Si falla la comprobación del nuevo ejecutable, el comando intenta restaurar
la copia y comprobar sus atributos. Mantén las unidades existentes. En caso
de error revisa el estado y la copia antes de iniciar otra operación.

El gestor exige el panel de solo lectura con los indicadores `DNS operativo`
y `6 de 6 correctas`. Comprueba también el estado JSON del menú, los servicios
del filtro y Unbound activos, dos puertos DNS distintos y válidos y dos
respuestas IPv4 públicas utilizables. Si el menú informa de operaciones pendientes
de DNS o cortafuegos, pide resolverlas. Una confirmación fallida deja armada
la reversión. Estas consultas locales no prueban el acceso de otros equipos.

## Actualización y aceptación

Comprueba antes que el panel, DNS y acceso administrativo estén sanos. Cierra
otros menús que puedan mantener el bloqueo. Guarda la copia externa descrita
abajo. Ejecuta desde una segunda sesión con acceso de recuperación disponible.

```bash
sudo /usr/local/sbin/nexo-upgrade apply /root/nexo-candidato
sudo /usr/local/sbin/nexo-upgrade status
```

En un menú que ya incluya esta función, `sudo menu upgrade` es equivalente a
`sudo /usr/local/sbin/nexo-upgrade`. El comando directo también funciona
después de volver a una versión antigua del menú.

El gestor guarda la instalación anterior con permisos y atributos en
`/var/backups/nexo-deploy/<id>/backup`, persiste el manifiesto y arma el
temporizador **antes** de sustituir archivos. Cada identificador es único.
La ventana predeterminada dura 900 segundos. Puedes indicar por ejemplo
`--seconds 1200` al aplicar o restaurar, dentro del rango de 60 a 1800 segundos.
Deja margen para el arranque, las comprobaciones y la confirmación. Una
operación pendiente impide iniciar otra actualización protegida. Evita otras
instalaciones o cambios manuales mientras esté pendiente.

1. Comprueba `sudo menu status --json`, `sudo menu health`, el panel de solo
   lectura y sus iconos. Revisa el motor, Unbound, firewall y puertos.
2. Desde otro equipo de la LAN prueba cada IP configurada, por ejemplo
   `dig @IP example.com A +notcp +ignore +tries=1` y
   `dig @IP example.com A +tcp +tries=1`. Exige NOERROR y una dirección válida.
   El propio panel no demuestra que otro equipo pueda resolver.
3. Si todo está correcto, usa el identificador mostrado por `status` en
   `sudo /usr/local/sbin/nexo-upgrade confirm ID`. Esta orden vuelve a validar
   el panel, JSON, archivos y plazo. Persiste la aceptación antes de cancelar
   el temporizador. Verifica que ya no haya una operación pendiente.
4. Para volver antes del vencimiento usa
   `sudo /usr/local/sbin/nexo-upgrade rollback ID`. Repite los controles.

Un fallo de instalación o de comprobación inicial intenta la reversión
inmediata. Si se corta SSH o no se confirma, el temporizador local la ordena
al vencer. No se necesita mantener una sesión abierta. Un reinicio con estado
pendiente o una restauración interrumpida activa la recuperación desde disco
antes del panel. No hay vigilancia continua tras confirmar. Los estados
terminales impiden repetir una reversión ya resuelta.

Ante un error consulta `journalctl -b -u nexo-upgrade-boot` y
`journalctl -u nexo-return-ID.service`. Si se detecta una copia corrupta,
archivos ajenos o enlaces inesperados, conserva las dos versiones y revisa por
consola. La unidad puede impedir la apertura del panel para evitar ejecutar una
instalación desconocida. No borres el estado pendiente. Controla el espacio
libre y conserva las copias necesarias, que no tienen rotación automática.

## Copia externa cifrada

El gestor exporta únicamente los seis archivos de aplicación en un flujo JSON
sin cifrar. En un **segundo equipo Linux** de confianza, con Bash y age,
utiliza una identidad que ya custodies. El ejemplo requiere SSH con clave de
host comprobada y permisos para ejecutar estas órdenes con sudo sin terminal.
Adapta el alias, la identidad y el directorio nuevo. Evita registrar el flujo o
las claves. Conserva la identidad de descifrado separada del archivo.

```bash
set -euo pipefail
umask 077
mkdir copia-nexo
cd copia-nexo
identidad="$HOME/.config/age/identidad-nexo"
destinatario=$(age-keygen -y "$identidad")
ssh servidor 'sudo -n /usr/local/sbin/nexo-upgrade export' 2>origen.log |
  age -r "$destinatario" -o aplicacion.age
huella=$(awk '$1 == "SHA256" {print $2}' origen.log)
[[ "$huella" =~ ^[0-9a-f]{64}$ ]]
age -d -i "$identidad" aplicacion.age | sha256sum | grep -F "$huella"
```

Guarda la huella original en un registro de confianza independiente del
archivo. Un tercero que conoce la clave pública puede producir otro archivo
cifrado. No aceptes una huella recalculada desde la copia que pretendes
restaurar. Un fallo de cualquier etapa invalida la operación.

Para restaurar desde ese equipo, asigna a `huella` el SHA-256 original
custodiado y a `identidad` la ruta de la identidad. El descifrado y la
verificación se realizan antes de confirmar el cambio.

```bash
set -euo pipefail
[[ "$huella" =~ ^[0-9a-f]{64}$ ]]
age -d -i "$identidad" aplicacion.age | sha256sum | grep -F "$huella"
age -d -i "$identidad" aplicacion.age |
  ssh servidor "sudo -n /usr/local/sbin/nexo-upgrade restore $huella"
```

La importación exige la huella del flujo completo y admite solo las seis rutas
fijas. Instala el menú con modo 0755 y el panel y recursos con 0644 como root.
Genera su propio respaldo local y exige **confirmación** siguiendo los mismos
pasos anteriores. Si no confirmas, recupera la versión que había antes de
importar. Este procedimiento requiere un sistema operativo y un panel
funcionales. Para recuperarse de la pérdida de un disco completo se necesita además una copia del
sistema y de las configuraciones del DNS.
