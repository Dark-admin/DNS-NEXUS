# Cambios de red desde el menú

## Opción 6 · Cambiar la IPv4 del servidor

Abre el menú en la consola física o en la consola virtual de la VM. La opción
admite un perfil Ethernet manual de NetworkManager con una única ruta IPv4 por
defecto. Conserva el prefijo, el gateway, el orden de las direcciones y las
demás IP del perfil. Usa una dirección libre de la misma subred privada,
fuera del rango dinámico del router o coordinada con su reserva DHCP.

La operación compara las IP activas con el perfil, consulta el filtro DNS por
UDP y TCP y comprueba posibles conflictos con `arping` de `iputils-arping`.
Si las precondiciones no se cumplen, muestra el motivo y termina antes de
modificar el perfil. Para DHCP, Netplan, varias rutas por defecto o una
migración a otra subred, usa el gestor de red y planifica el cambio desde la
consola.

Revisa las direcciones de la vista previa y escribe `SI`. El menú guarda una
copia, activa el perfil por UUID y verifica la ruta, todas las IPv4 configuradas
y el DNS por UDP y TCP en las direcciones de la LAN. En AdGuard Home reemplaza
la IPv4 anterior en `dns.bind_hosts` si está presente, preservando las demás
escuchas. Si el panel web está ligado a la IP anterior, revisa su dirección
antes de intentar el cambio. El menú guarda `LISTEN_IP` al final.

Un fallo de activación, validación o resolución inicia la reversión. Antes
de modificar la red se guarda una marca `.pending`. Si hay un corte o la
reversión queda incompleta, el menú bloquea otros cambios de IP y las
transacciones DNS. La auditoría muestra el identificador de la copia.
La rotación conserva las copias pendientes. La opción 15 omite las copias
de red porque restaurar solo el filtro podría dejarlo sin su IP.

### Recuperación manual de la red

1. Desde la consola local comprueba que la operación terminó. Guarda aparte el
   estado actual y la copia de `/var/backups/nexo-dns/ID/`. El comando
   `sudo menu recover ID` puede comprobar la integridad de la copia, pero
   rechaza la aplicación automática del perfil de red.
2. Contrasta el UUID, el dispositivo y las direcciones de `network-profile`
   con el perfil y las IP activas. El archivo solo recoge los datos de la
   operación. Conserva también la configuración completa del gestor de red.
3. Si existe `.capturing`, compara el YAML en uso y la copia antes de
   continuar. AdGuard puede haber guardado ajustes al detenerse. Si la
   captura terminó, el archivo `AdGuardHome.yaml` de la copia incluye esos
   ajustes. Con el servicio detenido, coordina la restauración del perfil,
   las escuchas del filtro y `LISTEN_IP`. Verifica el YAML antes del arranque.
4. Comprueba la ruta, las IP, el acceso administrativo, la resolución por UDP
   y TCP y el filtrado desde otro cliente. Solo entonces sigue el cierre manual
   de [recuperación DNS](recuperacion-dns.md). Revisa el DHCP y los clientes
   que dependían de la dirección anterior.

## Opción 12 · Optimizar Tailscale

La opción lee las preferencias locales y muestra los cambios aplicables.
Pulsa Enter para dejar la configuración como está. Escribe `APLICAR` para
ejecutar los cambios de la vista previa, incluido `accept-dns=false` si
Tailscale controla el DNS del nodo. Verifica antes si el servidor depende de
dominios privados del tailnet.

Si el nodo anuncia rutas, la vista previa puede incluir el reenvío IPv4 e
IPv6 y UDP GRO. UDP GRO requiere Tailscale 1.54 o posterior, kernel 6.2 o
posterior, una interfaz de salida identificada y características compatibles
en `ethtool`. Los archivos previamente existentes para esos ajustes se
conservan. El diagnóstico de la escucha de Pi-hole o AdGuard es de solo lectura.

El menú guarda el estado anterior de los ajustes que modifica en
`/var/backups/nexo-dns/tailscale-optimization/`. Si la aplicación falla,
intenta revertir los cambios iniciados. Para revertir una aplicación correcta,
abre de nuevo la opción 12 y escribe `REVERTIR`. Se recuperan las preferencias,
el estado de reenvío y UDP GRO que se hayan modificado. Si un archivo generado
fue editado a mano o falla la restauración, el menú conserva la copia para
que puedas resolver la diferencia desde la consola.
