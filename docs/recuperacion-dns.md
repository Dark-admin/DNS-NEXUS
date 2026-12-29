# Administración segura y recuperación DNS

## Comprobaciones en una máquina virtual

1. Desde una consola de rescate, comprueba las direcciones, los puertos del
   filtro y del administrador y el resultado de `sudo menu audit`. Conserva
   una segunda vía de acceso operativa. Usa la
   [prueba del cortafuegos con retorno](operacion.md#prueba-con-retorno-automático).
   La auditoría busca la cadena de entrada de Nexo y los descartes de puertos.
   No verifica el orden de todas las reglas, la política del router ni la
   autorización de otros nodos.
2. Comprueba la clave de host por un canal de confianza. Con la sesión
   existente abierta, inicia otra por clave con `ssh -o BatchMode=yes
   -o IdentitiesOnly=yes -i RUTA_CLAVE usuario@servidor`. Verifica también
   el acceso administrativo necesario desde esa sesión. Comprueba la sintaxis
   con `sudo sshd -t` y la política para cada cuenta y origen con
   `sudo sshd -T -C user=usuario,addr=IP_CLIENTE,host=cliente`. Si hay un
   segundo factor, conserva el método que lo implementa. Tras cualquier
   recarga prueba una sesión nueva antes de cerrar la anterior.
3. Con AdGuard en loopback, prueba un túnel. Para un puerto web remoto 80,
   usa `ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18081:127.0.0.1:80 usuario@servidor`
   y abre `http://127.0.0.1:18081/`. Verifica el acceso y el propietario de
   los sockets antes de retirar cualquier proxy LAN. La auditoría incluye
   escuchas de otros procesos en el puerto web configurado. Otros puertos
   y la presencia de TLS requieren una comprobación independiente.
4. Desde un cliente de la red de prueba consulta cada IP con
   `dig @IP -p PUERTO example.com A +notcp +ignore` y repite con `+tcp`.
   Comprueba una regla de bloqueo conocida y verifica que la administración
   directa siga inaccesible desde los orígenes excluidos. Repite para IPv6
   si está configurada.

## Antes de cambiar el DNS

Guarda una copia cifrada fuera del servidor, incluidos los archivos ocultos,
los permisos y los propietarios. Las copias de Nexo contienen configuración
y pueden incluir secretos. No son imágenes del sistema. Verifica el archivo
externo por separado y restaura primero en una VM aislada. La opción 15
comprueba las huellas de las copias nuevas y avisa si la copia es antigua.
Las huellas locales detectan daños accidentales. Quien pueda reemplazar
la copia y el manifiesto podría reemplazar ambos.

## Si el proceso muere durante un cambio

Antes de modificar los servicios, la transacción registra el estado previo y
una marca `.pending` en el directorio de la copia. Las copias pendientes
quedan fuera de la rotación. Tras un reinicio, `sudo menu audit` indica el
identificador pendiente. Una transacción en curso también puede mostrar el
aviso. Espera a que termine y vuelve a consultar el estado.

Desde la consola, conserva una copia del estado actual, revisa la operación
y ejecuta `sudo menu recover ID` con el identificador exacto. El menú toma
el bloqueo, verifica la copia y solicita confirmación antes de detener los
servicios. Puede recuperar cambios de puertos, Unbound, optimización DNS,
listas de AdGuard y restauraciones del motor actual. Si la copia contenía
reglas de Nexo, el procedimiento incluye esas reglas. Verifica después
el DNS por ambos transportes, el panel y el acceso SSH desde otro cliente.

Los [cambios de IP](cambios-red.md) requieren recuperación manual en consola.
La marca `.capturing` indica que falta confirmar la copia posterior a la
parada del servicio. Puede que todavía esté en marcha. En ese caso el menú rechaza la recuperación
automática para evitar sobrescribir ajustes recientes. Una copia interrumpida
queda fuera de la opción 15. Las altas, el asistente, los cambios de motor,
los archivos ausentes y las discrepancias de integridad también requieren
revisión manual. Conserva las credenciales
recién generadas. Restaura desde una copia de confianza, verifica la
configuración, el motor, las reglas, la resolución y los accesos. Solo cuando
la restauración manual esté completa y no haya cambios en curso, renombra
`.pending` a `.revisado` dentro de esa copia para desbloquear las
transacciones. Conserva el respaldo fuera del servidor. Una interrupción
eléctrica puede afectar también al sistema de archivos. Este procedimiento
no garantiza la reparación del disco ni una recuperación desatendida.
