# 003 — Auditoría del panel a demanda

- **Fecha** 2026-12-28 UTC
- **Estado** Implementada y revisada en 4.9.2
- **Ámbito** Panel y menú

## Contexto

El filtro y Unbound pueden resolver correctamente aunque falte la tabla
propia de cortafuegos o SSH admita contraseñas. Las seis verificaciones DNS
también forman parte de la comprobación de actualizaciones.

## Decisión

Conservar las seis verificaciones DNS y mostrar la auditoría por separado.
En modo directo, solo la vista de auditoría solicita el informe al menú
administrado por root. En [modo aislado](../panel-aislado.md), el servidor
web lee el último informe exportado por el administrador, válido una hora.
Acepta el código 1 únicamente si hay fallos y los totales coinciden con los
estados. Los textos se generan en el panel para evitar publicar datos del
sistema que aparezcan en los mensajes del menú.

La portada local o autenticada muestra la antigüedad y los totales de la
última auditoría del mismo motor durante una hora. Solo lee el resultado
disponible y conserva los seis indicadores DNS separados. El modo directo
no revela las direcciones privadas en un acceso de red sin autenticar.

## Alternativas consideradas

Incluir el informe en cada actualización repetiría consultas DNS y lecturas
de SSH, nftables y APT aunque nadie estuviera revisando la seguridad.
Sumar los fallos a los seis indicadores cambiaría el criterio de recuperación
de la aplicación.

## Consecuencias

En modo directo la vista normal mantiene su frecuencia de actualización. La consulta manual
espera hasta 10 segundos al menú y reutiliza el resultado durante 60 segundos,
incluso si falla. Un reinicio desde el panel invalida ambas lecturas. El
informe puede quedar desactualizado durante ese minuto. Si hay un proxy
delante de localhost, hay que proteger también el acceso al proxy.

## Cómo se comprueba

Ejecutar `make check` en Linux. Las pruebas HTTP simulan el menú y comprueban
el caso de seis verificaciones correctas con un fallo y una advertencia,
el rechazo de informes incoherentes y el uso de la caché. Falta medir el
tiempo de respuesta y el consumo en el equipo de destino.
