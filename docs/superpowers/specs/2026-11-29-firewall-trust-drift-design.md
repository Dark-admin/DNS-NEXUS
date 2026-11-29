# Diagnóstico correcto de confianza del firewall

## Intención

Corregir el diagnóstico añadido por el PR #15 para que distinga entre redes
conectadas automáticamente, redes enrutadas autorizadas explícitamente y una
tabla de firewall que se leyó correctamente pero no contiene confianza IPv4.

## Objetivos

- No marcar como obsoleta una red presente en `/etc/nexo-dns-trusted.conf`.
- Detectar una LAN conectada que no está cubierta aunque la lista aplicada sea vacía.
- Mantener `status` y `security` como operaciones de solo lectura.

## No objetivos

- No modificar ni reaplicar reglas automáticamente.
- No cambiar la sintaxis de `nexo-dns-trusted.conf`.
- No tocar los PR #12, #13 o #14.

## Enfoques

1. **Corregir el PR #15 en su rama (elegido).** Separar el éxito de lectura de
   `nft` del contenido encontrado y excluir de «obsoletas» las redes declaradas
   explícitamente. Es el cambio mínimo y conserva la interfaz actual.
2. Crear otro PR encima del #15. Añade una dependencia innecesaria y complica
   la fusión sin mejorar la validación.

## Restricciones y verificación

La corrección se hará con dos pruebas de regresión que deben fallar antes del
cambio y pasar después. También deben pasar la suite completa, `bash -n`,
ShellCheck y la prueba con nftables real en CI. No se fusionará mientras un
check esté pendiente o fallando.
