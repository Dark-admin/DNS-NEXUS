# Diagnosticar la confianza del firewall sin modificarla

Estado: implementada. Decisión original: 2026-11-29.
Revisada frente al código: 2026-12-04.

## Contexto

Las reglas del firewall conservan las redes autorizadas al aplicarlas. Si cambia
la LAN, pueden quedar permisos antiguos y clientes nuevos sin cobertura. Una
red enrutada autorizada expresamente tampoco tiene por qué aparecer conectada.

## Decisión

El diagnóstico compara la confianza aplicada con su política, sin cambiar
reglas, servicios ni configuración:

- Sin archivo explícito, compara las redes IPv4 aplicadas con las conectadas
  y comprueba la cobertura de la LAN asociada a la IP de escucha.
- Con `/etc/nexo-dns-trusted.conf`, compara las redes IPv4 e IPv6 declaradas
  con las aplicadas, normalizando redes equivalentes. La política explícita
  sustituye la detección automática; una red enrutada no es obsoleta solo por
  no estar conectada directamente.
- Una lectura correcta con una lista vacía es distinta de un fallo de lectura.
  La lista vacía puede indicar falta de cobertura; el fallo queda sin verificar.

`fw_trust_drift` devuelve `0` sin deriva, `1` con diferencias y `2` cuando no
puede comprobarlo. El diagnóstico informa y propone reaplicar el firewall;
no lo hace automáticamente. Esta comparación no demuestra por sí sola que
todas las reglas protejan correctamente todos los puertos.

## Implementación y pruebas

- [Script](../../nexo-dns.sh): `fw_rules_trusted`, `fw_explicit_trust_drift`,
  `fw_trust_drift` y sus consumidores de estado y auditoría.
- [Regresiones del firewall](../../tests/test_firewall.py): redes explícitas,
  reglas vacías, redes antiguas, formatos de nftables y lecturas fallidas.
- [Integración con nftables](../../tests/test_firewall_namespace.sh).

La decisión comenzó en el [PR original #15](https://github.com/Dark-admin/pihole-unbound-manager/pull/15)
y evolucionó con la auditoría del [PR original #19](https://github.com/Dark-admin/pihole-unbound-manager/pull/19).
La descripción anterior corresponde al comportamiento actual, no al plan inicial.
