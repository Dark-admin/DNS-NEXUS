# Medir el rendimiento del motor activo antes de ajustar

Estado: implementada. Decisión original: 2026-11-29.
Revisada frente al código de 4.9.2.

## Contexto

Cambiar cachés, listas o parámetros sin medir puede añadir complejidad sin
mejorar el DNS. Se necesita un diagnóstico puntual que pueda concluir que no
hay un cuello de botella observado o que faltan datos para decidir.

## Decisión

El comando `perf` elige la medición según el motor activo. Con AdGuard Home
consulta al filtro y a Unbound por separado con el mismo conjunto de dominios.
Alterna cuál responde primero para reducir el sesgo de la caché compartida.
Separa la primera pasada de cinco repeticiones. Informa el máximo y los errores
por capa, y solo muestra p50 y p95 con al menos veinte respuestas útiles.
El límite de tiempo evita iniciar consultas nuevas después del plazo. El
diagnóstico conserva la configuración, las cachés y los servicios.

Con Pi-hole mide una ventana completa de las métricas internas de FTL v6.

- Conserva el valor previo de `debug.performance`. Si estaba apagado, lo activa
  temporalmente y prepara su restauración antes de intentar el cambio.
- Si ya estaba activo, lo deja activo. Al salir por éxito, error o señales
  gestionadas intenta restaurar el valor cambiado y verifica el resultado;
  un fallo de restauración se comunica como error. No puede garantizar
  recuperación ante corte eléctrico o terminación no interceptable.
- Lee únicamente los bytes nuevos del registro. Si detecta rotación, truncado
  o métricas incompletas, informa evidencia insuficiente.
- Para evitar una ventana parcial, cuando activa las métricas espera dos
  volcados y analiza el último. La ejecución normal puede tardar entre cinco
  y diez minutos.
- Resume caché y operaciones de bloqueo, y ejecuta `bench --microseconds`
  para observar latencia con la caché existente. No reinicia servicios,
  vacía cachés ni aplica ajustes de listas, firewall o Unbound.

Se descartaron la optimización automática durante la medición y un monitor
permanente: el objetivo es obtener evidencia antes de decidir un cambio.

## Lectura de los percentiles de `bench`

`bench` calcula p50/p95/p99 por nearest-rank y explicita sus límites. Con 1–19
muestras cronometradas, p95 y p99 coinciden con el máximo; con 20–99 solo p99.
Cero muestras no permiten interpretar ningún percentil. Al llegar a 20 o 100
muestras el rango deja de obligar a tomar la posición máxima, pero un empate
puede igualar el valor máximo; no demuestra estabilidad.

Los avisos de tamaño de muestra se emiten por capa y fase en consola y en un
array `warnings` por resultado; la raíz del JSON añade otro `warnings` con la
caché de `first_pass` y el orden de capas. El cambio es aditivo: no altera
claves, valores, unidades, consultas ni códigos de salida existentes.

## Prueba de frescura en laboratorio

En una VM Ubuntu sin adaptador de red, dos procesos de AdGuard Home 1.0.3
consultaron la misma zona local de Unbound. Se usó un TTL de dos segundos
con TTL mínimo cero en ambos filtros para observar el vencimiento. Solo se
varió `cache_optimistic`. En la segunda ronda se intercambiaron los puertos
y el orden. Cada ronda incluyó una primera consulta, 100 repeticiones A y
AAAA por capa, un cambio de registro y una interrupción de Unbound.

En ambas rondas la primera respuesta tras el vencimiento aún contenía la IP
anterior con la caché optimista activa. La siguiente lectura, unos 100 ms
después, ya contenía la nueva. Con la opción desactivada se obtuvo la nueva
desde la primera consulta. Tras otra expiración, con Unbound detenido, la
caché optimista respondió con el último valor y el otro filtro devolvió
`SERVFAIL`. El primer caso favorece la disponibilidad y el segundo la frescura.
Se conserva el perfil existente. El TTL mínimo del perfil de producción,
los recursos del equipo y el tráfico real pueden cambiar estos resultados.

## Implementación y pruebas

- [Script](../../nexo-dns.sh): `pihole_perf_diagnostic`,
  `pihole_perf_last_window` y `pihole_perf_parse`.
- [Pruebas DNS](../../tests/test_dns_tools.py): restauración del ajuste,
  errores de recolección/restauración, motor no aplicable y métricas mal formadas.
- [Pruebas de bench](../../tests/test_dns_tools.py): una y ambas capas, cero
  muestras, límites 19/20 y 99/100, consola y JSON.
- [Pruebas de AdGuard](../../tests/test_regresiones_dns.py) para el orden
  alterno y la ausencia de respuestas en una capa.
- [Uso y límites](../operacion.md#diagnosticar-el-rendimiento-del-motor-activo).

Origen: [PR original #17](https://github.com/Dark-admin/pihole-unbound-manager/pull/17).
Estas referencias identifican implementación y cobertura; no certifican una
medición nueva en producción al actualizar este documento.
