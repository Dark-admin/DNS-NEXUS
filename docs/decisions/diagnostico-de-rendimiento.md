# Medir el rendimiento de Pi-hole antes de ajustar

Estado: implementada. Decisión original: 2026-11-29.
Revisada frente al código: 2026-12-04.

## Contexto

Cambiar cachés, listas o parámetros sin medir puede añadir complejidad sin
mejorar el DNS. Se necesita un diagnóstico puntual que pueda concluir que no
hay un cuello de botella observado o que faltan datos para decidir.

## Decisión

El comando `perf` mide una ventana completa de las métricas internas de
Pi-hole FTL v6. No es un optimizador ni un monitor permanente. Solo se aplica
cuando Pi-hole es el motor activo; con AdGuard termina sin cambiar su configuración.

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

## Implementación y pruebas

- [Script](../../nexo-dns.sh): `pihole_perf_diagnostic`,
  `pihole_perf_last_window` y `pihole_perf_parse`.
- [Pruebas DNS](../../tests/test_dns_tools.py): restauración del ajuste,
  errores de recolección/restauración, motor no aplicable y métricas mal formadas.
- [Pruebas de bench](../../tests/test_dns_tools.py): una y ambas capas, cero
  muestras, límites 19/20 y 99/100, consola y JSON.
- [Uso y límites](../../README.md#diagnosticar-el-rendimiento-de-pi-hole).

Origen: [PR original #17](https://github.com/Dark-admin/pihole-unbound-manager/pull/17).
Estas referencias identifican implementación y cobertura; no certifican una
medición nueva en producción al actualizar este documento.
