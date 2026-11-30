# Diagnóstico temporal de rendimiento de Pi-hole

## Intención

Añadir a Nexo DNS un diagnóstico de cinco minutos que mida el coste real del
filtro Pi-hole antes de proponer optimizaciones. Debe poder concluir que no hay
nada que mejorar y no debe cambiar automáticamente cachés, listas, servicios o
parámetros de producción.

## Alcance

- Nuevo comando de solo diagnóstico: `sudo bash nexo-dns.sh perf`.
- Solo funciona cuando Pi-hole es el motor activo; con AdGuard informa que no
  aplica y termina sin cambios.
- Usa las métricas internas `debug.performance` de Pi-hole FTL y el `bench`
  existente en microsegundos.
- Mide durante una ventana completa de cinco minutos y presenta:
  - consultas, aciertos y fallos de la caché FTL;
  - promedio, máximo y operaciones de bloqueo que superaron 1 ms;
  - latencia del filtro y de Unbound, separadas;
  - una conclusión: sin cuello observado, evidencia insuficiente o componente
    concreto que merece investigarse.

## Seguridad y recuperación

- Lee y conserva el valor anterior de `debug.performance`.
- Si estaba desactivado, lo activa solo para la ventana y lo restaura siempre,
  también ante error, interrupción o señal.
- Si ya estaba activado, no lo desactiva al terminar.
- No reinicia Pi-hole ni Unbound, no vacía cachés y no modifica listas,
  firewall, puertos ni configuración de Unbound.
- Lee únicamente registros nuevos generados durante la ventana. Si el registro
  no es legible, rota o no contiene una ventana completa, informa evidencia
  insuficiente en vez de inventar un resultado.
- Los temporales son privados y se eliminan al salir.

## Enfoques considerados

1. **Ventana temporal sin ajustes automáticos — elegido.** Mide, restaura el
   estado anterior y entrega evidencia. Es el menor riesgo para la Raspberry.
2. Diagnóstico con aplicación opcional. Se descarta por ahora: mezcla medición
   y mutación antes de conocer el cuello real.
3. Monitor permanente. Se descarta: aumenta complejidad y escrituras en la SD
   para una necesidad puntual.

## Implementación prevista

- `nexo-dns.sh`: entrada `perf`, captura/restauración del ajuste, ventana de
  medición, parser estricto y resumen.
- `tests/test_dns_tools.py`: regresiones para restauración, motor incorrecto,
  métricas válidas, registros incompletos y ausencia total de cambios de
  optimización.
- `README.md` y `CHANGELOG.md`: uso, límites y significado del resultado.

## Criterios de aceptación

- Una prueba demuestra primero que el comando falta.
- Todas las rutas de salida conservan exactamente el valor previo de
  `debug.performance`.
- Una ejecución simulada produce el resumen esperado a partir de métricas FTL
  reales de ejemplo y de `bench --microseconds`.
- La suite completa, ShellCheck y sintaxis Bash pasan.
- Antes de fusionar, se ejecuta en la Raspberry y se comprueba que los PID de
  Pi-hole y Unbound no cambian.

## Fuera de alcance

- Aplicar optimizaciones, actualizar Pi-hole, comparar con AdGuard, limpiar
  listas o mantener telemetría histórica.
