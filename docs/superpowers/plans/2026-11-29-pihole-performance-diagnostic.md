# Pi-hole Performance Diagnostic Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Añadir `sudo bash nexo-dns.sh perf`, una medición temporal de cinco minutos que informa del rendimiento de Pi-hole sin aplicar optimizaciones.

**Architecture:** El script conserva `debug.performance`, captura solo las líneas nuevas del registro de FTL, activa la métrica cuando sea necesario y usa una trampa para restaurarla en cualquier salida. Un parser separado resume caché y rutas lentas; el comando añade el `bench --microseconds` existente y no reinicia servicios.

**Tech Stack:** Bash 5.2, Pi-hole FTL v6, Python `unittest` para pruebas de caja negra.

**Spec:** `docs/superpowers/specs/2026-11-29-pihole-performance-diagnostic-design.md`

## Global Constraints

- Ventana normal: 300 segundos; las pruebas sustituyen `sleep` y los comandos externos.
- No reiniciar servicios, vaciar cachés, cambiar listas, firewall o Unbound.
- Restaurar exactamente el valor previo de `debug.performance` en éxito, error e interrupción.
- Si faltan métricas completas, informar evidencia insuficiente sin recomendar ajustes.
- Sin dependencias nuevas.

## Review Focus

- `debug.performance` ya activo: debe permanecer activo al terminar.
- Fallo tras activarlo: debe restaurarse antes de devolver error.
- Registro rotado o truncado: debe producir evidencia insuficiente, no datos parciales presentados como completos.
- Motor AdGuard: debe salir sin tocar la configuración de Pi-hole.
- Métricas o números mal formados: deben rechazarse sin ejecutar contenido del registro.

---

### Task 1: Captura, restauración y parser de métricas FTL

**Files:**
- Modify: `nexo-dns.sh`
- Test: `tests/test_dns_tools.py`

**Interfaces:**
- Produces: `pihole_perf_parse` lee métricas por stdin; `pihole_perf_diagnostic [seconds]` ejecuta la ventana y devuelve un informe.

- [ ] **Step 1: Escribir pruebas fallidas**
  - `test_pihole_perf_restores_disabled_setting_after_success`
  - `test_pihole_perf_keeps_previously_enabled_setting`
  - `test_pihole_perf_restores_setting_after_collection_failure`
  - `test_pihole_perf_rejects_adguard_without_mutation`
  - `test_pihole_perf_parser_reports_cache_and_slow_paths`
  - `test_pihole_perf_parser_marks_incomplete_or_malformed_metrics`

- [ ] **Step 2: Ejecutar las pruebas y confirmar RED**

Run: `python3 -m unittest tests.test_dns_tools.DnsToolsTests.test_pihole_perf_restores_disabled_setting_after_success tests.test_dns_tools.DnsToolsTests.test_pihole_perf_parser_reports_cache_and_slow_paths -v`

Expected: FAIL porque las funciones todavía no existen.

- [ ] **Step 3: Implementar el mínimo comportamiento**
  - Capturar valor previo mediante `ph_get debug.performance`.
  - Capturar inode y número de bytes de `/var/log/pihole/FTL.log`.
  - Activar con `ph_set`, instalar trampa de restauración, esperar y leer solo bytes nuevos si el inode no cambió.
  - Parsear exactamente una línea `FTL cache stats` y una o más `Query perf`; rechazar campos no numéricos o ventana incompleta.
  - Ejecutar `bench_dns --microseconds` sin vaciar caché y emitir conclusión conservadora.

- [ ] **Step 4: Ejecutar las seis pruebas y confirmar GREEN**

Run: `python3 -m unittest tests.test_dns_tools.DnsToolsTests -v`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add nexo-dns.sh tests/test_dns_tools.py
git commit -m "Añadir diagnóstico temporal de Pi-hole"
```

### Task 2: Entrada pública, documentación y verificación integral

**Files:**
- Modify: `nexo-dns.sh`
- Modify: `README.md`
- Modify: `CHANGELOG.md`
- Test: `tests/test_dns_tools.py`

**Interfaces:**
- Consumes: `pihole_perf_diagnostic [seconds]` de Task 1.
- Produces: comando público `perf` y documentación de uso/límites.

- [ ] **Step 1: Escribir la prueba fallida del comando**
  - `test_perf_command_routes_to_readonly_diagnostic` ejecuta el punto de entrada con dependencias simuladas, confirma la salida y que no se llaman reinicios ni funciones de optimización.

- [ ] **Step 2: Ejecutar y confirmar RED**

Run: `python3 -m unittest tests.test_dns_tools.DnsToolsTests.test_perf_command_routes_to_readonly_diagnostic -v`

Expected: FAIL con “Orden desconocida: perf”.

- [ ] **Step 3: Añadir `perf` al uso, validación y dispatch; documentar**
  - El comando requiere root, acepta `--seconds` solo para pruebas/diagnóstico entre 10 y 900 segundos y usa 300 por defecto.
  - README explica que no optimiza ni reinicia y que una ventana incompleta no produce recomendación.
  - CHANGELOG registra la función para la siguiente versión sin cambiar aún el número publicado.

- [ ] **Step 4: Ejecutar validación completa**

Run: `bash -n nexo-dns.sh && shellcheck -S warning nexo-dns.sh tests/test_firewall_namespace.sh && python3 -m unittest discover -s tests -v`

Expected: sintaxis y ShellCheck sin errores; todas las pruebas PASS.

- [ ] **Step 5: Probar en Raspberry sin publicar**
  - Copiar la rama a `/tmp`.
  - Ejecutar suite completa.
  - Ejecutar `perf` con una ventana real de cinco minutos mediante `sudo` del usuario.
  - Comparar PID de Pi-hole y Unbound antes/después y confirmar restauración del ajuste.

- [ ] **Step 6: Commit**

```bash
git add nexo-dns.sh tests/test_dns_tools.py README.md CHANGELOG.md docs/superpowers
git commit -m "Documentar diagnóstico de rendimiento de Pi-hole"
```
