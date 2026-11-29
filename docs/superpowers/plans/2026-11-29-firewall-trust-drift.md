# Firewall Trust Drift Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Eliminar los falsos avisos y los falsos estados desconocidos del diagnóstico de confianza IPv4 del firewall.

**Architecture:** Mantener las funciones públicas actuales. `fw_rules_v4` debe comunicar por separado si `nft` pudo leer la tabla; `fw_trust_drift` compara las reglas aplicadas con la LAN conectada y respeta las redes explícitas del archivo de confianza.

**Tech Stack:** Bash, nftables, unittest de Python con fixtures Bash.

**Spec:** `docs/superpowers/specs/2026-11-29-firewall-trust-drift-design.md`

## Global Constraints

- Operación de solo lectura: no cambiar reglas, servicios ni configuración.
- Sin dependencias nuevas ni opciones nuevas.
- No fusionar con checks pendientes o fallando.

## Review Focus

- Tabla legible sin reglas IPv4: debe detectar la LAN actual sin cobertura.
- Red explícita enrutada pero no conectada: no debe marcarse obsoleta.
- Regla automática vieja: debe seguir marcándose obsoleta.
- LAN actual ausente de las reglas: debe seguir mostrándose como no cubierta.
- Fallo real de `nft`: debe seguir devolviendo estado desconocido.

---

### Task 1: Corregir la clasificación de deriva

**Files:**
- Modify: `nexo-dns.sh`
- Test: `tests/test_firewall.py`

**Interfaces:**
- Consumes: `FW_TRUST_CONF`, `fw_connected_v4`, `fw_primary_v4`, `fw_rules_v4`.
- Produces: `fw_trust_drift` con códigos `0` limpio, `1` deriva y `2` lectura imposible.

- [ ] **Step 1: Escribir las dos pruebas que reproducen los defectos**

Añadir `test_trust_drift_respects_explicit_routed_networks` y
`test_trust_drift_detects_missing_lan_when_rules_are_empty`.

- [ ] **Step 2: Ejecutar las pruebas y comprobar que fallan por los defectos esperados**

Run: `python3 -m unittest tests.test_firewall.FirewallTests.test_trust_drift_respects_explicit_routed_networks tests.test_firewall.FirewallTests.test_trust_drift_detects_missing_lan_when_rules_are_empty -v`

Expected: la primera devuelve deriva falsa y la segunda devuelve `2` en vez de `1`.

- [ ] **Step 3: Implementar el cambio mínimo en `nexo-dns.sh`**

Hacer que `fw_rules_v4` preserve el estado de salida de `nft`. En
`fw_trust_drift`, aceptar una lista IPv4 vacía si la tabla fue legible y no
clasificar como obsoletas las redes presentes en el archivo explícito.

- [ ] **Step 4: Ejecutar las dos pruebas y comprobar que pasan**

Run: el mismo comando del paso 2.

Expected: `OK` con 2 pruebas.

- [ ] **Step 5: Ejecutar validación completa**

Run: `python3 -m unittest discover -s tests -p "test_*.py"`, `bash -n nexo-dns.sh` y `git diff --check`.

Expected: suite completa verde, sintaxis válida y diff limpio.

- [ ] **Step 6: Revisar con Ponytail y subir la rama del PR #15**

Revisar el diff y todos los llamadores; después hacer un commit enfocado y
actualizar `fix/confianza-subred`. Esperar los checks de GitHub antes de fusionar.
