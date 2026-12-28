# Decisiones técnicas

Cada archivo de este directorio registra **una** decisión y su porqué. El README
explica qué hace el programa; aquí queda por qué se eligió así y qué se
descartó.

| Decisión | Ámbito |
|---|---|
| [Confianza del firewall](confianza-del-firewall.md) | Redes de confianza, deriva de subred y política de `nftables` |
| [Diagnóstico de rendimiento](diagnostico-de-rendimiento.md) | Ventana de `perf` y evidencia mínima para recomendar cambios |
| [Auditoría del panel](003-auditoria-del-panel.md) | Separación del estado DNS y los avisos de seguridad |

## Cuándo escribir una

- Cambia una política (firewall, puertos, credenciales, escucha).
- Se elige entre dos caminos con costes distintos y conviene recordar el motivo.
- Se mide un ajuste y el resultado decide un valor por defecto.

No hace falta para correcciones que solo alinean el código con lo ya decidido.

## Cómo

1. Copia [plantilla.md](plantilla.md) como `NNN-tema-corto.md` (tres cifras, por
   ejemplo `003-zona-raiz-local.md`).
2. Rellena contexto, decisión, alternativas y consecuencias. Incluye la medición
   si la hay: sin números, la decisión es una opinión.
3. Enlaza el ADR desde el README o el CHANGELOG y desde el PR que la aplica.
4. Si una decisión posterior la reemplaza, no la borres: cámbiale el estado a
   `reemplazada por NNN` y explica qué cambió.
