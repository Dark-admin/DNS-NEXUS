# Cómo contribuir

Gracias por tomarte el tiempo de mejorar DNS-NEXUS.

## Alcance del proyecto

| Ruta | Qué es |
|---|---|
| `nexo-dns.sh` | Instalador y panel TUI. Un solo fichero, Bash, sin dependencias que no traiga el sistema. |
| `dashboard.py` | Panel web de solo lectura. Python 3.8+, solo biblioteca estándar. |
| `tests/` | Suite de regresión. La prueba de nftables corre en namespaces aislados. |
| `docs/decisions/` | Decisiones técnicas (ADR). Un cambio de comportamiento relevante necesita la suya. |

## Entorno

Linux es la plataforma de referencia: es donde corre el script y donde la CI
ejecuta la suite completa.

### En Windows

La suite asume POSIX —permisos `600`, enlaces simbólicos, FIFO y semántica de
sockets del kernel—. En Windows esas pruebas se **omiten** automáticamente
(`tests/platform_support.py`), así que verás menos pruebas ejecutadas. Eso no
valida tu cambio: antes de abrir un PR, ejecuta la suite en WSL o en un
contenedor Linux.

```bash
wsl -- bash -lc 'cd /mnt/c/ruta/al/repo && make check'
```

## Comprobaciones obligatorias

```bash
make check
```

El objetivo local ejecuta estas comprobaciones con un intérprete:

```bash
bash -n nexo-dns.sh
bash -n tests/test_firewall_namespace.sh
shellcheck -S warning nexo-dns.sh tests/test_firewall_namespace.sh
python3 -m compileall -q dashboard.py tests tools
python3 -m unittest discover -s tests -v
```

La CI prueba el ZIP extraído con Python 3.8 y 3.12 y añade dos pruebas que necesitan `sudo` y por eso no están en `make check`:
el firewall real en namespaces y la instalación del menú. Si tu cambio toca
`fw_*`, `install_menu` o los accesos `menu` / `menú`, dilo en el PR para que se
revisen con atención.

## Convenciones

- **Idioma:** código, comentarios, mensajes y documentación en español; los
  identificadores técnicos se quedan como están.
- **Bash:** compatible con Bash 4. Sin `eval`, sin `source` de archivos de
  configuración, sin tuberías hacia `sh` para instaladores remotos. Toda orden
  privilegiada debe validar sus entradas.
- **Python:** solo biblioteca estándar. Sin dependencias nuevas salvo que el PR
  las justifique y la CI las instale.
- **Pruebas:** cada corrección de comportamiento entra con una prueba que falla
  antes del arreglo.
- **Secretos:** nunca en el repositorio, en un issue ni en un log. No pegues
  contraseñas, claves de Tailscale ni IP privadas reales.

## Commits y PR

- Un objetivo por PR. Si aparece otro problema, ábrelo aparte.
- Mensajes en imperativo y en español, con el alcance delante cuando ayuda:
  `firewall: cubrir el puerto real del panel de AdGuard`.
- Rellena la plantilla del PR: qué cambia, por qué, cómo lo comprobaste, riesgo
  y reversión.

## Decisiones técnicas

Si el cambio altera una decisión ya tomada (por ejemplo, la política del
firewall o el perfil de referrals de Unbound), añade o actualiza un ADR en
`docs/decisions/` con la plantilla del directorio. El README explica el
comportamiento; el ADR explica el porqué.

## Seguridad

No abras una incidencia pública para una vulnerabilidad. Sigue
[SECURITY.md](SECURITY.md).
