## Qué cambia

<!-- Una o dos frases. Si toca el panel, incluye una captura del antes y el después. -->

## Por qué

<!-- El problema o la decisión que lo motiva. Enlaza el issue si existe. -->

## Cómo lo comprobé

- [ ] `make check`
- [ ] Suite completa en Linux o WSL (`python3 -m unittest discover -s tests -v`)
- [ ] Prueba manual en una máquina de destino, si aplica

<!-- Pega solo la salida relevante. Sin credenciales, claves ni IP privadas reales. -->

## Riesgo y reversión

<!-- Qué puede romperse, qué copia de seguridad cubre el cambio y cómo se revierte. -->

## Lista de comprobación

- [ ] Un solo objetivo en este PR
- [ ] Sin credenciales, claves ni datos reales de la red
- [ ] `README.md` y `CHANGELOG.md` actualizados si cambia el comportamiento
- [ ] ADR en `docs/decisions/` si cambia una decisión técnica
