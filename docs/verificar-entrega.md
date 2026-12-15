# Verificación de DNS-NEXUS 4.8.0

Este procedimiento prepara una futura entrega. El ZIP de pruebas del PR 2 y
las firmas locales del ensayo no acreditan una publicación oficial.

## Comprobar los archivos antes de usar sudo

En Linux instala Git, Python 3.8+ y [Cosign](https://docs.sigstore.dev/quickstart/quickstart-cosign/)
desde fuentes de confianza. Usa la versión 3.1.6 de Cosign para reproducir el
ensayo. Obtén por un canal de confianza el SHA completo revisado y la referencia
del workflow. No tomes el SHA del manifiesto que aún vas a validar.

Descarga en una carpeta nueva llamada `delivery` únicamente estos archivos de
la futura entrega oficial. Evita los archivos de código generados por GitHub.

- `DNS-NEXUS-4.8.0.zip`
- `SHA256SUMS`
- `manifest.json`
- `manifest.sigstore.json`

Usa un clon limpio y revisado para ejecutar el verificador, nunca el código
contenido en el ZIP sin verificar. Sustituye el valor de SHA por el aprobado.

```bash
(
  set -eu
  SHA=SHA_COMPLETO_APROBADO
  git clone --no-checkout https://github.com/Dark-admin/DNS-NEXUS.git revision
  cd revision
  git checkout --detach "$SHA"
  test "$(git rev-parse HEAD)" = "$SHA"
  test "$(git rev-parse 'refs/tags/v4.8.0^{commit}')" = "$SHA"
  python3 -m tools.release verify "$SHA" ../delivery
)
```

El verificador exige que Cosign valide el manifiesto con el emisor
`https://token.actions.githubusercontent.com`, el SHA indicado y la identidad
`https://github.com/Dark-admin/DNS-NEXUS/.github/workflows/release.yml@refs/tags/v4.8.0`.
Después reconstruye los metadatos desde Git. Contrasta el ZIP, SHA256SUMS y
cada archivo con la revisión aprobada. SHA256SUMS enumera el ZIP. El manifiesto
firmado cubre también las sumas y los archivos internos. Ante un error detén
la instalación. No desactives comprobaciones de confianza.

## Ensayo local sin publicación

En un clon de trabajo Linux, con Cosign en PATH y permisos para aislar la red,
ejecuta la prueba como usuario normal dentro de un espacio de red nuevo.

```bash
sudo unshare --net -- sudo -u "$(id -un)" -H env PATH="$PATH" \
  python3 -m tools.rehearse "$(git rev-parse HEAD)"
python3 -m unittest discover -s tests -p test_release.py -v
```

El ensayo firma con claves temporales y una configuración sin servicios
externos. Solo esta prueba de clave local omite el registro de transparencia.
Se comprueba una copia idéntica y el rechazo de otra clave, un ZIP ausente
o alterado, un manifiesto modificado y sumas cambiadas. Las pruebas de GitHub
usan respuestas simuladas. Nada de esto certifica un token OIDC real.

## Evidencia de reversión en VMware

Este perfil comprueba la actualización del menú y panel desde 4.7 con Pi-hole
y Unbound, las rutas del laboratorio y el servicio local dns-nexus-panel. Usa
un clon con instantánea, un árbol Git limpio del SHA aprobado y una carpeta
de entrega generada con `python3 -m tools.release prepare "$SHA" delivery`.
Conserva un respaldo no vacío en `prior.tar` que incluya menú, enlace, panel,
recursos y unidad. Mantén el informe y el respaldo fuera del ZIP.

Después de cada operación, desde la raíz del clon, ejecuta
`python3 -m tools.measure_rollback FASE delivery prior.tar rollback.json`.
El recolector solo comprueba la instalación y registra resultados. Requiere
sudo no interactivo para consultar el menú. Usa las fases en este orden.

1. `before` con el respaldo listo y la versión 4.7 activa.
2. `updated` después de instalar el menú y los recursos del ZIP verificado.
3. `rebooted` tras reiniciar el invitado con 4.8.0.
4. `restored` después de comprobar y restaurar prior.tar.
5. `restored-boot` tras reiniciar de nuevo con 4.7.

El registro vincula SHA, ZIP y respaldo. Guarda huellas de arranque y estado,
sin direcciones de clientes. Valida las consultas TCP/UDP, DNSSEC, JSON,
servicios y panel. Un cambio de SHA o ZIP exige repetir el ciclo completo.

El laboratorio de confianza debe custodiar una clave Ed25519 fuera del
repositorio y del candidato. Firma únicamente el registro terminado y
revisado. Ejemplo con OpenSSL 3 y rutas de confianza ya configuradas:

```bash
openssl pkeyutl -sign -rawin -inkey "$LAB_KEY" -in rollback.json -out rollback.sig
python3 -m tools.rollback "$SHA" delivery rollback.json rollback.sig "$TRUSTED_DER"
```

La variable de repositorio `ROLLBACK_PUBLIC_KEY` debe contener la clave
pública DER en base64, fijada de forma independiente por el responsable.
El flujo recibe `rollback_report` y `rollback_signature` en base64 de una
sola línea. No acepta una clave aportada como parámetro del despacho.
Repite la validación antes de firmar y antes del borrador. La firma autentica
la declaración del laboratorio. Quien controla la clave podría inventar una
medición, por lo que se debe aislar la clave de los programas ensayados.
Las claves efímeras del ensayo no son credenciales de producción.

## Controles previos a un borrador futuro

El trabajo de validación conserva el SHA256 del manifiesto como salida de
GitHub Actions, separado de los archivos transferidos. Antes de firmar,
el trabajo de firma exige exactamente el ZIP, SHA256SUMS y manifest.json
como archivos regulares. Contrasta su contenido con el commit y la huella
de validación. Un ZIP reempaquetado con sumas recalculadas también se rechaza
si cambia esa huella. Cosign recibe una copia temporal de los bytes ya
validados. Después se verifican la firma, la identidad y los cuatro archivos
antes de transferir el paquete de firma. Estas comprobaciones dependen de
que el trabajo de validación y la revisión autorizada sean de confianza.

1. Revisa el SHA final, vuelve a probar la reversión y registra su evidencia.
   Una fusión cambia el SHA. Comprueba que la CI de push a main pasó para el
   mismo SHA. Registra el ID numérico de esa ejecución.
2. Antes de habilitar el flujo, protege la etiqueta v4.8.0 contra cambios y
   borrado. Configura revisores obligatorios y restricciones de etiqueta en
   los entornos `release-sign` y `release-draft`. La comprobación de
   `github.ref_protected` no demuestra por sí sola qué reglas se aplican.
3. Solo con autorización independiente, usa el flujo manual desde la etiqueta
   protegida. Introduce el SHA aprobado, ID de CI, informe firmado, firma
   separada y confirmación de versión.
   La firma OIDC puede quedar registrada públicamente aun con el borrador privado.
4. El último trabajo crea exclusivamente un borrador, descarga las cuatro
   piezas, compara los bytes y repite la verificación. Si falla, deja el
   borrador bloqueado para revisión y no sobrescribas sus archivos. La
   promoción pública es manual y requiere otra autorización. Antes de hacerla
   comprueba otra vez el SHA, la CI, el firmante y los archivos descargados.

Fuentes técnicas consultadas en la preparación del flujo:
[Sigstore](https://docs.sigstore.dev/cosign/verifying/verify/),
[contextos de GitHub Actions](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts)
y [GitHub CLI](https://cli.github.com/manual/gh_release_create).
