# Integridad de los instaladores

DNS-NEXUS fija en `installer_pin`, dentro de `nexo-dns.sh`, la URL oficial por
commit completo y el SHA-256 de cada script de instalación. Calcula el SHA-256
del archivo temporal descargado y lo compara con la huella aprobada antes de
comprobar la sintaxis o ejecutar el archivo. La instalación se detiene si falla
la descarga, la verificación o la validación de sintaxis. El archivo temporal se
borra al salir de la función.

## Origen de las referencias

El 28 de diciembre de 2026 (UTC) se comprobó que el contenido de la API de GitHub,
el archivo raw del commit y el endpoint usado anteriormente por DNS-NEXUS
entregaban los mismos bytes para cada proveedor. GitHub indica una firma válida
en el commit de Pi-hole y marca como sin firma los commits de AdGuard Home y
Tailscale. Las huellas SHA-256 se calcularon comparando los archivos obtenidos.

| Instalador | Referencia fija | Endpoint cotejado |
| --- | --- | --- |
| Pi-hole | [v6.7, `f961c0b3`](https://github.com/pi-hole/pi-hole/blob/f961c0b318cbfdb2e3e628e2f60c35952a915968/automated%20install/basic-install.sh) | [Instalador de Pi-hole](https://install.pi-hole.net) |
| AdGuard Home | [v1.0.3, `7c3f460f`](https://github.com/AdguardTeam/AdGuardHome/blob/7c3f460f922741e5482748d1cfa09d2bee9623f1/scripts/install.sh) | [Instalador documentado por AdGuard](https://github.com/AdguardTeam/AdGuardHome#getting-started) |
| Tailscale | [Commit `6384c536`](https://github.com/tailscale/tailscale/blob/6384c5362f1e90bed038436d28f586fb14d2954b/scripts/installer.sh) | [Instalador de Tailscale](https://tailscale.com/install.sh) |

La huella cubre el script inicial. Los paquetes, repositorios, binarios y otras
descargas que ese script procesa se rigen por los mecanismos del proveedor.

## Actualizar una referencia

1. Identifica la versión estable o el commit del script oficial que se quiere
   adoptar. Revisa su procedencia, el estado de firma que indica GitHub y los
   cambios del script frente al commit fijado en DNS-NEXUS.
2. Obtén el mismo archivo por la API de contenidos y por el URL raw, ambos por el
   commit completo. Comprueba que los archivos sean idénticos y calcula el
   SHA-256 de esos bytes. Si el endpoint documentado entrega un contenido
   distinto, revisa y documenta esa diferencia antes de seguir.
3. Actualiza la URL y el SHA-256 juntos en `installer_pin`. Registra la referencia,
   el resultado de las comprobaciones y la fecha en la revisión del cambio.
4. Ejecuta `python3 -m unittest discover -s tests -p test_installer_integrity.py`
   y valida la instalación correspondiente en una VM limpia antes de publicar.

Este ejemplo obtiene y compara los archivos de Pi-hole sin ejecutar el
instalador. Para otra referencia cambia el repositorio, el commit y la ruta.

```bash
(
  set -euo pipefail
  repo=pi-hole/pi-hole
  commit=f961c0b318cbfdb2e3e628e2f60c35952a915968
  path=automated%20install/basic-install.sh
  dir=$(mktemp -d)
  trap 'rm -f -- "$dir/api" "$dir/raw"; rmdir -- "$dir"' EXIT
  gh api "repos/$repo/contents/$path?ref=$commit" --jq .content \
    | base64 --decode > "$dir/api"
  curl --disable --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL \
    -o "$dir/raw" "https://raw.githubusercontent.com/$repo/$commit/$path"
  cmp "$dir/api" "$dir/raw"
  bash -n "$dir/raw"
  sha256sum "$dir/raw"
)
```
