# Panel de solo lectura con usuario propio

El recolector ejecuta las comprobaciones locales cada minuto y publica un JSON
atómico en `/run/nexo-panel/status.json`. El servidor HTTP lee el JSON con el
usuario `nexo-panel`, usa la caché durante diez segundos y devuelve HTTP 503 si
falta la instantánea, es inválida o supera los cinco minutos. Este modo escucha
en `127.0.0.1:8080` por defecto, se puede abrir con un túnel SSH y rechaza las
peticiones de reinicio.

El directorio de ejecución pertenece a `root:nexo-panel`, modo `0750`. Los
archivos que lee el servidor web tienen modo `0640`. El proceso web puede leerlos y el
recolector puede reemplazarlos. La instantánea incluye estados, puertos,
recuentos y latencias, con las direcciones, consultas individuales, IP de
clientes, suscripciones y nombres de listas excluidos.

## Prueba en una VM Linux con systemd

Desde el árbol del repositorio, con el menú de Nexo ya instalado y el puerto
8080 libre, crea una cuenta de servicio e instala una copia administrada por
root. Si el panel anterior usa 8080, cambia el puerto en la unidad de ejemplo
para probar ambos en paralelo o detén el panel anterior antes de continuar.

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin nexo-panel
sudo install -d -o root -g root -m 0755 /usr/local/lib/nexo-panel/assets
sudo install -o root -g root -m 0644 dashboard.py /usr/local/lib/nexo-panel/
sudo install -o root -g root -m 0644 assets/*.svg /usr/local/lib/nexo-panel/assets/
sudo install -o root -g root -m 0644 contrib/systemd/nexo-panel-* /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/nexo-panel-collect.service /etc/systemd/system/nexo-panel-collect.timer /etc/systemd/system/nexo-panel-web.service
sudo systemctl daemon-reload
sudo systemctl start nexo-panel-web.service nexo-panel-collect.timer
```

Valida el proceso web, el acceso a la instantánea y la respuesta de reinicio.

```bash
systemctl status nexo-panel-collect.timer nexo-panel-web.service
stat -c '%A %U:%G %n' /run/nexo-panel /run/nexo-panel/status.json
sudo -u nexo-panel test -r /run/nexo-panel/status.json
sudo -u nexo-panel sh -c 'test ! -w /run/nexo-panel && test ! -w /run/nexo-panel/status.json'
curl -fsS http://127.0.0.1:8080/ > /dev/null
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8080/restart
```

El último comando debe devolver `403`. Si la prueba es satisfactoria, usa
`sudo systemctl enable nexo-panel-web.service nexo-panel-collect.timer` para
iniciarlos en cada arranque.

Puedes comparar las vistas de ejemplo del panel directo en
[4.9.1](imagenes/panel-4.9.1.png) y [4.9.2](imagenes/panel-4.9.2.png).
Ambas usan datos simulados.

## Acceso por UDP y TCP

Con el menú 4.9.2, el panel muestra los resultados del filtro por protocolo y
las operaciones DNS o de cortafuegos pendientes. El modo directo prueba la
dirección local y hasta ocho IPv4 privadas propias que enumera el menú. En el
modo aislado se publican etiquetas como «LAN 1», sin direcciones. La unidad
de ejemplo permite solo localhost, así que las filas LAN muestran «Sin verificar».

Para comprobar las IP propias también desde el recolector, verifica primero
las direcciones del servidor. Con `sudo systemctl edit nexo-panel-collect.service`
añade una excepción por cada dirección propia y activa `--probe-lan`. Sustituye
las direcciones de laboratorio del ejemplo. Mantén la restricción
`IPAddressDeny=any` y evita autorizar subredes completas.

```ini
[Service]
IPAddressAllow=192.168.50.10/32
IPAddressAllow=192.168.50.11/32
ExecStart=
ExecStart=/usr/bin/python3 -I /usr/local/lib/nexo-panel/dashboard.py --collect-snapshot /run/nexo-panel/status.json --probe-lan
```

Inicia una lectura con `sudo systemctl start nexo-panel-collect.service`.
Para volver al comportamiento inicial quita estas líneas del archivo de
ajuste y recarga systemd. El panel mantiene «Cliente externo» sin verificar
porque estas consultas se originan en el servidor. Comprueba cada IP desde
otro equipo por ambos protocolos antes de confirmar cambios de red.

## Listas de AdGuard

El panel separa listas activas, desactivadas y sin estado conocido. Las
opciones 8 → 4 y 8 → 5 del menú dejan una consulta agregada de la API local
durante una hora. La fecha más reciente corresponde al conjunto de listas
activas. El panel muestra cuántas superan el intervalo y cuántas carecen de
fecha. Si falla la consulta, se muestra el aviso y se descarta la lectura
anterior. La [API de suscripciones](https://github.com/AdguardTeam/AdGuardHome/blob/v1.0.3/openapi/openapi.yaml#L1577-L1606)
permite ver la antigüedad de las listas, pero no atribuir un error de descarga
a una lista concreta. Un recuento incompatible o un informe caducado deja la
API sin verificar.

El recuento de entradas en disco excluye blancos y comentarios. Puede incluir
repeticiones o ficheros inactivos. En modo directo la caché vive en memoria.
El recolector guarda `/run/nexo-panel/status.json.filters-v1` con modo `0600`,
solo para su usuario. Compara la identidad, el tamaño y las fechas de cada
archivo y descarta la muestra si cambia durante la lectura. Para forzar una
lectura completa, añade `--recount` a una ejecución del recolector con la misma
unidad, usuario y grupo y retíralo después. La instantánea pública contiene
únicamente el total y los indicadores agregados.

## Auditoría y métricas

Genera la auditoría como administrador cuando la necesites y después abre
`/?auditoria=1`. El navegador solo lee los estados saneados y puede verlos
durante una hora mientras coincidan con el motor de la instantánea DNS.

```bash
sudo /usr/bin/python3 -I /usr/local/lib/nexo-panel/dashboard.py --collect-audit /run/nexo-panel/audit.json
```

El modo directo conserva la consulta de auditoría a demanda. En el modo aislado
las latencias son los tiempos que informa `dig` para una consulta A a cada
servicio por separado. Las pruebas pueden servirse desde caché. Las consultas
y los bloqueos que presenta AdGuard se cuentan sobre sus registros persistidos
en las últimas 24 horas, con hasta 4 MiB por archivo actual y rotado. `+` indica
una lectura recortada o con filas ilegibles y `Sin datos` indica que falta una medición verificable.
Pueden faltar los registros pendientes de escritura y los excluidos por la
configuración. AdGuard [omite IsFiltered cuando es falso](https://github.com/AdguardTeam/AdGuardHome/blob/v1.0.3/internal/filtering/result.go).
Un objeto `Result` vacío indica una consulta sin filtrar. Sin un objeto
`Result` válido se muestra el recuento de bloqueos como desconocido.

### Interpretación de los indicadores

Cada tarjeta muestra hasta 30 mediciones consecutivas del recolector, con
la última a la derecha y una escala propia. Una raya gris indica que falta
la medición. Una barra corta puede representar una respuesta en 0 ms.
En modo directo se registran las últimas lecturas en memoria al consultar
el panel. En modo aislado el historial reside en la instantánea de `/run`.
La serie vuelve a empezar si cambia
el motor o un puerto, se reinicia el servidor o caduca la instantánea.

El porcentaje filtrado solo aparece con un total positivo y dos recuentos
completos y coherentes. Los registros recortados muestran el sufijo `+`
y se omite el porcentaje. El servicio local de Tailscale puede estar activo
sin acceso desde otro nodo. El contador de copias DNS reconoce las marcas
de Nexo en directorios locales, sin abrir los ficheros de configuración.
Comprueba la integridad y ensaya la restauración por separado.

## Reversión

```bash
sudo systemctl disable --now nexo-panel-web.service nexo-panel-collect.timer
sudo systemctl stop nexo-panel-collect.service
```

Reanuda el panel anterior con su unidad o comando original si se detuvo para
liberar el puerto. El directorio en `/run` se vacía en el siguiente arranque.
