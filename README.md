# ASHunter

Mapea y monitoriza la infraestructura de un Sistema Autónomo (AS) **desde fuera**:
importa sus prefijos, sondea cada IP una sola vez, descarta respuestas de firewall
y deja en disco, por cada rango, la lista limpia de máquinas vivas con sus metadatos
al lado. Pensado para localizar máquinas que no deberían estar en tu AS.

> Estado: **en desarrollo**. La primera versión usable se publicará como release.

## Características

- **Casos por AS**: `as add AS64500` crea el caso e importa los prefijos de
  RIPEstat y RADB. No escanea hasta que se lo pidas.
- **Carga manual** de rangos (`prefix add`, `prefix import fichero.txt`) si las
  fuentes fallan. Acepta CIDR, IPs sueltas y rangos `a-b`, incluso pegados de una web.
- **Árbol matrioska**: los prefijos anidados se convierten en carpetas anidadas y
  cada IP se sondea una sola vez.
- **Detección de vida** con ICMP echo, SYN a puertos configurables y ACK (sondas raw,
  como root), con TTL, RTT, ventana y opciones TCP.
- **Heurística anti-firewall** antes de dar una IP por viva: puerto canario y
  bloques /24 saturados con respuestas idénticas.
- **Salida detectada automáticamente**: modo raw completo con salida directa, o modo
  reducido (TCP connect) si el tráfico sale por SOCKS5/Tor (por ejemplo, proxychains).
- **Resiliente**: guarda el progreso y retoma el escaneo tras una caída o reinicio.
- **Servicio systemd** siempre activo, con **shell interactiva** tipo msfconsole y
  modo de un solo comando para scripts.
- **Programación**: `every 6h`, `daily 03:00`, `weekly mon,thu 02:30` o expresiones cron.
- **Histórico y diffs** entre escaneos.
- **Formatos estándar**: `alives.txt` (una IP por línea), `metadata.json` y
  `nmap.xml` (importable en Metasploit con `db_import`). Base de datos SQLite.

## Estructura de resultados

```
/usr/share/ASHunter/
└── AS64500/
    ├── alives.txt              # todas las IPs vivas del AS
    ├── nmap.xml                # para msf: db_import /usr/share/ASHunter/AS64500/nmap.xml
    ├── changes.log             # +IP / -IP con fecha, escaneo a escaneo
    ├── _history/               # instantánea y diff de cada escaneo
    └── 203.0.113.0_24/
        ├── alives.txt
        ├── metadata.json
        └── 203.0.113.128_25/
            ├── alives.txt
            └── metadata.json
```

## Instalación

Disponible con la primera release.

## Uso legal

Úsalo solo sobre redes de tu propiedad o con autorización expresa del titular.

## Licencia

[MIT](LICENSE)
