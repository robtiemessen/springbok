# Configuration

Springbok is configured with environment variables only. All are optional; with
none set it serves `/www` over plain HTTP on port 80. An invalid value stops the
server at startup with a message saying what is wrong.

## Ports

| Variable | Default | |
|---|---|---|
| `HTTP_PORT` | `80` | `off` disables plain HTTP. |
| `HTTPS_PORT` | `443` | Used once TLS is configured. |
| `LISTEN_IP` | `::` | All IPv6 and IPv4 addresses. |
| `HTTPS_REDIRECT` | `true` | With TLS on, `false` serves files over HTTP too instead of redirecting. |
| `HTTPS_PUBLIC_PORT` | `443` | Port used in redirects, if you publish HTTPS elsewhere. |

The container runs as an unprivileged user (uid 65532). Docker lets it use ports
80 and 443. Where that isn't allowed (Kubernetes, `--network host`), set
`HTTP_PORT=8080` and `HTTPS_PORT=8443`.

## HTTPS

| Variable | Default | |
|---|---|---|
| `DOMAIN` | | Hostname(s), comma-separated. Turns on HTTPS with Let's Encrypt. |
| `ACME_EMAIL` | | Contact address for the ACME account. |
| `ACME_STAGING` | `false` | Use Let's Encrypt's staging CA. |
| `ACME_CACHE` | `/data` | Where certificates are kept. |
| `ACME_DIRECTORY`, `ACME_CA_FILE` | | Another ACME CA, and the PEM root to trust for it. |
| `TLS_CERT`, `TLS_KEY` | | Use your own PEM files instead of Let's Encrypt. |
| `TLS_MIN_VERSION` | `1.2` | `1.3` refuses older clients. |
| `HSTS` | `max-age=31536000` | Sent when TLS is on (not in staging). `off` disables. |

`TLS_CERT` and `TLS_KEY` take precedence over `DOMAIN`. See
[HTTPS with Let's Encrypt](installation.md#https-with-lets-encrypt).

## Content

| Variable | Default | |
|---|---|---|
| `ROOT` | `/www` | Directory to serve. |
| `LIVE` | `false` | Look files up when they are requested. See below. |
| `DENY` | | Paths to refuse with a 403, comma-separated. See below. |
| `SPA` | `false` | Serve `/index.html` for unknown paths. |
| `CACHE_CONTROL` | `public, max-age=3600` | For everything but HTML, which is `no-cache`. |
| `CSP` | | `Content-Security-Policy` value. |

- `/docs/` serves `/docs/index.html`, and `/docs` redirects to `/docs/`.
- `/404.html`, if present, is used for missing pages.
- Dotfiles (except `.well-known`) and symlinks leading out of `ROOT` are never
  served. There are no directory listings.

**`LIVE=true`** is for sites that change while Springbok runs, such as WordPress with
its uploads and plugins. New files are there at once; changed and deleted ones
within a second. Nothing is loaded at startup: text files are compressed when first
requested and then kept in memory, up to `CACHE_MAX_TOTAL` including compressed
copies. Everything else is streamed from disk. Leave it off for sites that only
change when you deploy, which are then served without touching the disk.

| WordPress' 2,400 files, 6 cores | `LIVE=false` | `LIVE=true` |
|---|---|---|
| Script, 87 KB, Brotli | 210,000 requests/s | 211,000 requests/s |
| Image, 3 KB | 274,000 requests/s | 89,000 requests/s |
| Memory after the test | 416 MB | 47 MB |

**`DENY`** takes paths in which `*` stands for any characters, for example
`/private,/uploads/*.php,*.bak`. Case doesn't matter, and everything below a
matching path is refused too. It goes before all other rules, `PROXY` included.

## Apps

`PROXY` passes requests that aren't files to PHP or another web service. See
[Apps behind Springbok](proxy.md) for this and the related settings.

## Compression

| Variable | Default | |
|---|---|---|
| `COMPRESS` | `true` | `true` or `false`, or a list of algorithms, most preferred first: `br,gzip`. The settings below are optional fine-tuning. |
| `BROTLI_LEVEL` | `9` | 0 to 11. 11 is smallest but much slower to start. |
| `GZIP_LEVEL` | `9` | 0 to 9. |
| `COMPRESS_MIN_SIZE` | `512` | Bytes. Smaller files are sent as they are. |
| `COMPRESS_EXTENSIONS` | | Extra file types, such as `glb,dat`. Text formats, SVG, WASM and TTF/OTF fonts are always included. |

Files are compressed once, at startup, so the level affects start time and not
request speed. Responses from apps are only compressed with
[`PROXY_COMPRESS`](proxy.md#settings). A compressed copy is only kept if it saves at least 10%. Files
above `CACHE_MAX_FILE` are streamed uncompressed.

## Performance and limits

| Variable | Default | |
|---|---|---|
| `CACHE_MAX_FILE` | `8388608` | Larger files are streamed instead of held in memory. |
| `CACHE_MAX_TOTAL` | `268435456` | Memory budget, before compressed copies. |
| `THREADS` | CPU count | |
| `MAX_CONNECTIONS` | `10000` | Connections beyond this are dropped. |
| `IDLE_TIMEOUT` | `60` | Seconds without traffic before a connection is closed. |

Sizes are in bytes.
