# Apps behind Springbok

Springbok can pass requests it can't answer itself to other web services: PHP
over FastCGI, or any app that speaks HTTP. Files in `ROOT` are still served
directly, so the app only gets the work that needs it.

Set `PROXY` to one or more rules, separated by commas:

| Rule | Passes on |
|---|---|
| `http://app:3000` | Everything that isn't a file |
| `/api=http://app:3000` | `/api` and everything below it, unchanged |
| `/api=http://app:3000/` | The same, with `/api` replaced by `/`. Any path works. |
| `.php=fastcgi://php:9000` | Files with this extension, to be run instead of served |

The longest matching `/path` goes first, then extensions, then files, then the
rule without a pattern. Requests other than GET and HEAD skip files.

| Address | |
|---|---|
| `http://host:port`, `https://host:port` | HTTP/1.1, including WebSockets and event streams |
| `fastcgi://host:port` | FastCGI, such as PHP-FPM |
| `http://unix:/path.sock`, `fastcgi://unix:/path.sock` | The same over a Unix socket, which is a little faster |

## PHP

One rule is enough. It runs `.php` files and sends all other addresses that
aren't files to `/index.php`, as WordPress, Laravel and Symfony expect:

```yaml
services:
  web:
    image: ghcr.io/robtiemessen/springbok
    environment:
      PROXY: fastcgi://php:9000
    ports: ["80:80"]
    volumes: ["./public:/www:ro"]
  php:
    image: php:fpm-alpine
    volumes: ["./public:/www"]
```

- **Both containers need the same files.** Springbok only runs scripts it can see,
  which stops attackers from running uploaded files. If PHP has them in another
  place, set `FASTCGI_ROOT`.
- Reload Springbok after adding a script: `docker kill -s HUP <container>`. Or set
  [`LIVE=true`](configuration.md#content), for apps that add files themselves.
- Is there a folder for uploads? Then make sure that nothing in it can run, for example
  with `DENY=/uploads/*.php`.
- Springbok never serves `.php` files as text once a `fastcgi://` rule is set.
- For FastCGI apps that aren't PHP, set `FASTCGI_INDEX=off`. They then get the
  whole path as `PATH_INFO`.

## An app with its own static files

```sh
docker run -p 80:80 --network mynet -e PROXY=http://app:3000 \
  -v ./public:/www:ro ghcr.io/robtiemessen/springbok
```

## What the app sees

The request as the client sent it: same method, path, `Host`, cookies and body.
Added are `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto` and
`X-Forwarded-Host`. Springbok replaces any that a client sends, so an app can
trust them. If Springbok is itself behind a proxy or load balancer, set
`PROXY_TRUST_FORWARDED=true` to keep the incoming ones.

Responses come back unchanged. Over HTTPS, `HSTS` is added if the app doesn't set
it. Springbok doesn't cache them, and compresses them only with `PROXY_COMPRESS`.

Paths containing `..` are refused, so nobody can climb out of a `/path` rule.

## Settings

| Variable | Default | |
|---|---|---|
| `PROXY` | | The rules. Unset means no proxy. |
| `PROXY_TIMEOUT` | `60` | Seconds an app may be silent before the client gets a 504. |
| `PROXY_KEEPALIVE` | `32` | Idle HTTP connections to keep per app, for each thread. |
| `PROXY_PRESERVE_HOST` | `true` | `false` sends the app's own hostname as `Host`, which services elsewhere on the internet usually need. |
| `PROXY_TRUST_FORWARDED` | `false` | Keep `X-Forwarded-*` from the client. |
| `PROXY_COMPRESS` | `false` | Compress text the app sends uncompressed, with the encodings in `COMPRESS`. Streaming keeps working. An app can prevent it with `Cache-Control: no-transform`. |
| `PROXY_CA_FILE` | | PEM root to trust for `https://` apps instead of the public ones. |
| `FASTCGI_ROOT` | `ROOT` | Where the FastCGI app has the files. |
| `FASTCGI_INDEX` | `/index.php` | Script for addresses that aren't files. |
| `FASTCGI_KEEPALIVE` | `0` | Idle FastCGI connections to keep per app, for each thread. |

**Leave `FASTCGI_KEEPALIVE` off for PHP.** In our test it gained about 4% and made
the slowest requests slower, because every open connection occupies a PHP-FPM
process. If you do use it, keep `pm.max_children` well above `FASTCGI_KEEPALIVE` ×
`THREADS`, or requests will hang. Other FastCGI apps can gain a lot.

## Limits

- WebSockets close after `IDLE_TIMEOUT` seconds of silence. Most libraries send a
  ping more often than the default of 60.
- FastCGI needs to know the size of an upload in advance. Uploads without one
  (chunked) are held in memory and may be 1 MB at most. Browsers send the size.

## Performance

Requests and responses are streamed, not stored. Each thread has its own
connections to the app, so threads never wait for each other. Measured with a tiny
Go app, two cores each for Springbok and the app, in a VM on a laptop:

| | Requests/s |
|---|---|
| App directly | 150,000 to 190,000 |
| Through Springbok, HTTP | 105,000 |
| Through Springbok, FastCGI | 20,000 to 25,000 |
| Through Springbok, FastCGI with `FASTCGI_KEEPALIVE` | 50,000 |

A small PHP page on PHP-FPM with its default settings reached 22,000.
