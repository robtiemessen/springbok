# Installation

You need Docker with BuildKit (standard since Docker 23). Nothing else: Rust is
only used inside the build.

## Build the image

From a clone of this repository:

```sh
docker build --target busybox -t springbok:busybox .
docker build --target alpine  -t springbok:alpine  .
```

Both contain the same static binary. BusyBox is the smaller one; Alpine adds a
package manager for when you want to install debugging tools.

## Serve a folder

```sh
docker run -d --name web -p 80:80 -v ./public:/www:ro springbok:busybox
```

Files must be readable by everyone (`chmod -R a+rX public`), because the
container doesn't run as root.

## Or bake your site into an image

```dockerfile
FROM springbok:busybox
COPY public /www
```

## HTTPS with Let's Encrypt

Set the hostname and Springbok obtains and renews the certificate itself:

```sh
docker run -d --name web -p 80:80 -p 443:443 \
  -e DOMAIN=example.com,www.example.com \
  -v ./public:/www:ro -v certs:/data \
  springbok:busybox
```

- The hostname must resolve to this machine and **port 443 must be reachable from
  the internet**. Validation uses TLS-ALPN-01, so port 80 is optional.
- **Keep `/data` on a volume.** It holds the certificates and account key. Without
  it every new container requests new ones and soon hits the rate limits.
- Try `ACME_STAGING=true` first. Browsers don't trust those certificates.
- Setting `DOMAIN` accepts the
  [Let's Encrypt terms](https://letsencrypt.org/repository/) on your behalf.
- Wildcards need DNS validation and aren't supported.
- Run one instance per hostname. Replicas would answer each other's validations.

## HTTPS with your own certificate

```sh
docker run -d --name web -p 80:80 -p 443:443 \
  -e TLS_CERT=/tls/cert.pem -e TLS_KEY=/tls/key.pem \
  -v ./public:/www:ro -v ./tls:/tls:ro \
  springbok:busybox
```

## Docker Compose

[`compose.yaml`](../compose.yaml) serves `./public` from a locked-down container:
read-only, no capabilities, no privilege escalation.

```sh
docker compose up -d --build                      # HTTP
DOMAIN=example.com docker compose up -d --build   # HTTPS
```

## Update your content

Files are indexed at startup, so new or changed files need a reload. It drops no
connections, and also picks up a renewed `TLS_CERT` and `TLS_KEY`:

```sh
docker kill -s HUP web
```

## Without Docker

On Linux or macOS with Rust 1.89 or newer and a C compiler:

```sh
cargo build --release
ROOT=./public HTTP_PORT=8080 ./target/release/springbok
```

## Troubleshooting

| Symptom | Cause |
|---|---|
| `cannot listen on ... Permission denied` | Low ports aren't allowed here. Set `HTTP_PORT=8080` and `HTTPS_PORT=8443`. |
| `ACME_CACHE ... must be a writable directory` | A bind mount on `/data` must be owned by uid 65532. Named volumes work as they are. |
| HTTPS connections fail right after the first start | The certificate is still being issued. `docker logs web` shows progress and errors. |
| A new file returns 404 | Reload with `docker kill -s HUP web`. |
| Startup stops on a file's `Permission denied` | Run `chmod -R a+rX` on your content. |
