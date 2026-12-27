# Installation

You need Docker. The images support Intel/AMD (amd64) and ARM (arm64).

| Image | |
|---|---|
| `ghcr.io/robtiemessen/springbok` | BusyBox, the smallest. Also tagged `busybox`. |
| `ghcr.io/robtiemessen/springbok:alpine` | Alpine, with a package manager for installing debugging tools. |

Both contain the same static binary. **Only the newest build is kept**, so there
are no version tags to pin or roll back to. If you need a fixed version, build it
yourself or copy the image to your own registry.

## Serve a folder

```sh
docker run -d --name web -p 80:80 -v ./public:/www:ro ghcr.io/robtiemessen/springbok
```

Files must be readable by everyone (`chmod -R a+rX public`), because the
container doesn't run as root.

## Or bake your site into an image

```dockerfile
FROM ghcr.io/robtiemessen/springbok
COPY public /www
```

## HTTPS with Let's Encrypt

Set the hostname and Springbok obtains and renews the certificate itself:

```sh
docker run -d --name web -p 80:80 -p 443:443 \
  -e DOMAIN=example.com,www.example.com \
  -v ./public:/www:ro -v certs:/data \
  ghcr.io/robtiemessen/springbok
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
  ghcr.io/robtiemessen/springbok
```

## Docker Compose

[`compose.yaml`](../compose.yaml) serves `./public` from a locked-down container:
read-only, no capabilities, no privilege escalation.

```sh
docker compose up -d                      # HTTP
DOMAIN=example.com docker compose up -d   # HTTPS
```

To update Springbok: `docker compose pull && docker compose up -d`.

## Update your content

Files are indexed at startup, so new or changed files need a reload. It drops no
connections, and also picks up a renewed `TLS_CERT` and `TLS_KEY`:

```sh
docker kill -s HUP web
```

Sites that change all the time can set [`LIVE=true`](configuration.md#content) instead.

## Build the image yourself

From a clone of this repository, with BuildKit (standard since Docker 23):

```sh
docker build --target busybox -t springbok:busybox .
docker build --target alpine  -t springbok:alpine  .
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
