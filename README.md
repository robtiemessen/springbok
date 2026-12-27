<p align="center"><img src="assets/logo.svg" width="160" alt="Springbok logo"></p>
<h1 align="center">Springbok</h1>
<p align="center">A fast, hardened web server for static files and the apps behind them, with automatic HTTPS.</p>

Springbok is a single static Rust binary in a tiny BusyBox or Alpine image. Give
it a folder and it serves it. Give it a hostname and it gets a Let's Encrypt
certificate too.

- **Fast:** files, compressed copies and headers are prepared in memory at startup
- **Modern TLS:** 1.3 with post-quantum key exchange, 1.2 for older clients, HTTP/2
- **Automatic HTTPS:** certificates issued and renewed without a helper process
- **Works with your app:** PHP (FastCGI), HTTP and WebSocket services get whatever
  isn't a file
- **Small:** about 4 MB to download, 12 MB on disk (BusyBox, arm64)
- **Safe by default:** no root, no `unsafe` in its own code, strict timeouts

## Quick start

```sh
docker run -p 80:80 -v ./public:/www:ro ghcr.io/robtiemessen/springbok
```

Open <http://localhost>. For HTTPS, on a server your hostname points to:

```sh
docker run -p 80:80 -p 443:443 -e DOMAIN=example.com \
  -v ./public:/www:ro -v certs:/data ghcr.io/robtiemessen/springbok
```

## Documentation

- [Installation](docs/installation.md): images, Compose, HTTPS, updating content,
  troubleshooting
- [Apps behind Springbok](docs/proxy.md): PHP, HTTP services and WebSockets
- [Configuration](docs/configuration.md): every environment variable

## How it works

- One event loop per core, each with its own `SO_REUSEPORT` listener, so the
  kernel balances connections and cores share almost nothing.
- A request is a lookup in a map of files found at startup. It never becomes a
  file path, so path traversal has nothing to work with.
- Larger files are streamed from the kernel's page cache (`preadv2` with
  `RWF_NOWAIT`). Only data not cached yet goes to a thread pool.
- Slow, silent and excess connections are cut off, and ranges are limited to one
  per request.

## Performance

Measured with [oha](https://github.com/hatoo/oha) in a Linux VM on a busy Apple
silicon laptop: three cores for Springbok, three for the load generator, one
5-second run each. Treat it as an indication.

| | Requests/s | p99 |
|---|---|---|
| Small page, HTTP/1.1 | 370,000 | 0.8 ms |
| Small page, HTTPS, HTTP/1.1 | 298,000 | 1.0 ms |
| Small page, HTTPS, HTTP/2 | 506,000 | 2.4 ms |
| New TLS connection per request | 17,000 | 7.0 ms |

## Development

```sh
cargo test
ROOT=public HTTP_PORT=8080 cargo run --release
```

## License

[MIT](LICENSE)
