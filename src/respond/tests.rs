use std::fs;

use super::*;
use crate::config::{Compression, SiteOptions};

fn options() -> SiteOptions {
    SiteOptions {
        spa: false,
        live: false,
        deny: Default::default(),
        compress: Compression {
            encodings: vec![Encoding::Brotli { level: 9 }, Encoding::Gzip { level: 9 }],
            min_size: 512,
            extensions: vec![],
        },
        max_file: 100_000,
        max_total: 1 << 20,
        cache_control: HeaderValue::from_static("public, max-age=3600"),
        hsts: None,
        csp: None,
        scripts: vec![],
    }
}

fn site(opts: SiteOptions) -> (tempfile::TempDir, Site) {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside");
    let root = dir.path().join("root");
    for d in ["root/docs", "root/.git", "root/.well-known", "root/empty", "root/a b", "outside"] {
        fs::create_dir_all(dir.path().join(d)).unwrap();
    }
    fs::write(outside.join("secret.txt"), "secret").unwrap();
    fs::write(root.join("index.html"), "<h1>home</h1>").unwrap();
    fs::write(root.join("docs/index.html"), "docs").unwrap();
    fs::write(root.join("a b/index.html"), "spaced").unwrap();
    fs::write(root.join("404.html"), "nope").unwrap();
    fs::write(root.join("app.js"), "let x = 1;\n".repeat(500)).unwrap();
    fs::write(root.join("zeros.dat"), [0; 5000]).unwrap();
    fs::write(root.join("digits.bin"), "0123456789").unwrap();
    fs::write(root.join("big.bin"), (0..300_000u32).map(|i| i as u8).collect::<Vec<_>>()).unwrap();
    fs::write(root.join(".env"), "KEY=1").unwrap();
    fs::write(root.join(".git/config"), "x").unwrap();
    fs::write(root.join(".well-known/security.txt"), "contact").unwrap();
    std::os::unix::fs::symlink(outside.join("secret.txt"), root.join("leak.txt")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("leakdir")).unwrap();
    std::os::unix::fs::symlink(&root, root.join("loop")).unwrap();
    std::os::unix::fs::symlink(root.join("digits.bin"), root.join("alias.bin")).unwrap();
    let site = Site::load(&root, &opts).unwrap();
    (dir, site)
}

/// The same site, indexed at startup and looked up per request.
fn both() -> [(tempfile::TempDir, Site); 2] {
    [false, true].map(|live| site(SiteOptions { live, ..options() }))
}

async fn call(site: &Site, method: &str, path: &str, headers: &[(&str, &str)]) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut req = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let (parts, mut body) = respond(site, &req.body(()).unwrap()).await.unwrap().into_parts();
    let mut out = Vec::new();
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        out.extend_from_slice(&frame.unwrap().into_data().unwrap());
    }
    (parts.status, parts.headers, out)
}

#[tokio::test]
async fn files_indexes_and_redirects() {
    for (_dir, site) in both() {
        let (s, h, b) = call(&site, "GET", "/", &[]).await;
        assert_eq!((s.as_u16(), b.as_slice()), (200, &b"<h1>home</h1>"[..]));
        assert_eq!(h["content-type"], "text/html; charset=utf-8");
        assert_eq!(h["cache-control"], "no-cache");
        assert_eq!(h["x-content-type-options"], "nosniff");

        assert_eq!(call(&site, "GET", "/docs/", &[]).await.2, b"docs");
        assert_eq!(call(&site, "GET", "/a%20b/", &[]).await.2, b"spaced");
        let (s, h, _) = call(&site, "GET", "/docs?x=1", &[]).await;
        assert_eq!((s.as_u16(), h["location"].to_str().unwrap()), (308, "/docs/?x=1"));
        assert_eq!(call(&site, "GET", "/a%20b", &[]).await.1["location"], "/a%20b/");
        // No index, so nothing to redirect to.
        assert_eq!(call(&site, "GET", "/empty", &[]).await.0, 404);
    }
}

#[tokio::test]
async fn private_files_are_unreachable() {
    for (_dir, site) in both() {
        for path in [
            "/.env",
            "/%2eenv",
            "/.git/config",
            "/leak.txt",
            "/leakdir/secret.txt",
            "/../outside/secret.txt",
            "/..%2foutside%2fsecret.txt",
            "/docs/../../outside/secret.txt",
            "/%2e%2e/outside/secret.txt",
            "//outside/secret.txt",
            "/index.html%00.txt",
        ] {
            let (s, _, b) = call(&site, "GET", path, &[]).await;
            assert_eq!((s.as_u16(), b.as_slice()), (404, &b"nope"[..]), "{path}");
        }
        assert_eq!(call(&site, "GET", "/%ff", &[]).await.0, 400);
        assert_eq!(call(&site, "GET", "/.well-known/security.txt", &[]).await.2, b"contact");
        assert_eq!(call(&site, "GET", "/alias.bin", &[]).await.2, b"0123456789");
    }
}

#[tokio::test]
async fn methods() {
    for (_dir, site) in both() {
        let (s, h, _) = call(&site, "POST", "/", &[]).await;
        assert_eq!((s.as_u16(), h["allow"].to_str().unwrap()), (405, "GET, HEAD"));
        for path in ["/digits.bin", "/big.bin"] {
            let get = call(&site, "GET", path, &[]).await;
            let head = call(&site, "HEAD", path, &[]).await;
            assert_eq!((head.0, head.1, head.2.len()), (get.0, get.1, 0));
        }
    }
}

#[tokio::test]
async fn compression() {
    for (_dir, site) in both() {
        let plain = call(&site, "GET", "/app.js", &[]).await;
        assert!(!plain.1.contains_key("content-encoding"));
        let mut etags = vec![plain.1["etag"].clone()];
        for (accept, encoding) in [("gzip, deflate, br", "br"), ("gzip", "gzip"), ("br;q=0, gzip", "gzip"), ("*", "br")]
        {
            let (_, h, b) = call(&site, "GET", "/app.js", &[("accept-encoding", accept)]).await;
            assert_eq!(h["content-encoding"], encoding, "{accept}");
            assert_eq!(h["vary"], "accept-encoding");
            assert_eq!(h["content-length"], b.len().to_string().as_str());
            let mut out = Vec::new();
            if encoding == "br" {
                brotli::BrotliDecompress(&mut &b[..], &mut out).unwrap();
            } else {
                io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&b[..]), &mut out).unwrap();
            }
            assert_eq!(out, plain.2);
            etags.push(h["etag"].clone());
        }
        assert!(etags[1] != etags[0] && etags[2] != etags[0] && etags[1] != etags[2]);
        for accept in ["identity", "br;q=0", "gzip;q=0.0, br;q=0", "deflate"] {
            let (_, h, _) = call(&site, "GET", "/app.js", &[("accept-encoding", accept)]).await;
            assert!(!h.contains_key("content-encoding"), "{accept}");
        }
    }
}

#[tokio::test]
async fn compression_settings() {
    const BOTH: &[(&str, &str)] = &[("accept-encoding", "gzip, br")];
    let with = |encodings: Vec<Encoding>, min_size, extensions: &[&str]| {
        let extensions = extensions.iter().map(|e| e.to_string()).collect();
        site(SiteOptions { compress: Compression { encodings, min_size, extensions }, ..options() })
    };
    let (br, gzip) = (Encoding::Brotli { level: 4 }, Encoding::Gzip { level: 1 });

    // The server's order decides when the client takes either.
    let (_dir, gzip_first) = with(vec![gzip, br], 512, &[]);
    assert_eq!(call(&gzip_first, "GET", "/app.js", BOTH).await.1["content-encoding"], "gzip");

    let (_dir, off) = with(vec![], 512, &[]);
    let (_, h, _) = call(&off, "GET", "/app.js", BOTH).await;
    assert!(!h.contains_key("content-encoding") && !h.contains_key("vary"));

    let (_dir, only_huge) = with(vec![br], 1_000_000, &[]);
    assert!(!call(&only_huge, "GET", "/app.js", BOTH).await.1.contains_key("content-encoding"));

    // zeros.dat is an unknown type: compressed only when asked for.
    let (_dir, default) = site(options());
    assert!(!call(&default, "GET", "/zeros.dat", BOTH).await.1.contains_key("content-encoding"));
    let (_dir, extra) = with(vec![br], 512, &["dat"]);
    assert_eq!(call(&extra, "GET", "/zeros.dat", BOTH).await.1["content-encoding"], "br");
}

#[tokio::test]
async fn conditional_requests() {
    for (_dir, site) in both() {
        for path in ["/digits.bin", "/big.bin"] {
            let (_, h, _) = call(&site, "GET", path, &[]).await;
            let (etag, date) = (h["etag"].to_str().unwrap(), h["last-modified"].to_str().unwrap());
            let weak = format!("\"x\", W/{etag}");
            for cond in
                [("if-none-match", etag), ("if-none-match", &weak), ("if-none-match", "*"), ("if-modified-since", date)]
            {
                let (s, h, b) = call(&site, "GET", path, &[cond]).await;
                assert_eq!((s.as_u16(), b.len()), (304, 0), "{cond:?}");
                assert_eq!(h["etag"], etag);
                assert!(!h.contains_key("content-length"));
            }
            // A failed If-None-Match overrides a matching date.
            let both = [("if-none-match", "\"x\""), ("if-modified-since", date)];
            assert_eq!(call(&site, "GET", path, &both).await.0, 200);
        }
        // Error pages keep their status.
        assert_eq!(call(&site, "GET", "/missing", &[("if-none-match", "*")]).await.0, 404);
    }
}

#[tokio::test]
async fn ranges() {
    for (_dir, site) in both() {
        for (range, status, body, content_range) in [
            ("bytes=2-4", 206, "234", "bytes 2-4/10"),
            ("bytes=7-", 206, "789", "bytes 7-9/10"),
            ("bytes=-3", 206, "789", "bytes 7-9/10"),
            ("bytes=-99", 206, "0123456789", "bytes 0-9/10"),
            ("bytes=5-999", 206, "56789", "bytes 5-9/10"),
            ("bytes=0-18446744073709551615", 206, "0123456789", "bytes 0-9/10"),
            ("bytes=10-", 416, "", "bytes */10"),
            ("bytes=-0", 416, "", "bytes */10"),
            ("bytes=4-2", 200, "0123456789", ""),
            ("bytes=0-1,3-4", 200, "0123456789", ""),
            ("bytes=+1-2", 200, "0123456789", ""),
            ("lines=1-2", 200, "0123456789", ""),
        ] {
            let (s, h, b) = call(&site, "GET", "/digits.bin", &[("range", range)]).await;
            assert_eq!((s.as_u16(), b.as_slice()), (status, body.as_bytes()), "{range}");
            assert_eq!(h.get("content-range").map_or("", |v| v.to_str().unwrap()), content_range, "{range}");
        }
        let (s, _, _) = call(&site, "GET", "/digits.bin", &[("range", "bytes=0-1"), ("if-range", "\"stale\"")]).await;
        assert_eq!(s, 200);
        let accept = [("range", "bytes=0-2"), ("accept-encoding", "br")];
        assert_eq!(call(&site, "GET", "/app.js", &accept).await.2, b"let");
    }
}

#[tokio::test]
async fn large_files_stream_from_disk() {
    let (_dir, site) = site(options());
    let expected: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
    assert_eq!(site.stats().1, 1);
    assert_eq!(call(&site, "GET", "/big.bin", &[]).await.2, expected);
    let (s, _, b) = call(&site, "GET", "/big.bin", &[("range", "bytes=1000-200999")]).await;
    assert_eq!((s.as_u16(), b.as_slice()), (206, &expected[1000..201_000]));
}

#[tokio::test]
async fn spa_fallback() {
    for live in [false, true] {
        let (_dir, site) = site(SiteOptions { spa: true, live, ..options() });
        let (s, _, b) = call(&site, "GET", "/some/route", &[]).await;
        assert_eq!((s.as_u16(), b.as_slice()), (200, &b"<h1>home</h1>"[..]));
    }
}

#[test]
fn https_redirect_ignores_forged_hosts() {
    let to = |domains: &[&str], port, host: &str, uri: &str| {
        let r = HttpsRedirect { domains: domains.iter().map(|d| d.to_string()).collect(), port };
        let req = Request::builder().uri(uri).header("host", host).body(()).unwrap();
        r.respond(&req).headers().get("location").map(|l| l.to_str().unwrap().to_owned())
    };
    let ours = ["example.com", "www.example.com"];
    assert_eq!(to(&ours, 443, "www.example.com:80", "/a?b=c").unwrap(), "https://www.example.com/a?b=c");
    assert_eq!(to(&ours, 443, "evil.test", "/").unwrap(), "https://example.com/");
    assert_eq!(to(&ours, 8443, "example.com", "/").unwrap(), "https://example.com:8443/");
    assert_eq!(to(&[], 443, "any.host", "/x").unwrap(), "https://any.host/x");
    assert_eq!(to(&[], 443, "[::1]:80", "/").unwrap(), "https://[::1]/");
    assert_eq!(to(&[], 443, "evil.test/@x", "/"), None);
}

#[tokio::test]
async fn live_sites_follow_the_disk() {
    const BR: &[(&str, &str)] = &[("accept-encoding", "br")];
    let recheck = || tokio::time::sleep(Duration::from_millis(1100));
    let (dir, site) = site(SiteOptions { live: true, max_total: 6000, ..options() });
    let root = dir.path().join("root");

    // New files are there at once, even after a miss.
    assert_eq!(call(&site, "GET", "/new/a.css", BR).await.0, 404);
    fs::create_dir(root.join("new")).unwrap();
    assert_eq!(call(&site, "GET", "/new/", &[]).await.0, 404);
    fs::write(root.join("new/a.css"), "a{color:red}\n".repeat(100)).unwrap();
    let old = call(&site, "GET", "/new/a.css", BR).await;
    assert_eq!((old.0.as_u16(), &old.1["content-encoding"]), (200, &HeaderValue::from_static("br")));
    fs::write(root.join("new/index.html"), "hi").unwrap();
    assert_eq!(call(&site, "GET", "/new/", &[]).await.2, b"hi");

    // Changed and deleted ones soon after.
    fs::write(root.join("new/a.css"), "b{color:blue}\n".repeat(100)).unwrap();
    recheck().await;
    let new = call(&site, "GET", "/new/a.css", &[]).await;
    assert!(new.2.starts_with(b"b{") && new.1["etag"] != old.1["etag"]);
    fs::remove_file(root.join("new/a.css")).unwrap();
    recheck().await;
    assert_eq!(call(&site, "GET", "/new/a.css", BR).await.0, 404);

    // Many files don't take more memory than allowed, and still work.
    for i in 0..20 {
        fs::write(root.join(format!("new/{i}.js")), format!("let x{i} = 1;\n").repeat(60)).unwrap();
    }
    for i in 0..20 {
        let reply = call(&site, "GET", &format!("/new/{i}.js"), BR).await;
        assert_eq!((reply.0.as_u16(), &reply.1["content-encoding"]), (200, &HeaderValue::from_static("br")));
        assert!(site.live.as_ref().unwrap().memory() <= 6000);
    }
    assert!(site.live.as_ref().unwrap().memory() > 3000);

    // Paths that other software might read differently.
    for path in ["/new//index.html", "/./index.html", "/index.html/", "/new/index.html/x", "/docs/%2e%2e/index.html"] {
        assert_eq!(call(&site, "GET", path, &[]).await.0, 404, "{path}");
    }
}
