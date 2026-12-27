//! Runs the real server against small upstreams.

use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::atomic::{AtomicBool, AtomicUsize},
    thread,
};

use arc_swap::ArcSwap;
use tokio_rustls::TlsConnector;

use super::*;
use crate::{
    config::{Compression, SiteOptions, parse_routes},
    server::{Listeners, Shared, bind, run_worker},
};

struct Springbok {
    addr: SocketAddr,
    _root: tempfile::TempDir,
    stop: watch::Sender<bool>,
}

impl Drop for Springbok {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}

fn options(routes: &str) -> ProxyOptions {
    let no_tls = || -> Result<TlsConnector, Error> { Err("no TLS here".into()) };
    ProxyOptions {
        routes: parse_routes(routes, &no_tls).unwrap(),
        timeout: Duration::from_secs(3),
        keepalive: 4,
        trust_forwarded: false,
        preserve_host: true,
        fastcgi_keepalive: 0,
        fastcgi_root: "/app".into(),
        fastcgi_index: Some("/index.php".into()),
    }
}

fn site(proxy: &ProxyOptions) -> (tempfile::TempDir, Site) {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("blog")).unwrap();
    fs::create_dir_all(root.path().join("uploads")).unwrap();
    for (name, content) in [
        ("hello.txt", "static hello"),
        ("index.php", "<?php $password = 'secret';"),
        ("blog/index.php", "<?php"),
        ("uploads/photo.jpg", "jpeg"),
    ] {
        fs::write(root.path().join(name), content).unwrap();
    }
    let options = SiteOptions {
        spa: false,
        compress: Compression { encodings: vec![], min_size: 0, extensions: vec![] },
        max_file: 1 << 20,
        max_total: 1 << 20,
        cache_control: HeaderValue::from_static("no-store"),
        hsts: None,
        csp: None,
        scripts: proxy.extensions(),
    };
    let site = Site::load(root.path(), &options).unwrap();
    (root, site)
}

fn springbok(proxy: ProxyOptions, idle: Duration) -> Springbok {
    let (root, site) = site(&proxy);
    let listener = bind(([127, 0, 0, 1], 0).into(), 1).unwrap().pop().unwrap();
    let addr = listener.local_addr().unwrap();
    let shared = Arc::new(Shared {
        site: ArcSwap::from_pointee(site),
        tls: None,
        redirect: None,
        proxy: Some(proxy),
        hsts: None,
        idle_timeout: idle,
        max_connections: 100,
        connections: AtomicUsize::new(0),
    });
    let (stop, stopping) = watch::channel(false);
    thread::spawn(move || run_worker(Listeners { http: Some(listener), https: None }, shared, stopping));
    Springbok { addr, _root: root, stop }
}

fn start(routes: &str) -> Springbok {
    springbok(options(routes), Duration::from_secs(30))
}

/// Runs `serve` for every connection, counting them.
fn upstream(serve: impl Fn(TcpStream) + Send + Sync + 'static) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let (counter, serve) = (count.clone(), Arc::new(serve));
    thread::spawn(move || {
        for stream in listener.incoming() {
            counter.fetch_add(1, Ordering::SeqCst);
            let serve = serve.clone();
            thread::spawn(move || serve(stream.unwrap()));
        }
    });
    (addr, count)
}

fn read_head(reader: &mut impl BufRead) -> String {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") && reader.read_line(&mut head).unwrap_or(0) > 0 {}
    head
}

fn content_length(head: &str) -> usize {
    let line = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").map(str::to_owned));
    line.map_or(0, |l| l.parse().unwrap())
}

/// Answers every request with the request itself.
fn echo(stream: TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut stream = stream;
    loop {
        let head = read_head(&mut reader);
        if head.is_empty() {
            return;
        }
        let mut body = vec![0; content_length(&head)];
        reader.read_exact(&mut body).unwrap();
        let reply = format!("{head}{}", String::from_utf8_lossy(&body));
        let headers = "X-App: yes\r\nConnection: X-Private\r\nX-Private: 1\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n";
        write!(stream, "HTTP/1.1 201 Created\r\n{headers}Content-Length: {}\r\n\r\n{reply}", reply.len()).unwrap();
    }
}

/// Sends a request on a connection of its own and returns the whole reply.
fn send(to: &Springbok, request: &str) -> String {
    let mut stream = TcpStream::connect(to.addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    String::from_utf8_lossy(&reply).into_owned()
}

fn get(to: &Springbok, path: &str) -> String {
    send(to, &format!("GET {path} HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n"))
}

#[test]
fn routes() {
    let opts = options("/api=http://api/,/api/v2=http://v2,fastcgi://php:9000");
    let (_root, site) = site(&opts);
    let proxy = Proxy::new(&opts, None);
    let show = |method: Method, path: &str| match proxy.route(&site, &method, &path.parse().unwrap()) {
        Route::Static => "static".to_owned(),
        Route::Reject => "reject".to_owned(),
        Route::To(t) => {
            let uri = path.parse().unwrap();
            let script = t.script.as_ref().map_or(String::new(), |s| format!(" {}|{}", s.name, s.path_info));
            format!("{} {}{script}", t.upstream.name, t.path_and_query(&uri))
        }
    };
    let get = |path: &str| show(Method::GET, path);
    assert_eq!(get("/hello.txt"), "static");
    assert_eq!(show(Method::POST, "/hello.txt"), "fastcgi://php:9000 /hello.txt");
    assert_eq!(get("/api"), "http://api:80/ /");
    assert_eq!(get("/api/users?x=1"), "http://api:80/ /users?x=1");
    assert_eq!(get("/api/v2/users"), "http://v2:80 /api/v2/users");
    assert_eq!(get("/apish"), "fastcgi://php:9000 /apish");
    assert_eq!(get("/"), "fastcgi://php:9000 / /index.php|");
    assert_eq!(get("/index.php/a%20b?q"), "fastcgi://php:9000 /index.php/a%20b?q /index.php|/a b");
    assert_eq!(get("/blog/"), "fastcgi://php:9000 /blog/ /blog/index.php|");
    assert_eq!(get("/blog"), "static"); // redirects to /blog/
    // Not a script, so it goes to the front controller and never runs photo.jpg.
    assert_eq!(get("/uploads/photo.jpg/x.php"), "fastcgi://php:9000 /uploads/photo.jpg/x.php");
    for path in ["/api/../admin", "/api/%2e%2e/admin", "/api/..%2fadmin", "/api/..%5cadmin", "/x%00.php", "/%ff"] {
        assert_eq!(get(path), "reject", "{path}");
    }
}

#[test]
fn http_is_passed_on() {
    let (addr, connections) = upstream(echo);
    let server = start(&format!("http://{addr}"));
    assert!(get(&server, "/hello.txt").ends_with("static hello"));

    let reply = send(
        &server,
        "POST /order?id=7 HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: 6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\n\
         Connection: close, X-Forwarded-For, X-Hop\r\nX-Hop: 1\r\nContent-Length: 5\r\nX-Custom: kept\r\n\r\nhello",
    );
    let (head, seen) = reply.split_once("\r\n\r\n").unwrap();
    let (head, seen) = (head.to_ascii_lowercase(), seen.to_ascii_lowercase());
    assert!(head.starts_with("http/1.1 201 created"), "{head}");
    assert!(head.contains("x-app: yes") && head.contains("set-cookie: a=1") && head.contains("set-cookie: b=2"));
    assert!(!head.contains("x-private"));
    assert!(seen.starts_with("post /order?id=7 http/1.1\r\n") && seen.ends_with("\r\n\r\nhello"), "{seen}");
    for line in ["host: shop.example", "x-forwarded-for: 127.0.0.1", "x-real-ip: 127.0.0.1", "x-custom: kept"] {
        assert!(seen.contains(&format!("{line}\r\n")), "{line} not in {seen}");
    }
    assert!(seen.contains("x-forwarded-proto: http\r\n") && !seen.contains("6.6.6.6") && !seen.contains("x-hop"));

    for _ in 0..3 {
        assert!(get(&server, "/again").contains("GET /again"));
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1, "connections are reused");
}

#[test]
fn chunked_bodies() {
    let (addr, _) = upstream(|mut stream| {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let head = read_head(&mut reader).to_ascii_lowercase();
        assert!(head.contains("transfer-encoding: chunked") && !head.contains("content-length"));
        let mut body = [0; 15];
        reader.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"5\r\nhello\r\n0\r\n\r\n");
        stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n").unwrap();
        thread::sleep(Duration::from_millis(100));
        stream.write_all(b"2\r\nde\r\n0\r\n\r\n").unwrap();
    });
    let server = start(&format!("http://{addr}"));
    let request =
        "POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let reply = send(&server, request);
    assert!(reply.ends_with("3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"), "{reply}");
}

#[test]
fn a_stale_connection_is_replaced() {
    // Closes after one response without announcing it.
    let (addr, connections) = upstream(|mut stream| {
        read_head(&mut BufReader::new(stream.try_clone().unwrap()));
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
    });
    let server = start(&format!("http://{addr}"));
    for _ in 0..5 {
        assert!(get(&server, "/").ends_with("ok"));
    }
    assert_eq!(connections.load(Ordering::SeqCst), 5);
}

#[test]
fn websockets() {
    let (addr, _) = upstream(|mut stream| {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let head = read_head(&mut reader).to_ascii_lowercase();
        assert!(head.contains("upgrade: websocket\r\n") && head.contains("connection: upgrade\r\n"), "{head}");
        let reply = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        stream.write_all(reply.as_bytes()).unwrap();
        let mut buf = [0; 4];
        while reader.read_exact(&mut buf).is_ok() {
            stream.write_all(&buf).unwrap();
        }
    });
    let server = springbok(options(&format!("/ws=http://{addr}")), Duration::from_secs(1));
    let mut stream = TcpStream::connect(server.addr).unwrap();
    stream.write_all(b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    assert!(read_head(&mut reader).starts_with("HTTP/1.1 101"));
    let mut buf = [0; 4];
    // Stays open past the idle timeout for as long as there is traffic.
    for _ in 0..5 {
        stream.write_all(b"ping").unwrap();
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        thread::sleep(Duration::from_millis(400));
    }
    // And is closed without.
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert_eq!(reader.read(&mut buf).unwrap(), 0);
}

#[test]
fn upstream_trouble() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let (silent, _) = upstream(|stream| {
        thread::sleep(Duration::from_secs(10));
        drop(stream);
    });
    let (slow, _) = upstream(|mut stream| {
        read_head(&mut BufReader::new(stream.try_clone().unwrap()));
        thread::sleep(Duration::from_millis(2500));
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nslow").unwrap();
    });
    let (partial, _) = upstream(|mut stream| {
        read_head(&mut BufReader::new(stream.try_clone().unwrap()));
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart").unwrap();
    });
    let routes =
        format!("/closed=http://{closed},/silent=http://{silent},/slow=http://{slow},/partial=http://{partial}");
    let server = springbok(options(&routes), Duration::from_secs(1));
    thread::scope(|scope| {
        scope.spawn(|| assert!(get(&server, "/closed").starts_with("HTTP/1.1 502")));
        scope.spawn(|| assert!(get(&server, "/silent").starts_with("HTTP/1.1 504")));
        // Slower than the idle timeout, which is about clients.
        scope.spawn(|| assert!(get(&server, "/slow").ends_with("slow")));
        // Closed early, so the client can tell that something is missing.
        scope.spawn(|| {
            let reply = get(&server, "/partial").to_ascii_lowercase();
            assert!(reply.contains("content-length: 100\r\n") && reply.ends_with("\r\n\r\npart"), "{reply}");
        });
    });
}

/// A FastCGI application: calls `app` with the parameters and the body.
fn fastcgi(
    app: impl Fn(&HashMap<String, String>, &[u8]) -> String + Send + Sync + 'static,
) -> (SocketAddr, Arc<AtomicUsize>) {
    upstream(move |mut stream| {
        loop {
            let (mut params, mut body, mut keep) = (Vec::new(), Vec::new(), false);
            loop {
                let mut h = [0; 8];
                if stream.read_exact(&mut h).is_err() {
                    return;
                }
                let mut content = vec![0; u16::from_be_bytes([h[4], h[5]]) as usize + h[6] as usize];
                stream.read_exact(&mut content).unwrap();
                match h[1] {
                    1 => keep = content[2] == 1,
                    4 => params.extend(content),
                    5 if content.is_empty() => break,
                    5 => body.extend(content),
                    kind => panic!("unexpected record {kind}"),
                }
            }
            let mut map = HashMap::new();
            let mut rest = &params[..];
            while !rest.is_empty() {
                let mut length = || {
                    let first = rest[0];
                    let (n, used) = if first < 128 {
                        (first as usize, 1)
                    } else {
                        (u32::from_be_bytes([first & 127, rest[1], rest[2], rest[3]]) as usize, 4)
                    };
                    rest = &rest[used..];
                    n
                };
                let (name, value) = (length(), length());
                let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
                map.insert(text(&rest[..name]), text(&rest[name..name + value]));
                rest = &rest[name + value..];
            }
            let reply = app(&map, &body);
            let mut out = Vec::new();
            // Awkward on purpose: tiny records, padding, and errors in between.
            for chunk in reply.as_bytes().chunks(700) {
                out.extend([1, 7, 0, 1, 0, 5, 3, 0]);
                out.extend(b"oops\n...");
                out.extend([1, 6, 0, 1, (chunk.len() >> 8) as u8, chunk.len() as u8, 5, 0]);
                out.extend(chunk);
                out.extend([0; 5]);
            }
            out.extend([1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            for piece in out.chunks(997) {
                stream.write_all(piece).unwrap();
            }
            if !keep {
                return;
            }
        }
    })
}

#[test]
fn fastcgi_runs_scripts() {
    let (addr, _) = fastcgi(|params, body| {
        let mut sorted: Vec<_> = params.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
        sorted.sort();
        format!("Status: 202 Fine\r\nContent-Type: text/plain\r\n\r\n{}body={}", sorted.concat(), body.len())
    });
    let server = start(&format!("fastcgi://{addr}"));

    let long = "x".repeat(70_000);
    let request = format!(
        "POST /index.php/a%20b?q=1 HTTP/1.1\r\nHost: shop.example:8080\r\nConnection: close\r\nProxy: http://evil\r\n\
         X_Real_Ip: 6.6.6.6\r\nCookie: a=1\r\nContent-Type: text/x\r\nContent-Length: {}\r\n\r\n{long}",
        long.len()
    );
    let reply = send(&server, &request);
    assert!(reply.starts_with("HTTP/1.1 202 Accepted\r\n"), "{reply}");
    assert!(!reply.to_ascii_lowercase().contains("status:"));
    for line in [
        "SCRIPT_FILENAME=/app/index.php",
        "SCRIPT_NAME=/index.php",
        "PATH_INFO=/a b",
        "REQUEST_URI=/index.php/a%20b?q=1",
        "QUERY_STRING=q=1",
        "REQUEST_METHOD=POST",
        "CONTENT_LENGTH=70000",
        "CONTENT_TYPE=text/x",
        "SERVER_NAME=shop.example",
        "REMOTE_ADDR=127.0.0.1",
        "HTTP_X_REAL_IP=127.0.0.1",
        "HTTP_COOKIE=a=1",
        "DOCUMENT_ROOT=/app",
        "body=70000",
    ] {
        assert!(reply.contains(line), "{line} not in {reply}");
    }
    assert!(!reply.contains("HTTP_PROXY") && !reply.contains("6.6.6.6"));

    // Clean URLs go to the front controller; source code goes nowhere.
    assert!(get(&server, "/products/7").contains("SCRIPT_NAME=/index.php\n"));
    assert!(get(&server, "/blog/").contains("SCRIPT_NAME=/blog/index.php\n"));
    assert!(!get(&server, "/index.php").contains("secret"));
    assert!(get(&server, "/hello.txt").ends_with("static hello"));

    let chunked =
        "POST /x HTTP/1.1\r\nHost: x\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    assert!(send(&server, chunked).contains("CONTENT_LENGTH=3\n"));
}

#[test]
fn fastcgi_replies() {
    let (addr, connections) = fastcgi(|params, _| match params["REQUEST_URI"].as_str() {
        "/login" => "Location: /home\nSet-Cookie: a=1\nSet-Cookie: b=2\n\n".into(),
        "/large" => format!("Content-Type: text/plain\r\n\r\n{}", "0123456789".repeat(50_000)),
        "/broken" => "this is not a header\r\n\r\n".into(),
        _ => "\r\nplain".into(),
    });
    let opts = ProxyOptions { fastcgi_keepalive: 2, ..options(&format!("fastcgi://{addr}")) };
    let server = springbok(opts, Duration::from_secs(30));
    let login = get(&server, "/login").to_ascii_lowercase();
    assert!(login.starts_with("http/1.1 302") && login.contains("location: /home"));
    assert!(login.contains("set-cookie: a=1") && login.contains("set-cookie: b=2"));
    let large = get(&server, "/large");
    assert!(large.len() > 500_000 && large.ends_with("0\r\n\r\n"), "{}", large.len());
    assert!(get(&server, "/").ends_with("plain"));
    assert_eq!(connections.load(Ordering::SeqCst), 1, "kept open when asked to");
    assert!(get(&server, "/broken").starts_with("HTTP/1.1 502"));
}

#[test]
fn an_unfinished_upload_stays_unfinished() {
    // PHP must not run on half an upload as if it were all of it.
    let completed = Arc::new(AtomicBool::new(false));
    let flag = completed.clone();
    let (addr, connections) = fastcgi(move |_, _| {
        flag.store(true, Ordering::SeqCst);
        "\r\n".into()
    });
    let server = start(&format!("fastcgi://{addr}"));
    let mut stream = TcpStream::connect(server.addr).unwrap();
    stream.write_all(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nonly this").unwrap();
    thread::sleep(Duration::from_millis(300));
    drop(stream);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    assert!(!completed.load(Ordering::SeqCst));
}
