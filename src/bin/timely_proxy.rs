use std::env;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;


const DEFAULT_CERT: &str = "/etc/timely/tls/cert.pem";
const DEFAULT_KEY: &str = "/etc/timely/tls/key.pem";

/// Largest accepted request or response header block.
const MAX_HEAD_BYTES: usize = 64 * 1024;
const REQUEST_HEAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// The daemon may first connect to a peer node before it answers.
const UPGRADE_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

#[tokio::main]
async fn main() {
    // Default dual-stack so the panel answers on IPv6 too (IPv4-mapped
    // clients still work); fall back to IPv4-only if the host has no IPv6.
    let bind_env = env::var("TIMELY_PROXY_BIND").ok();
    let bind_addr: SocketAddr = bind_env
        .as_deref()
        .unwrap_or("[::]:8006")
        .parse()
        .expect("TIMELY_PROXY_BIND must be host:port");

    let daemon_addr = env::var("TIMELY_DAEMON_ADDR").unwrap_or_else(|_| "127.0.0.1:85".into());
    let tls_enabled = env::var("TIMELY_PROXY_TLS").map(|v| v != "0").unwrap_or(true);
    let allow_http = env::var("TIMELY_PROXY_ALLOW_HTTP").map(|v| v == "1").unwrap_or(false);
    let cert_path = env::var("TIMELY_TLS_CERT").unwrap_or_else(|_| DEFAULT_CERT.into());
    let key_path = env::var("TIMELY_TLS_KEY").unwrap_or_else(|_| DEFAULT_KEY.into());

    let tls_acceptor = if tls_enabled {
        match load_tls_acceptor(&cert_path, &key_path) {
            Ok(a) => Some(a),
            Err(e) => {
                // Fail closed: never silently serve the panel over plain
                // HTTP on the LAN because the cert is missing/broken.
                eprintln!("timely-proxy: TLS enabled but cert/key unusable ({e}); plain HTTP limited to loopback");
                None
            }
        }
    } else {
        None
    };

    let listener = match TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) if bind_addr.is_ipv6() && bind_addr.ip().is_unspecified() => {
            eprintln!("timely-proxy: dual-stack bind failed ({e}), falling back to 0.0.0.0:8006");
            TcpListener::bind("0.0.0.0:8006")
                .await
                .expect("timely-proxy failed to bind")
        }
        Err(e) => panic!("timely-proxy failed to bind {bind_addr}: {e}"),
    };

    let scheme = if tls_acceptor.is_some() { "https" } else { "http" };
    println!(
        "timely-proxy v{} listening on {scheme}://{bind_addr} -> timely-daemon ({daemon_addr})",
        env!("CARGO_PKG_VERSION")
    );

    loop {
        let Ok((stream, peer_addr)) = listener.accept().await else {
            continue;
        };
        let target = daemon_addr.clone();
        let acceptor = tls_acceptor.clone();
        // Normalize IPv4-mapped clients (::ffff:127.0.0.1) so loopback
        // checks and X-Forwarded-For see the real IPv4 address.
        let peer_addr = match peer_addr.ip() {
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(std::net::IpAddr::V4(v4), peer_addr.port()),
                None => peer_addr,
            },
            _ => peer_addr,
        };
        tokio::spawn(async move {
            if let Some(acc) = acceptor {
                // Auto-detect TLS ClientHello (0x16) vs plain HTTP on same port 8006
                let mut first = [0u8; 1];
                if let Ok(Ok(1)) = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    stream.peek(&mut first),
                )
                .await
                {
                    if first[0] == 0x16 {
                        if let Ok(tls_stream) = acc.accept(stream).await {
                            handle_stream(tls_stream, &target, peer_addr, true, false).await;
                        }
                        return;
                    }
                }
                handle_stream(stream, &target, peer_addr, false, !allow_http && !peer_addr.ip().is_loopback()).await;
                return;
            }
            handle_stream(stream, &target, peer_addr, false, tls_enabled && !allow_http && !peer_addr.ip().is_loopback()).await;
        });
    }
}

fn load_tls_acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor, String> {
    let cert_file = File::open(cert_path).map_err(|e| e.to_string())?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;

    let key_file = File::open(key_path).map_err(|e| e.to_string())?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "No private key found in PEM".to_string())?;

    #[allow(deprecated)]
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Where a plain HTTP request is sent to: the same host and page, over HTTPS.
fn https_location(host: &str, uri: &str) -> Option<String> {
    let host_ok = !host.is_empty()
        && host.len() <= 255
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    if !host_ok {
        return None;
    }
    // Without the slash, the rest could change the host in front of it.
    let page: String = if uri.starts_with('/') { uri.chars().filter(|c| !c.is_ascii_control()).collect() } else { "/".into() };
    Some(format!("https://{host}{page}"))
}

async fn handle_stream<S>(mut client: S, target: &str, peer_addr: SocketAddr, is_tls: bool, redirect_https: bool)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Decide on the complete header block only: a request split over several
    // packets must not hide headers from the checks below.
    let (buf, head_len) = match tokio::time::timeout(REQUEST_HEAD_TIMEOUT, read_head(&mut client)).await {
        Ok(Ok(v)) => v,
        Ok(Err(HeadError::TooLarge)) => {
            let _ = client
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            let _ = client.shutdown().await;
            return;
        }
        _ => return,
    };

    let head = String::from_utf8_lossy(&buf[..head_len]);
    let first_line = head.lines().next().unwrap_or("");

    if redirect_https && !is_tls {
        let uri = first_line.split_whitespace().nth(1).unwrap_or("/");
        let host = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("host").then(|| v.trim())
            });
        if let Some(location) = host.and_then(|h| https_location(h, uri)) {
            let resp = format!(
                "HTTP/1.1 301 Moved Permanently\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = client.write_all(resp.as_bytes()).await;
            let _ = client.shutdown().await;
            return;
        }
        // No usable Host header: refuse rather than forward plain HTTP.
        let resp = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = client.write_all(resp.as_bytes()).await;
        let _ = client.shutdown().await;
        return;
    }

    // Ticketed SPICE HTTP CONNECT tunnel: CONNECT <hex-ticket>.spice:<port> HTTP/1.1
    if let Some(spice_ticket) = match_spice_connect(first_line) {
        match lookup_spice_ticket_port(target, &spice_ticket).await {
            Some(port) if (6100..=6600).contains(&port) => {
                match TcpStream::connect(("127.0.0.1", port)).await {
                    Ok(mut spice_up) => {
                        let ok = b"HTTP/1.1 200 Connection Established\r\n\r\n";
                        if client.write_all(ok).await.is_err() {
                            return;
                        }
                        let _ = copy_bidirectional(&mut client, &mut spice_up).await;
                    }
                    Err(_) => {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    }
                }
            }
            _ => {
                let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            }
        }
        return;
    }

    // Serve embedded static UI directly from non-root timely-proxy (no-cache for HTML/CSS/JS; cache immutable media/fonts)
    if let Some((ct, body)) = match_static_asset(first_line) {
        let cc = if matches!(ct, "font/woff2" | "image/png") {
            "public, max-age=86400"
        } else {
            "no-store, no-cache, must-revalidate"
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nCache-Control: {cc}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: SAMEORIGIN\r\nReferrer-Policy: same-origin\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self' ws: wss: https://cloudflareinsights.com; frame-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = client.write_all(resp.as_bytes()).await;
        let _ = client.write_all(&body).await;
        let _ = client.shutdown().await;
        return;
    }

    let proto = if is_tls { "https" } else { "http" };
    let peer_ip = peer_addr.ip().to_string();
    let upgrade = is_upgrade_request(&buf[..head_len]);
    let mut forward_buf = forward_head(&buf[..head_len], &peer_ip, proto, upgrade);
    if !upgrade {
        // Bytes after the head belong to the body. After an upgrade request
        // nothing may follow before the 101 reply, so they are dropped.
        forward_buf.extend_from_slice(&buf[head_len..]);
    }

    // Transparently splice HTTP API, streaming ISO uploads, and WebSockets to timely-daemon
    match TcpStream::connect(target).await {
        Ok(mut upstream) => {
            if upstream.write_all(&forward_buf).await.is_err() {
                return;
            }
            if upgrade {
                relay_upgrade(&mut client, &mut upstream).await;
            } else {
                let _ = copy_bidirectional(&mut client, &mut upstream).await;
            }
            let _ = client.shutdown().await;
        }
        Err(_) => {
            let msg = r#"{"error":"timely-daemon (127.0.0.1:85) is not running"}"#;
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = client.write_all(resp.as_bytes()).await;
        }
    }
}

/// The connection becomes a raw tunnel only after the daemon really switched
/// protocols. Until then, and after any other reply, nothing the client sends
/// is passed on.
async fn relay_upgrade<S>(client: &mut S, upstream: &mut TcpStream)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(Ok((reply, head_len))) = tokio::time::timeout(UPGRADE_REPLY_TIMEOUT, read_head(upstream)).await else {
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };
    let switched = String::from_utf8_lossy(&reply[..head_len]).split_whitespace().nth(1) == Some("101");
    if client.write_all(&reply).await.is_err() {
        return;
    }
    if switched {
        let _ = copy_bidirectional(client, upstream).await;
    } else {
        let _ = tokio::io::copy(upstream, client).await;
    }
}

enum HeadError {
    TooLarge,
    Closed,
}

/// Read until the header block is complete. Returns everything read so far
/// and the length of the header block including its final empty line.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(Vec<u8>, usize), HeadError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await.map_err(|_| HeadError::Closed)?;
        if n == 0 {
            return Err(HeadError::Closed);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = head_end(&buf) {
            return Ok((buf, end));
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(HeadError::TooLarge);
        }
    }
}

/// End of the header block. A bare LF counts as a line end too, because the
/// daemon's HTTP parser accepts it.
fn head_end(buf: &[u8]) -> Option<usize> {
    let mut line_start = 0;
    for (i, _) in buf.iter().enumerate().filter(|(_, b)| **b == b'\n') {
        if line_start > 0 && matches!(&buf[line_start..i], b"" | b"\r") {
            return Some(i + 1);
        }
        line_start = i + 1;
    }
    None
}

fn header_lines(head: &[u8]) -> impl Iterator<Item = (String, &[u8])> {
    head.split(|b| *b == b'\n').skip(1).filter_map(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|b| *b == b':')?;
        let name = String::from_utf8_lossy(&line[..colon]).trim().to_ascii_lowercase();
        Some((name, &line[colon + 1..]))
    })
}

/// A body-less GET that asks for a protocol switch (WebSocket consoles).
fn is_upgrade_request(head: &[u8]) -> bool {
    let (mut upgrade, mut connection, mut body) = (false, false, false);
    for (name, value) in header_lines(head) {
        let value = String::from_utf8_lossy(value).trim().to_ascii_lowercase();
        match name.as_str() {
            "upgrade" => upgrade = true,
            "connection" => connection |= value.split(',').any(|t| t.trim() == "upgrade"),
            "content-length" => body |= value != "0",
            "transfer-encoding" => body = true,
            _ => {}
        }
    }
    head.starts_with(b"GET ") && upgrade && connection && !body
}

/// Rebuild the request head for the daemon. Client-supplied X-Forwarded-* are
/// stripped so rate limiting and auth decisions cannot be spoofed, and every
/// connection carries a single request, so each one gets fresh headers.
fn forward_head(head: &[u8], peer_ip: &str, proto: &str, upgrade: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 128);
    let mut lines = head.split(|b| *b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    out.extend_from_slice(lines.next().unwrap_or_default());
    let connection = if upgrade { "Upgrade, close" } else { "close" };
    // Another proxy on this host is in front, so the visitor is somewhere else.
    let behind = peer_ip.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
        && header_lines(head).any(|(name, _)| matches!(name.as_str(), "x-forwarded-for" | "forwarded" | "x-real-ip" | "cf-connecting-ip"));
    out.extend_from_slice(
        format!("\r\nX-Forwarded-For: {peer_ip}\r\nX-Forwarded-Proto: {proto}\r\nConnection: {connection}\r\n").as_bytes(),
    );
    if behind {
        out.extend_from_slice(b"X-Timely-Behind: proxy\r\n");
    }
    for line in lines.filter(|l| !l.is_empty()) {
        let name = line.split(|b| *b == b':').next().unwrap_or_default().trim_ascii().to_ascii_lowercase();
        let dropped = matches!(
            name.as_slice(),
            b"x-forwarded-for" | b"x-forwarded-proto" | b"x-real-ip" | b"x-timely-behind" | b"connection" | b"keep-alive" | b"proxy-connection"
        ) || (!upgrade && name == b"upgrade");
        if !dropped {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn match_static_asset(first_line: &str) -> Option<(&'static str, std::borrow::Cow<'static, [u8]>)> {
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    if method != "GET" {
        return None;
    }
    let path = uri.split('?').next().unwrap_or(uri);
    timely_core::web_assets::lookup_owned(path).map(|(ct, body, _)| (ct, body))
}

fn match_spice_connect(first_line: &str) -> Option<String> {
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let authority = parts.next()?;
    if method != "CONNECT" {
        return None;
    }
    let host = authority.split(':').next()?;
    let ticket = host.strip_suffix(".spice")?;
    if ticket.len() >= 32 && ticket.len() <= 64 && ticket.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(ticket.to_ascii_lowercase())
    } else {
        None
    }
}

async fn lookup_spice_ticket_port(daemon_addr: &str, ticket: &str) -> Option<u16> {
    let mut stream = TcpStream::connect(daemon_addr).await.ok()?;
    let req = format!(
        "GET /internal/spice-ticket/{ticket} HTTP/1.1\r\nHost: {daemon_addr}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut buf = Vec::with_capacity(512);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), stream.read_to_end(&mut buf)).await.ok()?;
    let text = String::from_utf8_lossy(&buf);
    if !text.starts_with("HTTP/1.1 200") && !text.starts_with("HTTP/1.0 200") {
        return None;
    }
    let body = text.split("\r\n\r\n").nth(1)?;
    let v: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    v.get("port")?.as_u64().and_then(|p| u16::try_from(p).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const WS: &[u8] = b"GET /api/v1/shell/ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\r\n";

    #[test]
    fn the_way_to_https_stays_on_the_same_host() {
        assert_eq!(https_location("panel.example:8006", "/a?b=c").unwrap(), "https://panel.example:8006/a?b=c");
        assert_eq!(https_location("[fd00::1]:8006", "/").unwrap(), "https://[fd00::1]:8006/");
        assert_eq!(https_location("panel.example", "@other.example/").unwrap(), "https://panel.example/");
        assert_eq!(https_location("panel.example", "http://other.example/").unwrap(), "https://panel.example/");
        for bad in ["", "a b", "a/b", "a@b", "a?b", "a#b", "a\\b", "a%2fb", "a\"b"] {
            assert_eq!(https_location(bad, "/"), None, "{bad}");
        }
    }

    #[test]
    fn says_when_another_proxy_is_in_front() {
        let head = |more: &str, from: &str| String::from_utf8(forward_head(format!("GET / HTTP/1.1\r\nHost: x\r\n{more}\r\n").as_bytes(), from, "https", false)).unwrap();
        assert!(head("X-Forwarded-For: 192.0.2.1\r\n", "127.0.0.1").contains("\r\nX-Timely-Behind: proxy\r\n"));
        assert!(!head("", "127.0.0.1").contains("X-Timely"));
        // Nobody else can say that, and from elsewhere it means nothing.
        assert!(!head("X-Timely-Behind: me\r\n", "127.0.0.1").contains("X-Timely"));
        assert!(!head("X-Forwarded-For: 192.0.2.1\r\n", "192.0.2.7").contains("X-Timely"));
    }

    fn forwarded(raw: &[u8]) -> String {
        let end = head_end(raw).unwrap();
        let up = is_upgrade_request(&raw[..end]);
        String::from_utf8(forward_head(&raw[..end], "192.168.18.9", "https", up)).unwrap()
    }

    #[test]
    fn strips_spoofed_forwarded_headers() {
        let text = forwarded(b"POST /login HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 1.2.3.4\r\nx-real-ip:5.6.7.8\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\n");
        assert!(text.starts_with("POST /login HTTP/1.1\r\nX-Forwarded-For: 192.168.18.9\r\n"));
        assert!(!text.contains("1.2.3.4") && !text.contains("5.6.7.8") && !text.contains("keep-alive"));
        assert!(text.contains("Connection: close\r\n") && text.contains("Host: x\r\n"));
        assert!(text.ends_with("Content-Length: 4\r\n\r\n"));
    }

    #[test]
    fn only_real_upgrade_requests_keep_the_upgrade() {
        assert!(is_upgrade_request(WS));
        assert!(forwarded(WS).contains("Connection: Upgrade, close\r\n"));
        for raw in [
            &b"GET / HTTP/1.1\r\nUpgrade: x\r\n\r\n"[..],
            b"POST / HTTP/1.1\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n",
            b"GET / HTTP/1.1\r\nUpgrade: x\r\nConnection: upgrade\r\nContent-Length: 9\r\n\r\n",
            b"GET / HTTP/1.1\r\nUpgrade: x\r\nConnection: upgrade\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert!(!is_upgrade_request(raw));
            assert!(!forwarded(raw).to_ascii_lowercase().contains("upgrade"));
        }
    }

    #[test]
    fn head_end_accepts_bare_line_feeds() {
        assert_eq!(head_end(b"GET / HTTP/1.1\r\nA: b\r\n\r\nrest"), Some(24));
        assert_eq!(head_end(b"GET / HTTP/1.1\nA: b\n\nrest"), Some(21));
        assert_eq!(head_end(b"GET / HTTP/1.1\r\nA: b\r\n"), None);
    }

    /// Fake daemon: reads one head, answers `reply`, returns all it received
    /// (later bytes are echoed back).
    async fn daemon(reply: &'static [u8]) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let Ok((mut got, _)) = read_head(&mut s).await else { panic!("no head") };
            s.write_all(reply).await.unwrap();
            let mut chunk = [0u8; 1024];
            while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(300), s.read(&mut chunk)).await {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&chunk[..n]);
                let _ = s.write_all(&chunk[..n]).await;
            }
            got
        });
        (addr, task)
    }

    fn start(addr: String) -> tokio::io::DuplexStream {
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            handle_stream(server, &addr, "10.0.0.7:1234".parse().unwrap(), true, false).await;
        });
        client
    }

    #[tokio::test]
    async fn no_second_request_after_a_refused_upgrade() {
        let (addr, task) = daemon(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\nno").await;
        let mut c = start(addr);
        let second = b"POST /login HTTP/1.1\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n";
        c.write_all(&[WS, second].concat()).await.unwrap();
        let mut reply = [0u8; 64];
        let n = c.read(&mut reply).await.unwrap();
        assert!(reply[..n].starts_with(b"HTTP/1.1 401"));
        let _ = c.write_all(second).await;
        let got = String::from_utf8(task.await.unwrap()).unwrap();
        assert!(got.contains("X-Forwarded-For: 10.0.0.7"));
        assert!(!got.contains("6.6.6.6") && !got.contains("POST"), "{got}");
    }

    #[tokio::test]
    async fn websocket_tunnel_opens_after_101() {
        let (addr, task) = daemon(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nhi").await;
        let mut c = start(addr);
        // Head split over two writes.
        c.write_all(&WS[..40]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.write_all(&WS[40..]).await.unwrap();
        let mut buf = [0u8; 256];
        let n = c.read(&mut buf).await.unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 101") && buf[..n].ends_with(b"hi"));
        c.write_all(b"frame").await.unwrap();
        let n = c.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"frame");
        assert!(task.await.unwrap().ends_with(b"\r\n\r\nframe"));
    }

    #[tokio::test]
    async fn split_head_cannot_hide_a_forwarded_header_and_body_is_kept() {
        let (addr, task) = daemon(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let mut c = start(addr);
        c.write_all(b"POST /up HTTP/1.1\r\nHost: x\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.write_all(b"X-Forwarded-For: 6.6.6.6\r\nContent-Length: 4\r\n\r\n\x00\xff\xfe\x01").await.unwrap();
        let got = task.await.unwrap();
        assert!(got.ends_with(b"\r\n\r\n\x00\xff\xfe\x01"));
        assert!(!String::from_utf8_lossy(&got).contains("6.6.6.6"));
    }
}
