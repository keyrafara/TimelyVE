use std::env;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;


const DEFAULT_CERT: &str = "/etc/cero-ve/tls/cert.pem";
const DEFAULT_KEY: &str = "/etc/cero-ve/tls/key.pem";

#[tokio::main]
async fn main() {
    // Default dual-stack so the panel answers on IPv6 too (IPv4-mapped
    // clients still work); fall back to IPv4-only if the host has no IPv6.
    let bind_env = env::var("CERO_PROXY_BIND").ok();
    let bind_addr: SocketAddr = bind_env
        .as_deref()
        .unwrap_or("[::]:8006")
        .parse()
        .expect("CERO_PROXY_BIND must be host:port");

    let daemon_addr = env::var("CERO_DAEMON_ADDR").unwrap_or_else(|_| "127.0.0.1:85".into());
    let tls_enabled = env::var("CERO_PROXY_TLS").map(|v| v != "0").unwrap_or(true);
    let allow_http = env::var("CERO_PROXY_ALLOW_HTTP").map(|v| v == "1").unwrap_or(false);
    let cert_path = env::var("CERO_TLS_CERT").unwrap_or_else(|_| DEFAULT_CERT.into());
    let key_path = env::var("CERO_TLS_KEY").unwrap_or_else(|_| DEFAULT_KEY.into());

    let tls_acceptor = if tls_enabled {
        match load_tls_acceptor(&cert_path, &key_path) {
            Ok(a) => Some(a),
            Err(e) => {
                // Fail closed: never silently serve the panel over plain
                // HTTP on the LAN because the cert is missing/broken.
                eprintln!("cero-proxy: TLS enabled but cert/key unusable ({e}); plain HTTP limited to loopback");
                None
            }
        }
    } else {
        None
    };

    let listener = match TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) if bind_addr.is_ipv6() && bind_addr.ip().is_unspecified() => {
            eprintln!("cero-proxy: dual-stack bind failed ({e}), falling back to 0.0.0.0:8006");
            TcpListener::bind("0.0.0.0:8006")
                .await
                .expect("cero-proxy failed to bind")
        }
        Err(e) => panic!("cero-proxy failed to bind {bind_addr}: {e}"),
    };

    let scheme = if tls_acceptor.is_some() { "https" } else { "http" };
    println!(
        "cero-proxy v{} listening on {scheme}://{bind_addr} -> cero-daemon ({daemon_addr})",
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

async fn handle_stream<S>(mut client: S, target: &str, peer_addr: SocketAddr, is_tls: bool, redirect_https: bool)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = [0u8; 4096];
    let Ok(Ok(n)) = tokio::time::timeout(std::time::Duration::from_secs(15), client.read(&mut buf)).await else {
        return;
    };
    if n == 0 {
        return;
    }

    let head = String::from_utf8_lossy(&buf[..n]);
    let first_line = head.lines().next().unwrap_or("");

    if redirect_https && !is_tls {
        let uri = first_line.split_whitespace().nth(1).unwrap_or("/");
        let host = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("host").then(|| v.trim())
            })
            .filter(|h| !h.is_empty() && !h.chars().any(|c| c.is_ascii_control() || c.is_whitespace()));
        if let Some(h) = host {
            let clean_uri: String = uri.chars().filter(|c| !c.is_ascii_control()).collect();
            let resp = format!(
                "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{h}{clean_uri}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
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

    // Serve embedded static UI directly from non-root cero-proxy (no-cache for HTML/CSS/JS; cache immutable media/fonts)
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
    let forward_buf = inject_forwarded_headers(&buf[..n], &peer_ip, proto);

    // Transparently splice HTTP API, streaming ISO uploads, and WebSockets to cero-daemon
    match TcpStream::connect(target).await {
        Ok(mut upstream) => {
            if upstream.write_all(&forward_buf).await.is_err() {
                return;
            }
            let _ = copy_bidirectional(&mut client, &mut upstream).await;
            let _ = client.shutdown().await;
        }
        Err(_) => {
            let msg = r#"{"error":"cero-daemon (127.0.0.1:85) is not running"}"#;
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = client.write_all(resp.as_bytes()).await;
        }
    }
}

fn inject_forwarded_headers(raw: &[u8], peer_ip: &str, proto: &str) -> Vec<u8> {
    // Strip any client-supplied X-Forwarded-* so rate limiting / auth
    // decisions downstream cannot be spoofed from the LAN. Operate on raw
    // bytes and only within the header block so binary bodies (uploads)
    // in the same read are never corrupted.
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(raw.len());
    let (head, body) = raw.split_at(header_end);
    let head_lower: Vec<u8> = head.iter().map(|b| b.to_ascii_lowercase()).collect();
    let is_upgrade = head_lower.windows(9).any(|w| w == b"\nupgrade:")
        || head_lower.windows(19).any(|w| w == b"connection: upgrade");
    // Single-shot forwarding: force Connection: close on non-upgrade
    // requests so every request carries fresh X-Forwarded-* headers.
    let conn_close = if is_upgrade { "" } else { "\r\nConnection: close" };
    let mut out = Vec::with_capacity(raw.len() + 64);
    let mut first = true;
    for line in head.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if first {
            out.extend_from_slice(line);
            out.extend_from_slice(
                format!("\r\nX-Forwarded-For: {peer_ip}\r\nX-Forwarded-Proto: {proto}{conn_close}").as_bytes(),
            );
            first = false;
            continue;
        }
        let lower: Vec<u8> = line.iter().map(|b| b.to_ascii_lowercase()).collect();
        if lower.starts_with(b"x-forwarded-for:")
            || lower.starts_with(b"x-forwarded-proto:")
            || lower.starts_with(b"x-real-ip:")
            || (!is_upgrade && lower.starts_with(b"connection:"))
        {
            continue;
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(line);
    }
    out.extend_from_slice(body);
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
    cero_core::web_assets::lookup_owned(path).map(|(ct, body, _)| (ct, body))
}

#[cfg(test)]
mod tests {
    use super::inject_forwarded_headers;

    #[test]
    fn strips_spoofed_forwarded_headers_and_keeps_body() {
        let raw = b"POST /api/v1/auth/login HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 1.2.3.4\r\nContent-Length: 4\r\n\r\n\x00\xff\xfe\x01";
        let out = inject_forwarded_headers(raw, "192.168.18.9", "https");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("X-Forwarded-For: 192.168.18.9"));
        assert!(!text.contains("1.2.3.4"));
        assert!(out.ends_with(&[0x00, 0xff, 0xfe, 0x01]));
        assert!(text.contains("Host: x\r\n"));
    }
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
mod upstream_proxy_tests {
    use super::inject_forwarded_headers;

    #[test]
    fn injects_forwarded_and_close_except_websocket() {
        let req = b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
        let out = String::from_utf8(inject_forwarded_headers(req, "10.0.0.1", "https")).unwrap();
        assert!(out.contains("X-Forwarded-For: 10.0.0.1\r\n"));
        assert!(out.contains("Connection: close\r\n"));
        assert!(!out.to_ascii_lowercase().contains("keep-alive"));
        let ws = b"GET /ws/shell HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        let ws_out = String::from_utf8(inject_forwarded_headers(ws, "10.0.0.1", "https")).unwrap();
        assert!(ws_out.contains("Connection: Upgrade\r\n"));
        assert!(!ws_out.contains("Connection: close\r\n"));
        let bin = b"POST /upload HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n\xff\xfe\x00\x80";
        let bin_out = inject_forwarded_headers(bin, "10.0.0.1", "https");
        assert!(bin_out.ends_with(b"\r\n\r\n\xff\xfe\x00\x80"));
    }
}
