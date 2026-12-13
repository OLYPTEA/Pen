//! Embedded HTTP / CONNECT proxy enforcing the domain allowlist.
//!
//! Bound to `127.0.0.1` on an ephemeral port and advertised to the child through
//! `HTTP(S)_PROXY`/`ALL_PROXY`. The sandbox makes the proxy the *only* reachable TCP endpoint
//! (Landlock `ConnectTcp` on Linux, Seatbelt `network-outbound` on macOS) and blocks UDP, so a
//! client that ignores the proxy variables simply cannot connect.
//!
//! Decisions are made on the host name the client asked for, which the proxy resolves itself:
//! - exact names (`crates.io`) or one-level wildcards (`*.example.com` = any subdomain);
//! - IP literals are never allowed;
//! - names resolving only to loopback/private/link-local addresses are refused (DNS rebinding,
//!   cloud metadata at 169.254.169.254) unless `allow_private` is set;
//! - only allow-listed ports (default 80 and 443).
//!
//! Plain-HTTP requests are forwarded with `Connection: close` after one request, so a reused
//! connection can never be steered to a second host. HTTPS is tunnelled; the proxy never sees
//! plaintext. Thread-per-connection on `std::net`: agents open few, long-lived connections.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 512;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Normalized allowlist entries (`example.com`, `*.example.com`).
    pub allowed_domains: Vec<String>,
    /// Allowed destination ports; `None` allows any port.
    pub allowed_ports: Option<Vec<u16>>,
    /// Allow destinations that resolve to loopback/private/link-local addresses.
    pub allow_private: bool,
}

/// One line of the post-run network audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub host: String,
    pub allowed: bool,
    /// Why it was refused (empty when allowed).
    pub reason: String,
    pub count: u64,
}

#[derive(Default)]
struct Audit {
    records: BTreeMap<(String, bool), AuditRecord>,
}

struct Shared {
    config: ProxyConfig,
    audit: Mutex<Audit>,
    active: AtomicUsize,
    stopping: AtomicBool,
}

impl Shared {
    fn record(&self, host: &str, allowed: bool, reason: &str) {
        let mut audit = self.audit.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = audit
            .records
            .entry((host.to_string(), allowed))
            .or_insert_with(|| AuditRecord {
                host: host.to_string(),
                allowed,
                reason: reason.to_string(),
                count: 0,
            });
        entry.count += 1;
    }
}

pub struct Proxy {
    pub port: u16,
    shared: Arc<Shared>,
}

impl Proxy {
    /// Bind `127.0.0.1:0` and start accepting in a background thread.
    pub fn start(config: ProxyConfig) -> io::Result<Proxy> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let shared = Arc::new(Shared {
            config,
            audit: Mutex::new(Audit::default()),
            active: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
        });
        let accept_shared = Arc::clone(&shared);
        thread::Builder::new()
            .name("airlock-proxy".into())
            .spawn(move || accept_loop(listener, accept_shared))?;
        Ok(Proxy { port, shared })
    }

    /// `http://127.0.0.1:<port>`.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Stop accepting and return the audit, allowed hosts first, then by host name.
    pub fn stop(self) -> Vec<AuditRecord> {
        self.shared.stopping.store(true, Ordering::SeqCst);
        // Wake the blocking accept() so the thread can observe the flag.
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)),
            Duration::from_secs(1),
        );
        let audit = self
            .shared
            .audit
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut records: Vec<AuditRecord> = audit.records.values().cloned().collect();
        records.sort_by(|a, b| b.allowed.cmp(&a.allowed).then_with(|| a.host.cmp(&b.host)));
        records
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    for stream in listener.incoming() {
        if shared.stopping.load(Ordering::SeqCst) {
            break;
        }
        let Ok(mut client) = stream else { continue };
        if shared.active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            let _ = respond(&mut client, 503, "too many connections");
            continue;
        }
        shared.active.fetch_add(1, Ordering::SeqCst);
        let conn_shared = Arc::clone(&shared);
        let spawned = thread::Builder::new()
            .name("airlock-proxy-conn".into())
            .spawn(move || {
                let _ = handle(client, &conn_shared);
                conn_shared.active.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            shared.active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Parsed request head.
struct Head {
    method: String,
    target: String,
    version: String,
    /// Header lines (without the request line), verbatim.
    headers: Vec<String>,
}

fn handle(mut client: TcpStream, shared: &Shared) -> io::Result<()> {
    client.set_read_timeout(Some(HEAD_TIMEOUT))?;
    let (head_bytes, leftover) = match read_head(&mut client)? {
        Some(parts) => parts,
        None => return respond(&mut client, 400, "malformed request"),
    };
    let Some(head) = parse_head(&head_bytes) else {
        return respond(&mut client, 400, "malformed request");
    };

    let is_connect = head.method.eq_ignore_ascii_case("CONNECT");
    let parsed = if is_connect {
        parse_authority(&head.target, 443).map(|(h, p)| (h, p, String::new()))
    } else {
        parse_http_url(&head.target)
    };
    let Some((host, port, path)) = parsed else {
        return respond(
            &mut client,
            400,
            "only CONNECT and absolute http:// requests are supported",
        );
    };

    let upstream = match decide(&shared.config, &host, port) {
        Ok(addrs) => connect_any(&addrs),
        Err(reason) => {
            shared.record(&host, false, &reason);
            return respond(&mut client, 403, &format!("airlock: {host}: {reason}"));
        }
    };
    let mut upstream = match upstream {
        Ok(s) => s,
        Err(e) => {
            shared.record(&host, false, "connection failed");
            return respond(
                &mut client,
                502,
                &format!("airlock: cannot reach {host}: {e}"),
            );
        }
    };
    shared.record(&host, true, "");

    client.set_read_timeout(None)?;
    if is_connect {
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    } else {
        let mut out = format!("{} {} {}\r\n", head.method, path, head.version);
        for line in &head.headers {
            let name = line.split(':').next().unwrap_or_default().trim();
            let hop_by_hop = [
                "proxy-connection",
                "proxy-authorization",
                "connection",
                "keep-alive",
            ];
            if !hop_by_hop.iter().any(|h| name.eq_ignore_ascii_case(h)) {
                out.push_str(line);
                out.push_str("\r\n");
            }
        }
        out.push_str("Connection: close\r\n\r\n");
        upstream.write_all(out.as_bytes())?;
    }
    upstream.write_all(&leftover)?;
    splice(client, upstream)
}

/// Read until the end of the request head. Returns `(head, bytes read past the head)`.
fn read_head(client: &mut TcpStream) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let n = client.read(&mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
        if let Some(end) = find(&buf, b"\r\n\r\n") {
            let leftover = buf.split_off(end + 4);
            buf.truncate(end);
            return Ok(Some((buf, leftover)));
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Ok(None);
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_head(bytes: &[u8]) -> Option<Head> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split("\r\n");
    let mut request = lines.next()?.split(' ');
    let head = Head {
        method: request.next()?.to_string(),
        target: request.next()?.to_string(),
        version: request.next()?.to_string(),
        headers: lines.map(str::to_string).collect(),
    };
    let valid_method =
        !head.method.is_empty() && head.method.bytes().all(|b| b.is_ascii_alphabetic());
    let valid = valid_method
        && request.next().is_none()
        && head.version.starts_with("HTTP/1.")
        && head.headers.iter().all(|h| h.contains(':'));
    valid.then_some(head)
}

/// `host:port` or `[v6]:port` → (lowercase host without brackets/trailing dot, port).
fn parse_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        (h, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (authority, default_port),
        }
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains(['/', '@', ' ']) {
        return None;
    }
    Some((host, port))
}

/// `http://host[:port][/path]` → (host, port, origin-form path).
fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let scheme_len = "http://".len();
    let rest = url
        .get(..scheme_len)
        .filter(|s| s.eq_ignore_ascii_case("http://"))
        .and_then(|_| url.get(scheme_len..))?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (rest.get(..i)?, rest.get(i..)?),
        None => (rest, "/"),
    };
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    let (host, port) = parse_authority(authority, 80)?;
    Some((host, port, path))
}

/// Does `host` match an allowlist entry?
pub fn domain_allowed(host: &str, allowlist: &[String]) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    allowlist
        .iter()
        .any(|entry| match entry.strip_prefix("*.") {
            Some(base) => host
                .strip_suffix(base)
                .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.')),
            None => host == *entry,
        })
}

/// Addresses that must not be reachable through the proxy by default.
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_v4(v4);
            }
            let first = v6.segments().first().copied().unwrap_or_default();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (first & 0xffc0) == 0xfe80 // link local fe80::/10
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) // AWS IMDS v6
        }
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT
}

/// Allowlist + port + address checks. Returns the addresses to try, or why the request is refused.
fn decide(config: &ProxyConfig, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if !domain_allowed(host, &config.allowed_domains) {
        return Err("not in the allowlist".into());
    }
    if let Some(ports) = &config.allowed_ports {
        if !ports.contains(&port) {
            return Err(format!("port {port} is not allowed"));
        }
    }
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| "DNS resolution failed".to_string())?
        .collect();
    let usable: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|a| config.allow_private || !is_private(a.ip()))
        .collect();
    if usable.is_empty() {
        return Err("resolves only to private/loopback addresses".into());
    }
    Ok(usable)
}

fn connect_any(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
    for addr in addrs {
        match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn respond(client: &mut TcpStream, status: u16, message: &str) -> io::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        502 => "Bad Gateway",
        _ => "Service Unavailable",
    };
    let body = format!("{message}\n");
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    client.write_all(response.as_bytes())?;
    let _ = client.shutdown(Shutdown::Both);
    Ok(())
}

/// Copy bytes both ways until either side closes.
fn splice(client: TcpStream, upstream: TcpStream) -> io::Result<()> {
    let (mut c_read, mut u_write) = (client.try_clone()?, upstream.try_clone()?);
    let uploader = thread::Builder::new()
        .name("airlock-proxy-up".into())
        .spawn(move || {
            let _ = io::copy(&mut c_read, &mut u_write);
            let _ = u_write.shutdown(Shutdown::Write);
        })?;
    let (mut u_read, mut c_write) = (upstream, client);
    let _ = io::copy(&mut u_read, &mut c_write);
    let _ = c_write.shutdown(Shutdown::Write);
    let _ = uploader.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;

    fn allow(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn domain_matching() {
        let list = allow(&["crates.io", "*.example.com"]);
        assert!(domain_allowed("crates.io", &list));
        assert!(domain_allowed("CRATES.IO.", &list));
        assert!(!domain_allowed("evil-crates.io", &list));
        assert!(!domain_allowed("crates.io.evil.com", &list));
        assert!(domain_allowed("a.example.com", &list));
        assert!(domain_allowed("a.b.example.com", &list));
        assert!(!domain_allowed("example.com", &list));
        assert!(!domain_allowed("badexample.com", &list));
        assert!(!domain_allowed("127.0.0.1", &allow(&["127.0.0.1"])));
    }

    #[test]
    fn private_addresses() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "fd00:ec2::254",
        ] {
            assert!(is_private(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "140.82.112.3", "2606:4700::1111"] {
            assert!(!is_private(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn request_parsing() {
        assert_eq!(
            parse_authority("Crates.io:443", 443),
            Some(("crates.io".into(), 443))
        );
        assert_eq!(
            parse_authority("[::1]:8080", 443),
            Some(("::1".into(), 8080))
        );
        assert_eq!(parse_authority("host", 443), Some(("host".into(), 443)));
        assert_eq!(parse_authority("user@host:1", 443), None);
        assert_eq!(parse_authority("host:99999", 443), None);
        assert_eq!(
            parse_http_url("http://example.com:8080/a?b"),
            Some(("example.com".into(), 8080, "/a?b".into()))
        );
        assert_eq!(
            parse_http_url("HTTP://example.com?q"),
            Some(("example.com".into(), 80, "/?q".into()))
        );
        assert_eq!(parse_http_url("https://example.com/"), None);
        assert!(parse_head(b"GET http://x/ HTTP/1.1\r\nHost: x").is_some());
        assert!(parse_head(b"GET http://x/ HTTP/1.1 extra\r\nHost: x").is_none());
        assert!(parse_head(b"GET http://x/ HTTP/1.1\r\nno colon").is_none());
    }

    /// Minimal upstream: echoes the first request line back as the response body.
    fn upstream() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = io::BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap() > 2 {
                    line.clear();
                }
                let body = first.trim_end();
                let mut s = stream;
                write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        port
    }

    fn proxy(allowed: &[&str], allow_private: bool) -> Proxy {
        Proxy::start(ProxyConfig {
            allowed_domains: allow(allowed),
            allowed_ports: None,
            allow_private,
        })
        .unwrap()
    }

    fn send(proxy: &Proxy, request: &str) -> String {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(request.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn connect_to_allowed_host_is_tunnelled() {
        let up = upstream();
        let p = proxy(&["localhost"], true);
        let out = send(
            &p,
            &format!(
                "CONNECT localhost:{up} HTTP/1.1\r\nHost: x\r\n\r\nGET /tunnel HTTP/1.1\r\n\r\n"
            ),
        );
        assert!(
            out.starts_with("HTTP/1.1 200 Connection Established"),
            "{out}"
        );
        assert!(out.contains("GET /tunnel HTTP/1.1"), "{out}");
        let audit = p.stop();
        assert_eq!(audit.len(), 1);
        assert!(audit[0].allowed && audit[0].host == "localhost");
    }

    #[test]
    fn plain_http_is_forwarded_in_origin_form() {
        let up = upstream();
        let p = proxy(&["localhost"], true);
        let out = send(
            &p,
            &format!("GET http://localhost:{up}/a/b?c HTTP/1.1\r\nHost: localhost\r\nProxy-Connection: keep-alive\r\n\r\n"),
        );
        assert!(out.contains("GET /a/b?c HTTP/1.1"), "{out}");
    }

    #[test]
    fn unlisted_host_is_refused_and_audited() {
        let p = proxy(&["crates.io"], false);
        let out = send(&p, "CONNECT evil.example:443 HTTP/1.1\r\n\r\n");
        assert!(out.starts_with("HTTP/1.1 403"), "{out}");
        let out = send(&p, "GET http://evil.example/ HTTP/1.1\r\n\r\n");
        assert!(out.starts_with("HTTP/1.1 403"), "{out}");
        let audit = p.stop();
        assert_eq!(audit.len(), 1);
        assert_eq!(
            (audit[0].host.as_str(), audit[0].allowed, audit[0].count),
            ("evil.example", false, 2)
        );
    }

    #[test]
    fn allowed_name_resolving_to_loopback_is_refused() {
        let up = upstream();
        let p = proxy(&["localhost"], false);
        let out = send(&p, &format!("CONNECT localhost:{up} HTTP/1.1\r\n\r\n"));
        assert!(out.starts_with("HTTP/1.1 403"), "{out}");
        assert!(out.contains("private"), "{out}");
    }

    #[test]
    fn disallowed_port_and_garbage_are_refused() {
        let p = Proxy::start(ProxyConfig {
            allowed_domains: allow(&["localhost"]),
            allowed_ports: Some(vec![443]),
            allow_private: true,
        })
        .unwrap();
        assert!(send(&p, "CONNECT localhost:22 HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 403"));
        assert!(send(&p, "NOT A REQUEST\r\n\r\n").starts_with("HTTP/1.1 400"));
        assert!(send(&p, "GET https://x/ HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 400"));
    }
}
