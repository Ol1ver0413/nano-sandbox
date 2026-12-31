//! Chapter 3: Pure-Stdlib Fail-Closed HTTP CONNECT & SOCKS5 Allowlist Proxy.
//!
//! Zero external crates (`std::net` + threads). Runs in the host network namespace.
//!
//! Defends against:
//! - P13: Empty allowlist denies every connection (CVE-2025-66479).
//! - P15: Checks host allowlist BEFORE DNS resolution (nono GHSA-gcpc-cqvp-h5c8).
//! - P16: Strict host canonicalization rejects `\0`, trailing/double dots, and obfuscated IPs
//!   (Aonan Guan SOCKS5 null-byte bypass, nono GHSA-7q3j, srt#937).
//! - P29: Blocks loopback, RFC1918 private, link-local (169.254.169.254), and IPv4-mapped IPv6
//!   unless `allow_private_net` is explicitly set for local CI testing.
//! - DoS: Enforces `MAX_CONCURRENT_CONNS` atomic cap so a sandboxed child cannot exhaust host threads.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::policy::{normalize_request_host, Policy};

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_CONNS: usize = 128;
const SOCKS5_DENIED: &[u8] = &[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

/// Handle to a running host-side HTTP CONNECT / SOCKS5 allowlist proxy.
///
/// Signals the accept loop to stop when dropped.
pub struct ProxyHandle {
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub port: u16,
    stop: Arc<AtomicBool>,
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ProxyHandle {
    /// Binds a new ephemeral loopback listener (`127.0.0.1:0`) and spawns the proxy accept loop.
    ///
    /// Args:
    ///   policy: Shared sandbox [`Policy`] enforcing the domain allowlist and SSRF checks.
    ///
    /// Returns:
    ///   Running [`ProxyHandle`] bound to the OS-assigned port, or an I/O error.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub fn start_loopback(policy: Arc<Policy>) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        Self::spawn_on_listener(listener, port, policy)
    }

    /// Spawn proxy on an existing `TcpListener` (on Linux, handed over from `CLONE_NEWNET` via
    /// `SCM_RIGHTS`; on macOS, bound pre-fork while single-threaded). Uses blocking `accept()`
    /// for zero idle CPU and sub-millisecond first-byte latency.
    pub fn spawn_on_listener(listener: TcpListener, port: u16, policy: Arc<Policy>) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let active = Arc::new(AtomicUsize::new(0));
        thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(stream) = incoming {
                    if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_CONNS {
                        active.fetch_sub(1, Ordering::AcqRel);
                        drop(stream);
                        continue;
                    }
                    let guard = ConnGuard(Arc::clone(&active));
                    let pol = Arc::clone(&policy);
                    thread::spawn(move || {
                        let _g = guard;
                        let _ = handle_client(stream, &pol);
                    });
                }
            }
        });
        Ok(Self { port, stop })
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn handle_client(mut client: TcpStream, policy: &Policy) -> io::Result<()> {
    let _ = client.set_read_timeout(Some(IO_TIMEOUT));
    let _ = client.set_write_timeout(Some(IO_TIMEOUT));
    let mut first = [0u8; 1];
    client.read_exact(&mut first)?;
    if first[0] == 0x05 { handle_socks5(client, policy) } else { handle_http(client, first[0], policy) }
}

/// Minimal SOCKS5 (RFC 1928): allows ONLY `CONNECT` (0x01); rejects `UDP ASSOCIATE` (P15).
fn handle_socks5(mut client: TcpStream, policy: &Policy) -> io::Result<()> {
    let mut n = [0u8; 1];
    client.read_exact(&mut n)?;
    let mut methods = vec![0u8; n[0] as usize];
    client.read_exact(&mut methods)?;
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]);
        return Ok(());
    }
    client.write_all(&[0x05, 0x00])?;

    let mut hdr = [0u8; 4];
    client.read_exact(&mut hdr)?;
    if hdr[0] != 0x05 || hdr[1] != 0x01 {
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return Ok(());
    }

    let raw_host = match hdr[3] {
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len)?;
            let mut buf = vec![0u8; len[0] as usize];
            client.read_exact(&mut buf)?;
            // Reject embedded NUL / non-UTF8 BEFORE any parsing (P16: Aonan Guan bypass).
            if buf.contains(&0) {
                let _ = client.write_all(SOCKS5_DENIED);
                return Ok(());
            }
            match String::from_utf8(buf) {
                Ok(s) => s,
                Err(_) => { let _ = client.write_all(SOCKS5_DENIED); return Ok(()); }
            }
        }
        0x01 => { let mut ip = [0u8; 4]; client.read_exact(&mut ip)?; Ipv4Addr::from(ip).to_string() }
        0x04 => { let mut ip = [0u8; 16]; client.read_exact(&mut ip)?; Ipv6Addr::from(ip).to_string() }
        _ => { let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]); return Ok(()); }
    };

    let mut pbuf = [0u8; 2];
    client.read_exact(&mut pbuf)?;
    let port = u16::from_be_bytes(pbuf);

    let Ok(upstream) = connect_authorized(&raw_host, port, policy) else {
        let _ = client.write_all(SOCKS5_DENIED);
        return Ok(());
    };
    client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
    relay(client, upstream)
}

/// Minimal HTTP `CONNECT` + plain HTTP proxy handler.
fn handle_http(mut client: TcpStream, first_byte: u8, policy: &Policy) -> io::Result<()> {
    let mut buf = vec![first_byte];
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            let _ = client.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n");
            return Ok(());
        }
        let n = client.read(&mut chunk)?;
        if n == 0 { return Ok(()); }
        buf.extend_from_slice(&chunk[..n]);
    };

    if buf[..header_end].contains(&0) {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    }
    let Ok(head) = std::str::from_utf8(&buf[..header_end]) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    };
    let parts: Vec<&str> = head.lines().next().unwrap_or("").split_whitespace().collect();
    if parts.len() < 3 {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    }

    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = split_host_port(target, 443) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            return Ok(());
        };
        let Ok(upstream) = connect_authorized(host, port, policy) else {
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
            return Ok(());
        };
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        relay(client, upstream)
    } else {
        let Some((host, port, path)) = parse_http_url(target) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            return Ok(());
        };
        let Ok(mut upstream) = connect_authorized(host, port, policy) else {
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
            return Ok(());
        };
        let rest = head.split_once("\r\n").map(|(_, r)| r).unwrap_or("");
        write!(upstream, "{method} {path} {version}\r\n{rest}")?;
        if buf.len() > header_end {
            upstream.write_all(&buf[header_end..])?;
        }
        relay(client, upstream)
    }
}

/// Core gatekeeper: **allowlist BEFORE DNS resolution**, then **anti-SSRF IP check**.
pub fn connect_authorized(raw_host: &str, port: u16, policy: &Policy) -> io::Result<TcpStream> {
    if port == 0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "port 0 rejected"));
    }
    // Step 1 (P13, P15, P16): Canonicalize & check allowlist BEFORE any DNS query!
    let canonical = normalize_request_host(raw_host)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
    if !policy.is_host_allowed(&canonical) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("host '{canonical}' denied")));
    }
    // Step 2: Resolve DNS only for authorized hosts and validate every resolved IP (P29).
    let addrs: Vec<SocketAddr> = (canonical.as_str(), port).to_socket_addrs()?.collect();
    for addr in addrs {
        if !policy.allow_private_net && is_forbidden_ip(addr.ip()) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("SSRF blocked {}", addr.ip())));
        }
        if let Ok(stream) = TcpStream::connect_timeout(&addr, IO_TIMEOUT) {
            return Ok(stream);
        }
    }
    Err(io::Error::new(io::ErrorKind::ConnectionRefused, "upstream connect failed"))
}

/// Reports whether `ip` belongs to a non-public range blocked by default anti-SSRF rules.
///
/// Args:
///   ip: Resolved destination IP address to validate before opening an upstream socket.
///
/// Returns:
///   `true` if `ip` is loopback, private, link-local, CGNAT, multicast, unspecified, or mapped-IPv4.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    // Why: Explicitly block RFC 6598 CGNAT `100.64.0.0/10` (Tailscale & Alibaba metadata
    // `100.100.100.200`), unwrap IPv4-mapped IPv6 (`::ffff:127.0.0.1`) via `to_ipv4_mapped()`,
    // and catch IPv6 ULA (`fc00::/7`) plus link-local (`fe80::/10`) that stdlib omits.
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_broadcast()
                || v4.is_unspecified() || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(v4));
            }
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn split_host_port(target: &str, default_port: u16) -> Option<(&str, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        Some((host, port))
    } else if let Some((host, p)) = target.rsplit_once(':') {
        Some((host, p.parse().ok()?))
    } else {
        Some((target, default_port))
    }
}

fn parse_http_url(url: &str) -> Option<(&str, u16, &str)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = rest.find('/').map(|i| (&rest[..i], &rest[i..])).unwrap_or((rest, "/"));
    let (host, port) = split_host_port(authority, 80)?;
    Some((host, port, path))
}

fn relay(mut client: TcpStream, mut upstream: TcpStream) -> io::Result<()> {
    // Why: Clear `IO_TIMEOUT` so long-lived streaming LLM/SSE connections never time out mid-stream,
    // and half-close (`Shutdown::Write`) on EOF so `tx_thread.join()` cannot deadlock waiting on peers.
    for s in [&client, &upstream] {
        let _ = s.set_read_timeout(None);
        let _ = s.set_write_timeout(None);
    }
    let (mut client_rx, mut upstream_tx) = (client.try_clone()?, upstream.try_clone()?);
    let tx_thread = thread::spawn(move || {
        let _ = io::copy(&mut client_rx, &mut upstream_tx);
        let _ = upstream_tx.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = tx_thread.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ssrf_metadata_and_v4_mapped_v6() {
        assert!(is_forbidden_ip("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("169.254.169.254".parse().unwrap()));
        assert!(is_forbidden_ip("10.0.0.5".parse().unwrap()));
        assert!(is_forbidden_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_forbidden_ip("93.184.216.34".parse().unwrap()));
    }
}
