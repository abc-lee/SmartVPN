//! Clean upstream DNS for smart-managed domains.
//!
//! The system resolver is polluted and, once the TUN is up, its UDP queries
//! would be captured by an adapter that does not forward UDP. This module asks
//! the clean resolvers from `Smart::resolvers` directly, pins every socket to
//! the physical interface, and hands callers one tested address per family.
//!
//! One cache lives here, keyed by `(domain, family, resolver list)`: the
//! resolved addresses.
//! Ranking is always done by the caller (`rank`), so a stale winner is never
//! remembered.
//!
//! The cache lifetime is `clamp(answer TTL, 60 s, 300 s)`. The 60 s floor is
//! load-bearing: the first measured target (`api.app.example.com`) has a
//! 1 s A-record TTL, and honouring that would re-resolve and re-probe every
//! candidate on every flow.
//!
//! Limits chosen deliberately:
//!
//! * A CNAME chain is followed exactly once (one extra query). A second CNAME
//!   is treated as "no address in this family"; the caller falls back.
//! * v6 resolvers are skipped while `egress_if > 0`. The deleted in-TUN DNS
//!   experiment only ever proved the v4 `IP_UNICAST_IF` pin; sending a v6
//!   resolver's UDP through the physical NIC without a proven pin would either
//!   leak into the TUN (timeout) or silently use the wrong source. The caller
//!   records the miss and keeps the client's family.
//! * No DoH, no EDNS fallback beyond advertising a 1232-byte buffer, no TCP
//!   retry on truncation. A truncated answer fails the lookup.
//! * Names are queried as raw ASCII/punycode labels; an IDN must reach us in
//!   punycode form (SNI/Host already do in practice).
//! * The cache key includes the resolver list, so editing the resolvers takes
//!   effect immediately instead of waiting out the 60-300 s TTL. Changing
//!   `Smart::resolvers` keeps the old addresses for up to 300 s.
//! * The system-resolver path (`resolvers` empty) cannot pin `getaddrinfo`'s
//!   sockets. It works while the machine's resolver is on-link (the common
//!   router case, where the /24 beats the half-default route); a public
//!   system resolver would be captured and time out.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Addresses are cached for at least this long, regardless of the DNS TTL.
pub const MIN_CACHE: Duration = Duration::from_secs(60);
/// ... and for at most this long, so a rotated record is picked up eventually.
pub const MAX_CACHE: Duration = Duration::from_secs(300);
/// One resolver query, from send to valid answer.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(2);
/// One candidate's TCP reachability check.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// All candidate checks together.
pub const RANK_TIMEOUT: Duration = Duration::from_secs(5);

const DNS_PORT: u16 = 53;
const EDNS_UDP_SIZE: u16 = 1232;

/// The address family a smart state forces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    /// The spelling used in user-facing traces (`v4` / `v6`).
    pub fn as_str(self) -> &'static str {
        match self {
            Family::V4 => "v4",
            Family::V6 => "v6",
        }
    }

    fn qtype(self) -> u16 {
        match self {
            Family::V4 => 1,
            Family::V6 => 28,
        }
    }

    fn wants(self, ip: IpAddr) -> bool {
        matches!((self, ip), (Family::V4, IpAddr::V4(_)) | (Family::V6, IpAddr::V6(_)))
    }
}

/// One address and the resolver that answered with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAddr {
    pub addr: IpAddr,
    /// Resolver IP (or `系统` for the system-resolver path).
    pub source: String,
}

/// What one cache miss produced: addresses plus the raw answer TTL (seconds).
/// The cache applies the 60 s floor / 300 s cap; this value is the DNS fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub addrs: Vec<ResolvedAddr>,
    pub ttl: Option<u32>,
}

/// One candidate as it appears in the trace report.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Candidate {
    pub addr: IpAddr,
    pub source: String,
    pub connect_ms: u32,
    pub ok: bool,
}

/// A DNS lookup or response problem. The probe turns any of these into an
/// absent or inconclusive sample; nothing here falls back to the polluted
/// system resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    InvalidName,
    NoResolver,
    Timeout,
    Truncated,
    BadId,
    Rcode(u8),
    Malformed(&'static str),
    Io(String),
    NoAddress,
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResolveError::InvalidName => write!(f, "invalid domain name"),
            ResolveError::NoResolver => write!(f, "no usable resolver"),
            ResolveError::Timeout => write!(f, "dns query timed out"),
            ResolveError::Truncated => write!(f, "dns answer was truncated"),
            ResolveError::BadId => write!(f, "unexpected dns transaction id"),
            ResolveError::Rcode(code) => write!(f, "dns rcode {code}"),
            ResolveError::Malformed(why) => write!(f, "malformed dns answer: {why}"),
            ResolveError::Io(why) => write!(f, "dns i/o: {why}"),
            ResolveError::NoAddress => write!(f, "no address in the requested family"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// The result of one query packet, before CNAME following.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DnsReply {
    addrs: Vec<IpAddr>,
    ttl: Option<u32>,
    cname: Option<String>,
}

#[derive(Debug)]
struct Entry {
    addrs: Vec<ResolvedAddr>,
    ttl: Option<u32>,
    expires: Instant,
}

/// Which resolvers produced an entry. Two different lists must not share one
/// cached answer: editing the list is the user's way of fixing a bad resolver,
/// and the old 60-300 s entry would otherwise keep serving it.
fn resolver_fingerprint(resolvers: &[String]) -> String {
    let mut parts: Vec<String> = resolvers
        .iter()
        .map(|r| r.trim().to_ascii_lowercase())
        .filter(|r| !r.is_empty())
        .collect();
    parts.sort();
    parts.dedup();
    parts.join(",")
}

/// Address cache. `now` is injected so the TTL rules are unit-tested without
/// sleeping.
#[derive(Debug, Default)]
struct Cache {
    entries: HashMap<(String, Family, String), Entry>,
}

impl Cache {
    fn get(
        &self,
        domain: &str,
        family: Family,
        resolvers: &str,
        now: Instant,
    ) -> Option<&Entry> {
        self.entries
            .get(&(normalize(domain), family, resolvers.to_string()))
            .filter(|entry| entry.expires > now)
    }

    fn store(
        &mut self,
        domain: &str,
        family: Family,
        resolvers: &str,
        addrs: Vec<ResolvedAddr>,
        ttl: Option<u32>,
        now: Instant,
    ) {
        // Editing the resolver list must not leave one entry per list per
        // domain forever: drop what has already expired on every store.
        self.entries.retain(|_, entry| entry.expires > now);
        self.entries.insert(
            (normalize(domain), family, resolvers.to_string()),
            Entry {
                addrs,
                ttl,
                expires: now + cache_lifetime(ttl),
            },
        );
    }

    fn invalidate(&mut self, domain: &str, family: Family) {
        let name = normalize(domain);
        self.entries
            .retain(|(cached_name, cached_family, _), _| {
                !(*cached_family == family && *cached_name == name)
            });
    }
}

/// The cache honours the answer TTL only as an upper bound; the 60 s floor is
/// the point. `None` (the system resolver exposes no TTL) is stored for the
/// 300 s cap; an explicit 0 TTL still gets the floor, not the cap.
fn cache_lifetime(ttl: Option<u32>) -> Duration {
    let secs = match ttl {
        Some(secs) => u64::from(secs)
            .min(MAX_CACHE.as_secs())
            .max(MIN_CACHE.as_secs()),
        None => MAX_CACHE.as_secs(),
    };
    Duration::from_secs(secs)
}

fn normalize(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn validate_name(name: &str) -> Result<(), ResolveError> {
    if name.is_empty() || name.len() > 253 {
        return Err(ResolveError::InvalidName);
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ResolveError::InvalidName);
        }
    }
    Ok(())
}

/// Addresses that can plausibly be dialed. A link-local AAAA without a scope
/// id cannot be connected to, and multicast/unspecified addresses are never a
/// destination.
fn usable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_broadcast() && !v4.is_multicast(),
        IpAddr::V6(v6) => {
            !v6.is_unspecified() && !v6.is_multicast() && !v6.is_unicast_link_local()
        }
    }
}

fn min_ttl(acc: Option<u32>, next: Option<u32>) -> Option<u32> {
    match (acc, next) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (None, Some(b)) => Some(b),
        (a, None) => a,
    }
}

fn parse_resolvers(list: &[String]) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for raw in list {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        // Bare literals first (a v6 literal contains `:` and would confuse a
        // naive ip:port split); an explicit port is accepted for tests and
        // for a nonstandard local resolver.
        let parsed = raw
            .parse::<IpAddr>()
            .map(|ip| SocketAddr::new(ip, DNS_PORT))
            .ok()
            .or_else(|| raw.parse::<SocketAddr>().ok());
        if let Some(server) = parsed {
            if usable_ip(server.ip()) && !out.contains(&server) {
                out.push(server);
            }
        }
    }
    out
}

fn source_label(server: SocketAddr) -> String {
    if server.port() == DNS_PORT {
        server.ip().to_string()
    } else {
        server.to_string()
    }
}

// ---------------------------------------------------------------------------
// DNS wire format
// ---------------------------------------------------------------------------

static NEXT_ID: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0x5a17);

fn next_id() -> u16 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    (now as u16) ^ NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, ResolveError> {
    validate_name(name)?;
    let mut buf = Vec::with_capacity(48);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&[0x01, 0x00]); // recursion desired
    buf.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    buf.extend_from_slice(&0u16.to_be_bytes()); // ancount
    buf.extend_from_slice(&0u16.to_be_bytes()); // nscount
    buf.extend_from_slice(&1u16.to_be_bytes()); // arcount: one OPT record
    for label in name.trim_end_matches('.').split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    // EDNS0 OPT: root name, type 41, advertised UDP size, ttl 0, no options.
    buf.push(0);
    buf.extend_from_slice(&41u16.to_be_bytes());
    buf.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, 0]);
    buf.extend_from_slice(&0u16.to_be_bytes());
    Ok(buf)
}

/// Reads a (possibly compressed) DNS name. Returns the decoded name and the
/// offset just past the name in the original stream (for a compression pointer
/// that is the two pointer bytes, not the target).
fn read_name(packet: &[u8], start: usize) -> Result<(String, usize), ResolveError> {
    let mut out = String::new();
    let mut off = start;
    let mut next = None;
    let mut jumps = 0;
    loop {
        let len = *packet
            .get(off)
            .ok_or(ResolveError::Malformed("name runs past packet"))? as usize;
        if len & 0xc0 == 0xc0 {
            let lo = *packet
                .get(off + 1)
                .ok_or(ResolveError::Malformed("short compression pointer"))?
                as usize;
            let target = ((len & 0x3f) << 8) | lo;
            if next.is_none() {
                next = Some(off + 2);
            }
            jumps += 1;
            if jumps > 16 || target >= packet.len() {
                return Err(ResolveError::Malformed("compression pointer loop"));
            }
            off = target;
        } else if len & 0xc0 != 0 {
            return Err(ResolveError::Malformed("reserved label type"));
        } else if len == 0 {
            off += 1;
            break;
        } else {
            let end = off
                .checked_add(1 + len)
                .ok_or(ResolveError::Malformed("label overflow"))?;
            let label = packet
                .get(off + 1..end)
                .ok_or(ResolveError::Malformed("label runs past packet"))?;
            if !out.is_empty() {
                out.push('.');
            }
            out.push_str(&String::from_utf8_lossy(label));
            if out.len() > 253 {
                return Err(ResolveError::Malformed("name too long"));
            }
            off = end;
        }
    }
    Ok((out, next.unwrap_or(off)))
}

/// Parses one response for one requested family. Only answers are read; the
/// question is skipped by length. CNAMEs are recorded (not followed here) so
/// the caller can issue one follow-up query.
fn parse_reply(packet: &[u8], id: u16, family: Family) -> Result<DnsReply, ResolveError> {
    if packet.len() < 12 {
        return Err(ResolveError::Malformed("short header"));
    }
    if u16::from_be_bytes([packet[0], packet[1]]) != id {
        return Err(ResolveError::BadId);
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err(ResolveError::Malformed("not a response"));
    }
    if flags & 0x0200 != 0 {
        return Err(ResolveError::Truncated);
    }
    let rcode = (flags & 0x000f) as u8;
    if rcode != 0 {
        return Err(ResolveError::Rcode(rcode));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let mut off = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_name(packet, off)?;
        off = next
            .checked_add(4)
            .filter(|end| *end <= packet.len())
            .ok_or(ResolveError::Malformed("short question"))?;
    }
    let mut reply = DnsReply::default();
    for _ in 0..ancount {
        let (_, next) = read_name(packet, off)?;
        off = next;
        if off + 10 > packet.len() {
            return Err(ResolveError::Malformed("short answer header"));
        }
        let rtype = u16::from_be_bytes([packet[off], packet[off + 1]]);
        let class = u16::from_be_bytes([packet[off + 2], packet[off + 3]]);
        let ttl = u32::from_be_bytes([
            packet[off + 4],
            packet[off + 5],
            packet[off + 6],
            packet[off + 7],
        ]);
        let rdlen = u16::from_be_bytes([packet[off + 8], packet[off + 9]]) as usize;
        let rdata = off + 10;
        let end = rdata
            .checked_add(rdlen)
            .filter(|end| *end <= packet.len())
            .ok_or(ResolveError::Malformed("rdata runs past packet"))?;
        if class == 1 {
            match (rtype, family) {
                (1, Family::V4) if rdlen == 4 => {
                    let ip = IpAddr::V4(Ipv4Addr::new(
                        packet[rdata],
                        packet[rdata + 1],
                        packet[rdata + 2],
                        packet[rdata + 3],
                    ));
                    if usable_ip(ip) && !reply.addrs.contains(&ip) {
                        reply.addrs.push(ip);
                    }
                    reply.ttl = min_ttl(reply.ttl, Some(ttl));
                }
                (28, Family::V6) if rdlen == 16 => {
                    let mut bytes = [0u8; 16];
                    bytes.copy_from_slice(&packet[rdata..end]);
                    let ip = IpAddr::V6(Ipv6Addr::from(bytes));
                    if usable_ip(ip) && !reply.addrs.contains(&ip) {
                        reply.addrs.push(ip);
                    }
                    reply.ttl = min_ttl(reply.ttl, Some(ttl));
                }
                (5, _) if reply.cname.is_none() => {
                    let (name, _) = read_name(packet, rdata)?;
                    reply.cname = Some(name.trim_end_matches('.').to_ascii_lowercase());
                }
                _ => {}
            }
        }
        off = end;
    }
    Ok(reply)
}

// ---------------------------------------------------------------------------
// Network path. One implementation; only the two socket options that pin a
// socket to an interface are per platform.
// ---------------------------------------------------------------------------

static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();

fn cache() -> &'static Mutex<Cache> {
    CACHE.get_or_init(|| Mutex::new(Cache::default()))
}

/// Removes a cache entry. The probe calls this after the second consecutive
/// dial failure for a `(domain, family)`: the record may have rotated, so the
/// immediate re-resolve must see fresh answers instead of the stale winner.
pub fn invalidate(domain: &str, family: Family) {
    let mut cache = cache().lock().unwrap_or_else(|e| e.into_inner());
    cache.invalidate(domain, family);
}

/// Resolves `domain` in one family, using the cache when it is fresh.
///
/// An empty `resolvers` means the system resolver (one `getaddrinfo` on a
/// worker thread per cache entry, never per flow). A non-empty list with no
/// usable literal is a configuration error and does **not** fall back to the
/// polluted system resolver.
pub async fn resolve(
    domain: &str,
    family: Family,
    resolvers: &[String],
    egress_if: u32,
) -> Result<Resolved, ResolveError> {
    let name = normalize(domain);
    validate_name(&name)?;
    let fingerprint = resolver_fingerprint(resolvers);
    {
        let cache = cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache.get(&name, family, &fingerprint, Instant::now()) {
            return Ok(Resolved {
                addrs: entry.addrs.clone(),
                ttl: entry.ttl,
            });
        }
    }
    let (addrs, ttl) = fetch(&name, family, resolvers, egress_if).await?;
    if addrs.is_empty() {
        return Err(ResolveError::NoAddress);
    }
    {
        let mut cache = cache().lock().unwrap_or_else(|e| e.into_inner());
        cache.store(&name, family, &fingerprint, addrs.clone(), ttl, Instant::now());
    }
    Ok(Resolved { addrs, ttl })
}

async fn fetch(
    domain: &str,
    family: Family,
    resolvers: &[String],
    egress_if: u32,
) -> Result<(Vec<ResolvedAddr>, Option<u32>), ResolveError> {
    if resolvers.is_empty() {
        let ips = system_lookup(domain, family).await?;
        let addrs = dedup_addresses(
            ips.into_iter()
                .map(|addr| ResolvedAddr {
                    addr,
                    source: "系统".into(),
                })
                .collect(),
        );
        return Ok((addrs, None));
    }
    let parsed = parse_resolvers(resolvers);
    if parsed.is_empty() {
        return Err(ResolveError::NoResolver);
    }
    let mut usable = Vec::new();
    for server in parsed {
        // See the module docs: no v6 pin was ever proven, so a v6 resolver is
        // skipped while the physical interface must be forced.
        if server.is_ipv6() && egress_if > 0 {
            continue;
        }
        usable.push(server);
    }
    if usable.is_empty() {
        return Err(ResolveError::NoResolver);
    }
    let queries = usable.iter().map(|server| {
        let server = *server;
        async move { (server, query_one(server, domain, family, egress_if).await) }
    });
    let results = futures_util::future::join_all(queries).await;
    let mut addrs = Vec::new();
    let mut ttl = None;
    let mut last_err = None;
    for (server, result) in results {
        match result {
            Ok(reply) => {
                if reply.addrs.is_empty() {
                    continue;
                }
                ttl = min_ttl(ttl, reply.ttl);
                addrs.extend(reply.addrs.into_iter().map(|addr| ResolvedAddr {
                    addr,
                    source: source_label(server),
                }));
            }
            Err(err) => {
                tracing::debug!(resolver = %server, %err, "smart resolver query failed");
                last_err = Some(err);
            }
        }
    }
    addrs = dedup_addresses(addrs);
    if addrs.is_empty() {
        return Err(last_err.unwrap_or(ResolveError::NoAddress));
    }
    Ok((addrs, ttl))
}

fn dedup_addresses(addrs: Vec<ResolvedAddr>) -> Vec<ResolvedAddr> {
    let mut seen = std::collections::HashSet::new();
    addrs
        .into_iter()
        .filter(|addr| seen.insert(addr.addr))
        .collect()
}

/// `getaddrinfo` on the blocking pool: one call per cache entry.
async fn system_lookup(domain: &str, family: Family) -> Result<Vec<IpAddr>, ResolveError> {
    use std::net::ToSocketAddrs;
    let name = domain.to_string();
    let ips = tokio::task::spawn_blocking(move || {
        (name.as_str(), 0u16)
            .to_socket_addrs()
            .map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>())
    })
    .await
    .map_err(|e| ResolveError::Io(format!("system resolver task: {e}")))?
    .map_err(|e| ResolveError::Io(format!("system resolver: {e}")))?;
    let mut out = Vec::new();
    for ip in ips {
        if family.wants(ip) && usable_ip(ip) && !out.contains(&ip) {
            out.push(ip);
        }
    }
    Ok(out)
}

/// One resolver, with the one allowed CNAME follow-up.
async fn query_one(
    server: SocketAddr,
    domain: &str,
    family: Family,
    egress_if: u32,
) -> Result<DnsReply, ResolveError> {
    let mut name = domain.to_string();
    let mut ttl = None;
    for hop in 0..2 {
        let reply = udp_exchange(server, &name, family, egress_if).await?;
        ttl = min_ttl(ttl, reply.ttl);
        if !reply.addrs.is_empty() {
            return Ok(DnsReply {
                addrs: reply.addrs,
                ttl,
                cname: None,
            });
        }
        match reply.cname {
            Some(cname) if hop == 0 && !cname.is_empty() => {
                validate_name(&cname)?;
                name = cname;
            }
            other => {
                return Ok(DnsReply {
                    addrs: Vec::new(),
                    ttl,
                    cname: other,
                })
            }
        }
    }
    Ok(DnsReply {
        addrs: Vec::new(),
        ttl,
        cname: None,
    })
}

/// Pins a v4 UDP socket to the physical interface.
///
/// Windows documents the index in network byte order for `IP_UNICAST_IF` (the
/// v6 option is host order); this matches the working TCP helper in
/// `relay::connect_via_if`. macOS uses `IP_BOUND_IF` with a host-order index,
/// the same option `os::connect_via_if` sets on its TCP sockets.
#[cfg(windows)]
fn pin_udp_v4(sock: &std::net::UdpSocket, if_index: u32) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, SOCKET_ERROR, WSAGetLastError};
    const IP_UNICAST_IF: i32 = 31;
    let index = if_index.to_be();
    let rc = unsafe {
        setsockopt(
            sock.as_raw_socket() as usize,
            0, // IPPROTO_IP
            IP_UNICAST_IF,
            &index as *const u32 as *const u8,
            4,
        )
    };
    if rc == SOCKET_ERROR {
        Err(std::io::Error::from_raw_os_error(unsafe {
            WSAGetLastError()
        }))
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn pin_udp_v4(sock: &std::net::UdpSocket, if_index: u32) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let bound = if_index as libc::c_int;
    // SAFETY: `bound` is the `int` `IP_BOUND_IF` expects and outlives the call;
    // the kernel copies it out of this frame.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            &bound as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// No pin option here: a caller that must pin gets the error instead of an
/// unpinned query.
#[cfg(not(any(windows, target_os = "macos")))]
fn pin_udp_v4(_sock: &std::net::UdpSocket, _if_index: u32) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "a pinned UDP socket is not available on this platform",
    ))
}

/// macOS cannot scope a socket to a physical interface and still send to
/// `127.0.0.1` (`EADDRNOTAVAIL`), and a loopback resolver never enters the
/// capture, so a loopback query stays unbound exactly as `os::connect_via_if`
/// leaves a loopback dial. Windows keeps pinning every v4 resolver.
#[cfg(target_os = "macos")]
fn udp_pin_needed(server: SocketAddr) -> bool {
    server.is_ipv4() && !server.ip().is_loopback()
}

#[cfg(not(target_os = "macos"))]
fn udp_pin_needed(server: SocketAddr) -> bool {
    server.is_ipv4()
}

async fn udp_exchange(
    server: SocketAddr,
    name: &str,
    family: Family,
    egress_if: u32,
) -> Result<DnsReply, ResolveError> {
    let id = next_id();
    let query = build_query(id, name, family.qtype())?;
    let bind: SocketAddr = if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let sock =
        std::net::UdpSocket::bind(bind).map_err(|e| ResolveError::Io(e.to_string()))?;
    sock.set_nonblocking(true)
        .map_err(|e| ResolveError::Io(e.to_string()))?;
    if egress_if > 0 && udp_pin_needed(server) {
        pin_udp_v4(&sock, egress_if).map_err(|e| ResolveError::Io(format!("pin udp: {e}")))?;
    }
    let sock = tokio::net::UdpSocket::from_std(sock)
        .map_err(|e| ResolveError::Io(e.to_string()))?;
    sock.connect(server)
        .await
        .map_err(|e| ResolveError::Io(e.to_string()))?;
    sock.send(&query)
        .await
        .map_err(|e| ResolveError::Io(e.to_string()))?;
    let mut buf = vec![0u8; EDNS_UDP_SIZE as usize];
    let deadline = tokio::time::Instant::now() + QUERY_TIMEOUT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(ResolveError::Timeout);
        }
        let n = match tokio::time::timeout(left, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(ResolveError::Io(e.to_string())),
            Err(_) => return Err(ResolveError::Timeout),
        };
        match parse_reply(&buf[..n], id, family) {
            Ok(reply) => return Ok(reply),
            // A connected UDP socket should only see this resolver, but a
            // stray/mismatched response must not poison the flow.
            Err(ResolveError::BadId) => continue,
            Err(err) => return Err(err),
        }
    }
}

/// A dial pinned to `egress_if`, through the platform seam the relay itself
/// uses. This is the only socket difference in the ranking step.
fn connect_via_if(
    if_index: u32,
    addr: SocketAddr,
    timeout: Duration,
) -> std::io::Result<std::net::TcpStream> {
    #[cfg(windows)]
    {
        crate::relay::connect_via_if(if_index, addr, timeout)
    }
    #[cfg(target_os = "macos")]
    {
        crate::os::connect_via_if(if_index, addr, timeout)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (if_index, addr, timeout);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "a pinned dial is not available on this platform",
        ))
    }
}

/// Probes one candidate. A pinned probe has to use the blocking socket helper;
/// it runs on the blocking pool only on a cache miss.
async fn probe(target: ResolvedAddr, port: u16, egress_if: u32) -> Candidate {
    let addr = SocketAddr::new(target.addr, port);
    let started = Instant::now();
    let ok = if egress_if > 0 {
        match tokio::time::timeout(
            CONNECT_TIMEOUT + Duration::from_millis(500),
            tokio::task::spawn_blocking(move || connect_via_if(egress_if, addr, CONNECT_TIMEOUT)),
        )
        .await
        {
            Ok(Ok(Ok(stream))) => {
                drop(stream);
                true
            }
            _ => false,
        }
    } else {
        match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                drop(stream);
                true
            }
            _ => false,
        }
    };
    Candidate {
        addr: target.addr,
        source: target.source,
        connect_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
        ok,
    }
}

/// Ranks candidates for a caller that reached the resolver itself (the active
/// smart probe). Kept crate-visible so the ranking rule has one home.
pub(crate) async fn rank(port: u16, addrs: Vec<ResolvedAddr>, egress_if: u32) -> Vec<Candidate> {
    use futures_util::stream::{FuturesUnordered, StreamExt};
    let deadline = tokio::time::Instant::now() + RANK_TIMEOUT;
    let mut pending: FuturesUnordered<_> = addrs
        .into_iter()
        .map(|target| probe(target, port, egress_if))
        .collect();
    let mut report = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, pending.next()).await {
            Ok(Some(candidate)) => report.push(candidate),
            _ => break,
        }
    }
    report.sort_by(|a, b| {
        b.ok.cmp(&a.ok)
            .then_with(|| a.connect_ms.cmp(&b.connect_ms))
            .then_with(|| a.addr.to_string().cmp(&b.addr.to_string()))
    });
    report
}

/// A loopback DNS server for tests: answers every A query with one address and
/// records the names it was asked for. It answers on `127.0.0.1` only, so a
/// test that reaches it proves the configured resolver list was used verbatim.
#[cfg(test)]
pub(crate) mod dns_mock {
    use std::net::{SocketAddr, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    pub(crate) struct MockResolver {
        addr: SocketAddr,
        queries: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl MockResolver {
        pub(crate) fn start(answer: [u8; 4]) -> Self {
            let sock = UdpSocket::bind(("127.0.0.1", 0)).expect("bind the mock resolver");
            let addr = sock.local_addr().expect("mock resolver address");
            sock.set_read_timeout(Some(Duration::from_millis(100)))
                .expect("mock resolver timeout");
            let queries = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&queries);
            let stop = Arc::new(AtomicBool::new(false));
            let done = Arc::clone(&stop);
            let thread = std::thread::spawn(move || {
                let mut buf = [0u8; 1500];
                while !done.load(Ordering::Relaxed) {
                    let (len, from) = match sock.recv_from(&mut buf) {
                        Ok(pair) => pair,
                        // The read timeout is how the stop flag is noticed.
                        Err(_) => continue,
                    };
                    let Some((name, question_end, qtype)) = parse_question(&buf[..len]) else {
                        continue;
                    };
                    seen.lock().unwrap_or_else(|e| e.into_inner()).push(name);
                    let reply = mock_reply(&buf[..len], question_end, qtype, answer);
                    let _ = sock.send_to(&reply, from);
                }
            });
            Self {
                addr,
                queries,
                stop,
                thread: Some(thread),
            }
        }

        pub(crate) fn addr(&self) -> SocketAddr {
            self.addr
        }

        pub(crate) fn queried(&self) -> Vec<String> {
            self.queries.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }
    }

    impl Drop for MockResolver {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    /// The first wire name, the end of the question section and its qtype.
    fn parse_question(packet: &[u8]) -> Option<(String, usize, u16)> {
        let mut off = 12usize;
        let mut labels = Vec::new();
        loop {
            let len = *packet.get(off)? as usize;
            if len == 0 {
                off += 1;
                break;
            }
            if len & 0xc0 != 0 {
                return None;
            }
            let label = packet.get(off + 1..off + 1 + len)?;
            labels.push(String::from_utf8_lossy(label).into_owned());
            off += 1 + len;
        }
        let qtype = u16::from_be_bytes([*packet.get(off)?, *packet.get(off + 1)?]);
        Some((labels.join("."), off + 4, qtype))
    }

    /// The same id and question back, with one A record for an A query.
    fn mock_reply(packet: &[u8], question_end: usize, qtype: u16, answer: [u8; 4]) -> Vec<u8> {
        let answered = qtype == 1;
        let mut out = Vec::with_capacity(question_end + 16);
        out.extend_from_slice(&packet[0..2]);
        out.extend_from_slice(&0x8180u16.to_be_bytes()); // response, RD, RA
        out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        out.extend_from_slice(&u16::from(answered).to_be_bytes()); // ancount
        out.extend_from_slice(&0u16.to_be_bytes()); // nscount
        out.extend_from_slice(&0u16.to_be_bytes()); // arcount
        out.extend_from_slice(&packet[12..question_end]);
        if answered {
            out.extend_from_slice(&0xc00cu16.to_be_bytes()); // the question name
            out.extend_from_slice(&1u16.to_be_bytes()); // A
            out.extend_from_slice(&1u16.to_be_bytes()); // IN
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&answer);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.trim_end_matches('.').split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// Header + one question for `example.com`, followed by `answers`.
    fn response(id: u16, qtype: u16, flags: u16, answers: &[u8], ancount: u16) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&(0x8180u16 | flags).to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&ancount.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&wire_name("example.com"));
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(answers);
        packet
    }

    fn answer(ptr: Option<u16>, name: &str, rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        match ptr {
            Some(offset) => out.extend_from_slice(&(0xc000u16 | offset).to_be_bytes()),
            None => out.extend_from_slice(&wire_name(name)),
        }
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    #[test]
    fn an_a_answer_yields_the_address_and_ttl() {
        let record = answer(Some(12), "", 1, 1, &[93, 184, 216, 34]);
        let packet = response(0x1234, 1, 0, &record, 1);
        let reply = parse_reply(&packet, 0x1234, Family::V4).unwrap();
        assert_eq!(
            reply.addrs,
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        );
        assert_eq!(reply.ttl, Some(1), "the raw TTL is preserved for the cache");
    }

    #[test]
    fn an_aaaa_answer_uses_the_requested_family() {
        let mut rdata = [0u8; 16];
        rdata[0] = 0x26;
        rdata[1] = 0x06;
        rdata[15] = 1;
        let record = answer(Some(12), "", 28, 120, &rdata);
        let packet = response(0x2222, 28, 0, &record, 1);
        let reply = parse_reply(&packet, 0x2222, Family::V6).unwrap();
        assert_eq!(reply.addrs.len(), 1);
        assert!(reply.addrs[0].is_ipv6());
        assert_eq!(reply.ttl, Some(120));
    }

    #[test]
    fn the_answer_of_the_other_family_is_ignored() {
        let record = answer(Some(12), "", 1, 1, &[1, 2, 3, 4]);
        let packet = response(7, 1, 0, &record, 1);
        let reply = parse_reply(&packet, 7, Family::V6).unwrap();
        assert!(reply.addrs.is_empty());
        assert!(reply.ttl.is_none());
    }

    #[test]
    fn a_cname_is_recorded_and_a_later_a_record_still_parses() {
        // First answer: CNAME at offset 29, rdata name at 41. Second answer
        // points its owner name at 41 (compression across records).
        let cname = answer(Some(12), "", 5, 30, &wire_name("cdn.example.net"));
        let a = answer(Some(41), "", 1, 60, &[203, 0, 113, 9]);
        let packet = response(9, 1, 0, &[cname, a].concat(), 2);
        let reply = parse_reply(&packet, 9, Family::V4).unwrap();
        assert_eq!(reply.cname.as_deref(), Some("cdn.example.net"));
        assert_eq!(
            reply.addrs,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
        );
        assert_eq!(reply.ttl, Some(60));
    }

    #[test]
    fn a_cname_only_answer_has_no_addresses() {
        let cname = answer(Some(12), "", 5, 30, &wire_name("cdn.example.net"));
        let packet = response(9, 1, 0, &cname, 1);
        let reply = parse_reply(&packet, 9, Family::V4).unwrap();
        assert_eq!(reply.cname.as_deref(), Some("cdn.example.net"));
        assert!(reply.addrs.is_empty());
    }

    #[test]
    fn link_local_v6_answers_are_not_candidates() {
        let mut rdata = [0u8; 16];
        rdata[0] = 0xfe;
        rdata[1] = 0x80;
        rdata[15] = 1;
        let record = answer(Some(12), "", 28, 60, &rdata);
        let packet = response(11, 28, 0, &record, 1);
        let reply = parse_reply(&packet, 11, Family::V6).unwrap();
        assert!(reply.addrs.is_empty(), "a scoped address cannot be dialed");
    }

    #[test]
    fn malformed_packets_error_instead_of_panicking() {
        let record = answer(Some(12), "", 1, 1, &[1, 2, 3, 4]);
        let packet = response(1, 1, 0, &record, 1);
        for cut in [0, 5, 11, 20, 28, 35] {
            let _ = parse_reply(&packet[..cut.min(packet.len())], 1, Family::V4);
        }
        assert_eq!(
            parse_reply(&packet, 2, Family::V4),
            Err(ResolveError::BadId)
        );
        let truncated = response(1, 1, 0x0200, &record, 1);
        assert_eq!(
            parse_reply(&truncated, 1, Family::V4),
            Err(ResolveError::Truncated)
        );
        let nxdomain = response(1, 1, 0x0003, &record, 1);
        assert_eq!(
            parse_reply(&nxdomain, 1, Family::V4),
            Err(ResolveError::Rcode(3))
        );
    }

    #[test]
    fn a_name_pointer_loop_is_rejected() {
        let mut packet = response(1, 1, 0, &[], 0);
        // Answer owner points at itself: offset 29.
        packet.extend_from_slice(&(0xc000u16 | 29).to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&60u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[1, 2, 3, 4]);
        packet[7] = 1; // ancount
        assert!(parse_reply(&packet, 1, Family::V4).is_err());
    }

    #[test]
    fn the_query_encodes_the_name_qtype_and_one_opt_record() {
        let query = build_query(0x4242, "a.example.com", 28).unwrap();
        assert_eq!(&query[0..2], &[0x42, 0x42]);
        assert_eq!(&query[2..4], &[0x01, 0x00], "RD set");
        assert_eq!(u16::from_be_bytes([query[4], query[5]]), 1);
        assert_eq!(u16::from_be_bytes([query[10], query[11]]), 1, "OPT");
        // Header 12 + qname 15 = 27, then qtype, qclass, OPT.
        assert_eq!(u16::from_be_bytes([query[27], query[28]]), 28);
        assert_eq!(u16::from_be_bytes([query[29], query[30]]), 1);
        assert_eq!(query[31], 0, "OPT owner is the root name");
        assert_eq!(u16::from_be_bytes([query[32], query[33]]), 41);
        assert_eq!(u16::from_be_bytes([query[34], query[35]]), EDNS_UDP_SIZE);
        assert_eq!(query.len(), 42);
    }

    #[test]
    fn invalid_names_are_rejected_before_a_packet_is_built() {
        assert_eq!(
            build_query(1, "", 1),
            Err(ResolveError::InvalidName)
        );
        assert_eq!(
            build_query(1, "a..b", 1),
            Err(ResolveError::InvalidName)
        );
        assert_eq!(
            build_query(1, &"x".repeat(64), 1),
            Err(ResolveError::InvalidName)
        );
    }

    #[test]
    fn resolvers_accept_bare_literals_and_an_explicit_port() {
        let list = vec![
            "223.5.5.5".into(),
            " 1.1.1.1:5353 ".into(),
            "2400:3200::1".into(),
            "[2400:3200::2]:53".into(),
            "https://dns.example/".into(),
            String::new(),
            "223.5.5.5".into(),
        ];
        let parsed = parse_resolvers(&list);
        assert_eq!(parsed.len(), 4, "invalid and duplicate entries are dropped");
        assert_eq!(parsed[0], "223.5.5.5:53".parse().unwrap());
        assert_eq!(parsed[1], "1.1.1.1:5353".parse().unwrap());
        assert_eq!(parsed[2], "[2400:3200::1]:53".parse().unwrap());
        assert_eq!(parsed[3], "[2400:3200::2]:53".parse().unwrap());
    }

    fn addr(ip: &str, source: &str) -> ResolvedAddr {
        ResolvedAddr {
            addr: ip.parse().unwrap(),
            source: source.into(),
        }
    }

    #[test]
    fn a_one_second_ttl_is_held_for_the_sixty_second_floor() {
        let now = Instant::now();
        let mut cache = Cache::default();
        cache.store(
            "Example.COM.",
            Family::V4,
            "114.114.114.114",
            vec![addr("1.1.1.1", "223.5.5.5")],
            Some(1),
            now,
        );
        assert!(
            cache.get("example.com", Family::V4, "114.114.114.114", now + Duration::from_secs(59)).is_some(),
            "the measured 1 s TTL must not expire per flow"
        );
        assert!(
            cache.get("example.com", Family::V4, "114.114.114.114", now + Duration::from_secs(61)).is_none()
        );
    }

    #[test]
    fn a_long_ttl_is_capped_at_five_minutes() {
        let now = Instant::now();
        let mut cache = Cache::default();
        cache.store(
            "example.com",
            Family::V6,
            "114.114.114.114",
            vec![addr("2606:4700::1", "2400:3200::1")],
            Some(600),
            now,
        );
        assert!(
            cache.get("example.com", Family::V6, "114.114.114.114", now + Duration::from_secs(299)).is_some()
        );
        assert!(
            cache.get("example.com", Family::V6, "114.114.114.114", now + Duration::from_secs(301)).is_none()
        );
    }

    #[test]
    fn an_unknown_ttl_uses_the_cap() {
        let now = Instant::now();
        let mut cache = Cache::default();
        cache.store(
            "example.com",
            Family::V4,
            "114.114.114.114",
            vec![addr("1.1.1.1", "系统")],
            None,
            now,
        );
        assert!(
            cache.get("example.com", Family::V4, "114.114.114.114", now + Duration::from_secs(299)).is_some()
        );
        assert!(
            cache.get("example.com", Family::V4, "114.114.114.114", now + Duration::from_secs(301)).is_none()
        );
    }

    #[test]
    fn invalidating_forgets_the_cached_addresses_of_one_family() {
        let now = Instant::now();
        let mut cache = Cache::default();
        cache.store(
            "example.com",
            Family::V4,
            "114.114.114.114",
            vec![addr("1.1.1.1", "223.5.5.5")],
            Some(60),
            now,
        );
        cache.store(
            "example.com",
            Family::V6,
            "114.114.114.114",
            vec![addr("2606:4700::1", "2400:3200::1")],
            Some(60),
            now,
        );
        cache.store(
            "other.example",
            Family::V4,
            "114.114.114.114",
            vec![addr("1.1.1.1", "系统")],
            Some(60),
            now,
        );

        cache.invalidate("example.com", Family::V4);
        assert!(cache.get("example.com", Family::V4, "114.114.114.114", now).is_none());
        assert!(
            cache.get("example.com", Family::V6, "114.114.114.114", now).is_some(),
            "the other family keeps its record"
        );
        assert!(
            cache.get("other.example", Family::V4, "114.114.114.114", now).is_some(),
            "an unrelated domain keeps its record"
        );
    }

    #[test]
    fn a_zero_ttl_still_gets_the_floor_not_the_cap() {
        let now = Instant::now();
        let mut cache = Cache::default();
        cache.store(
            "example.com",
            Family::V4,
            "114.114.114.114",
            vec![addr("1.1.1.1", "223.5.5.5")],
            Some(0),
            now,
        );
        assert!(
            cache.get("example.com", Family::V4, "114.114.114.114", now + Duration::from_secs(59)).is_some()
        );
        assert!(
            cache.get("example.com", Family::V4, "114.114.114.114", now + Duration::from_secs(61)).is_none()
        );
    }

    #[test]
    fn changing_the_resolver_list_does_not_serve_the_old_answer() {
        let now = Instant::now();
        let mut cache = Cache::default();
        cache.store(
            "example.com",
            Family::V4,
            "114.114.114.114",
            vec![addr("1.1.1.1", "114.114.114.114")],
            None,
            now,
        );
        assert!(cache
            .get("example.com", Family::V4, "114.114.114.114", now)
            .is_some());
        assert!(
            cache
                .get("example.com", Family::V4, "8.8.8.8", now)
                .is_none(),
            "a new resolver list must trigger a fresh lookup"
        );
        assert!(
            cache
                .get("example.com", Family::V4, "8.8.8.8,114.114.114.114", now)
                .is_none(),
            "the fingerprint is order-insensitive but list-sensitive"
        );
    }

    /// The reported bug: the probe dropped the configured resolver list and
    /// asked the (polluted) system resolver. A loopback server that only the
    /// configured list can reach is the honest witness.
    #[tokio::test]
    async fn a_configured_resolver_is_queried_instead_of_the_system_one() {
        let resolver = dns_mock::MockResolver::start([203, 0, 113, 9]);
        let name = "configured-resolver.example";
        let resolved = resolve(name, Family::V4, &[resolver.addr().to_string()], 0)
            .await
            .expect("the configured resolver answers");
        assert_eq!(resolved.addrs.len(), 1);
        assert_eq!(
            resolved.addrs[0].addr,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))
        );
        assert_eq!(
            resolved.addrs[0].source,
            resolver.addr().to_string(),
            "the answer must name the configured resolver"
        );
        assert_eq!(resolved.ttl, Some(60));
        assert_eq!(resolver.queried(), vec![name.to_string()]);
    }
}
