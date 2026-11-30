//! Route adds and deletes on the routing socket, plus the kernel lookups that
//! answer "is this route really there" and "where would this address go".
//!
//! Changes go through a `PF_ROUTE` socket (`RTM_ADD`/`RTM_DELETE`) and the
//! postcondition asks the kernel the same way (`RTM_GET`), comparing the
//! matched route's interface index with `if_nametoindex(dev)`. The kernel
//! reports failures asynchronously: `write` only queues the request, so every
//! message carries a sequence number and the reply for that sequence decides
//! the outcome.
//!
//! `route(8)` and `netstat -rn` remain as fallbacks for a sandbox that denies
//! the route socket (`EPERM`/`EACCES`); no localized message text is parsed.
//! Every IPv4 prefix length is accepted: the engine installs `/1`-shaped
//! capture routes, `/32` exemption hosts and the interface's own subnet, and the
//! postcondition is a kernel lookup, which is width-agnostic. The `netstat`
//! fallback still decodes the `/24` destination column only, so a denied socket
//! for another width is an error rather than an unchecked "not present".
//!
//! `AF_INET6` messages are encoded too, and the IPv6 section below spells out
//! what differs: a 28-byte `sockaddr_in6`, the prefix width carried as a 128-bit
//! netmask *address* rather than a length, and a gateway that is not one router
//! until its interface scope is named.

use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};

const ROUTE: &str = "/sbin/route";
const NETSTAT: &str = "/usr/sbin/netstat";

// `struct rt_msghdr` request types from `<net/route.h>`; libc names
// `RTM_VERSION` but not the request types.
const RTM_ADD: u16 = 0x1;
const RTM_DELETE: u16 = 0x2;
const RTM_GET: u16 = 0x4;

// Route flags and address bits from `<net/route.h>`. An interface route is
// `UP|STATIC` and never `RTF_GATEWAY`: nothing forwards for it.
const RTF_UP: i32 = 0x1;
const RTF_GATEWAY: i32 = 0x2;
const RTF_HOST: i32 = 0x4;
const RTF_STATIC: i32 = 0x800;
const RTA_DST: i32 = 0x1;
const RTA_GATEWAY: i32 = 0x2;
const RTA_NETMASK: i32 = 0x4;
const RTA_IFP: i32 = 0x10;
const RTA_IFA: i32 = 0x20;
const RTA_AUTHOR: i32 = 0x40;
const RTA_BRD: i32 = 0x80;
const RTA_XMASK: i32 = 0x100;
const RTA_GENMASK: i32 = 0x8;

// `sizeof(struct rt_msghdr)` and field offsets measured with clang against
// MacOSX.sdk; `rtm_flags` follows two bytes of padding after `rtm_index`.
const RT_MSGHDR_LEN: usize = 92;
const OFF_MSGLEN: usize = 0;
const OFF_VERSION: usize = 2;
const OFF_TYPE: usize = 3;
const OFF_INDEX: usize = 4;
const OFF_FLAGS: usize = 8;
const OFF_ADDRS: usize = 12;
const OFF_PID: usize = 16;
const OFF_SEQ: usize = 20;
const OFF_ERRNO: usize = 24;

/// Skip at most this many replies carrying another sequence number, so a
/// stream of interface notifications cannot keep a request waiting forever.
const MAX_REPLIES: usize = 32;

/// Bounds a blocking read so a lost reply cannot hang a privileged test run.
const REPLY_TIMEOUT_SECS: i64 = 2;

/// Which implementation answered. The public functions return the same
/// `io::Result` as before; the root round-trip test prints the path it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Path {
    /// A `PF_ROUTE` socket request.
    Socket,
    /// `/sbin/route`, only when the socket is denied.
    RouteCommand,
    /// `/usr/sbin/netstat -rn`, only when the socket is denied.
    Netstat,
}

pub fn add_args(prefix: Ipv4Addr, len: u8, dev: &str) -> Vec<String> {
    build("add", prefix, len, dev)
}

pub fn delete_args(prefix: Ipv4Addr, len: u8, dev: &str) -> Vec<String> {
    build("delete", prefix, len, dev)
}

fn build(verb: &str, prefix: Ipv4Addr, len: u8, dev: &str) -> Vec<String> {
    vec![
        "-n".to_string(),
        verb.to_string(),
        "-net".to_string(),
        format!("{prefix}/{len}"),
        "-interface".to_string(),
        dev.to_string(),
    ]
}

/// Adds `<prefix>/<len>` on `dev`.
///
/// The `PF_ROUTE` socket is the path that normally runs; `route(8)` runs only
/// when the socket is denied (`EPERM`/`EACCES`, e.g. under a sandbox). A reply
/// that says "added" is not the postcondition: `EEXIST` means a route for the
/// prefix was already there, and it may be another interface's. Every arm ends
/// by asking [`route_present`] whether the prefix now resolves onto `dev`.
pub fn add_net(prefix: Ipv4Addr, len: u8, dev: &str) -> io::Result<()> {
    add_via(prefix, len, dev).map(|_| ())
}

/// Deletes the route added by [`add_net`]. An entry that is already gone
/// (`ESRCH`) counts as success; the same socket/fallback split applies.
pub fn delete_net(prefix: Ipv4Addr, len: u8, dev: &str) -> io::Result<()> {
    delete_via(prefix, len, dev).map(|_| ())
}

/// Adds `host/32` through `gateway`: what `route -host <host> <gateway>`
/// installs and what the takeover's exemptions are.
///
/// An *interface* route cannot carry these: the gateway is off-link, so the
/// kernel would have to ARP for the destination itself and nothing would answer.
/// Naming the router makes the kernel resolve the router's route and send the
/// packet to that link-layer next hop. The postcondition is the same kernel
/// lookup [`add_net`] uses, so a route another interface already owns is an
/// error and not a "captured" claim.
pub fn add_host_via(host: Ipv4Addr, gateway: Ipv4Addr, dev: &str) -> io::Result<()> {
    match change_host_via(RTM_ADD, host, gateway) {
        Ok(()) => {}
        // Already installed: the postcondition decides whether it is ours.
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
        Err(err) if is_permission(&err) => run(host_args("add", host, gateway))?,
        Err(err) => return Err(err),
    }
    confirm_captured(host, 32, dev)
}

/// Deletes the host route [`add_host_via`] installed. An entry that is already
/// gone (`ESRCH`) counts as success.
///
/// No interface is named, because the message that installed the route named
/// none either: the kernel matched it by destination and router, and asking for
/// a device here would only be a second opinion the delete does not use.
pub fn delete_host_via(host: Ipv4Addr, gateway: Ipv4Addr) -> io::Result<()> {
    match change_host_via(RTM_DELETE, host, gateway) {
        Ok(()) => Ok(()),
        Err(err) if err.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        Err(err) if is_permission(&err) => run(host_args("delete", host, gateway)),
        Err(err) => Err(err),
    }
}

/// The `route(8)` arguments for a host route through a gateway. Only the denied
/// route socket reaches this; the socket message is the shape the kernel
/// normally sees.
fn host_args(verb: &str, host: Ipv4Addr, gateway: Ipv4Addr) -> Vec<String> {
    vec![
        "-n".to_string(),
        verb.to_string(),
        "-host".to_string(),
        host.to_string(),
        gateway.to_string(),
    ]
}

fn add_via(prefix: Ipv4Addr, len: u8, dev: &str) -> io::Result<Path> {
    // Every arm below ends in the same postcondition; refuse a width that is not
    // an IPv4 prefix before anything is installed.
    valid_length(len)?;
    match change(RTM_ADD, prefix, len, dev) {
        Ok(()) => confirm_captured(prefix, len, dev).map(|()| Path::Socket),
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
            confirm_captured(prefix, len, dev).map(|()| Path::Socket)
        }
        Err(err) if is_permission(&err) => {
            run(add_args(prefix, len, dev))?;
            confirm_captured(prefix, len, dev).map(|()| Path::RouteCommand)
        }
        Err(err) => Err(err),
    }
}

/// The postcondition of [`add_net`]: the prefix has to resolve onto `dev`.
///
/// `EEXIST` from `RTM_ADD` proves only that *some* route for the prefix exists,
/// and the same is true of a successful add on a machine whose own LAN route
/// already covers it. Left unchecked, the caller prints "capturing ..." on
/// `Ok` while every packet still leaves through the other interface.
fn confirm_captured(prefix: Ipv4Addr, len: u8, dev: &str) -> io::Result<()> {
    if present_via(prefix, len, dev)?.0 {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("route {prefix}/{len} already exists and is not bound to {dev}"),
    ))
}

fn delete_via(prefix: Ipv4Addr, len: u8, dev: &str) -> io::Result<Path> {
    match change(RTM_DELETE, prefix, len, dev) {
        Ok(()) => Ok(Path::Socket),
        Err(err) if err.raw_os_error() == Some(libc::ESRCH) => Ok(Path::Socket),
        Err(err) if is_permission(&err) => {
            run(delete_args(prefix, len, dev))?;
            Ok(Path::RouteCommand)
        }
        Err(err) => Err(err),
    }
}

/// The widest IPv4 prefix. A longer one has no mask to encode: `mask_octets`
/// would clamp it, and a clamped mask is a route nobody asked for.
const MAX_PREFIX_LEN: u8 = 32;

/// Rejects a width that is not an IPv4 prefix. Every real width is accepted:
/// the postcondition is a kernel lookup, which does not care how wide the route
/// is, and the takeover needs `/1` captures and `/32` exemptions.
pub(crate) fn valid_length(len: u8) -> io::Result<()> {
    if len <= MAX_PREFIX_LEN {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{len} is not an IPv4 prefix length"),
    ))
}

/// Whether the socket was refused for lack of privilege, the one condition
/// that sends a request through the `route(8)` fallback.
fn is_permission(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES))
}

/// Sends one `RTM_ADD`/`RTM_DELETE` on a fresh route socket and turns the
/// reply's `rtm_errno` into the result.
fn change(rtm_type: u16, prefix: Ipv4Addr, len: u8, dev: &str) -> io::Result<()> {
    let index = ifindex(dev)?;
    let seq = next_seq();
    let msg = encode(rtm_type, prefix, len, dev, index, seq);
    let (errno, _index, _reply) = round_trip(&msg, seq, rtm_type)?;
    if errno == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(errno))
    }
}

/// Sends one host route through a gateway. No interface is named: the kernel
/// resolves the gateway's own route, which is the interface the packet really
/// leaves through, and [`confirm_captured`] then holds it to `dev`.
fn change_host_via(rtm_type: u16, host: Ipv4Addr, gateway: Ipv4Addr) -> io::Result<()> {
    let seq = next_seq();
    let msg = encode_host_via(rtm_type, host, gateway, seq);
    let (errno, _index, _reply) = round_trip(&msg, seq, rtm_type)?;
    if errno == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(errno))
    }
}

fn run(args: Vec<String>) -> io::Result<()> {
    let status = Command::new(ROUTE).args(&args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "route {} exited with {status}",
            args.join(" ")
        )))
    }
}

/// Whether the kernel routing table sends `<prefix>/<len>` through `dev`.
///
/// `RTM_GET` on a route socket is the primary answer: the kernel resolves the
/// prefix's own address and reports the interface index of the matched route,
/// which has to be `dev`'s. An absent prefix resolves through whatever broader
/// route covers the address and reports that route's index, so it does not
/// match. When the socket is denied (`EPERM`/`EACCES`) and the width is `/24`,
/// the `netstat -rn` token match runs instead: its destination/interface
/// columns are fixed-format and only those two are compared. A failed spawn or
/// a non-zero exit is an error, never a "not present" answer; so is a width
/// this module cannot decode from `netstat`.
pub fn route_present(prefix: Ipv4Addr, len: u8, dev: &str) -> io::Result<bool> {
    present_via(prefix, len, dev).map(|(present, _)| present)
}

fn present_via(prefix: Ipv4Addr, len: u8, dev: &str) -> io::Result<(bool, Path)> {
    valid_length(len)?;
    match present_via_socket(prefix, len, dev) {
        Ok(result) => Ok(result),
        // The `netstat` fallback reads a `/24` destination column
        // (`203.0.113` for `203.0.113.0/24`); another width has no token this
        // module can match, so the denied socket's own error is the answer
        // instead of a "not present" that never looked.
        Err(err) if is_permission(&err) && len == 24 => {
            Ok((present_via_netstat(prefix, dev)?, Path::Netstat))
        }
        Err(err) => Err(err),
    }
}

fn present_via_socket(prefix: Ipv4Addr, len: u8, dev: &str) -> io::Result<(bool, Path)> {
    let index = ifindex(dev)?;
    let seq = next_seq();
    // The destination is the route's own network address: a `/32` exemption
    // sends its host, every wider route its network. The key has to be free of
    // host bits or the kernel rejects the message.
    //
    // One address cannot be asked about at all: `0.0.0.0` is the key the kernel
    // answers with the machine's *default* route (and on some versions with
    // ESRCH), so a route whose destination is the all-zero address can never be
    // verified this way. That is one more reason the takeover's capture set has
    // no `0.0.0.0/1` (see `CAPTURE` in `sv-net`'s macOS relay).
    let msg = encode_lookup(prefix, len, dev, index, seq);
    let (errno, reply_index, reply) = match round_trip(&msg, seq, RTM_GET) {
        Ok(reply) => reply,
        // A raw route socket reports a failed lookup *synchronously*:
        // `route_output`'s RTM_GET arm calls `senderr(ESRCH)` when the
        // key-and-mask pair names no route, and the error comes back from
        // `write` instead of an echoed reply. That is the same answer a reply can
        // carry, so it is not a failed query.
        Err(err) if err.raw_os_error() == Some(libc::ESRCH) => (libc::ESRCH, 0, Vec::new()),
        Err(err) => return Err(err),
    };
    match errno {
        // The kernel matched no route at all. That is an absent prefix, not a
        // failed query.
        libc::ESRCH | libc::ENETUNREACH => return Ok((false, Path::Socket)),
        0 => {}
        errno => return Err(io::Error::from_raw_os_error(errno)),
    }
    // The answer has to be *this* route, not a broader one that covers the same
    // address: a `/32` lookup carries no mask, so the default route would
    // otherwise report every host as present.
    let Some(dst) = reply_destination(&reply) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "route socket reply carries no IPv4 destination",
        ));
    };
    Ok((dst == prefix && reply_index == index, Path::Socket))
}

/// Encodes one `RTM_GET`: the exact key to look up, plus the interface whose
/// index the reply has to name.
///
/// The key is compared with the mask the route was stored under, so the two have
/// to agree. A `/32` is a host route — [`encode`] creates and deletes it, and
/// `route -host` plus [`encode_host_via`] install one — and is stored *without*
/// a netmask, so a lookup carrying one does not match it; every wider route is
/// stored with its mask and is found by a lookup carrying it. Measured on
/// macOS 15: a static `198.51.100.9/32` through the router answers only the
/// maskless lookup, while the kernel's own `/32` addresses answer both.
fn encode_lookup(dst: Ipv4Addr, len: u8, dev: &str, index: u16, seq: i32) -> Vec<u8> {
    let mut msg = vec![0u8; RT_MSGHDR_LEN];
    msg.extend_from_slice(&sockaddr_in(dst.octets()));
    let mut addrs = RTA_DST;
    if len < MAX_PREFIX_LEN {
        msg.extend_from_slice(&sockaddr_in(mask_octets(len)));
        addrs |= RTA_NETMASK;
    }
    msg.extend_from_slice(&sockaddr_dl(index, dev.as_bytes()));
    addrs |= RTA_IFP;

    let msglen = u16::try_from(msg.len()).expect("route message fits rtm_msglen");
    put_u16(&mut msg, OFF_MSGLEN, msglen);
    msg[OFF_VERSION] = libc::RTM_VERSION as u8;
    msg[OFF_TYPE] = RTM_GET as u8;
    put_u16(&mut msg, OFF_INDEX, index);
    put_i32(&mut msg, OFF_FLAGS, RTF_UP | RTF_STATIC);
    put_i32(&mut msg, OFF_ADDRS, addrs);
    // SAFETY: getpid takes no arguments and touches no memory we own.
    let pid = unsafe { libc::getpid() };
    put_i32(&mut msg, OFF_PID, pid);
    put_i32(&mut msg, OFF_SEQ, seq);
    msg
}

/// Encodes one *address* lookup: `RTA_DST` alone, no netmask and no interface.
///
/// A destination with no mask is what the kernel resolves as an address, so the
/// reply describes whatever route covers it — the default route on a single-homed
/// machine — where [`encode_lookup`] names one route's exact key and mask.
/// `rtm_index` stays zero: the requester does not know the interface yet, that is
/// the answer it is asking for.
fn encode_address_lookup(dst: Ipv4Addr, seq: i32) -> Vec<u8> {
    let mut msg = vec![0u8; RT_MSGHDR_LEN];
    msg.extend_from_slice(&sockaddr_in(dst.octets()));

    let msglen = u16::try_from(msg.len()).expect("route message fits rtm_msglen");
    put_u16(&mut msg, OFF_MSGLEN, msglen);
    msg[OFF_VERSION] = libc::RTM_VERSION as u8;
    msg[OFF_TYPE] = RTM_GET as u8;
    put_i32(&mut msg, OFF_FLAGS, RTF_UP);
    put_i32(&mut msg, OFF_ADDRS, RTA_DST);
    // SAFETY: getpid takes no arguments and touches no memory we own.
    let pid = unsafe { libc::getpid() };
    put_i32(&mut msg, OFF_PID, pid);
    put_i32(&mut msg, OFF_SEQ, seq);
    msg
}

/// The route the kernel would take for `addr`: the interface index of the route
/// it matched and the router that route dials through (`None` for an on-link or
/// interface route, whose gateway slot is a link sockaddr; a local route's
/// gateway is its own address, measured on macOS 15).
///
/// This is the question the engine asks before it decides which interface a
/// prefix belongs on, so it is a plain address lookup, not a claim that one
/// particular route exists. `ESRCH`/`ENETUNREACH` therefore *is* an error here —
/// there is no route to that address, so there is no interface to name — while
/// [`route_present`] reads the same errno as "not installed".
pub(crate) fn egress_route(addr: Ipv4Addr) -> io::Result<(u32, Option<Ipv4Addr>)> {
    let seq = next_seq();
    let (errno, index, reply) = round_trip(&encode_address_lookup(addr, seq), seq, RTM_GET)?;
    if errno != 0 {
        return Err(io::Error::from_raw_os_error(errno));
    }
    // `rtm_index` carries the matched route's interface; the `RTA_IFP` sockaddr
    // repeats it, and is the answer on a kernel that leaves the header field
    // zero for a cloned route.
    let index = if index != 0 {
        u32::from(index)
    } else {
        reply_ifindex(&reply)
            .map(u32::from)
            .ok_or_else(|| {
                io::Error::other("the route reply for this address names no interface")
            })?
    };
    Ok((index, reply_gateway(&reply)))
}

/// The machine's default route: the router it names, the interface that carries
/// it and that interface's index.
///
/// The takeover installs its exemptions *through* this router, so the address
/// matters and not just the index. `netstat -rn -f inet -n` is the portable
/// source: one fixed-format row per route, and the row whose destination is the
/// literal `default` names the gateway and the interface. A host with no default
/// route, or one whose default is a point-to-point link with no IPv4 gateway,
/// is an error rather than a guess — exemptions installed on a guess are how a
/// machine ends up captured with nothing reachable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    /// The router the default row names.
    pub gateway: Ipv4Addr,
    /// The interface that row names.
    pub dev: String,
    /// `if_nametoindex(dev)`.
    pub index: u32,
}

pub fn default_route() -> io::Result<DefaultRoute> {
    let out = Command::new(NETSTAT)
        .args(["-rn", "-f", "inet", "-n"])
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!("netstat exited with {}", out.status)));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (gateway, dev) = text
        .lines()
        .find_map(default_row)
        .ok_or_else(|| io::Error::other("netstat -rn lists no default route"))?;
    let gateway: Ipv4Addr = gateway.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the default route on {dev} names no IPv4 gateway ({gateway})"),
        )
    })?;
    let index = ifindex_u32(dev)?;
    Ok(DefaultRoute {
        gateway,
        dev: dev.to_string(),
        index,
    })
}

/// The gateway and interface a `default` row names: `Destination Gateway Flags
/// Netif Expire`, so the destination is the first column, the gateway the
/// second and the interface the fourth. Any other destination is not the
/// default route.
fn default_row(line: &str) -> Option<(&str, &str)> {
    let mut fields = line.split_whitespace();
    if fields.next() != Some("default") {
        return None;
    }
    let gateway = fields.next()?;
    let dev = fields.nth(1)?;
    Some((gateway, dev))
}

/// The IPv4 subnet `dev` is configured with: `(network, prefix length)`.
///
/// `getifaddrs` is the kernel's own record of the address and its netmask, with
/// no text to parse and nothing localized. A device with no IPv4 address (a
/// utun, a v6-only adapter) is `None`, not an error.
pub fn interface_subnet(dev: &str) -> io::Result<Option<(Ipv4Addr, u8)>> {
    // SAFETY: getifaddrs fills a list this guard releases exactly once, however
    // the walk below ends.
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = IfAddrs(head);
    let mut cursor = list.0;
    while !cursor.is_null() {
        // SAFETY: every node is owned by the list the guard frees after the walk.
        let entry = unsafe { &*cursor };
        if let Some(found) = ipv4_address_of(entry, dev) {
            return Ok(Some(found));
        }
        cursor = entry.ifa_next;
    }
    Ok(None)
}

/// Owns the `getifaddrs` list so an early return still frees it.
struct IfAddrs(*mut libc::ifaddrs);

impl Drop for IfAddrs {
    fn drop(&mut self) {
        // SAFETY: the pointer came from getifaddrs and is released once.
        unsafe { libc::freeifaddrs(self.0) };
    }
}

/// One list entry's IPv4 address as `(network, prefix length)`, when it belongs
/// to `dev` and carries both an address and a netmask.
fn ipv4_address_of(entry: &libc::ifaddrs, dev: &str) -> Option<(Ipv4Addr, u8)> {
    if entry.ifa_addr.is_null() || entry.ifa_netmask.is_null() {
        return None;
    }
    // SAFETY: a non-null `ifa_name` is a NUL-terminated C string.
    let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) };
    if name.to_bytes() != dev.as_bytes() {
        return None;
    }
    // SAFETY: both pointers were checked non-null; the family field is what
    // decides which sockaddr each one is.
    if unsafe { (*entry.ifa_addr).sa_family } as i32 != libc::AF_INET {
        return None;
    }
    // SAFETY: an `AF_INET` entry points at a `sockaddr_in`.
    let addr = unsafe { (*(entry.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr };
    // SAFETY: an `AF_INET` netmask is a `sockaddr_in` too.
    let mask = unsafe { (*(entry.ifa_netmask as *const libc::sockaddr_in)).sin_addr.s_addr };
    let ip = Ipv4Addr::from(u32::from_be(addr));
    let mask = Ipv4Addr::from(u32::from_be(mask));
    let len = prefix_len(mask)?;
    let bits = u32::from(ip) & u32::from(mask);
    Some((Ipv4Addr::from(bits), len))
}

/// `len` when `mask` is a run of ones followed by zeros, `None` otherwise.
fn prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones() as u8;
    let expected = if ones == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(ones))
    };
    (bits == expected).then_some(ones)
}

/// The fallback for a denied route socket.
fn present_via_netstat(prefix: Ipv4Addr, dev: &str) -> io::Result<bool> {
    let dst = destination_token(prefix);
    let out = Command::new(NETSTAT)
        .args(["-rn", "-f", "inet", "-n"])
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!("netstat exited with {}", out.status)));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .any(|line| line_matches(line, &dst, dev)))
}

/// The destination token macOS `netstat -rn -f inet -n` prints for a `/24`: the
/// first three octets of the prefix. Other prefix lengths are rejected before
/// this point.
fn destination_token(prefix: Ipv4Addr) -> String {
    let o = prefix.octets();
    format!("{}.{}.{}", o[0], o[1], o[2])
}

/// `Destination Gateway Flags Netif Expire`: first column is the destination and
/// the fourth is the interface. Only those two are compared.
fn line_matches(line: &str, dst: &str, dev: &str) -> bool {
    let mut fields = line.split_whitespace();
    if fields.next() != Some(dst) {
        return false;
    }
    fields.nth(2).is_some_and(|netif| netif == dev)
}

/// The interface index the kernel uses for `dev`. Route messages carry it as a
/// 16-bit field.
fn ifindex(dev: &str) -> io::Result<u16> {
    u16::try_from(ifindex_u32(dev)?).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface index does not fit rt_msghdr",
        )
    })
}

/// The interface `index` names. A route the engine records for a later start
/// has to be deleted by *name*: the index is a property of this boot, and the
/// kernel hands the same one to a different interface after a reboot or after
/// a utun goes away.
pub fn name_of(index: u32) -> io::Result<String> {
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface index 0",
        ));
    }
    let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
    // SAFETY: the buffer is `IFNAMSIZ` bytes, the size `if_indextoname` expects
    // including the terminating NUL.
    if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    let bytes: Vec<u8> = name
        .iter()
        .take_while(|byte| **byte != 0)
        .map(|byte| *byte as u8)
        .collect();
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "interface name is not UTF-8"))
}

fn ifindex_u32(dev: &str) -> io::Result<u32> {
    let name = CString::new(dev)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name has a NUL"))?;
    // SAFETY: `name` is a NUL-terminated C string that outlives the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(index)
}

/// A sequence number that no other request on this socket answers to: the pid
/// separates processes and the counter separates requests.
fn next_seq() -> i32 {
    static COUNTER: AtomicI32 = AtomicI32::new(0);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    ((std::process::id() as i32) << 8) | (count & 0xff)
}

/// Opens a `PF_ROUTE` socket with a bounded read timeout and close-on-exec (the
/// `route(8)` fallback child must not inherit it).
fn route_socket() -> io::Result<OwnedFd> {
    // SAFETY: socket() only allocates a descriptor; the value is checked below.
    let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is fresh and exclusively owned from here on.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: fcntl only sets a descriptor flag on a descriptor we own.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let timeout = libc::timeval {
        tv_sec: REPLY_TIMEOUT_SECS,
        tv_usec: 0,
    };
    // SAFETY: setsockopt copies a timeval of the length given out of `timeout`.
    let set = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &timeout as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if set < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Writes `msg` and reads until a reply carries `seq`. The kernel answers a
/// change with the request echoed and `rtm_errno` filled in, so a successful
/// `write` alone proves nothing.
fn round_trip(msg: &[u8], seq: i32, expected: u16) -> io::Result<(i32, u16, Vec<u8>)> {
    let fd = route_socket()?;
    // SAFETY: `msg` is valid for its whole length and the descriptor is
    // exclusively ours for the duration of the call.
    let written = unsafe {
        libc::write(
            fd.as_raw_fd(),
            msg.as_ptr() as *const libc::c_void,
            msg.len(),
        )
    };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    if written as usize != msg.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short route socket write",
        ));
    }

    let mut buf = [0u8; 1024];
    for _ in 0..MAX_REPLIES {
        // SAFETY: `buf` is exclusively borrowed for the call and read() writes
        // at most buf.len() bytes.
        let read = unsafe {
            libc::read(
                fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if read < 0 {
            let err = io::Error::last_os_error();
            return Err(match err.raw_os_error() {
                Some(libc::EAGAIN) => {
                    io::Error::new(io::ErrorKind::TimedOut, "route socket reply timed out")
                }
                _ => err,
            });
        }
        let reply = &buf[..read as usize];
        if reply.len() < RT_MSGHDR_LEN || get_i32(reply, OFF_SEQ) != seq {
            continue;
        }
        let Some((reply_type, errno, index)) = reply_errno(reply) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed route socket reply",
            ));
        };
        if reply_type != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "route socket reply has the wrong type",
            ));
        }
        return Ok((errno, index, reply.to_vec()));
    }
    Err(io::Error::other("no route socket reply for this request"))
}

/// The `(type, errno, index)` of a route socket reply, or `None` when the
/// buffer is too short or does not carry the current message version.
fn reply_errno(buf: &[u8]) -> Option<(u16, i32, u16)> {
    if buf.len() < RT_MSGHDR_LEN || buf[OFF_VERSION] != libc::RTM_VERSION as u8 {
        return None;
    }
    Some((
        u16::from(buf[OFF_TYPE]),
        get_i32(buf, OFF_ERRNO),
        get_u16(buf, OFF_INDEX),
    ))
}

/// The address bits one host-route (`/32`) message carries.
///
/// A host route is keyed by its address alone: an all-ones `RTA_NETMASK` makes
/// the key a different one, so an add that sends it installs nothing the
/// maskless lookup ([`encode_lookup`]) can find, and a delete that sends it
/// answers `ESRCH` over a route that is still in the table. `RTA_GATEWAY`
/// carries the interface's link sockaddr, which XNU requires on an add and
/// which is the same sockaddr `RTA_IFP` repeats; both are sent so the three
/// messages name one node.
const HOST_ADDRS: i32 = RTA_DST | RTA_GATEWAY | RTA_IFP;

/// The address bits a network route carries: `DST`/`NETMASK`/`IFP` in
/// address-bit order, with `RTA_GATEWAY` (the interface's link sockaddr) on an
/// add because XNU rejects an add without one.
const NET_ADD_ADDRS: i32 = RTA_DST | RTA_GATEWAY | RTA_NETMASK | RTA_IFP;
const NET_DELETE_ADDRS: i32 = RTA_DST | RTA_NETMASK | RTA_IFP;

/// Encodes one route request: the fixed `rt_msghdr` followed by its sockaddrs
/// in address-bit order, each padded to a 4-byte boundary because the kernel
/// advances by `ROUNDUP(sa_len, 4)`.
///
/// One width has its own shape. A `/32` is a host route and carries **no**
/// netmask, for the create and the delete alike: the key the kernel stores is
/// `(address, no mask)`, and [`encode_lookup`] asks about that same key. A
/// masked `/32` add installs a route the maskless postcondition cannot find
/// ("not bound to <dev>" on a machine that has no such host route yet), and a
/// masked `/32` delete matches nothing and returns `ESRCH` over a live route.
/// Every wider prefix keeps the masked shape, which is the key it is stored
/// under.
fn encode(rtm_type: u16, prefix: Ipv4Addr, len: u8, dev: &str, index: u16, seq: i32) -> Vec<u8> {
    let dst = sockaddr_in(prefix.octets());
    let link = sockaddr_dl(index, dev.as_bytes());

    let mut msg = vec![0u8; RT_MSGHDR_LEN];
    let addrs = if len == MAX_PREFIX_LEN {
        msg.extend_from_slice(&dst);
        msg.extend_from_slice(&link);
        msg.extend_from_slice(&link);
        HOST_ADDRS
    } else if rtm_type == RTM_ADD {
        let mask = sockaddr_in(mask_octets(len));
        msg.extend_from_slice(&dst);
        msg.extend_from_slice(&link);
        msg.extend_from_slice(&mask);
        msg.extend_from_slice(&link);
        NET_ADD_ADDRS
    } else {
        let mask = sockaddr_in(mask_octets(len));
        msg.extend_from_slice(&dst);
        msg.extend_from_slice(&mask);
        msg.extend_from_slice(&link);
        NET_DELETE_ADDRS
    };

    let msglen = u16::try_from(msg.len()).expect("route message fits rtm_msglen");
    put_u16(&mut msg, OFF_MSGLEN, msglen);
    msg[OFF_VERSION] = libc::RTM_VERSION as u8;
    msg[OFF_TYPE] = rtm_type as u8;
    put_u16(&mut msg, OFF_INDEX, index);
    put_i32(&mut msg, OFF_FLAGS, RTF_UP | RTF_STATIC);
    put_i32(&mut msg, OFF_ADDRS, addrs);
    // SAFETY: getpid takes no arguments and touches no memory we own.
    let pid = unsafe { libc::getpid() };
    put_i32(&mut msg, OFF_PID, pid);
    put_i32(&mut msg, OFF_SEQ, seq);
    msg
}

/// Encodes a host route through a gateway: `route -host <host> <gateway>`.
///
/// `RTA_GATEWAY` carries the router's address (not the link sockaddr an
/// interface route carries) and the flags say `GATEWAY|HOST`, which is what
/// makes the kernel resolve the router instead of ARPing for the destination on
/// our own link. No netmask goes in, exactly as `route -host` sends none: a host
/// route is keyed by its address alone, and a lookup that carries a mask does
/// not match it (`encode_lookup`). `rtm_index` stays zero: the router's route is
/// the authority on which interface the packet leaves by, and naming one here
/// would only be a second opinion the kernel has to reconcile.
fn encode_host_via(rtm_type: u16, host: Ipv4Addr, gateway: Ipv4Addr, seq: i32) -> Vec<u8> {
    let dst = sockaddr_in(host.octets());
    let gateway = sockaddr_in(gateway.octets());

    let mut msg = vec![0u8; RT_MSGHDR_LEN];
    msg.extend_from_slice(&dst);
    msg.extend_from_slice(&gateway);

    let msglen = u16::try_from(msg.len()).expect("route message fits rtm_msglen");
    put_u16(&mut msg, OFF_MSGLEN, msglen);
    msg[OFF_VERSION] = libc::RTM_VERSION as u8;
    msg[OFF_TYPE] = rtm_type as u8;
    put_i32(
        &mut msg,
        OFF_FLAGS,
        RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_HOST,
    );
    put_i32(&mut msg, OFF_ADDRS, RTA_DST | RTA_GATEWAY);
    // SAFETY: getpid takes no arguments and touches no memory we own.
    let pid = unsafe { libc::getpid() };
    put_i32(&mut msg, OFF_PID, pid);
    put_i32(&mut msg, OFF_SEQ, seq);
    msg
}

/// The destination a route reply names.
///
/// The kernel echoes the matched route's own key (`rt_key`, scrubbed of any
/// interface scope), and that key is what separates a `/32` host route from a
/// broader route covering the same address: a lookup without a netmask is an
/// address lookup, so the default route would otherwise report every host as
/// present, and the reply's key would be `0.0.0.0`. The width itself is not read
/// back — the request carries it, and a lookup that carries one only matches
/// that exact key — so the key plus the reply's interface index is the whole
/// postcondition.
fn reply_destination(buf: &[u8]) -> Option<Ipv4Addr> {
    reply_address(buf, RTA_DST)
}

/// The router a route reply names. `None` for an interface route, whose
/// `RTA_GATEWAY` slot carries the interface's `AF_LINK` sockaddr instead of an
/// address, and for a reply that carries no gateway slot at all.
///
/// A *local* route (the kernel's own `LOCAL|HOST` address route) keeps an
/// `AF_INET` gateway holding the interface's own address: measured on macOS 15,
/// the reply for `127.0.0.1` names `127.0.0.1`. It is the route's stored
/// gateway, not a router to dial, so a caller must not treat it as one.
fn reply_gateway(buf: &[u8]) -> Option<Ipv4Addr> {
    reply_address(buf, RTA_GATEWAY)
}

/// The `AF_INET` address in slot `wanted` of a reply's sockaddr list.
fn reply_address(buf: &[u8], wanted: i32) -> Option<Ipv4Addr> {
    if buf.len() < RT_MSGHDR_LEN || buf[OFF_VERSION] != libc::RTM_VERSION as u8 {
        return None;
    }
    let addrs = get_i32(buf, OFF_ADDRS);
    let mut off = RT_MSGHDR_LEN;
    // The sockaddrs arrive in RTAX bit order, each padded to a word boundary.
    for bit in [
        RTA_DST, RTA_GATEWAY, RTA_NETMASK, RTA_GENMASK, RTA_IFP, RTA_IFA, RTA_AUTHOR, RTA_BRD,
        RTA_XMASK,
    ] {
        if addrs & bit == 0 {
            continue;
        }
        let len = usize::from(*buf.get(off)?);
        if off + len > buf.len() {
            return None;
        }
        if bit == wanted {
            if i32::from(buf[off + 1]) != libc::AF_INET {
                return None;
            }
            // `sa_trim` also drops the address bytes of an all-zero destination,
            // so the default route's key arrives as a header-only sockaddr; a
            // router whose last octets are zero is trimmed the same way. The
            // zero-filled read buffer supplies what the kernel dropped.
            let mut raw = [0u8; 4];
            let end = (off + len).min(off + 8);
            if end > off + 4 {
                raw[..end - (off + 4)].copy_from_slice(&buf[off + 4..end]);
            }
            return Some(Ipv4Addr::from(raw));
        }
        // A scrubbed netmask can arrive with no bytes at all (the kernel keeps
        // its bit but writes a zero-length sockaddr), so every slot is stepped
        // over at least a word.
        off += roundup4(len).max(4);
    }
    None
}

/// The interface index in the reply's `RTA_IFP` link sockaddr, the same `sdl_index`
/// field [`sockaddr_dl`] writes.
fn reply_ifindex(buf: &[u8]) -> Option<u16> {
    if buf.len() < RT_MSGHDR_LEN || buf[OFF_VERSION] != libc::RTM_VERSION as u8 {
        return None;
    }
    if get_i32(buf, OFF_ADDRS) & RTA_IFP == 0 {
        return None;
    }
    // The link sockaddr is the fifth slot in address-bit order (DST, GATEWAY,
    // NETMASK, GENMASK, IFP), so the slots before it have to be stepped over.
    let mut off = RT_MSGHDR_LEN;
    for bit in [RTA_DST, RTA_GATEWAY, RTA_NETMASK, RTA_GENMASK] {
        if get_i32(buf, OFF_ADDRS) & bit == 0 {
            continue;
        }
        off += roundup4(usize::from(*buf.get(off)?)).max(4);
    }
    let len = usize::from(*buf.get(off)?);
    if off + len > buf.len() || i32::from(buf[off + 1]) != libc::AF_LINK {
        return None;
    }
    Some(get_u16(buf, off + 2))
}

/// A `sockaddr_in` for an `AF_INET` address. `sin_port` stays zero for route
/// destinations and masks.
fn sockaddr_in(addr: [u8; 4]) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0] = 16; // sin_len; ROUNDUP(16, 4) leaves no padding
    sa[1] = libc::AF_INET as u8;
    sa[4..8].copy_from_slice(&addr);
    sa
}

pub(crate) fn mask_octets(len: u8) -> [u8; 4] {
    let bits = len.min(32);
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    mask.to_be_bytes()
}

fn sockaddr_dl(index: u16, name: &[u8]) -> Vec<u8> {
    debug_assert!(name.len() <= u8::MAX as usize - 8);
    let sa_len = 8 + name.len();
    let mut sa = vec![0u8; roundup4(sa_len)];
    sa[0] = sa_len as u8;
    sa[1] = libc::AF_LINK as u8;
    sa[2..4].copy_from_slice(&index.to_le_bytes());
    sa[5] = name.len() as u8; // sdl_nlen
    sa[8..sa_len].copy_from_slice(name);
    sa
}

// ---------------------------------------------------------------------------
// IPv6: the same three operations in `AF_INET6` shape.
//
// `struct sockaddr_in6` is 28 bytes on macOS (`sin6_len`, `sin6_family`,
// `sin6_port`, `sin6_flowinfo`, `sin6_addr`, `sin6_scope_id`) and already a
// multiple of four, so no route message needs padding around it. Two fields have
// no IPv4 counterpart and both are load-bearing here:
//
// * `sin6_scope_id` on a *gateway* is the only way to name the link a link-local
//   router lives on, and the IPv6 default route's gateway is `fe80::…`, which is
//   not unique without it. Measured on macOS 15: `route -n add -inet6 -host
//   2400:3200::1 fe80::8a81:…%en0` installs (`2400:3200::1 fe80::…%en0 UGHS en0`)
//   and the unpinned dial to that host then leaves physically; the same message
//   with a zero scope cannot name the router at all.
// * the width travels as a 128-bit *netmask address*, not a length: XNU derives
//   the prefix from the mask (`in6_masklen`), so every encoded network route
//   carries its own mask.

/// `sizeof(struct sockaddr_in6)` on macOS, and the offset of each field the
/// messages fill.
const SA_IN6_LEN: usize = 28;
const SA_IN6_FAMILY: usize = 1;
const SA_IN6_ADDR: usize = 8;
const SA_IN6_SCOPE: usize = 24;

/// The widest IPv6 prefix. A longer one has no mask to encode.
const MAX6_PREFIX_LEN: u8 = 128;

pub fn add_args6(prefix: Ipv6Addr, len: u8, dev: &str) -> Vec<String> {
    build6("add", prefix, len, dev)
}

pub fn delete_args6(prefix: Ipv6Addr, len: u8, dev: &str) -> Vec<String> {
    build6("delete", prefix, len, dev)
}

fn build6(verb: &str, prefix: Ipv6Addr, len: u8, dev: &str) -> Vec<String> {
    vec![
        "-n".to_string(),
        verb.to_string(),
        "-inet6".to_string(),
        "-net".to_string(),
        format!("{prefix}/{len}"),
        "-interface".to_string(),
        dev.to_string(),
    ]
}

/// Adds `<prefix>/<len>` on `dev`: the IPv6 arm of [`add_net`].
pub fn add_net6(prefix: Ipv6Addr, len: u8, dev: &str) -> io::Result<()> {
    add_via6(prefix, len, dev).map(|_| ())
}

/// Deletes the route [`add_net6`] added. `ESRCH` is success, as for IPv4.
pub fn delete_net6(prefix: Ipv6Addr, len: u8, dev: &str) -> io::Result<()> {
    delete_via6(prefix, len, dev).map(|_| ())
}

/// Adds `host/128` through an IPv6 router, scoped to `dev`.
///
/// IPv6 has no on-link gateway that is not on some link, so the interface is not
/// optional: it is the scope that makes a link-local router address mean one
/// thing. The postcondition is the same kernel lookup [`add_host_via`] uses.
pub fn add_host_via6(host: Ipv6Addr, gateway: Ipv6Addr, dev: &str) -> io::Result<()> {
    match change_host_via6(RTM_ADD, host, gateway, dev) {
        Ok(()) => {}
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
        Err(err) if is_permission(&err) => run(host_args6("add", host, gateway, dev))?,
        Err(err) => return Err(err),
    }
    confirm_captured6(host, 128, dev)
}

/// Deletes the host route [`add_host_via6`] installed. Unlike the IPv4 arm, this
/// one needs `dev`: the router it names is link-local, and without its scope the
/// delete would describe a route the kernel never stored.
pub fn delete_host_via6(host: Ipv6Addr, gateway: Ipv6Addr, dev: &str) -> io::Result<()> {
    match change_host_via6(RTM_DELETE, host, gateway, dev) {
        Ok(()) => Ok(()),
        Err(err) if err.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        Err(err) if is_permission(&err) => run(host_args6("delete", host, gateway, dev)),
        Err(err) => Err(err),
    }
}

/// The `route(8)` arguments for an IPv6 host route through a scoped router. The
/// `%<dev>` suffix is how `route(8)` spells `sin6_scope_id`.
fn host_args6(verb: &str, host: Ipv6Addr, gateway: Ipv6Addr, dev: &str) -> Vec<String> {
    vec![
        "-n".to_string(),
        verb.to_string(),
        "-inet6".to_string(),
        "-host".to_string(),
        host.to_string(),
        format!("{gateway}%{dev}"),
    ]
}

fn add_via6(prefix: Ipv6Addr, len: u8, dev: &str) -> io::Result<Path> {
    valid_length6(len)?;
    match change6(RTM_ADD, prefix, len, dev) {
        Ok(()) => confirm_captured6(prefix, len, dev).map(|()| Path::Socket),
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
            confirm_captured6(prefix, len, dev).map(|()| Path::Socket)
        }
        Err(err) if is_permission(&err) => {
            run(add_args6(prefix, len, dev))?;
            confirm_captured6(prefix, len, dev).map(|()| Path::RouteCommand)
        }
        Err(err) => Err(err),
    }
}

fn delete_via6(prefix: Ipv6Addr, len: u8, dev: &str) -> io::Result<Path> {
    match change6(RTM_DELETE, prefix, len, dev) {
        Ok(()) => Ok(Path::Socket),
        Err(err) if err.raw_os_error() == Some(libc::ESRCH) => Ok(Path::Socket),
        Err(err) if is_permission(&err) => {
            run(delete_args6(prefix, len, dev))?;
            Ok(Path::RouteCommand)
        }
        Err(err) => Err(err),
    }
}

/// The postcondition of [`add_net6`] and [`add_host_via6`]: the prefix has to
/// resolve onto `dev`. `EEXIST` from `RTM_ADD` proves only that *some* route for
/// it exists — on a machine with a wide IPv6 default route, plenty do — so the
/// kernel lookup is the only answer that separates "captured" from "installed
/// over somebody else's route".
fn confirm_captured6(prefix: Ipv6Addr, len: u8, dev: &str) -> io::Result<()> {
    if present_via6_socket(prefix, len, dev)?.0 {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("route {prefix}/{len} already exists and is not bound to {dev}"),
    ))
}

/// Whether the kernel sends `<prefix>/<len>` through `dev`.
///
/// A `/128` host route through a router is present as `host/128` with no mask in
/// its key, exactly like the IPv4 arm's `/32`, so the lookup carries no mask for
/// it and its mask for every other width.
pub fn route_present6(prefix: Ipv6Addr, len: u8, dev: &str) -> io::Result<bool> {
    valid_length6(len)?;
    match present_via6_socket(prefix, len, dev) {
        Ok((present, _)) => Ok(present),
        // The `netstat -rn -f inet6 -n` fallback prints the destination as
        // `<address>/<len>` (bare address for a host route), which this module
        // can match exactly at any width — unlike the IPv4 `/24`-only token.
        Err(err) if is_permission(&err) => Ok(present_via_netstat6(prefix, len, dev)?),
        Err(err) => Err(err),
    }
}

fn present_via6_socket(prefix: Ipv6Addr, len: u8, dev: &str) -> io::Result<(bool, Path)> {
    let index = ifindex(dev)?;
    let seq = next_seq();
    let msg = encode_lookup6(prefix, len, dev, index, seq);
    let (errno, reply_index, reply) = match round_trip(&msg, seq, RTM_GET) {
        Ok(reply) => reply,
        Err(err) if err.raw_os_error() == Some(libc::ESRCH) => (libc::ESRCH, 0, Vec::new()),
        Err(err) => return Err(err),
    };
    match errno {
        libc::ESRCH | libc::ENETUNREACH => return Ok((false, Path::Socket)),
        0 => {}
        errno => return Err(io::Error::from_raw_os_error(errno)),
    }
    let Some(dst) = reply_destination6(&reply) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "route socket reply carries no IPv6 destination",
        ));
    };
    Ok((dst == prefix && reply_index == index, Path::Socket))
}

fn present_via_netstat6(prefix: Ipv6Addr, len: u8, dev: &str) -> io::Result<bool> {
    let dst = if len == MAX6_PREFIX_LEN {
        prefix.to_string()
    } else {
        format!("{prefix}/{len}")
    };
    let out = Command::new(NETSTAT)
        .args(["-rn", "-f", "inet6", "-n"])
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!("netstat exited with {}", out.status)));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .any(|line| line_matches(line, &dst, dev)))
}

/// Rejects a width that is not an IPv6 prefix.
fn valid_length6(len: u8) -> io::Result<()> {
    if len <= MAX6_PREFIX_LEN {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{len} is not an IPv6 prefix length"),
    ))
}

fn change6(rtm_type: u16, prefix: Ipv6Addr, len: u8, dev: &str) -> io::Result<()> {
    let index = ifindex(dev)?;
    let seq = next_seq();
    let msg = encode6(rtm_type, prefix, len, dev, index, seq);
    let (errno, _index, _reply) = round_trip(&msg, seq, rtm_type)?;
    if errno == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(errno))
    }
}

fn change_host_via6(rtm_type: u16, host: Ipv6Addr, gateway: Ipv6Addr, dev: &str) -> io::Result<()> {
    let scope = ifindex_u32(dev)?;
    let seq = next_seq();
    let msg = encode_host_via6(rtm_type, host, gateway, scope, seq);
    let (errno, _index, _reply) = round_trip(&msg, seq, rtm_type)?;
    if errno == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(errno))
    }
}

/// Encodes an IPv6 network request. The shape is the IPv4 arm's with the
/// `AF_INET6` sockaddrs substituted: `DST`/`GATEWAY`(link)/`NETMASK`/`IFP` on an
/// add, `DST`/`NETMASK`/`IFP` on a delete, and no mask on a `/128`, which is
/// stored — and therefore deleted — as a host route keyed by its address alone.
fn encode6(rtm_type: u16, prefix: Ipv6Addr, len: u8, dev: &str, index: u16, seq: i32) -> Vec<u8> {
    let dst = sockaddr_in6(prefix.octets(), 0);
    let link = sockaddr_dl(index, dev.as_bytes());

    let mut msg = vec![0u8; RT_MSGHDR_LEN];
    let addrs = if len == MAX6_PREFIX_LEN {
        msg.extend_from_slice(&dst);
        msg.extend_from_slice(&link);
        msg.extend_from_slice(&link);
        HOST_ADDRS
    } else if rtm_type == RTM_ADD {
        let mask = sockaddr_in6(mask_octets6(len), 0);
        msg.extend_from_slice(&dst);
        msg.extend_from_slice(&link);
        msg.extend_from_slice(&mask);
        msg.extend_from_slice(&link);
        NET_ADD_ADDRS
    } else {
        let mask = sockaddr_in6(mask_octets6(len), 0);
        msg.extend_from_slice(&dst);
        msg.extend_from_slice(&mask);
        msg.extend_from_slice(&link);
        NET_DELETE_ADDRS
    };

    let msglen = u16::try_from(msg.len()).expect("route message fits rtm_msglen");
    put_u16(&mut msg, OFF_MSGLEN, msglen);
    msg[OFF_VERSION] = libc::RTM_VERSION as u8;
    msg[OFF_TYPE] = rtm_type as u8;
    put_u16(&mut msg, OFF_INDEX, index);
    put_i32(&mut msg, OFF_FLAGS, RTF_UP | RTF_STATIC);
    put_i32(&mut msg, OFF_ADDRS, addrs);
    // SAFETY: getpid takes no arguments and touches no memory we own.
    let pid = unsafe { libc::getpid() };
    put_i32(&mut msg, OFF_PID, pid);
    put_i32(&mut msg, OFF_SEQ, seq);
    msg
}

/// Encodes an IPv6 `RTM_GET` for the exact key `<prefix>` with the width's own
/// mask, plus the interface the reply has to name. The `/128` carries no mask for
/// the same reason the IPv4 `/32` does not: that is the key the route was stored
/// under ([`encode6`]).
fn encode_lookup6(dst: Ipv6Addr, len: u8, dev: &str, index: u16, seq: i32) -> Vec<u8> {
    let mut msg = vec![0u8; RT_MSGHDR_LEN];
    msg.extend_from_slice(&sockaddr_in6(dst.octets(), 0));
    let mut addrs = RTA_DST;
    if len < MAX6_PREFIX_LEN {
        msg.extend_from_slice(&sockaddr_in6(mask_octets6(len), 0));
        addrs |= RTA_NETMASK;
    }
    msg.extend_from_slice(&sockaddr_dl(index, dev.as_bytes()));
    addrs |= RTA_IFP;

    let msglen = u16::try_from(msg.len()).expect("route message fits rtm_msglen");
    put_u16(&mut msg, OFF_MSGLEN, msglen);
    msg[OFF_VERSION] = libc::RTM_VERSION as u8;
    msg[OFF_TYPE] = RTM_GET as u8;
    put_u16(&mut msg, OFF_INDEX, index);
    put_i32(&mut msg, OFF_FLAGS, RTF_UP | RTF_STATIC);
    put_i32(&mut msg, OFF_ADDRS, addrs);
    // SAFETY: getpid takes no arguments and touches no memory we own.
    let pid = unsafe { libc::getpid() };
    put_i32(&mut msg, OFF_PID, pid);
    put_i32(&mut msg, OFF_SEQ, seq);
    msg
}

/// Encodes an IPv6 host route through a router: `route -inet6 -host <host>
/// <router>%<dev>`. `RTA_GATEWAY` carries the router with its scope, and
/// `RTF_GATEWAY|RTF_HOST` is what stops the kernel from trying to resolve the
/// destination on our own link.
fn encode_host_via6(rtm_type: u16, host: Ipv6Addr, gateway: Ipv6Addr, scope: u32, seq: i32) -> Vec<u8> {
    let dst = sockaddr_in6(host.octets(), 0);
    let gateway = sockaddr_in6(gateway.octets(), scope);

    let mut msg = vec![0u8; RT_MSGHDR_LEN];
    msg.extend_from_slice(&dst);
    msg.extend_from_slice(&gateway);

    let msglen = u16::try_from(msg.len()).expect("route message fits rtm_msglen");
    put_u16(&mut msg, OFF_MSGLEN, msglen);
    msg[OFF_VERSION] = libc::RTM_VERSION as u8;
    msg[OFF_TYPE] = rtm_type as u8;
    put_i32(&mut msg, OFF_FLAGS, RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_HOST);
    put_i32(&mut msg, OFF_ADDRS, RTA_DST | RTA_GATEWAY);
    // SAFETY: getpid takes no arguments and touches no memory we own.
    let pid = unsafe { libc::getpid() };
    put_i32(&mut msg, OFF_PID, pid);
    put_i32(&mut msg, OFF_SEQ, seq);
    msg
}

/// The destination an IPv6 route reply names, trimmed of the trailing zero bytes
/// `sa_trim` drops (the buffer is filled with zeros first, so a key of
/// `01 00 00 …` for `100::/8` reads back whole).
fn reply_destination6(buf: &[u8]) -> Option<Ipv6Addr> {
    if buf.len() < RT_MSGHDR_LEN || buf[OFF_VERSION] != libc::RTM_VERSION as u8 {
        return None;
    }
    let addrs = get_i32(buf, OFF_ADDRS);
    let mut off = RT_MSGHDR_LEN;
    for bit in [
        RTA_DST, RTA_GATEWAY, RTA_NETMASK, RTA_GENMASK, RTA_IFP, RTA_IFA, RTA_AUTHOR, RTA_BRD,
        RTA_XMASK,
    ] {
        if addrs & bit == 0 {
            continue;
        }
        let len = usize::from(*buf.get(off)?);
        if off + len > buf.len() {
            return None;
        }
        if bit == RTA_DST {
            if i32::from(buf[off + SA_IN6_FAMILY]) != libc::AF_INET6 {
                return None;
            }
            // The address starts `SA_IN6_ADDR` bytes *into this sockaddr*, so
            // both bounds ride on `off`: without it the clamp lands at 24 for a
            // reply that starts at 92, nothing is copied, and every lookup reads
            // `::` — which turns a correct capture into "not this prefix".
            let mut raw = [0u8; 16];
            let end = (off + len).min(off + SA_IN6_ADDR + 16);
            if end > off + SA_IN6_ADDR {
                raw[..end - (off + SA_IN6_ADDR)].copy_from_slice(&buf[off + SA_IN6_ADDR..end]);
            }
            return Some(Ipv6Addr::from(raw));
        }
        off += roundup4(len).max(4);
    }
    None
}

/// An `AF_INET6` sockaddr: 28 bytes, port and flow info zero, the address and —
/// for a gateway only — the interface index that scopes it.
fn sockaddr_in6(addr: [u8; 16], scope: u32) -> [u8; SA_IN6_LEN] {
    let mut sa = [0u8; SA_IN6_LEN];
    sa[0] = SA_IN6_LEN as u8; // sa_len; ROUNDUP(28, 4) leaves no padding
    sa[SA_IN6_FAMILY] = libc::AF_INET6 as u8;
    sa[SA_IN6_ADDR..SA_IN6_ADDR + 16].copy_from_slice(&addr);
    sa[SA_IN6_SCOPE..SA_IN6_SCOPE + 4].copy_from_slice(&scope.to_le_bytes());
    sa
}

/// The 128-bit netmask `len` bits wide, as the mask *address* XNU asks for.
fn mask_octets6(len: u8) -> [u8; 16] {
    let bits = usize::from(len.min(128));
    let mut mask = [0u8; 16];
    for (i, byte) in mask.iter_mut().enumerate() {
        // Ones are counted per byte, so the shift is always within `u8`.
        let ones = bits.saturating_sub(i * 8).min(8);
        *byte = if ones == 0 {
            0
        } else {
            0xffu8 << (8 - ones)
        };
    }
    mask
}

/// The machine's IPv6 default route *on `dev`*, when it has one.
///
/// The takeover's IPv6 exemptions go through this router, and it must be the
/// router of the interface the IPv4 default already chose: `netstat -rn -f inet6`
/// lists a `default` row for every utun as well (`default fe80::%utun0`), and
/// following one of those would point the exemptions at a tunnel. A machine with
/// an IPv4-only link simply has no such row, which is `Ok(None)` and not an
/// error: the takeover then captures IPv4 only, exactly as it did before IPv6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultV6Route {
    /// The router the default row names, with any `%scope` suffix removed.
    pub gateway: Ipv6Addr,
    /// The interface that row names.
    pub dev: String,
    /// `if_nametoindex(dev)`; also the scope the router's address needs.
    pub index: u32,
}

pub fn default_v6_route(dev: &str) -> io::Result<Option<DefaultV6Route>> {
    let out = Command::new(NETSTAT)
        .args(["-rn", "-f", "inet6", "-n"])
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!("netstat exited with {}", out.status)));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let Some((gateway, row_dev)) = text
        .lines()
        .find_map(|line| default_row(line).filter(|(_, found)| *found == dev))
    else {
        return Ok(None);
    };
    // The gateway may be printed scoped (`fe80::1%en0`); the scope is the
    // interface this row already names, so the address alone is what remains.
    let gateway = gateway.split('%').next().unwrap_or(gateway);
    let Ok(gateway) = gateway.parse::<Ipv6Addr>() else {
        // A default row with no parsable v6 gateway (a point-to-point tunnel
        // spelled `fe80::%utun0`, say) names nothing to route exemptions
        // through. Treat it as no IPv6 default route.
        return Ok(None);
    };
    Ok(Some(DefaultV6Route {
        gateway,
        dev: row_dev.to_string(),
        index: ifindex_u32(row_dev)?,
    }))
}

const fn roundup4(len: usize) -> usize {
    (len + 3) & !3
}

fn put_u16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_i32(buf: &mut [u8], at: usize, value: i32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn get_u16(buf: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([buf[at], buf[at + 1]])
}

fn get_i32(buf: &[u8], at: usize) -> i32 {
    i32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_arguments_are_exact() {
        assert_eq!(
            add_args(Ipv4Addr::new(203, 0, 113, 0), 24, "utun7"),
            vec![
                "-n".to_string(),
                "add".to_string(),
                "-net".to_string(),
                "203.0.113.0/24".to_string(),
                "-interface".to_string(),
                "utun7".to_string(),
            ]
        );
    }

    #[test]
    fn delete_arguments_match_add() {
        assert_eq!(
            delete_args(Ipv4Addr::new(203, 0, 113, 0), 24, "utun7"),
            vec![
                "-n".to_string(),
                "delete".to_string(),
                "-net".to_string(),
                "203.0.113.0/24".to_string(),
                "-interface".to_string(),
                "utun7".to_string(),
            ]
        );
    }

    #[test]
    fn destination_token_matches_netstat_output() {
        assert_eq!(
            destination_token(Ipv4Addr::new(203, 0, 113, 0)),
            "203.0.113"
        );
    }

    #[test]
    fn a_width_that_is_not_a_prefix_is_refused() {
        let err = route_present(Ipv4Addr::new(203, 0, 113, 0), 33, "lo0").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(err.to_string(), "33 is not an IPv4 prefix length");
        let err = add_via(Ipv4Addr::new(203, 0, 113, 0), 33, "lo0").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn ipv6_add_arguments_are_exact() {
        assert_eq!(
            add_args6("2001:db8::".parse().unwrap(), 32, "utun7"),
            vec![
                "-n".to_string(),
                "add".to_string(),
                "-inet6".to_string(),
                "-net".to_string(),
                "2001:db8::/32".to_string(),
                "-interface".to_string(),
                "utun7".to_string(),
            ]
        );
        assert_eq!(
            delete_args6("100::".parse().unwrap(), 8, "utun7"),
            vec![
                "-n".to_string(),
                "delete".to_string(),
                "-inet6".to_string(),
                "-net".to_string(),
                "100::/8".to_string(),
                "-interface".to_string(),
                "utun7".to_string(),
            ]
        );
    }

    /// `route(8)` spells a scoped router as `<address>%<dev>`, which is how
    /// `sin6_scope_id` reaches the kernel from the command line.
    #[test]
    fn ipv6_host_arguments_name_the_scoped_router() {
        assert_eq!(
            host_args6(
                "add",
                "2400:3200::1".parse().unwrap(),
                "fe80::8a81:b9ff:fead:26f3".parse().unwrap(),
                "en0"
            ),
            vec![
                "-n".to_string(),
                "add".to_string(),
                "-inet6".to_string(),
                "-host".to_string(),
                "2400:3200::1".to_string(),
                "fe80::8a81:b9ff:fead:26f3%en0".to_string(),
            ]
        );
    }

    #[test]
    fn an_ipv6_width_that_is_not_a_prefix_is_refused() {
        let err = route_present6("2001:db8::".parse().unwrap(), 129, "lo0").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(err.to_string(), "129 is not an IPv6 prefix length");
        let err = add_via6("2001:db8::".parse().unwrap(), 129, "lo0").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// XNU derives the IPv6 width from the mask *address*, so each capture
    /// prefix's mask has to be the real 128-bit one.
    #[test]
    fn the_ipv6_netmask_is_a_full_width_address() {
        assert_eq!(mask_octets6(0), [0u8; 16]);
        assert_eq!(
            mask_octets6(1),
            [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            mask_octets6(8),
            [0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            mask_octets6(64),
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(mask_octets6(128), [0xffu8; 16]);
    }

    /// The IPv6 shapes the takeover installs: the capture prefixes and a host
    /// route through a link-local router. `RTM_GET` needs no root, and none of
    /// these is installed on this machine, so the kernel's own answer is "not on
    /// lo0" — the point is that the message is accepted for these widths.
    #[test]
    fn an_ipv6_slash_1_and_a_slash_128_are_checked_by_the_kernel() {
        for (prefix, len) in [
            ("100::".parse::<Ipv6Addr>().unwrap(), 8),
            ("8000::".parse::<Ipv6Addr>().unwrap(), 1),
            ("ff00::".parse::<Ipv6Addr>().unwrap(), 8),
            ("2400:3200::1".parse::<Ipv6Addr>().unwrap(), 128),
        ] {
            let (present, path) = present_via6_socket(prefix, len, "lo0")
                .unwrap_or_else(|e| panic!("{prefix}/{len}: {e}"));
            assert!(!present, "{prefix}/{len} is not on lo0");
            assert_eq!(path, Path::Socket);
        }
    }

    /// The same lookup, asked about a route this kernel really has: `::1/128` on
    /// `lo0` is a host route keyed by its address alone, which is the shape the
    /// capture's postcondition has to recognise. An absent destination reads as
    /// `::` — and `::` is never the prefix that was asked for, so a wrong read
    /// looks exactly like "the route exists but belongs to somebody else".
    #[test]
    fn a_route_this_kernel_holds_is_found_by_the_ipv6_lookup() {
        let (present, path) = present_via6_socket("::1".parse().unwrap(), 128, "lo0")
            .expect("PF_ROUTE RTM_GET is unprivileged");
        assert!(present, "::1/128 is lo0's host route on every macOS");
        assert_eq!(path, Path::Socket);
    }

    /// The capture's postcondition reads the reply's own key, and a real reply is
    /// *trimmed*: `sa_trim` drops an address's trailing zero bytes, so a `100::/8`
    /// key arrives as a single address byte and the zero-filled buffer supplies the
    /// rest. The read has to start at that sockaddr's *position in the message* — a
    /// reply that parses as `::` makes every correct capture look like a foreign
    /// route, and the takeover refuses to start.
    #[test]
    fn the_ipv6_reply_names_the_route_it_describes() {
        // One sockaddr slot: `kept` address bytes survive the trim, and the slot is
        // padded to a word exactly as the encoder pads the requests it sends.
        let reply = |parts: &[(i32, [u8; 16], usize)]| {
            let mut buf = vec![0u8; RT_MSGHDR_LEN];
            buf[OFF_VERSION] = libc::RTM_VERSION as u8;
            buf[OFF_TYPE] = RTM_GET as u8;
            let mut addrs = 0;
            let mut off = RT_MSGHDR_LEN;
            for (bit, octets, kept) in parts {
                let sa_len = SA_IN6_ADDR + kept;
                let slot = roundup4(sa_len).max(4);
                let mut sa = sockaddr_in6(*octets, 0);
                // `sa_trim` is what shortened this sockaddr in the first place.
                sa[0] = sa_len as u8;
                buf.extend_from_slice(&sa[..sa_len]);
                buf.resize(off + slot, 0);
                addrs |= bit;
                off += slot;
            }
            put_i32(&mut buf, OFF_ADDRS, addrs);
            put_u16(&mut buf, OFF_MSGLEN, off as u16);
            buf
        };

        // The capture keys: one non-zero address byte each, trimmed to nothing.
        for prefix in [
            "100::".parse::<Ipv6Addr>().unwrap(),
            "8000::".parse::<Ipv6Addr>().unwrap(),
            "ff00::".parse::<Ipv6Addr>().unwrap(),
        ] {
            assert_eq!(
                reply_destination6(&reply(&[(RTA_DST, prefix.octets(), 1)])),
                Some(prefix),
                "{prefix} is the key of the route this reply describes"
            );
        }
        // A full-width address — a v6 node's exemption — and a key followed by the
        // router's slot, where the destination slot is the one that matters.
        let node = "2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap();
        assert_eq!(
            reply_destination6(&reply(&[(RTA_DST, node.octets(), 16)])),
            Some(node)
        );
        let router = "fe80::8a81:b9ff:fead:26f3".parse::<Ipv6Addr>().unwrap();
        assert_eq!(
            reply_destination6(&reply(&[
                (RTA_DST, node.octets(), 16),
                (RTA_GATEWAY, router.octets(), 16),
            ])),
            Some(node),
            "an exemption route's key is its destination, not the router it dials through"
        );
        // A reply that carries no destination is an error, not a "not present".
        assert_eq!(
            reply_destination6(&reply(&[(RTA_NETMASK, mask_octets6(8), 1)])),
            None
        );
        assert_eq!(reply_destination6(&[]), None);
    }

    /// The encoded message has to be what XNU reads: the destination sockaddr
    /// first, with `sa_len` 28 and `AF_INET6`, and for a host route through a
    /// router the *scope* of the egress interface inside the gateway sockaddr.
    #[test]
    fn the_ipv6_messages_carry_the_family_and_the_scope() {
        let add = encode6(RTM_ADD, "100::".parse().unwrap(), 8, "utun7", 21, 1);
        assert_eq!(get_i32(&add, OFF_ADDRS), NET_ADD_ADDRS);
        assert_eq!(add[RT_MSGHDR_LEN], SA_IN6_LEN as u8);
        assert_eq!(
            i32::from(add[RT_MSGHDR_LEN + SA_IN6_FAMILY]),
            libc::AF_INET6
        );
        assert_eq!(
            &add[RT_MSGHDR_LEN + SA_IN6_ADDR..RT_MSGHDR_LEN + SA_IN6_ADDR + 16],
            "100::".parse::<Ipv6Addr>().unwrap().octets()
        );
        // The mask follows the destination and the link sockaddr. Each sockaddr
        // occupies a multiple of four bytes on the wire, so the gap is the
        // rounded `sa_len`, not the raw one.
        let link_at = RT_MSGHDR_LEN + SA_IN6_LEN;
        let mask_at = link_at + roundup4(add[link_at] as usize);
        assert_eq!(add[link_at + SA_IN6_FAMILY], libc::AF_LINK as u8);
        assert_eq!(
            &add[mask_at + SA_IN6_ADDR..mask_at + SA_IN6_ADDR + 16],
            mask_octets6(8)
        );

        // A delete names no gateway, and a `/128` carries no mask: the key is the
        // address alone.
        let del = encode6(RTM_DELETE, "100::".parse().unwrap(), 8, "utun7", 21, 1);
        assert_eq!(get_i32(&del, OFF_ADDRS), NET_DELETE_ADDRS);
        let host = encode6(RTM_ADD, "::1".parse().unwrap(), 128, "lo0", 1, 1);
        assert_eq!(get_i32(&host, OFF_ADDRS), HOST_ADDRS);

        let via = encode_host_via6(
            RTM_ADD,
            "2400:3200::1".parse().unwrap(),
            "fe80::8a81:b9ff:fead:26f3".parse().unwrap(),
            6,
            1,
        );
        assert_eq!(get_i32(&via, OFF_ADDRS), RTA_DST | RTA_GATEWAY);
        assert_eq!(
            get_i32(&via, OFF_FLAGS),
            RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_HOST
        );
        let gateway_at = RT_MSGHDR_LEN + SA_IN6_LEN;
        assert_eq!(
            &via[gateway_at + SA_IN6_ADDR..gateway_at + SA_IN6_ADDR + 16],
            "fe80::8a81:b9ff:fead:26f3"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets()
        );
        assert_eq!(
            get_i32(&via, gateway_at + SA_IN6_SCOPE),
            6,
            "a link-local router is only one router once its link is named"
        );
        assert_eq!(via.len(), RT_MSGHDR_LEN + 2 * SA_IN6_LEN);
    }

    /// The IPv6 table lists a `default` row per utun as well as the physical one,
    /// so the row has to be chosen by interface, not by being first.
    #[test]
    fn the_ipv6_default_row_is_the_one_on_the_egress_interface() {
        let table = "Internet6:\n\
Destination                       Gateway                       Flags      Netif Expire\n\
::1                               link#1                        UHL         lo0\n\
default                           fe80::1%utun0                 UGcIg     utun0\n\
default                           fe80::8a81:b9ff:fead:26f3%en0 UGcg        en0\n\
fe80::%utun0/64                   fe80::1%utun0                 UcI       utun0\n";
        let rows: Vec<(&str, &str)> = table.lines().filter_map(default_row).collect();
        assert_eq!(
            rows.iter().filter(|(_, dev)| *dev == "en0").count(),
            1,
            "one default row names the physical interface: {rows:?}"
        );
        let (gateway, dev) = rows
            .iter()
            .find(|(_, found)| *found == "en0")
            .copied()
            .expect("the physical default row");
        assert_eq!(gateway, "fe80::8a81:b9ff:fead:26f3%en0");
        assert_eq!(dev, "en0");
        assert_eq!(
            gateway
                .split('%')
                .next()
                .unwrap()
                .parse::<Ipv6Addr>()
                .ok(),
            Some("fe80::8a81:b9ff:fead:26f3".parse().unwrap())
        );
    }

    /// The same read against the live table: no root, nothing installed. This is
    /// the question the takeover asks itself before it captures IPv6, so it has to
    /// answer on a real machine without a route socket. A machine with no IPv6 way
    /// out on its IPv4 egress answers `None` — that is a result, not a failure. A
    /// machine that has one has to give back a router the exemption installs can be
    /// pointed at: the scope suffix is off the address, and the index is the one
    /// the interface name carries.
    #[test]
    fn the_machines_own_ipv6_default_row_reads() {
        let v4 = default_route().expect("the machine has an IPv4 default route");
        let found = default_v6_route(&v4.dev).expect("the IPv6 default row reads");
        if let Some(found) = found {
            assert_eq!(found.dev, v4.dev, "the row named the interface asked for");
            assert_eq!(found.index, v4.index, "one interface name, one index");
            assert!(!found.gateway.is_unspecified(), "{found:?} is no router");
            assert!(!found.gateway.is_multicast(), "{found:?} is no router");
        }
    }

    /// The takeover's two shapes: a `/1` capture and a `/32` exemption host.
    /// `RTM_GET` needs no root, and neither prefix is installed on this machine,
    /// so the kernel's own answer is "not on lo0" — the point is that the message
    /// is accepted for these widths at all.
    #[test]
    fn a_slash_1_and_a_slash_32_are_checked_by_the_kernel() {
        for (prefix, len) in [
            (Ipv4Addr::new(1, 0, 0, 0), 8),
            (Ipv4Addr::new(128, 0, 0, 0), 1),
            (Ipv4Addr::new(203, 0, 113, 5), 32),
        ] {
            let (present, path) = present_via_socket(prefix, len, "lo0")
                .unwrap_or_else(|e| panic!("{prefix}/{len}: {e}"));
            assert!(!present, "{prefix}/{len} is not on lo0");
            assert_eq!(path, Path::Socket);
        }
        // The mask the kernel is asked about is the width's own, not a /24.
        assert_eq!(mask_octets(1), [128, 0, 0, 0]);
        assert_eq!(mask_octets(32), [255, 255, 255, 255]);
    }

    #[test]
    fn line_matching_requires_both_destination_and_interface() {
        let row = "203.0.113        203.0.113.1        USc                 utun7";
        assert!(line_matches(row, "203.0.113", "utun7"));
        assert!(!line_matches(row, "203.0.113", "en0"));
        assert!(!line_matches(row, "203.0.114", "utun7"));
        assert!(!line_matches(
            "default            192.168.3.1        UGScg                 en0",
            "203.0.113",
            "utun7"
        ));
    }

    #[test]
    fn the_default_row_names_the_gateway_and_the_egress_interface() {
        let table = "Routing tables\n\
\n\
Internet:\n\
Destination        Gateway            Flags               Netif Expire\n\
default            192.168.3.1        UGScg                 en0       \n\
127                127.0.0.1          UCS                   lo0       \n\
203.0.113          link#21            UCS                   utun7     \n";
        // The header is not a route, `127` is not the default, and the capture
        // route must never be mistaken for the machine's egress.
        assert_eq!(
            table.lines().find_map(default_row),
            Some(("192.168.3.1", "en0"))
        );
        assert_eq!(default_row("Destination Gateway Flags Netif Expire"), None);
        assert_eq!(default_row("203.0.113 link#21 UCS utun7"), None);
        // A table with no default route names no egress instead of guessing.
        assert_eq!(default_row("127 127.0.0.1 UCS lo0"), None);
        // A point-to-point default names an interface but no router.
        assert_eq!(
            default_row("default link#12 UCSI ppp0"),
            Some(("link#12", "ppp0"))
        );
    }

    #[test]
    fn a_netmask_becomes_its_prefix_length_or_nothing() {
        assert_eq!(prefix_len(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
        assert_eq!(prefix_len(Ipv4Addr::new(255, 255, 255, 255)), Some(32));
        assert_eq!(prefix_len(Ipv4Addr::new(0, 0, 0, 0)), Some(0));
        assert_eq!(prefix_len(Ipv4Addr::new(128, 0, 0, 0)), Some(1));
        // Not a run of ones followed by zeros: no width describes it.
        assert_eq!(prefix_len(Ipv4Addr::new(255, 0, 255, 0)), None);
        assert_eq!(prefix_len(Ipv4Addr::new(0, 0, 0, 1)), None);
    }

    #[test]
    fn encoder_builds_the_measured_layout() {
        let prefix = Ipv4Addr::new(203, 0, 113, 0);
        let dst = [16u8, 2, 0, 0, 203, 0, 113, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mask = [16u8, 2, 0, 0, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut link = [0u8; 16];
        link[0] = 13; // sdl_len = 8 + strlen("utun7")
        link[1] = libc::AF_LINK as u8;
        link[2..4].copy_from_slice(&7u16.to_le_bytes());
        link[5] = 5; // sdl_nlen
        link[8..13].copy_from_slice(b"utun7");

        // RTM_ADD carries DST, GATEWAY (the interface's link sockaddr),
        // NETMASK, IFP; XNU rejects an add without the gateway.
        let add = encode(RTM_ADD, prefix, 24, "utun7", 7, 4242);
        assert_eq!(add.len(), 156);
        assert_eq!(get_u16(&add, OFF_MSGLEN), 156);
        assert_eq!(add[OFF_VERSION], libc::RTM_VERSION as u8);
        assert_eq!(add[OFF_TYPE], RTM_ADD as u8);
        assert_eq!(get_u16(&add, OFF_INDEX), 7);
        assert_eq!(get_i32(&add, OFF_FLAGS), RTF_UP | RTF_STATIC);
        assert_eq!(
            get_i32(&add, OFF_ADDRS),
            RTA_DST | RTA_GATEWAY | RTA_NETMASK | RTA_IFP
        );
        // SAFETY: getpid takes no arguments and touches no memory we own.
        let pid = unsafe { libc::getpid() };
        assert_eq!(get_i32(&add, OFF_PID), pid);
        assert_eq!(get_i32(&add, OFF_SEQ), 4242);
        assert_eq!(&add[92..108], &dst);
        assert_eq!(
            &add[108..124],
            &link,
            "RTA_GATEWAY is the interface link sockaddr"
        );
        assert_eq!(&add[124..140], &mask);
        assert_eq!(&add[140..156], &link, "RTA_IFP repeats the link sockaddr");

        // The kernel walks the addresses by ROUNDUP(sa_len, 4).
        let mut starts = Vec::new();
        let mut off = RT_MSGHDR_LEN;
        while off < add.len() {
            starts.push(off);
            off += roundup4(usize::from(add[off]));
        }
        assert_eq!(starts, [92, 108, 124, 140]);
        assert_eq!(off, add.len());
        assert!(starts.iter().all(|start| start % 4 == 0));

        // A delete keeps the DST, NETMASK, IFP order and no gateway.
        let del = encode(RTM_DELETE, prefix, 24, "utun7", 7, 4242);
        assert_eq!(del.len(), 140);
        assert_eq!(get_u16(&del, OFF_MSGLEN), 140);
        assert_eq!(del[OFF_TYPE], RTM_DELETE as u8);
        assert_eq!(get_i32(&del, OFF_ADDRS), RTA_DST | RTA_NETMASK | RTA_IFP);
        assert_eq!(&del[92..108], &dst);
        assert_eq!(&del[108..124], &mask);
        assert_eq!(&del[124..140], &link);

        // A get uses the same body and only changes the type.
        let get = encode(RTM_GET, prefix, 24, "utun7", 7, 4242);
        assert_eq!(get[OFF_TYPE], RTM_GET as u8);
        assert_eq!(get[OFF_ADDRS..], del[OFF_ADDRS..]);
    }

    /// One shape per width, and the `/32` shape is the same for create, verify
    /// and delete. The bug this pins: an all-ones `RTA_NETMASK` on a `/32` add
    /// installs a key the maskless lookup cannot find (a cold boot aborts the
    /// takeover with "not bound to <dev>"), and the same mask on the delete
    /// matches nothing, so the route is leaked behind an `ESRCH` reported as a
    /// success.
    #[test]
    fn a_slash_32_is_one_maskless_shape_for_add_and_delete() {
        let host = Ipv4Addr::new(198, 51, 100, 9);
        let link = sockaddr_dl(6, b"en0");

        let add = encode(RTM_ADD, host, 32, "en0", 6, 9);
        // 92 + dst + gateway (the link sockaddr) + ifp. No netmask slot.
        let body = RT_MSGHDR_LEN + 16 + link.len() * 2;
        assert_eq!(add.len(), body);
        assert_eq!(usize::from(get_u16(&add, OFF_MSGLEN)), body);
        assert_eq!(get_i32(&add, OFF_ADDRS), RTA_DST | RTA_GATEWAY | RTA_IFP);
        assert_eq!(
            get_i32(&add, OFF_ADDRS) & RTA_NETMASK,
            0,
            "a /32 carries no netmask"
        );
        assert_eq!(&add[92..108], &sockaddr_in(host.octets()));
        assert_eq!(
            &add[108..108 + link.len()],
            &link[..],
            "RTA_GATEWAY is the link sockaddr"
        );
        assert_eq!(&add[108 + link.len()..], &link[..], "RTA_IFP repeats it");

        let del = encode(RTM_DELETE, host, 32, "en0", 6, 9);
        assert_eq!(del[OFF_TYPE], RTM_DELETE as u8);
        assert_eq!(get_i32(&del, OFF_ADDRS), HOST_ADDRS);
        assert_eq!(
            &del[92..],
            &add[92..],
            "the delete names the same node the add created"
        );

        // The postcondition asks about that same key: the address, no mask.
        let get = encode_lookup(host, 32, "en0", 6, 9);
        assert_eq!(get_i32(&get, OFF_ADDRS) & RTA_NETMASK, 0);
        assert_eq!(&get[92..108][4..8], &host.octets()[..]);
        assert_eq!(&get[108..], &link[..]);

        // Every wider prefix keeps the mask in all three messages.
        for (rtm_type, addrs) in [
            (RTM_ADD, NET_ADD_ADDRS),
            (RTM_DELETE, NET_DELETE_ADDRS),
        ] {
            let msg = encode(rtm_type, Ipv4Addr::new(203, 0, 113, 0), 24, "en0", 6, 9);
            assert_eq!(get_i32(&msg, OFF_ADDRS), addrs, "{rtm_type}");
            assert_ne!(addrs & RTA_NETMASK, 0);
        }
        let lookup = encode_lookup(Ipv4Addr::new(203, 0, 113, 0), 24, "en0", 6, 9);
        assert_eq!(
            get_i32(&lookup, OFF_ADDRS),
            RTA_DST | RTA_NETMASK | RTA_IFP
        );
    }

    #[test]
    fn interface_sockaddr_is_padded_to_a_word_boundary() {
        assert_eq!(sockaddr_dl(1, b"lo0").len(), 12);
        assert_eq!(sockaddr_dl(1, b"utun7").len(), 16);
        assert_eq!(sockaddr_dl(1, b"en0").len(), 12);
    }

    #[test]
    fn netmask_follows_the_prefix_length() {
        assert_eq!(mask_octets(0), [0, 0, 0, 0]);
        assert_eq!(mask_octets(8), [255, 0, 0, 0]);
        assert_eq!(mask_octets(24), [255, 255, 255, 0]);
        assert_eq!(mask_octets(32), [255, 255, 255, 255]);
    }

    /// The reply's own key is what separates a `/32` host route from the default
    /// route an address lookup would otherwise answer with, and the layout is
    /// the one this kernel really sends: a trimmed destination, an AF_LINK
    /// gateway for an interface route, and a netmask slot that can be empty.
    #[test]
    fn the_reply_names_the_route_it_describes() {
        let reply = |parts: &[[u8; 4]]| {
            let mut buf = vec![0u8; RT_MSGHDR_LEN];
            buf[OFF_VERSION] = libc::RTM_VERSION as u8;
            buf[OFF_TYPE] = RTM_GET as u8;
            let mut addrs = 0;
            let mut off = RT_MSGHDR_LEN;
            for (i, part) in parts.iter().enumerate() {
                let sa_len = if part[3] == 0 { 12 } else { 16 };
                let mut sa = sockaddr_in(*part);
                sa[0] = sa_len as u8;
                buf.extend_from_slice(&sa[..sa_len]);
                addrs |= 1 << i;
                off += sa_len;
            }
            put_i32(&mut buf, OFF_ADDRS, addrs);
            put_u16(&mut buf, OFF_MSGLEN, off as u16);
            buf
        };
        // A host address, then the AF_LINK gateway of an interface route.
        assert_eq!(
            reply_destination(&reply(&[[203, 0, 113, 9], [0, 0, 0, 0]])),
            Some(Ipv4Addr::new(203, 0, 113, 9))
        );
        // The default route's key: the all-zero address, trimmed to its header.
        let mut default = vec![0u8; RT_MSGHDR_LEN];
        default[OFF_VERSION] = libc::RTM_VERSION as u8;
        default.extend_from_slice(&[4u8, libc::AF_INET as u8, 0, 0]);
        put_i32(&mut default, OFF_ADDRS, RTA_DST | RTA_NETMASK);
        default.extend_from_slice(&[0u8; 4]);
        let len = default.len() as u16;
        put_u16(&mut default, OFF_MSGLEN, len);
        assert_eq!(
            reply_destination(&default),
            Some(Ipv4Addr::new(0, 0, 0, 0)),
            "the default route, which covers every address"
        );
        // A reply with no destination is an error, not a "not present".
        let mut keyless = vec![0u8; RT_MSGHDR_LEN];
        keyless[OFF_VERSION] = libc::RTM_VERSION as u8;
        put_i32(&mut keyless, OFF_ADDRS, RTA_NETMASK);
        assert_eq!(reply_destination(&keyless), None);
        assert_eq!(reply_destination(&[]), None);
    }

    #[test]
    fn reply_parsing_reads_type_errno_and_index() {
        let mut reply = vec![0u8; RT_MSGHDR_LEN];
        reply[OFF_VERSION] = libc::RTM_VERSION as u8;
        reply[OFF_TYPE] = RTM_GET as u8;
        put_u16(&mut reply, OFF_INDEX, 9);
        put_i32(&mut reply, OFF_ERRNO, libc::ESRCH);

        assert_eq!(reply_errno(&reply), Some((RTM_GET, libc::ESRCH, 9)));
        assert_eq!(reply_errno(&reply[..RT_MSGHDR_LEN - 1]), None);

        reply[OFF_VERSION] = libc::RTM_VERSION as u8 - 1;
        assert_eq!(reply_errno(&reply), None);
    }

    /// The postcondition is what turns a route somebody else owns into an error
    /// instead of a "capturing" line. `203.0.113.0/24` is TEST-NET-3 and is not
    /// installed by anything else, and `RTM_GET` needs no privileges, so the
    /// kernel answers this without root.
    #[test]
    fn a_route_not_bound_to_the_device_is_an_already_exists_error() {
        let err = confirm_captured(Ipv4Addr::new(203, 0, 113, 0), 24, "lo0").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            err.to_string(),
            "route 203.0.113.0/24 already exists and is not bound to lo0"
        );
    }

    /// A host route through a router carries the router's address, not the link
    /// sockaddr, and asks the kernel to resolve it: `GATEWAY|HOST` is what keeps
    /// the kernel from ARPing for an off-link destination on our own link. No
    /// netmask goes in, exactly as `route -host` sends none, because the lookup
    /// that verifies it keys on the address alone.
    #[test]
    fn the_gateway_encoder_names_the_router_and_no_mask() {
        let add = encode_host_via(RTM_ADD, Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(192, 168, 3, 1), 7);
        assert_eq!(add.len(), 92 + 16 + 16);
        assert_eq!(get_u16(&add, OFF_MSGLEN), 124);
        assert_eq!(add[OFF_TYPE], RTM_ADD as u8);
        // No interface index: the router's own route decides the interface.
        assert_eq!(get_u16(&add, OFF_INDEX), 0);
        assert_eq!(
            get_i32(&add, OFF_FLAGS),
            RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_HOST
        );
        assert_eq!(get_i32(&add, OFF_ADDRS), RTA_DST | RTA_GATEWAY);
        let dst = [16u8, 2, 0, 0, 8, 8, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0];
        let gw = [16u8, 2, 0, 0, 192, 168, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(&add[92..108], &dst);
        assert_eq!(&add[108..124], &gw, "RTA_GATEWAY is the router");
        // A delete mirrors the add, so the kernel matches the same node.
        let del = encode_host_via(RTM_DELETE, Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(192, 168, 3, 1), 7);
        assert_eq!(del[OFF_TYPE], RTM_DELETE as u8);
        assert_eq!(&del[92..], &add[92..]);
    }

    /// The lookup's key: dst + mask for a network route, dst alone for a `/32`
    /// host route, and the interface whose index the reply has to name.
    #[test]
    fn the_lookup_key_matches_how_the_route_was_stored() {
        let net = encode_lookup(Ipv4Addr::new(203, 0, 113, 0), 24, "utun7", 7, 11);
        assert_eq!(get_i32(&net, OFF_ADDRS), RTA_DST | RTA_NETMASK | RTA_IFP);
        assert_eq!(net[OFF_TYPE], RTM_GET as u8);
        assert_eq!(get_u16(&net, OFF_INDEX), 7);
        assert_eq!(&net[92..108][4..8], &[203, 0, 113, 0]);
        assert_eq!(&net[108..124][4..8], &[255, 255, 255, 0]);
        // RTA_IFP is the interface link sockaddr, the same shape `encode` sends.
        let link = sockaddr_dl(7, b"utun7");
        assert_eq!(&net[124..], &link[..]);

        let host = encode_lookup(Ipv4Addr::new(8, 8, 8, 8), 32, "en0", 6, 11);
        assert_eq!(get_i32(&host, OFF_ADDRS), RTA_DST | RTA_IFP);
        assert_eq!(&host[92..108][4..8], &[8, 8, 8, 8]);
        assert_eq!(&host[108..], &sockaddr_dl(6, b"en0")[..]);
    }

    #[test]
    fn host_route_arguments_name_the_router_and_no_interface() {
        assert_eq!(
            host_args("add", Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(192, 168, 3, 1)),
            vec![
                "-n".to_string(),
                "add".to_string(),
                "-host".to_string(),
                "8.8.8.8".to_string(),
                "192.168.3.1".to_string(),
            ]
        );
    }

    /// The address lookup's shape: one destination sockaddr, no netmask, no
    /// interface, and no index in the header — the interface is the answer.
    #[test]
    fn the_address_lookup_asks_about_the_address_alone() {
        let msg = encode_address_lookup(Ipv4Addr::new(203, 0, 113, 9), 12);
        assert_eq!(msg.len(), RT_MSGHDR_LEN + 16);
        assert_eq!(get_u16(&msg, OFF_MSGLEN), (RT_MSGHDR_LEN + 16) as u16);
        assert_eq!(msg[OFF_TYPE], RTM_GET as u8);
        assert_eq!(get_i32(&msg, OFF_ADDRS), RTA_DST);
        assert_eq!(get_i32(&msg, OFF_FLAGS), RTF_UP);
        assert_eq!(get_u16(&msg, OFF_INDEX), 0, "the lookup names no interface");
        assert_eq!(
            &msg[RT_MSGHDR_LEN + 4..RT_MSGHDR_LEN + 8],
            &[203, 0, 113, 9]
        );
    }

    /// A gateway slot holding a link sockaddr is an interface route: no router to
    /// name, and the interface index lives in that slot rather than in a router.
    #[test]
    fn the_reply_names_the_router_or_the_link() {
        let slot = |addrs: i32, parts: &[Vec<u8>]| {
            let mut reply = vec![0u8; RT_MSGHDR_LEN];
            reply[OFF_VERSION] = libc::RTM_VERSION as u8;
            put_i32(&mut reply, OFF_ADDRS, addrs);
            for part in parts {
                reply.extend_from_slice(part);
            }
            reply
        };
        assert_eq!(
            reply_gateway(&slot(
                RTA_DST | RTA_GATEWAY,
                &[
                    sockaddr_in([203, 0, 113, 9]).to_vec(),
                    sockaddr_in([192, 168, 3, 1]).to_vec(),
                ]
            )),
            Some(Ipv4Addr::new(192, 168, 3, 1)),
            "a gateway route names its router"
        );
        let link = slot(
            RTA_DST | RTA_IFP,
            &[sockaddr_in([203, 0, 113, 0]).to_vec(), sockaddr_dl(21, b"utun7")],
        );
        assert_eq!(reply_gateway(&link), None, "an interface route has none");
        assert_eq!(reply_ifindex(&link), Some(21));
        assert_eq!(
            reply_ifindex(&slot(RTA_DST, &[sockaddr_in([203, 0, 113, 0]).to_vec()])),
            None,
            "no link slot, no index"
        );
    }

    /// The egress question, answered by this kernel without root: `127.0.0.1` has
    /// a host route of its own on `lo0`, and `203.0.113.9` is TEST-NET-3, which
    /// nothing installs, so it resolves through the machine's default route — the
    /// same answer `netstat -rn`'s `default` row gives, from a different source.
    #[test]
    fn the_kernel_answers_where_an_address_would_go() {
        let (index, gateway) =
            egress_route(Ipv4Addr::LOCALHOST).expect("PF_ROUTE RTM_GET is unprivileged");
        assert_eq!(index, 1, "lo0 is interface 1 on every macOS");
        assert_eq!(name_of(index).unwrap(), "lo0");
        assert_eq!(
            gateway,
            Some(Ipv4Addr::LOCALHOST),
            "a local route's gateway slot repeats its own address, it names no router"
        );

        let (index, gateway) = egress_route(Ipv4Addr::new(203, 0, 113, 9)).unwrap();
        // A live TUN capture owns that address; the default row still names the
        // physical link, so the comparison is only meaningful uncaptured.
        if name_of(index).map(|dev| dev.starts_with("utun")).unwrap_or(false) {
            return;
        }
        let default = default_route().expect("this machine has a default route");
        assert_eq!(
            index, default.index,
            "egress is the default route's interface"
        );
        assert_eq!(gateway, Some(default.gateway), "and it dials its router");
        assert_eq!(name_of(index).unwrap(), default.dev);
    }

    /// `RTM_GET` needs no privileges, so this covers encode -> kernel -> parse
    /// end to end without root. `203.0.113.0/24` is TEST-NET-3 and is not
    /// installed by anything else.
    #[test]
    fn route_present_asks_the_kernel_over_the_route_socket() {
        let (present, path) = present_via_socket(Ipv4Addr::new(203, 0, 113, 0), 24, "lo0")
            .expect("PF_ROUTE RTM_GET is unprivileged");
        assert!(!present);
        assert_eq!(path, Path::Socket);
    }

    /// Needs root and a live utun: `sudo -E cargo test -p sv-os-mac --lib -- --ignored route_round_trip`
    ///
    /// TEST-NET-2 (198.51.100.0/24), not the TEST-NET-3 block the ping test
    /// captures: the two privileged tests run in parallel threads, and a shared
    /// /24 made the second one fail with "already exists and is not bound to
    /// <its own utun>".
    #[test]
    #[ignore]
    fn route_round_trip() {
        use crate::tun::Utun;
        let tun = Utun::open().expect("open utun (run as root)");
        tun.configure(Ipv4Addr::new(198, 51, 100, 1), 32).unwrap();
        let name = tun.name();
        let prefix = Ipv4Addr::new(198, 51, 100, 0);

        let (absent, absent_path) = present_via(prefix, 24, name).unwrap();
        assert!(!absent, "prefix must start absent (via {absent_path:?})");

        let add_path = add_via(prefix, 24, name).unwrap();
        let (present, present_path) = present_via(prefix, 24, name).unwrap();
        assert!(
            present,
            "prefix must be present after add (via {present_path:?})"
        );

        let delete_path = delete_via(prefix, 24, name).unwrap();
        let (gone, gone_path) = present_via(prefix, 24, name).unwrap();
        assert!(
            !gone,
            "prefix must be gone after delete (via {gone_path:?})"
        );

        // The width the takeover's exemptions live at: one `/32` host route on
        // the interface. It has to be findable by the maskless lookup and has to
        // come back out with the same shape the add sent — a masked add/delete
        // pair leaves the route behind while the kernel answers `ESRCH`.
        let host = Ipv4Addr::new(198, 51, 100, 7);
        let (host_absent, _) = present_via(host, 32, name).unwrap();
        assert!(!host_absent, "{host}/32 must start absent");
        let host_add = add_via(host, 32, name).unwrap();
        let (host_present, host_present_path) = present_via(host, 32, name).unwrap();
        assert!(
            host_present,
            "{host}/32 must be present after add (via {host_present_path:?})"
        );
        let host_delete = delete_via(host, 32, name).unwrap();
        let (host_gone, host_gone_path) = present_via(host, 32, name).unwrap();
        assert!(
            !host_gone,
            "{host}/32 must be gone after delete, not leaked behind an ESRCH (via {host_gone_path:?})"
        );

        println!(
            "route round trip: /24 add {add_path:?}, present {present_path:?}, delete {delete_path:?}, final {gone_path:?}; /32 add {host_add:?}, present {host_present_path:?}, delete {host_delete:?}, final {host_gone_path:?}"
        );
    }
}
