//! The macOS arm of the OS seam the forwarding engine asks everything through.
//!
//! Route changes and resolvers delegate to `sv-os-mac`; elevation and the pinned
//! dial stay here, next to the engine that needs them. Both families are routed:
//! every family arm below hands `dst`'s own family to the matching route message.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::time::{Duration, Instant};

/// A utun device and the routing table both need root.
pub fn is_admin() -> bool {
    // SAFETY: `geteuid` takes no arguments and touches no memory we own.
    unsafe { libc::geteuid() == 0 }
}

/// Adds `dst/len` as an interface route on `ifindex`, in the family `dst` is in.
pub fn add_route(dst: IpAddr, len: u8, ifindex: u32) -> io::Result<()> {
    let dev = interface_name(ifindex)?;
    match dst {
        IpAddr::V4(addr) => sv_os_mac::route::add_net(addr, len, &dev),
        IpAddr::V6(addr) => sv_os_mac::route::add_net6(addr, len, &dev),
    }
}

pub fn del_route(dst: IpAddr, len: u8, ifindex: u32) -> io::Result<()> {
    let dev = interface_name(ifindex)?;
    match dst {
        IpAddr::V4(addr) => sv_os_mac::route::delete_net(addr, len, &dev),
        IpAddr::V6(addr) => sv_os_mac::route::delete_net6(addr, len, &dev),
    }
}

/// A host route through the physical gateway: an address the takeover must keep
/// out of its own capture (a node, a resolver).
///
/// `ifindex` is the interface the gateway is reachable on. IPv4 does not need it
/// — the router's own route says where it is — but an IPv6 router is a link-local
/// address, and its interface is the only thing that makes it one router.
pub fn add_host_route(host: IpAddr, gateway: IpAddr, ifindex: u32) -> io::Result<()> {
    let dev = interface_name(ifindex)?;
    match (host, gateway) {
        (IpAddr::V4(host), IpAddr::V4(gateway)) => {
            sv_os_mac::route::add_host_via(host, gateway, &dev)
        }
        (IpAddr::V6(host), IpAddr::V6(gateway)) => {
            sv_os_mac::route::add_host_via6(host, gateway, &dev)
        }
        _ => Err(mismatched_families(host, gateway)),
    }
}

pub fn del_host_route(host: IpAddr, gateway: IpAddr, ifindex: u32) -> io::Result<()> {
    // The v4 delete matches by destination and router, but an index that names
    // no interface is still a caller error worth the same answer — and for v6 the
    // interface is the router's scope, without which the delete names no route.
    let dev = interface_name(ifindex)?;
    match (host, gateway) {
        (IpAddr::V4(host), IpAddr::V4(gateway)) => {
            sv_os_mac::route::delete_host_via(host, gateway)
        }
        (IpAddr::V6(host), IpAddr::V6(gateway)) => {
            sv_os_mac::route::delete_host_via6(host, gateway, &dev)
        }
        _ => Err(mismatched_families(host, gateway)),
    }
}

/// A route is one family end to end: an IPv4 destination through an IPv6 router
/// is not a route the kernel could hold.
fn mismatched_families(host: IpAddr, gateway: IpAddr) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("host route {host} through {gateway} mixes families"),
    )
}

/// The machine's default route: the router its exemptions go through and the
/// interface a pinned dial leaves by.
pub fn default_route() -> io::Result<sv_os_mac::route::DefaultRoute> {
    sv_os_mac::route::default_route()
}

/// The machine's IPv6 default route on the interface the IPv4 default already
/// chose, when it has one.
///
/// `Ok(None)` is the IPv4-only network: the takeover then captures IPv4 and
/// leaves IPv6 exactly as it found it. Asking for the *same* interface is the
/// point — `netstat -rn -f inet6` lists a `default` row for every utun, and a
/// takeover that followed one of those would stand its exemptions on a tunnel.
pub fn default_v6_route(ifindex: u32) -> io::Result<Option<sv_os_mac::route::DefaultV6Route>> {
    sv_os_mac::route::default_v6_route(&interface_name(ifindex)?)
}

/// The IPv4 subnet the egress interface carries, when it has one.
pub fn interface_subnet(ifindex: u32) -> io::Result<Option<(Ipv4Addr, u8)>> {
    sv_os_mac::route::interface_subnet(&interface_name(ifindex)?)
}

/// Whether the kernel routing table holds `dst/len` on that interface, in the
/// family `dst` is in. A failed lookup is an error, never a "not present" answer.
pub fn route_exists(dst: IpAddr, len: u8, ifindex: u32) -> io::Result<bool> {
    let dev = interface_name(ifindex)?;
    match dst {
        IpAddr::V4(addr) => sv_os_mac::route::route_present(addr, len, &dev),
        IpAddr::V6(addr) => sv_os_mac::route::route_present6(addr, len, &dev),
    }
}

/// Resolvers from SystemConfiguration, read through `scutil --dns`.
pub fn resolvers() -> io::Result<Vec<IpAddr>> {
    sv_os_mac::dns::resolvers()
}

/// A dial that must leave through one interface.
///
/// The socket is bound with `IP_BOUND_IF` (IPv4) or `IPV6_BOUND_IF` (IPv6)
/// *before* `connect`, so the kernel resolves the destination in that
/// interface's scope. With the takeover's capture routes installed an unbound
/// dial is handed straight to our own utun, whose netstack answers the SYN and
/// evaluates the same policy again — a loop, not a slow flow. For that reason
/// index 0 is refused instead of quietly dialling unpinned.
///
/// A loopback destination stays unbound: macOS cannot connect a socket scoped to
/// a physical interface to `127.0.0.1` (`EADDRNOTAVAIL`), and loopback traffic
/// never follows the capture, so binding it would break the one destination
/// that cannot loop.
pub fn connect_via_if(ifindex: u32, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    if addr.ip().is_loopback() {
        return TcpStream::connect_timeout(&addr, timeout);
    }
    if ifindex == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "connect_via_if: interface index 0 is not a pin",
        ));
    }
    let (domain, sa, option, level) = socket_target(addr);
    // SAFETY: socket() only allocates a descriptor; the value is checked below.
    let raw = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is fresh and exclusively owned from here on.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: fcntl only sets a descriptor flag on a descriptor we own.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let bound = ifindex as libc::c_int;
    // SAFETY: `bound` is an `int` of the length the option expects; the kernel
    // copies it out of our stack frame during the call.
    let set = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            option,
            &bound as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if set < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: F_GETFL/F_SETFL read and write a descriptor flag we own.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `sa` points at a `sockaddr_in`/`sockaddr_in6` built just above and
    // lives for the whole call; `sa.len` is that structure's length.
    let connected = unsafe { libc::connect(fd.as_raw_fd(), sa.as_ptr(), sa.len()) };
    if connected < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(err);
        }
        wait_writable(fd.as_raw_fd(), timeout)?;
        let mut so_error: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: getsockopt writes one `int` into `so_error`, whose length we
        // pass as `len`.
        let got = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut so_error as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        if so_error != 0 {
            return Err(io::Error::from_raw_os_error(so_error));
        }
    }

    // The caller registers the socket with tokio and asks for non-blocking
    // itself; hand it back in the state `connect_timeout` leaves it in.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor is exclusively ours and is handed over exactly once.
    Ok(unsafe { TcpStream::from_raw_fd(fd.into_raw_fd()) })
}

/// The family, socket address and bind option for one destination.
fn socket_target(
    addr: SocketAddr,
) -> (libc::c_int, SocketAddrBuf, libc::c_int, libc::c_int) {
    match addr {
        SocketAddr::V4(v4) => {
            // SAFETY: a zeroed `sockaddr_in` is a valid starting point; every
            // field is written below.
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            sa.sin_family = libc::AF_INET as u8;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from(*v4.ip()).to_be(),
            };
            (
                libc::AF_INET,
                SocketAddrBuf::In(sa),
                libc::IP_BOUND_IF,
                libc::IPPROTO_IP,
            )
        }
        SocketAddr::V6(v6) => {
            // SAFETY: as above, every field is written below.
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
            sa.sin6_family = libc::AF_INET6 as u8;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            (
                libc::AF_INET6,
                SocketAddrBuf::In6(sa),
                libc::IPV6_BOUND_IF,
                libc::IPPROTO_IPV6,
            )
        }
    }
}

/// One `sockaddr_in` or `sockaddr_in6` as the raw bytes `connect` reads.
enum SocketAddrBuf {
    In(libc::sockaddr_in),
    In6(libc::sockaddr_in6),
}

impl SocketAddrBuf {
    fn as_ptr(&self) -> *const libc::sockaddr {
        match self {
            SocketAddrBuf::In(sa) => sa as *const libc::sockaddr_in as *const libc::sockaddr,
            SocketAddrBuf::In6(sa) => sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
        }
    }

    fn len(&self) -> libc::socklen_t {
        match self {
            SocketAddrBuf::In(_) => std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            SocketAddrBuf::In6(_) => std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        }
    }
}

/// Waits until a non-blocking `connect` has an answer, or the deadline passes.
fn wait_writable(fd: libc::c_int, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let millis = remaining.as_millis().min(i32::MAX as u128) as libc::c_int;
        let mut pollfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `pollfd` is one valid entry and the call only writes to it.
        let ready = unsafe { libc::poll(&mut pollfd, 1, millis) };
        if ready > 0 {
            return Ok(());
        }
        if ready == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connect timed out",
            ));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// An index is what the engine carries; every `route`/`getifaddrs` call names
/// the interface instead.
fn interface_name(ifindex: u32) -> io::Result<String> {
    if ifindex == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface index 0",
        ));
    }
    sv_os_mac::route::name_of(ifindex)
}
