//! utun device and the 4-byte address-family header.

use crate::route;
use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Command;

/// The kernel control registered by the utun driver. libc exposes
/// `MAX_KCTL_NAME` but not the name itself.
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";

/// The MTU [`Utun::configure`] sets: 1280, the IPv6 minimum, so the userspace
/// stack never receives a frame it would have to fragment.
const MTU: &str = "1280";

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [u8; libc::MAX_KCTL_NAME],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

/// The one `ifconfig` line that arms the interface: a utun is point-to-point, so
/// it needs a *destination* address as well as its own, and the measured form
/// repeats the address. Without it the kernel refuses the call with
/// `ioctl (SIOCAIFADDR): Destination address required` — measured on macOS 15
/// when this was written with a netmask instead.
///
/// The prefix is not carried by the interface: a utun owns no subnet, so every
/// prefix that must reach it is installed separately with [`crate::route::add_net`].
pub fn ifconfig_args<'a>(name: &'a str, addr: &'a str) -> Vec<&'a str> {
    vec![name, "inet", addr, addr, "up", "mtu", MTU]
}

/// The prefix length an IPv6 utun address is configured with: 64, the width the
/// measured capture routes installed and sourced packets at on macOS 15. A /128
/// was not tried; the utun has one address, and it only has to be a source for
/// captured packets.
pub const V6_PREFIX_LEN: &str = "64";

/// The second `ifconfig` call, giving the utun its IPv6 address.
///
/// A fresh utun has no `inet6` address, and macOS then refuses every IPv6 route
/// with `Network is unreachable`: measured on macOS 15, `route -n add -inet6
/// -net 100::/8 -interface utun7` fails until the interface carries one. It has
/// to be a *separate* call from [`ifconfig_args`] — chaining `inet … inet6 …`
/// into one line fails with `inet6: bad value` — and `alias` keeps it secondary,
/// so the interface's IPv4 address and source selection are untouched.
pub fn ifconfig_args6<'a>(name: &'a str, addr: &'a str) -> Vec<&'a str> {
    vec![name, "inet6", addr, "prefixlen", V6_PREFIX_LEN, "alias"]
}

/// One utun interface, alive for as long as this process holds its control
/// descriptor.
///
/// The kernel creates the interface at `connect()` and detaches it when the last
/// reference to that descriptor goes, so dropping `Utun` removes it.
/// [`Utun::destroy`] does the same and then proves the kernel let go.
pub struct Utun {
    fd: OwnedFd,
    name: String,
    order: Order,
}

impl Utun {
    /// Opens the utun kernel control and asks it for a new interface. Needs root.
    ///
    /// `sc_unit: 0` leaves the unit number — and therefore the interface name —
    /// to the driver, which hands out the lowest free `utun<N>`; [`Utun::name`]
    /// reads back what it chose. Every later call, and every route message, has
    /// to use that name.
    pub fn open() -> io::Result<Self> {
        // SAFETY: socket() only allocates a descriptor; the return value is checked.
        let raw =
            unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fcntl only sets a descriptor flag on a fd we just created. Without
        // close-on-exec, `configure`'s /sbin/ifconfig child would inherit the utun
        // descriptor and keep the interface alive after we drop it.
        if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a fresh, exclusively owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0; libc::MAX_KCTL_NAME],
        };
        info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);
        // SAFETY: CTLIOCGINFO fills the caller-owned `info`, whose layout matches
        // struct ctl_info.
        if unsafe { libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info) } < 0 {
            return Err(io::Error::last_os_error());
        }

        let ctl = SockaddrCtl {
            sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
            sc_family: libc::AF_SYSTEM as u8,
            ss_sysaddr: libc::AF_SYS_CONTROL as u16,
            sc_id: info.ctl_id,
            sc_unit: 0,
            sc_reserved: [0; 5],
        };
        // SAFETY: `ctl` is a correctly sized sockaddr for AF_SYSTEM.
        let connected = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                &ctl as *const SockaddrCtl as *const libc::sockaddr,
                std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
            )
        };
        if connected < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut name = [0u8; 64];
        let mut len = name.len() as libc::socklen_t;
        // SAFETY: the kernel writes at most `len` bytes and updates `len`.
        let read = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SYSPROTO_CONTROL,
                libc::UTUN_OPT_IFNAME,
                name.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            )
        };
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        let written = (len as usize).min(name.len());
        let end = name[..written]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(written);
        let name = String::from_utf8_lossy(&name[..end]).into_owned();
        if name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "utun ifname is empty",
            ));
        }

        Ok(Utun {
            fd,
            name,
            order: Order::Big,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The byte order observed on the most recent frame. Defaults to
    /// `Order::Big` before the first read.
    pub fn order(&self) -> Order {
        self.order
    }

    pub fn ifindex(&self) -> io::Result<u32> {
        let name = CString::new(self.name.clone())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "utun name has a NUL"))?;
        // SAFETY: `name` is a valid NUL-terminated C string.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(index)
        }
    }

    /// Arms the interface with IPv4 `addr`, `up`, and the MTU. Needs root.
    ///
    /// `prefix_len` is only validated here as a guard; it is deliberately not
    /// passed to `ifconfig`. The utun is point-to-point and carries no netmask,
    /// and the callers that install routes manage their own widths separately
    /// (production arms the address with `/32` and adds the scoped route at its
    /// own length). A `/32` leaves the interface owning no subnet, so every
    /// prefix that has to reach it is installed separately with
    /// [`crate::route::add_net`].
    ///
    /// `ifconfig` is the supported way to set the address; libc does not declare
    /// the `ifaliasreq`/`in_aliasreq` pair the equivalent ioctl needs.
    pub fn configure(&self, addr: Ipv4Addr, prefix_len: u8) -> io::Result<()> {
        // The prefix still has to be a real one: the caller installs routes at
        // that width next, and a bad length must fail here rather than there.
        route::valid_length(prefix_len)?;
        let status = Command::new("/sbin/ifconfig")
            .args(ifconfig_args(&self.name, &addr.to_string()))
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!("ifconfig exited with {status}")))
        }
    }

    /// Gives the interface its IPv6 address, in the separate call
    /// [`ifconfig_args6`] explains. Without it no IPv6 route can be installed on
    /// this utun at all, so a takeover that means to capture IPv6 asks for it
    /// before it asks for a single route.
    pub fn configure_v6(&self, addr: Ipv6Addr) -> io::Result<()> {
        let addr = addr.to_string();
        let status = Command::new("/sbin/ifconfig")
            .args(ifconfig_args6(&self.name, &addr))
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!("ifconfig exited with {status}")))
        }
    }

    /// Removes the interface, closes the control socket, and returns only once
    /// the kernel has dropped the name. Needs root insofar as the interface was
    /// created by root.
    ///
    /// Closing the descriptor is what destroys a utun created by `connect()`;
    /// doing it here instead of leaving it to `Drop` is what lets a caller prove
    /// the interface is gone before it starts another one. A name that survives
    /// the close is a leaked interface, reported as an error rather than
    /// swallowed: the next takeover would find an armed utun it did not create.
    pub fn destroy(self) -> io::Result<()> {
        let name = self.name.clone();
        drop(self);
        if interface_exists(&name) {
            return Err(io::Error::other(format!(
                "{name} is still configured after the utun socket closed"
            )));
        }
        Ok(())
    }

    pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        // SAFETY: fcntl only reads and writes descriptor flags.
        let flags = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = if on {
            flags | libc::O_NONBLOCK
        } else {
            flags & !libc::O_NONBLOCK
        };
        // SAFETY: fcntl only reads and writes descriptor flags.
        if unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_SETFL, flags) } < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Reads one frame and leaves the IP packet at the front of `buf`.
    pub fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<(Family, usize)> {
        read_frame(self.fd.as_raw_fd(), buf, &mut self.order)
    }

    pub fn write_packet(&mut self, family: Family, packet: &[u8]) -> io::Result<()> {
        write_frame(self.fd.as_raw_fd(), family, self.order, packet)
    }
}

/// Whether the kernel still holds an interface by this name.
fn interface_exists(name: &str) -> bool {
    let Ok(name) = CString::new(name) else {
        return false;
    };
    // SAFETY: `name` is a NUL-terminated C string that outlives the call, and a
    // zero return only means "no such interface".
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    index != 0
}

/// Reads one framed packet from `fd`, records the byte order the kernel used in
/// `order`, and leaves the IP packet at the front of `buf`.
pub(crate) fn read_frame(
    fd: RawFd,
    buf: &mut [u8],
    order: &mut Order,
) -> io::Result<(Family, usize)> {
    // SAFETY: `buf` is exclusively borrowed for the duration of the call.
    let read = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if read < 0 {
        return Err(io::Error::last_os_error());
    }
    let read = read as usize;
    if read < HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "utun frame shorter than the 4-byte header",
        ));
    }
    let (family, observed) = decode_header(&buf[..HEADER_LEN])
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    *order = observed;
    buf.copy_within(HEADER_LEN..read, 0);
    Ok((family, read - HEADER_LEN))
}

/// Writes `packet` to `fd` behind the 4-byte address-family header encoded in
/// `order`.
pub(crate) fn write_frame(
    fd: RawFd,
    family: Family,
    order: Order,
    packet: &[u8],
) -> io::Result<()> {
    let mut frame = Vec::with_capacity(HEADER_LEN + packet.len());
    frame.extend_from_slice(&encode_header(family, order));
    frame.extend_from_slice(packet);
    // SAFETY: `frame` is a live buffer of `frame.len()` bytes.
    let written = unsafe { libc::write(fd, frame.as_ptr() as *const libc::c_void, frame.len()) };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    if written as usize != frame.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short write to utun",
        ));
    }
    Ok(())
}

/// utun prefixes every packet with the address family as a 32-bit value. Whether
/// the kernel writes it big-endian is not documented; both orders are accepted
/// and the one observed on the first frame is reused when writing.
pub const HEADER_LEN: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn af(self) -> i32 {
        match self {
            Family::V4 => libc::AF_INET,
            Family::V6 => libc::AF_INET6,
        }
    }

    pub fn from_af(af: i32) -> Option<Family> {
        if af == libc::AF_INET {
            Some(Family::V4)
        } else if af == libc::AF_INET6 {
            Some(Family::V6)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    Big,
    Little,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderError {
    pub raw: [u8; HEADER_LEN],
}

impl std::fmt::Display for HeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "unknown address family header {:02x} {:02x} {:02x} {:02x}",
            self.raw[0], self.raw[1], self.raw[2], self.raw[3]
        )
    }
}

impl std::error::Error for HeaderError {}

pub fn decode_header(bytes: &[u8]) -> Result<(Family, Order), HeaderError> {
    let raw: [u8; HEADER_LEN] = bytes
        .get(..HEADER_LEN)
        .and_then(|b| b.try_into().ok())
        .ok_or(HeaderError {
            raw: [0, 0, 0, 0],
        })?;
    for order in [Order::Big, Order::Little] {
        let value = match order {
            Order::Big => u32::from_be_bytes(raw),
            Order::Little => u32::from_le_bytes(raw),
        };
        if let Some(family) = Family::from_af(value as i32) {
            return Ok((family, order));
        }
    }
    Err(HeaderError { raw })
}

pub fn encode_header(family: Family, order: Order) -> [u8; HEADER_LEN] {
    let value = family.af() as u32;
    match order {
        Order::Big => value.to_be_bytes(),
        Order::Little => value.to_le_bytes(),
    }
}

/// The address family of an IP packet, from the version nibble of its first
/// byte. utun's framing header is the only other place a family appears, so a
/// packet handed to `write_packet` has to carry its own answer.
pub fn family_of(packet: &[u8]) -> Option<Family> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => Some(Family::V4),
        Some(6) => Some(Family::V6),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    #[test]
    fn decodes_big_endian_ipv4() {
        assert_eq!(decode_header(&[0, 0, 0, 2]).unwrap(), (Family::V4, Order::Big));
    }

    #[test]
    fn decodes_little_endian_ipv4() {
        assert_eq!(decode_header(&[2, 0, 0, 0]).unwrap(), (Family::V4, Order::Little));
    }

    #[test]
    fn decodes_ipv6_in_both_orders() {
        assert_eq!(decode_header(&[0, 0, 0, 30]).unwrap(), (Family::V6, Order::Big));
        assert_eq!(decode_header(&[30, 0, 0, 0]).unwrap(), (Family::V6, Order::Little));
    }

    #[test]
    fn rejects_unknown_family_and_keeps_raw_bytes() {
        let err = decode_header(&[0, 0, 0, 9]).unwrap_err();
        assert_eq!(err.raw, [0, 0, 0, 9]);
        assert_eq!(err.to_string(), "unknown address family header 00 00 00 09");
    }

    #[test]
    fn rejects_short_buffer() {
        assert!(decode_header(&[0, 0]).is_err());
    }

    #[test]
    fn round_trips_every_combination() {
        for family in [Family::V4, Family::V6] {
            for order in [Order::Big, Order::Little] {
                assert_eq!(
                    decode_header(&encode_header(family, order)).unwrap(),
                    (family, order)
                );
            }
        }
    }

    #[test]
    fn maps_the_version_nibble_to_a_family() {
        assert_eq!(family_of(&[0x45]), Some(Family::V4));
        assert_eq!(family_of(&[0x60]), Some(Family::V6));
        assert_eq!(family_of(&[0x00]), None);
        assert_eq!(family_of(&[]), None);
    }

    #[test]
    fn ifconfig_arguments_are_exact() {
        assert_eq!(
            super::ifconfig_args("utun7", "203.0.113.1"),
            vec![
                "utun7",
                "inet",
                "203.0.113.1",
                "203.0.113.1",
                "up",
                "mtu",
                "1280"
            ]
        );
    }

    /// The second call, in the form measured to make IPv6 route adds land: a
    /// separate `inet6 … alias`, never chained onto the `inet` line.
    #[test]
    fn ipv6_ifconfig_arguments_are_exact() {
        assert_eq!(
            super::ifconfig_args6("utun7", "fd00:198:18::1"),
            vec!["utun7", "inet6", "fd00:198:18::1", "prefixlen", "64", "alias"]
        );
    }

    /// The mask the route messages carry comes from one function, so a prefix
    /// length cannot mean one width for the interface and another for its
    /// routes. (The utun itself is point-to-point and carries no netmask.)
    #[test]
    fn a_prefix_length_becomes_the_netmask_the_routes_carry() {
        let netmask = |len: u8| Ipv4Addr::from(crate::route::mask_octets(len)).to_string();
        assert_eq!(netmask(32), "255.255.255.255");
        assert_eq!(netmask(24), "255.255.255.0");
        assert_eq!(netmask(1), "128.0.0.0");
        assert_eq!(netmask(0), "0.0.0.0");
    }

    #[test]
    fn read_frame_big_endian_ipv4() {
        let (rx, tx) = pipe();
        let payload = dummy_payload(20);
        write_raw(tx.as_raw_fd(), &[0, 0, 0, 2]);
        write_raw(tx.as_raw_fd(), &payload);
        let mut buf = [0u8; 2048];
        let mut order = Order::Big;
        assert_eq!(
            read_frame(rx.as_raw_fd(), &mut buf, &mut order).unwrap(),
            (Family::V4, 20)
        );
        assert_eq!(order, Order::Big);
        assert_eq!(&buf[..20], &payload[..]);
    }

    #[test]
    fn read_frame_little_endian_ipv4() {
        let (rx, tx) = pipe();
        let payload = dummy_payload(20);
        write_raw(tx.as_raw_fd(), &[2, 0, 0, 0]);
        write_raw(tx.as_raw_fd(), &payload);
        let mut buf = [0u8; 2048];
        let mut order = Order::Big;
        assert_eq!(
            read_frame(rx.as_raw_fd(), &mut buf, &mut order).unwrap(),
            (Family::V4, 20)
        );
        assert_eq!(order, Order::Little);
        assert_eq!(&buf[..20], &payload[..]);
    }

    #[test]
    fn read_frame_big_endian_ipv6() {
        let (rx, tx) = pipe();
        let payload = dummy_payload(40);
        write_raw(tx.as_raw_fd(), &[0, 0, 0, 30]);
        write_raw(tx.as_raw_fd(), &payload);
        let mut buf = [0u8; 2048];
        let mut order = Order::Little;
        assert_eq!(
            read_frame(rx.as_raw_fd(), &mut buf, &mut order).unwrap(),
            (Family::V6, 40)
        );
        assert_eq!(order, Order::Big);
        assert_eq!(&buf[..40], &payload[..]);
    }

    #[test]
    fn read_frame_rejects_short_frame() {
        let (rx, tx) = pipe();
        write_raw(tx.as_raw_fd(), &[0, 0, 0]);
        let mut buf = [0u8; 2048];
        let mut order = Order::Big;
        let err = read_frame(rx.as_raw_fd(), &mut buf, &mut order).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "utun frame shorter than the 4-byte header");
    }

    #[test]
    fn write_frame_little_endian_ipv6_round_trips() {
        let (rx, tx) = pipe();
        let packet = dummy_payload(16);
        write_frame(tx.as_raw_fd(), Family::V6, Order::Little, &packet).unwrap();
        let mut raw = [0u8; HEADER_LEN + 16];
        read_raw(rx.as_raw_fd(), &mut raw);
        let mut want = vec![30, 0, 0, 0];
        want.extend_from_slice(&packet);
        assert_eq!(raw, &want[..]);
    }

    /// A pipe whose ends close when the returned pair drops.
    fn pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a writable array of two ints that libc fills.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: each descriptor is fresh and owned by exactly one OwnedFd.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn dummy_payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i as u8) + 1).collect()
    }

    fn write_raw(fd: RawFd, bytes: &[u8]) {
        // SAFETY: `bytes` is a live buffer of `bytes.len()` bytes.
        let written = unsafe { libc::write(fd, bytes.as_ptr() as *const libc::c_void, bytes.len()) };
        assert_eq!(written as usize, bytes.len());
    }

    fn read_raw(fd: RawFd, buf: &mut [u8]) {
        // SAFETY: `buf` is exclusively borrowed for the duration of the call.
        let read = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        assert_eq!(read as usize, buf.len());
    }

    /// Open, arm and destroy a utun. Needs root:
    /// `sudo -E cargo test -p sv-os-mac --lib -- --ignored`
    ///
    /// Everything it touches is TEST-NET-3 (`203.0.113.1/24`) and the IPv6
    /// documentation prefix (`2001:db8::/32`, RFC 3849), and the interface it
    /// creates is gone before the test returns.
    #[test]
    #[ignore]
    fn opens_configures_and_destroys_a_utun() {
        // IPv6's TEST-NET: a documentation prefix nothing here is dialled by.
        const DOC_LOCAL: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        const DOC_ROUTE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x100, 0, 0, 0, 0, 0);

        let tun = Utun::open().expect("open utun (run as root)");
        let name = tun.name().to_string();
        assert!(name.starts_with("utun"), "got {name}");
        assert!(tun.ifindex().unwrap() > 0);

        tun.configure(Ipv4Addr::new(203, 0, 113, 1), 24)
            .expect("ifconfig inet/netmask/up on the utun");
        // `getifaddrs` is the kernel's own record, so this is the address and the
        // netmask read back rather than an exit status taken on trust.
        assert_eq!(
            crate::route::interface_subnet(&name).unwrap(),
            Some((Ipv4Addr::new(203, 0, 113, 0), 24)),
            "{name} carries 203.0.113.1/24"
        );

        // The second call the IPv6 capture stands on, proven by what it makes
        // possible: a fresh utun with no `inet6` address answers every IPv6
        // route add with `Network is unreachable`, so the route installing — and
        // the kernel then resolving it onto this interface — is the read-back of
        // the address. The route is deleted before the interface goes.
        tun.configure_v6(DOC_LOCAL)
            .expect("ifconfig inet6/prefixlen/alias on the utun");
        crate::route::add_net6(DOC_ROUTE, 48, &name)
            .expect("an IPv6 route installs once the interface has an address");
        assert!(
            crate::route::route_present6(DOC_ROUTE, 48, &name).unwrap(),
            "{DOC_ROUTE}/48 resolves onto {name}"
        );
        crate::route::delete_net6(DOC_ROUTE, 48, &name).expect("the route is removed");

        tun.destroy().expect("destroy drops the interface");
        assert!(!interface_exists(&name), "{name} is gone");
    }

    /// The read and write paths against the real device. Needs root:
    /// `sudo -E cargo test -p sv-os-mac --lib -- --ignored`
    ///
    /// `ping` is made to dial a TEST-NET-3 address, the capture route hands the
    /// echo to this utun, `read_packet` returns it as an L3 packet, and the frame
    /// written back — that echo turned into a reply — is received by the `ping`
    /// that sent it, which puts the write path through the kernel's input path.
    /// The route and the interface are both removed before the test returns.
    #[test]
    #[ignore]
    fn answers_a_real_ping_through_the_utun() {
        const LOCAL: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
        const TARGET: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
        const PREFIX: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 0);

        let mut tun = Utun::open().expect("open utun (run as root)");
        let name = tun.name().to_string();
        tun.configure(LOCAL, 32).expect("arm the utun");
        crate::route::add_net(PREFIX, 24, &name).expect("capture 203.0.113.0/24 on the utun");
        tun.set_nonblocking(true).unwrap();

        let ping = Command::new("/sbin/ping")
            .args(["-c", "1", "-t", "6", &TARGET.to_string()])
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn ping");

        let mut buf = [0u8; 2048];
        let deadline = Instant::now() + Duration::from_secs(5);
        let len = loop {
            match tun.read_packet(&mut buf) {
                // The kernel may report an unrelated frame first; only an IPv4
                // packet can be the echo.
                Ok((Family::V4, len)) if len > 0 => break len,
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => panic!("read from {name}: {err}"),
            }
            assert!(Instant::now() < deadline, "no echo reached {name}");
            std::thread::sleep(Duration::from_millis(20));
        };

        // What arrived is the echo the kernel sent: this utun's address to the
        // TEST-NET-3 target. `answer_echo` reports the *request's* addresses and
        // swaps them in place, so the reply goes back the other way.
        assert_eq!(
            answer_echo(&mut buf[..len]).expect("an ICMP echo request"),
            (LOCAL, TARGET)
        );
        assert_eq!(
            Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]),
            TARGET,
            "the reply's source is the address that was pinged"
        );
        tun.write_packet(Family::V4, &buf[..len])
            .expect("write the reply into the utun");

        let output = ping.wait_with_output().expect("wait for ping");
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(output.status.success(), "ping was answered: {text}");
        // macOS's ping prints "1 packets received", not "1 received": the run
        // itself proved the reply came back, this only pins the count.
        assert!(text.contains("1 packets received"), "ping said: {text}");

        crate::route::delete_net(PREFIX, 24, &name).expect("remove the capture route");
        tun.destroy().expect("destroy removes the interface");
    }

    /// Turns a captured ICMP echo request into its reply, in place: the addresses
    /// swap, the type flips, and both checksums are recomputed over the bytes that
    /// are actually there. Returns the `(source, destination)` the *request*
    /// carried, or `None` when the packet is not an IPv4 echo request.
    fn answer_echo(packet: &mut [u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
        if packet.len() < 20 || packet[0] >> 4 != 4 || packet[9] != 1 {
            return None;
        }
        let header = usize::from(packet[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        // An ICMP echo: type at the start of the message, its checksum two bytes
        // later, then the id and sequence that `ping` matches the reply by.
        let (echo_request, checksum_field) = (header, header + 2);
        if total > packet.len() || total < header + 8 || packet[echo_request] != 8 {
            return None;
        }
        let source: [u8; 4] = packet[12..16].try_into().ok()?;
        let destination: [u8; 4] = packet[16..20].try_into().ok()?;
        packet[12..16].copy_from_slice(&destination);
        packet[16..20].copy_from_slice(&source);
        packet[10] = 0;
        packet[11] = 0;
        let sum = checksum(&packet[..header]).to_be_bytes();
        packet[10..12].copy_from_slice(&sum);
        packet[echo_request] = 0;
        packet[checksum_field] = 0;
        packet[checksum_field + 1] = 0;
        let sum = checksum(&packet[header..total]).to_be_bytes();
        packet[checksum_field..checksum_field + 2].copy_from_slice(&sum);
        Some((Ipv4Addr::from(source), Ipv4Addr::from(destination)))
    }

    /// The rewrite the root test relies on, checked against a packet built here so
    /// the kernel is not needed to know it is right: the type flips, the addresses
    /// swap, the id and sequence survive, and both checksums end up valid — a
    /// correct header or message checksums to zero over the bytes that carry its
    /// own checksum.
    #[test]
    fn turns_a_captured_echo_into_a_reply() {
        let mut packet = vec![0u8; 48];
        packet[0] = 0x45; // IPv4, 20-byte header
        packet[3] = 48; // total length
        packet[8] = 64; // TTL
        packet[9] = 1; // ICMP
        packet[12..16].copy_from_slice(&[203, 0, 113, 9]);
        packet[16..20].copy_from_slice(&[203, 0, 113, 1]);
        packet[20] = 8; // echo request
        packet[24..26].copy_from_slice(&[0x12, 0x34]); // id
        packet[26..28].copy_from_slice(&[0x00, 0x07]); // sequence
        for (index, byte) in packet.iter_mut().enumerate().skip(28) {
            *byte = index as u8;
        }
        let sum = checksum(&packet[20..]).to_be_bytes();
        packet[22..24].copy_from_slice(&sum);
        let sum = checksum(&packet[..20]).to_be_bytes();
        packet[10..12].copy_from_slice(&sum);

        assert_eq!(
            answer_echo(&mut packet).unwrap(),
            (Ipv4Addr::new(203, 0, 113, 9), Ipv4Addr::new(203, 0, 113, 1)),
            "the request's own addresses"
        );
        assert_eq!(packet[20], 0, "echo request became echo reply");
        assert_eq!(&packet[12..16], &[203, 0, 113, 1]);
        assert_eq!(&packet[16..20], &[203, 0, 113, 9]);
        assert_eq!(
            &packet[24..28],
            &[0x12, 0x34, 0x00, 0x07],
            "ping matches the reply by id and sequence"
        );
        assert_eq!(checksum(&packet[..20]), 0, "header checksum is valid");
        assert_eq!(checksum(&packet[20..]), 0, "ICMP checksum is valid");

        // A packet with no ICMP message behind the header is refused, not rewritten.
        let mut header_only = vec![0u8; 20];
        header_only[0] = 0x45;
        header_only[3] = 20;
        header_only[9] = 1;
        assert_eq!(answer_echo(&mut header_only), None);
    }

    /// The one's-complement Internet checksum, over a header or a message.
    fn checksum(bytes: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for pair in bytes.chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
        }
        if let Some(byte) = bytes.chunks_exact(2).remainder().first() {
            sum += u32::from(*byte) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
}
