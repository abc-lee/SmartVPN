use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Unknown,
}

#[cfg(windows)]
impl TcpState {
    fn from_windows(v: u32) -> Self {
        match v {
            1 => Self::Closed,
            2 => Self::Listen,
            3 => Self::SynSent,
            4 => Self::SynReceived,
            5 => Self::Established,
            6 => Self::FinWait1,
            7 => Self::FinWait2,
            8 => Self::CloseWait,
            9 => Self::Closing,
            10 => Self::LastAck,
            11 => Self::TimeWait,
            12 => Self::DeleteTcb,
            _ => Self::Unknown,
        }
    }
}

/// One snapshot of every socket the platform can attribute to a process.
#[cfg(any(windows, target_os = "macos"))]
pub fn snapshot() -> Vec<Conn> {
    imp::snapshot()
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub fn snapshot() -> Vec<Conn> {
    Vec::new()
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{Conn, Proto, TcpState};
    use libc::{c_int, c_void, proc_fdinfo, PROC_PIDLISTFDS};
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::sync::Arc;

    // <sys/proc_info.h>: libc exposes the fd-list flavor and fd type but not
    // the socket-info flavor or its struct layout. The subset read here is
    // mirrored below; the layout tests pin the offsets to that header.
    const PROC_ALL_PIDS: u32 = 1;
    const PROC_PIDFDSOCKETINFO: c_int = 3;
    const SOCKINFO_IN: c_int = 1;
    const SOCKINFO_TCP: c_int = 2;
    const IPPROTO_TCP: c_int = 6;
    const IPPROTO_UDP: c_int = 17;
    const SOCK_DGRAM: c_int = 2;
    const INI_IPV4: u8 = 0x1;
    const INI_IPV6: u8 = 0x2;
    // TSI_S_* constants in <sys/proc_info.h>, i.e. tcp_fsm states.
    const TSI_S_CLOSED: c_int = 0;
    const TSI_S_LISTEN: c_int = 1;
    const TSI_S_SYN_SENT: c_int = 2;
    const TSI_S_SYN_RECEIVED: c_int = 3;
    const TSI_S_ESTABLISHED: c_int = 4;
    const TSI_S__CLOSE_WAIT: c_int = 5;
    const TSI_S_FIN_WAIT_1: c_int = 6;
    const TSI_S_CLOSING: c_int = 7;
    const TSI_S_LAST_ACK: c_int = 8;
    const TSI_S_FIN_WAIT_2: c_int = 9;
    const TSI_S_TIME_WAIT: c_int = 10;

    #[repr(C, align(8))]
    struct VinfoStat([u8; 136]);

    #[repr(C)]
    struct ProcFileinfo {
        openflags: u32,
        status: u32,
        offset: i64,
        type_: i32,
        guardflags: u32,
    }

    #[repr(C)]
    struct SockbufInfo {
        cc: u32,
        hiwat: u32,
        mbcnt: u32,
        mbmax: u32,
        lowat: u32,
        flags: i16,
        timeo: i16,
    }

    #[repr(C)]
    struct SocketInfo {
        stat: VinfoStat,
        so: u64,
        pcb: u64,
        type_: c_int,
        protocol: c_int,
        family: c_int,
        options: i16,
        linger: i16,
        state: i16,
        qlen: i16,
        incqlen: i16,
        qlimit: i16,
        timeo: i16,
        error: u16,
        oobmark: u32,
        rcv: SockbufInfo,
        snd: SockbufInfo,
        kind: c_int,
        rfu: u32,
        // Union: keep its full size/alignment so following headers stay put;
        // the variants we read are cast from this storage below.
        proto: [u64; 66],
    }

    #[repr(C)]
    struct SocketFdinfo {
        pfi: ProcFileinfo,
        psi: SocketInfo,
    }

    #[repr(C)]
    struct InSockinfo {
        fport: c_int,
        lport: c_int,
        gencnt: u64,
        flags: u32,
        flow: u32,
        vflag: u8,
        ip_ttl: u8,
        pad: [u8; 2],
        rfu: u32,
        faddr: [u8; 16],
        laddr: [u8; 16],
        v4: [u8; 4],
        v6: [u8; 12],
    }

    #[repr(C)]
    struct TcpSockinfo {
        ini: InSockinfo,
        state: c_int,
        timers: [c_int; 4],
        mss: c_int,
        flags: u32,
        rfu: u32,
        tp: u64,
    }

    fn tcp_state(v: c_int) -> TcpState {
        match v {
            TSI_S_CLOSED => TcpState::Closed,
            TSI_S_LISTEN => TcpState::Listen,
            TSI_S_SYN_SENT => TcpState::SynSent,
            TSI_S_SYN_RECEIVED => TcpState::SynReceived,
            TSI_S_ESTABLISHED => TcpState::Established,
            TSI_S__CLOSE_WAIT => TcpState::CloseWait,
            TSI_S_FIN_WAIT_1 => TcpState::FinWait1,
            TSI_S_CLOSING => TcpState::Closing,
            TSI_S_LAST_ACK => TcpState::LastAck,
            TSI_S_FIN_WAIT_2 => TcpState::FinWait2,
            TSI_S_TIME_WAIT => TcpState::TimeWait,
            _ => TcpState::Unknown,
        }
    }

    /// Ports are stored network-order in the low 16 bits, the same encoding
    /// the Windows tables use; the IPv4/IPv6 address bytes are also network
    /// order.
    fn port(v: c_int) -> u16 {
        (((v & 0xff) as u16) << 8) | (((v >> 8) & 0xff) as u16)
    }

    fn socket_addr(bytes: &[u8; 16], vflag: u8, port: u16, scope: u32) -> Option<SocketAddr> {
        if vflag & INI_IPV4 != 0 {
            let mut octets = [0u8; 4];
            // `in4in6_addr`: three pad words then the v4 address, i.e. the
            // v4-mapped tail of the 16-byte union.
            octets.copy_from_slice(&bytes[12..16]);

            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(octets),
                port,
            )))
        } else if vflag & INI_IPV6 != 0 {
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(*bytes),
                port,
                0,
                scope,
            )))
        } else {
            None
        }
    }

    /// `in6_ifindex` (host-order u16 in `insi_v6`) is the local scope id. The
    /// peer's scope stays zero because this table does not report one, so a
    /// destination parsed from a dialled address still matches exactly.
    fn local_scope(ini: &InSockinfo) -> u32 {
        if ini.vflag & INI_IPV6 != 0 {
            u16::from_ne_bytes([ini.v6[8], ini.v6[9]]) as u32
        } else {
            0
        }
    }

    /// One socket fd becomes at most one row, with the same shape Windows
    /// reports: TCP always carries a remote address, UDP never does.
    fn rows(info: &SocketFdinfo, pid: u32) -> Vec<Conn> {
        let psi = &info.psi;
        let tcp = psi.kind == SOCKINFO_TCP && psi.protocol == IPPROTO_TCP;
        let udp = psi.kind == SOCKINFO_IN && psi.protocol == IPPROTO_UDP && psi.type_ == SOCK_DGRAM;
        if !tcp && !udp {
            return Vec::new(); // unix, kqueue, raw and other socket kinds
        }
        let ini = unsafe {
            if tcp {
                &(*(psi.proto.as_ptr() as *const TcpSockinfo)).ini
            } else {
                &*(psi.proto.as_ptr() as *const InSockinfo)
            }
        };
        let local = match socket_addr(&ini.laddr, ini.vflag, port(ini.lport), local_scope(ini)) {
            Some(addr) => addr,
            None => return Vec::new(),
        };
        let state = if tcp {
            tcp_state(unsafe { (*(psi.proto.as_ptr() as *const TcpSockinfo)).state })
        } else {
            TcpState::Unknown
        };
        let remote = if tcp {
            match socket_addr(&ini.faddr, ini.vflag, port(ini.fport), 0) {
                Some(addr) => Some(addr),
                None => return Vec::new(),
            }
        } else {
            None
        };
        vec![Conn {
            proto: if tcp { Proto::Tcp } else { Proto::Udp },
            local,
            remote,
            state,
            pid,
            process: None,
        }]
    }

    /// proc_listpids returns a byte count. The second call gets a little slack
    /// so a process spawned between the two calls cannot truncate the list.
    fn pids() -> Vec<u32> {
        unsafe {
            let bytes = libc::proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0);
            if bytes <= 0 {
                return Vec::new();
            }
            let mut buf = vec![0i32; bytes as usize / 4 + 16];
            let n = libc::proc_listpids(
                PROC_ALL_PIDS,
                0,
                buf.as_mut_ptr().cast(),
                (buf.len() * 4) as c_int,
            );
            if n <= 0 {
                return Vec::new();
            }
            buf[..(n as usize / 4).min(buf.len())]
                .iter()
                .filter_map(|&pid| u32::try_from(pid).ok())
                .collect()
        }
    }

    fn socket_fds(pid: u32) -> Option<Vec<c_int>> {
        unsafe {
            let bytes =
                libc::proc_pidinfo(pid as c_int, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0);
            if bytes <= 0 {
                return None;
            }
            let unit = std::mem::size_of::<proc_fdinfo>();
            let mut buf = vec![std::mem::zeroed::<proc_fdinfo>(); bytes as usize / unit + 16];
            let n = libc::proc_pidinfo(
                pid as c_int,
                PROC_PIDLISTFDS,
                0,
                buf.as_mut_ptr().cast(),
                (buf.len() * unit) as c_int,
            );
            if n <= 0 {
                return None;
            }
            Some(
                buf[..(n as usize / unit).min(buf.len())]
                    .iter()
                    .filter(|fd| fd.proc_fdtype as c_int == libc::PROX_FDTYPE_SOCKET)
                    .map(|fd| fd.proc_fd)
                    .collect(),
            )
        }
    }

    fn socket_info(pid: u32, fd: c_int) -> Option<SocketFdinfo> {
        let mut info: SocketFdinfo = unsafe { std::mem::zeroed() };
        let n = unsafe {
            libc::proc_pidfdinfo(
                pid as c_int,
                fd,
                PROC_PIDFDSOCKETINFO,
                &mut info as *mut SocketFdinfo as *mut c_void,
                std::mem::size_of::<SocketFdinfo>() as c_int,
            )
        };
        (n as usize >= std::mem::size_of::<SocketFdinfo>()).then_some(info)
    }

    fn process_path(pid: u32) -> Option<Arc<str>> {
        let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let n =
            unsafe { libc::proc_pidpath(pid as c_int, buf.as_mut_ptr().cast(), buf.len() as u32) };
        (n > 0).then(|| Arc::from(String::from_utf8_lossy(&buf[..n as usize]).into_owned()))
    }

    pub fn snapshot() -> Vec<Conn> {
        let mut out = Vec::new();
        // One process-path lookup per pid, not per row: the table is refreshed
        // on every flow and a browser can hold hundreds of sockets.
        let mut paths: HashMap<u32, Option<Arc<str>>> = HashMap::new();
        for pid in pids() {
            // A pid that exited, or belongs to another user without root,
            // simply cannot be inspected: skip it and keep the rest of the
            // table rather than returning nothing at all.
            let fds = match socket_fds(pid) {
                Some(fds) => fds,
                None => continue,
            };
            for fd in fds {
                let info = match socket_info(pid, fd) {
                    Some(info) => info,
                    None => continue, // fd closed between list and query
                };
                for mut row in rows(&info, pid) {
                    row.process = paths
                        .entry(pid)
                        .or_insert_with(|| process_path(pid))
                        .clone();
                    out.push(row);
                }
            }
        }
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::mem::{offset_of, size_of};

        #[test]
        fn struct_layout_matches_sys_proc_info_h() {
            assert_eq!(size_of::<SocketFdinfo>(), 792);
            assert_eq!(size_of::<InSockinfo>(), 80);
            assert_eq!(size_of::<TcpSockinfo>(), 120);
            assert_eq!(offset_of!(SocketFdinfo, psi), 24);
            assert_eq!(offset_of!(SocketInfo, kind), 232);
            assert_eq!(offset_of!(SocketInfo, proto), 240);
            assert_eq!(offset_of!(InSockinfo, lport), 4);
            assert_eq!(offset_of!(InSockinfo, faddr), 32);
            assert_eq!(offset_of!(InSockinfo, laddr), 48);
            assert_eq!(offset_of!(TcpSockinfo, state), 80);
        }

        #[test]
        fn tcp_states_map_to_the_shared_enum() {
            let cases = [
                (TSI_S_CLOSED, TcpState::Closed),
                (TSI_S_LISTEN, TcpState::Listen),
                (TSI_S_SYN_SENT, TcpState::SynSent),
                (TSI_S_SYN_RECEIVED, TcpState::SynReceived),
                (TSI_S_ESTABLISHED, TcpState::Established),
                (TSI_S__CLOSE_WAIT, TcpState::CloseWait),
                (TSI_S_FIN_WAIT_1, TcpState::FinWait1),
                (TSI_S_CLOSING, TcpState::Closing),
                (TSI_S_LAST_ACK, TcpState::LastAck),
                (TSI_S_FIN_WAIT_2, TcpState::FinWait2),
                (TSI_S_TIME_WAIT, TcpState::TimeWait),
                (11, TcpState::Unknown),
                (-1, TcpState::Unknown),
            ];
            for (raw, expected) in cases {
                assert_eq!(tcp_state(raw), expected, "state {raw}");
            }
        }

        #[test]
        fn parses_ipv4_tcp_socket() {
            let mut info: SocketFdinfo = unsafe { std::mem::zeroed() };
            info.psi.kind = SOCKINFO_TCP;
            info.psi.protocol = IPPROTO_TCP;
            let tcp = unsafe { &mut *(info.psi.proto.as_mut_ptr() as *mut TcpSockinfo) };
            tcp.ini.vflag = INI_IPV4;
            tcp.ini.lport = 12345u16.swap_bytes() as c_int;
            tcp.ini.fport = 443u16.swap_bytes() as c_int;
            tcp.ini.laddr[12..16].copy_from_slice(&[127, 0, 0, 1]);
            tcp.ini.faddr[12..16].copy_from_slice(&[93, 184, 216, 1]);
            tcp.state = TSI_S_ESTABLISHED;
            assert_eq!(
                rows(&info, 42),
                vec![Conn {
                    proto: Proto::Tcp,
                    local: "127.0.0.1:12345".parse().unwrap(),
                    remote: Some("93.184.216.1:443".parse().unwrap()),
                    state: TcpState::Established,
                    pid: 42,
                    process: None,
                }]
            );
        }

        #[test]
        fn parses_ipv6_udp_socket_without_a_remote() {
            let mut info: SocketFdinfo = unsafe { std::mem::zeroed() };
            info.psi.kind = SOCKINFO_IN;
            info.psi.protocol = IPPROTO_UDP;
            info.psi.type_ = SOCK_DGRAM;
            let ini = unsafe { &mut *(info.psi.proto.as_mut_ptr() as *mut InSockinfo) };
            ini.vflag = INI_IPV6;
            ini.lport = 5353u16.swap_bytes() as c_int;
            ini.fport = 53u16.swap_bytes() as c_int; // must never leak into a UDP row
            ini.laddr
                .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            ini.faddr
                .copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            ini.v6[8..10].copy_from_slice(&7u16.to_ne_bytes());
            let row = rows(&info, 7).pop().unwrap();
            assert_eq!(row.proto, Proto::Udp);
            assert_eq!(row.local, "[2001:db8::1%7]:5353".parse().unwrap());
            assert_eq!(row.remote, None);
            assert_eq!(row.state, TcpState::Unknown);
        }

        #[test]
        fn skips_non_inet_sockets() {
            let mut info: SocketFdinfo = unsafe { std::mem::zeroed() };
            info.psi.kind = 3; // SOCKINFO_UN
            assert!(rows(&info, 9).is_empty());
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod mac_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn snapshot_shows_own_live_sockets() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let listener6 = std::net::TcpListener::bind("[::1]:0").unwrap();
        let addr6 = listener6.local_addr().unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp.local_addr().unwrap();
        client.write_all(b"x").unwrap();

        let conns = snapshot();
        assert!(
            !conns.is_empty(),
            "no sockets at all while our own are open"
        );
        let me = std::process::id();
        let mine: Vec<_> = conns.iter().filter(|c| c.pid == me).collect();
        eprintln!("expected listener: {addr:?}");
        for row in mine.iter().take(5) {
            eprintln!("{row:?}");
        }
        assert!(
            mine.iter()
                .any(|c| c.state == TcpState::Listen && c.local == addr),
            "own listener missing from own rows: {mine:?}"
        );
        assert!(
            mine.iter()
                .any(|c| c.state == TcpState::Listen && c.local == addr6),
            "own IPv6 listener missing from own rows: {mine:?}"
        );
        assert!(
            mine.iter()
                .any(|c| c.state == TcpState::Established && c.remote == Some(addr)),
            "own established connection missing from own rows: {mine:?}"
        );
        assert!(
            mine.iter()
                .any(|c| c.proto == Proto::Udp && c.local == udp_addr && c.remote.is_none()),
            "own UDP socket missing from own rows: {mine:?}"
        );
        assert!(
            mine.iter().any(|c| c.process.is_some()),
            "own executable path missing from own rows: {mine:?}"
        );
        drop(server);
        drop(client);
    }

    #[test]
    fn poller_caches_between_calls() {
        let p = Poller::new(Duration::from_secs(60));
        let a = p.snapshot();
        let b = p.snapshot();
        assert_eq!(a.len(), b.len());
    }

    #[test]
    #[ignore = "inspecting other users' sockets requires root"]
    fn root_snapshot_sees_other_processes() {
        let conns = snapshot();
        assert!(conns.iter().any(|c| c.pid != std::process::id()));
    }
}
/// Bytes this process has moved so far (read + write). Windows keeps the
/// counters per process, which is the only traffic signal available without a
/// driver; the delta between two samples orders the live list by activity.
/// macOS has no per-process network byte counter in libproc (the rusage
/// diskio counters measure disk, not traffic), so that arm answers `None`.
#[cfg(windows)]
pub fn io_bytes(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetProcessIoCounters, OpenProcess, IO_COUNTERS, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut counters: IO_COUNTERS = std::mem::zeroed();
        let ok = GetProcessIoCounters(handle, &mut counters) != 0;
        CloseHandle(handle);
        if ok {
            Some(counters.ReadTransferCount + counters.WriteTransferCount)
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
pub fn io_bytes(_pid: u32) -> Option<u64> {
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conn {
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub state: TcpState,
    pub pid: u32,
    pub process: Option<Arc<str>>,
}

/// Fixed-width identity of one socket row. The address family is encoded by
/// which bytes are non-zero; ports and PID stay fixed-width. This is the hash
/// key and is never duplicated in the row value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnKey {
    pub proto: Proto,
    pub local_ip: [u8; 16],
    pub local_port: u16,
    pub local_v6: bool,
    pub local_scope: u32,
    pub remote_ip: [u8; 16],
    pub remote_port: u16,
    pub remote_v6: bool,
    pub remote_scope: u32,
    pub has_remote: bool,
    pub pid: u32,
}

fn ip_key(ip: std::net::IpAddr) -> [u8; 16] {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let mut a = [0u8; 16];
            a[..4].copy_from_slice(&v4.octets());
            a
        }
        std::net::IpAddr::V6(v6) => v6.octets(),
    }
}

fn ip_from(bytes: [u8; 16], v6: bool) -> std::net::IpAddr {
    if v6 {
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(bytes))
    } else {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
    }
}

impl ConnKey {
    pub fn from_conn(c: &Conn) -> Self {
        Self {
            proto: c.proto,
            local_ip: ip_key(c.local.ip()),
            local_port: c.local.port(),
            local_v6: c.local.is_ipv6(),
            local_scope: match c.local {
                SocketAddr::V6(v6) => v6.scope_id(),
                SocketAddr::V4(_) => 0,
            },
            remote_ip: c.remote.map(|r| ip_key(r.ip())).unwrap_or([0; 16]),
            remote_port: c.remote.map(|r| r.port()).unwrap_or(0),
            remote_v6: c.remote.is_some_and(|r| r.is_ipv6()),
            remote_scope: c.remote.map_or(0, |r| match r {
                SocketAddr::V6(v6) => v6.scope_id(),
                SocketAddr::V4(_) => 0,
            }),
            has_remote: c.remote.is_some(),
            pid: c.pid,
        }
    }
}

/// The mutable part of a connection row: state and the shared process name.
/// The identity lives in [`ConnKey`], so a row does not repeat two `SocketAddr`s.
#[derive(Debug, Clone)]
pub struct CompactConn {
    pub state: TcpState,
    pub process: Option<Arc<str>>,
}

impl CompactConn {
    pub fn from_conn(c: &Conn) -> Self {
        Self { state: c.state, process: c.process.clone() }
    }

    pub fn to_conn(&self, key: &ConnKey) -> Conn {
        let local = match ip_from(key.local_ip, key.local_v6) {
            std::net::IpAddr::V6(addr) => SocketAddr::V6(std::net::SocketAddrV6::new(
                addr, key.local_port, 0, key.local_scope,
            )),
            std::net::IpAddr::V4(addr) => SocketAddr::V4(std::net::SocketAddrV4::new(
                addr, key.local_port,
            )),
        };
        let remote = key.has_remote.then(|| match ip_from(key.remote_ip, key.remote_v6) {
            std::net::IpAddr::V6(addr) => SocketAddr::V6(std::net::SocketAddrV6::new(
                addr, key.remote_port, 0, key.remote_scope,
            )),
            std::net::IpAddr::V4(addr) => {
                SocketAddr::V4(std::net::SocketAddrV4::new(addr, key.remote_port))
            }
        });
        Conn {
            proto: key.proto,
            local,
            remote,
            state: self.state,
            pid: key.pid,
            process: self.process.clone(),
        }
    }
}

impl Conn {
    /// TCP connections that can carry application payload.
    pub fn is_traffic(&self) -> bool {
        self.proto == Proto::Udp || self.state == TcpState::Established
    }

    /// Rows worth showing in a connection list. A one-shot HTTP request lives
    /// for a few milliseconds and lands in TimeWait; hiding those made short
    /// connections look like they never happened.
    pub fn is_visible(&self) -> bool {
        self.proto == Proto::Udp
            || matches!(
                self.state,
                TcpState::Established
                    | TcpState::CloseWait
                    | TcpState::LastAck
                    | TcpState::FinWait1
                    | TcpState::FinWait2
                    | TcpState::TimeWait
                    | TcpState::Closing
                    | TcpState::SynSent
            )
    }
}

/// Cached snapshotter. The table is queried per flow; a 200ms cache keeps the
/// repeated IP Helper / libproc walks from turning into a hot loop.
pub struct Poller {
    interval: Duration,
    cache: Mutex<(Instant, Arc<Vec<Conn>>)>,
}

impl Poller {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            cache: Mutex::new((Instant::now() - interval, Arc::new(Vec::new()))),
        }
    }

    /// The shared snapshot: callers that only read it do not copy the whole
    /// socket table on every tick.
    pub fn snapshot_shared(&self) -> Arc<Vec<Conn>> {
        let mut guard = self.cache.lock().expect("netinfo cache poisoned");
        if guard.0.elapsed() >= self.interval {
            let fresh = Arc::new(snapshot());
            *guard = (Instant::now(), fresh);
        }
        Arc::clone(&guard.1)
    }

    pub fn snapshot(&self) -> Vec<Conn> {
        (*self.snapshot_shared()).clone()
    }

    /// Drop the cached table when nobody is watching any more.
    pub fn clear(&self) {
        let mut guard = self.cache.lock().expect("netinfo cache poisoned");
        *guard = (Instant::now() - self.interval, Arc::new(Vec::new()));
    }
}

impl Default for Poller {
    fn default() -> Self {
        Self::new(Duration::from_millis(200))
    }
}

#[cfg(windows)]
mod imp {
    use super::{Conn, Proto, TcpState};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::sync::Arc;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// Ports are stored network-order in the low 16 bits.
    fn port(v: u32) -> u16 {
        (((v & 0xff) as u16) << 8) | (((v >> 8) & 0xff) as u16)
    }

    fn ip(v: u32) -> Ipv4Addr {
        let b = v.to_ne_bytes();
        Ipv4Addr::new(b[0], b[1], b[2], b[3])
    }

    fn aligned_buffer(size: u32) -> Vec<usize> {
        let words = (size as usize).div_ceil(std::mem::size_of::<usize>()) + 1;
        vec![0usize; words]
    }

    pub fn snapshot() -> Vec<Conn> {
        let mut out = Vec::new();
        unsafe {
            let tcp = tcp_rows();
            let udp = udp_rows();
            let tcp6 = tcp6_rows();
            let udp6 = udp6_rows();

            // One OpenProcess/QueryFullProcessImageNameW per distinct PID, not
            // per row: the table is refreshed every 200ms and can hold hundreds
            // of rows.
            let mut paths: std::collections::HashMap<u32, Option<Arc<str>>> =
                std::collections::HashMap::new();
            for row in &tcp {
                paths
                    .entry(row.dwOwningPid)
                    .or_insert_with(|| process_path(row.dwOwningPid));
            }
            for row in &udp {
                paths
                    .entry(row.dwOwningPid)
                    .or_insert_with(|| process_path(row.dwOwningPid));
            }
            for row in &tcp6 {
                paths
                    .entry(row.dwOwningPid)
                    .or_insert_with(|| process_path(row.dwOwningPid));
            }
            for row in &udp6 {
                paths
                    .entry(row.dwOwningPid)
                    .or_insert_with(|| process_path(row.dwOwningPid));
            }

            for row in tcp {
                out.push(Conn {
                    proto: Proto::Tcp,
                    local: SocketAddr::V4(SocketAddrV4::new(
                        ip(row.dwLocalAddr),
                        port(row.dwLocalPort),
                    )),
                    remote: Some(SocketAddr::V4(SocketAddrV4::new(
                        ip(row.dwRemoteAddr),
                        port(row.dwRemotePort),
                    ))),
                    state: TcpState::from_windows(row.dwState),
                    pid: row.dwOwningPid,
                    process: paths.get(&row.dwOwningPid).cloned().flatten(),
                });
            }
            for row in udp {
                out.push(Conn {
                    proto: Proto::Udp,
                    local: SocketAddr::V4(SocketAddrV4::new(
                        ip(row.dwLocalAddr),
                        port(row.dwLocalPort),
                    )),
                    remote: None,
                    state: TcpState::Unknown,
                    pid: row.dwOwningPid,
                    process: paths.get(&row.dwOwningPid).cloned().flatten(),
                });
            }
            // IPv6 rows matter: on this machine almost every browse is v6, and
            // reading only the v4 table made those flows invisible.
            for row in tcp6 {
                out.push(Conn {
                    proto: Proto::Tcp,
                    local: SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(row.ucLocalAddr),
                        port(row.dwLocalPort),
                        0,
                        row.dwLocalScopeId,
                    )),
                    remote: Some(SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(row.ucRemoteAddr),
                        port(row.dwRemotePort),
                        0,
                        row.dwRemoteScopeId,
                    ))),
                    state: TcpState::from_windows(row.dwState),
                    pid: row.dwOwningPid,
                    process: paths.get(&row.dwOwningPid).cloned().flatten(),
                });
            }
            for row in udp6 {
                out.push(Conn {
                    proto: Proto::Udp,
                    // (ip, port, flowinfo, scope_id): the zone belongs in the
                    // fourth argument, or every UDP6 row keys with scope 0.
                    local: SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(row.ucLocalAddr),
                        port(row.dwLocalPort),
                        0,
                        row.dwLocalScopeId,
                    )),
                    remote: None,
                    state: TcpState::Unknown,
                    pid: row.dwOwningPid,
                    process: paths.get(&row.dwOwningPid).cloned().flatten(),
                });
            }
        }
        out
    }

    unsafe fn tcp_rows() -> Vec<MIB_TCPROW_OWNER_PID> {
        let mut size: u32 = 0;
        let first = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if first != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return Vec::new();
        }
        let mut buf = aligned_buffer(size);
        let ret = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != 0 {
            return Vec::new();
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let n = table.dwNumEntries as usize;
        std::slice::from_raw_parts(table.table.as_ptr(), n).to_vec()
    }

    unsafe fn udp_rows() -> Vec<MIB_UDPROW_OWNER_PID> {
        let mut size: u32 = 0;
        let first = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if first != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return Vec::new();
        }
        let mut buf = aligned_buffer(size);
        let ret = GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if ret != 0 {
            return Vec::new();
        }
        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let n = table.dwNumEntries as usize;
        std::slice::from_raw_parts(table.table.as_ptr(), n).to_vec()
    }

    unsafe fn tcp6_rows() -> Vec<MIB_TCP6ROW_OWNER_PID> {
        let mut size: u32 = 0;
        let first = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if first != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return Vec::new();
        }
        let mut buf = aligned_buffer(size);
        let ret = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != 0 {
            return Vec::new();
        }
        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        let n = table.dwNumEntries as usize;
        std::slice::from_raw_parts(table.table.as_ptr(), n).to_vec()
    }

    unsafe fn udp6_rows() -> Vec<MIB_UDP6ROW_OWNER_PID> {
        let mut size: u32 = 0;
        let first = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if first != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return Vec::new();
        }
        let mut buf = aligned_buffer(size);
        let ret = GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if ret != 0 {
            return Vec::new();
        }
        let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
        let n = table.dwNumEntries as usize;
        std::slice::from_raw_parts(table.table.as_ptr(), n).to_vec()
    }

    unsafe fn process_path(pid: u32) -> Option<Arc<str>> {
        if pid == 0 {
            return None;
        }
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        Some(Arc::from(String::from_utf16_lossy(&buf[..len as usize])))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn finds_own_listener_and_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        client.write_all(b"x").unwrap();

        let me = std::process::id();
        let conns = snapshot();
        let mine: Vec<_> = conns.iter().filter(|c| c.pid == me).collect();
        assert!(
            mine.iter()
                .any(|c| c.state == TcpState::Listen && c.local == addr),
            "listener not found; got {:?}",
            mine
        );
        assert!(
            mine.iter()
                .any(|c| c.state == TcpState::Established && c.remote == Some(addr)),
            "established conn not found; got {:?}",
            mine
        );
        let any_path = mine
            .iter()
            .find_map(|c| c.process.clone())
            .unwrap_or_else(|| Arc::from(""));
        assert!(
            any_path.to_lowercase().contains("sv_netinfo"),
            "process path not resolved: {any_path}"
        );

        drop(server);
        drop(client);
    }

    #[test]
    fn poller_caches_between_calls() {
        let p = Poller::new(Duration::from_secs(60));
        let a = p.snapshot();
        let b = p.snapshot();
        assert_eq!(a.len(), b.len());
    }
    #[test]
    fn compact_conn_roundtrip_preserves_family_and_fields() {
        for (local, remote) in [
            ("203.0.113.7:5000".parse().unwrap(), Some("198.51.100.9:443".parse().unwrap())),
            ("[2001:db8::1]:5001".parse().unwrap(), Some("[2001:db8::2]:8443".parse().unwrap())),
            (
                SocketAddr::V6(std::net::SocketAddrV6::new(
                    "fe80::1".parse().unwrap(), 5002, 0, 7,
                )),
                Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                    "fe80::2".parse().unwrap(), 443, 0, 11,
                ))),
            ),
        ] {
            let c = Conn {
                proto: Proto::Tcp,
                local,
                remote,
                state: TcpState::Established,
                pid: 4242,
                process: Some(Arc::from("example.exe")),
            };
            let key = ConnKey::from_conn(&c);
            let row = CompactConn::from_conn(&c);
            let back = row.to_conn(&key);
            assert_eq!(back.local, c.local);
            assert_eq!(back.remote, c.remote);
            assert_eq!(back.state, c.state);
            assert_eq!(back.pid, c.pid);
            assert_eq!(back.process.as_deref(), c.process.as_deref());
        }
    }

}
