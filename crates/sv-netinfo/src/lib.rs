use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// Bytes this process has moved so far (read + write). Windows keeps the
/// counters per process, which is the only traffic signal available without a
/// driver; the delta between two samples orders the live list by activity.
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

/// Cached snapshotter. IP Helper calls are cheap but the table is usually
/// queried per flow; a 200ms cache keeps that from turning into a hot loop.
pub struct Poller {
    interval: Duration,
    cache: Mutex<(Instant, Vec<Conn>)>,
}

impl Poller {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            cache: Mutex::new((Instant::now() - interval, Vec::new())),
        }
    }

    pub fn snapshot(&self) -> Vec<Conn> {
        let mut guard = self.cache.lock().expect("netinfo cache poisoned");
        if guard.0.elapsed() >= self.interval {
            let fresh = snapshot();
            *guard = (Instant::now(), fresh);
        }
        guard.1.clone()
    }
}

impl Default for Poller {
    fn default() -> Self {
        Self::new(Duration::from_millis(200))
    }
}

#[cfg(windows)]
pub fn snapshot() -> Vec<Conn> {
    imp::snapshot()
}

#[cfg(not(windows))]
pub fn snapshot() -> Vec<Conn> {
    Vec::new()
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
                paths.entry(row.dwOwningPid).or_insert_with(|| process_path(row.dwOwningPid));
            }
            for row in &udp {
                paths.entry(row.dwOwningPid).or_insert_with(|| process_path(row.dwOwningPid));
            }
            for row in &tcp6 {
                paths.entry(row.dwOwningPid).or_insert_with(|| process_path(row.dwOwningPid));
            }
            for row in &udp6 {
                paths.entry(row.dwOwningPid).or_insert_with(|| process_path(row.dwOwningPid));
            }

            for row in tcp {
                out.push(Conn {
                    proto: Proto::Tcp,
                    local: SocketAddr::V4(SocketAddrV4::new(ip(row.dwLocalAddr), port(row.dwLocalPort))),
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
                    local: SocketAddr::V4(SocketAddrV4::new(ip(row.dwLocalAddr), port(row.dwLocalPort))),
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
                        row.dwLocalScopeId,
                        0,
                    )),
                    remote: Some(SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(row.ucRemoteAddr),
                        port(row.dwRemotePort),
                        row.dwRemoteScopeId,
                        0,
                    ))),
                    state: TcpState::from_windows(row.dwState),
                    pid: row.dwOwningPid,
                    process: paths.get(&row.dwOwningPid).cloned().flatten(),
                });
            }
            for row in udp6 {
                out.push(Conn {
                    proto: Proto::Udp,
                    local: SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(row.ucLocalAddr),
                        port(row.dwLocalPort),
                        row.dwLocalScopeId,
                        0,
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
            mine.iter().any(|c| c.state == TcpState::Listen && c.local == addr),
            "listener not found; got {:?}",
            mine
        );
        assert!(
            mine.iter()
                .any(|c| c.state == TcpState::Established && c.remote == Some(addr)),
            "established conn not found; got {:?}",
            mine
        );
        let any_path = mine.iter().find_map(|c| c.process.clone()).unwrap_or_else(|| Arc::from(""));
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
}
