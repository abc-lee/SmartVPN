//! Per-socket TCP telemetry for the forwarding layer's real upstream socket.
//! Windows reads `TCP_INFO_v0`; macOS reads `TCP_CONNECTION_INFO`.

use std::io;

#[cfg(windows)]
pub use std::os::windows::io::RawSocket;
#[cfg(target_os = "macos")]
pub use std::os::fd::RawFd as RawSocket;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpSample {
    pub state: u32,
    pub rtt_us: u32,
    pub bytes_in_flight: u32,
    pub bytes_retrans: u64,
    pub timeout_episodes: Option<u64>,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

pub trait TcpInfoSource: Send + Sync {
    fn sample(&self, socket: RawSocket) -> io::Result<TcpSample>;
}

#[cfg(windows)]
pub struct WindowsTcpInfo;

/// macOS `TCP_CONNECTION_INFO` sampler. Its state numbering and byte-based
/// retransmission threshold match the shared watchdog's Windows contract.
#[cfg(target_os = "macos")]
pub struct MacTcpInfo;

/// TCPSTATE_ESTABLISHED is 4 in the Windows enum.
pub fn established(sample: &TcpSample) -> bool {
    sample.state == 4 && sample.rtt_us > 0
}

/// The liveness question on its own, with no evidence requirement attached:
/// `state` is a `TCPSTATE`, so this asks only whether the socket is still an
/// open established connection. (`MIB_TCP_STATE` numbers ESTABLISHED as 5 and is
/// a different enum; `TcpSample::state` is not one of those.)
///
/// [`established`] is the blame question and keeps the `rtt_us > 0` half: a leg
/// that measured no round trip has no metric to blame a route with. The two must
/// not be collapsed — the incident's five stale sockets were ESTABLISHED with
/// `rtt_us == 0`, a keepalive-only connection whose application never put a
/// request on the wire, so a liveness test that also demanded an RTT would have
/// refused to close every one of them (§10.3, B1).
pub fn tcp_established(sample: &TcpSample) -> bool {
    sample.state == 4
}

/// `CLOSE_WAIT` in the enum `TcpSample::state` carries: the peer sent FIN and
/// this side has not closed. Darwin `TCPS_CLOSE_WAIT` = 5, Windows
/// `TCPSTATE_CLOSE_WAIT` = 7. The other non-ESTABLISHED states differ again and
/// are never named here; the reaper only ever asks about this one.
#[cfg(target_os = "macos")]
pub const TCPSTATE_CLOSE_WAIT: u32 = 5;
#[cfg(windows)]
pub const TCPSTATE_CLOSE_WAIT: u32 = 7;
#[cfg(not(any(windows, target_os = "macos")))]
pub const TCPSTATE_CLOSE_WAIT: u32 = u32::MAX;

/// `FIN_WAIT_1` in the same enum: Darwin `TCPS_FIN_WAIT_1` = 6, Windows
/// `TCPSTATE_FIN_WAIT_1` = 5. Used as the "closed by this side" state the
/// reaper leaves to the copy loop.
#[cfg(target_os = "macos")]
pub const TCPSTATE_FIN_WAIT_1: u32 = 6;
#[cfg(windows)]
pub const TCPSTATE_FIN_WAIT_1: u32 = 5;
#[cfg(not(any(windows, target_os = "macos")))]
pub const TCPSTATE_FIN_WAIT_1: u32 = u32::MAX - 1;

/// Whether the superseded-flow reaper may close a socket in `state`: still
/// `ESTABLISHED` (4, the same number in both enums) or `CLOSE_WAIT` (peer
/// closed, this side has not). Every other state belongs to the copy loop to
/// finish on its own.
pub fn tcp_reapable(state: u32) -> bool {
    state == 4 || state == TCPSTATE_CLOSE_WAIT
}

#[cfg(windows)]
impl TcpInfoSource for WindowsTcpInfo {
    fn sample(&self, socket: RawSocket) -> io::Result<TcpSample> {
        use std::mem::size_of;
        use windows_sys::Win32::Networking::WinSock::{
            SIO_TCP_INFO, TCP_INFO_v0, WSAIoctl,
        };

        let mut version: u32 = 0;
        let mut info: TCP_INFO_v0 = unsafe { std::mem::zeroed() };
        let mut returned: u32 = 0;
        let rc = unsafe {
            WSAIoctl(
                socket as _,
                SIO_TCP_INFO,
                &mut version as *mut _ as *mut _,
                size_of::<u32>() as u32,
                &mut info as *mut _ as *mut _,
                size_of::<TCP_INFO_v0>() as u32,
                &mut returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(TcpSample {
            state: info.State as u32,
            rtt_us: info.RttUs,
            bytes_in_flight: info.BytesInFlight,
            bytes_retrans: info.BytesRetrans as u64,
            bytes_in: info.BytesIn,
            bytes_out: info.BytesOut,
            timeout_episodes: Some(info.TimeoutEpisodes as u64),
        })
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use super::{MacTcpInfo, RawSocket, TcpInfoSource, TcpSample};
    use std::io;
    use std::mem::size_of;

    /// `struct tcp_connection_info` from `<netinet/tcp.h>`, mirrored field for
    /// field. `pad1` and the TFO bitfield storage are named so every following
    /// offset is checked, not merely the fields this sampler happens to read.
    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    struct TcpConnectionInfo {
        tcpi_state: u8,
        tcpi_snd_wscale: u8,
        tcpi_rcv_wscale: u8,
        pad1: u8,
        tcpi_options: u32,
        tcpi_flags: u32,
        tcpi_rto: u32,
        tcpi_maxseg: u32,
        tcpi_snd_ssthresh: u32,
        tcpi_snd_cwnd: u32,
        tcpi_snd_wnd: u32,
        tcpi_snd_sbbytes: u32,
        tcpi_rcv_wnd: u32,
        tcpi_rttcur: u32,
        tcpi_srtt: u32,
        tcpi_rttvar: u32,
        tcpi_tfo: u32,
        tcpi_txpackets: u64,
        tcpi_txbytes: u64,
        tcpi_txretransmitbytes: u64,
        tcpi_rxpackets: u64,
        tcpi_rxbytes: u64,
        tcpi_rxoutoforderbytes: u64,
        tcpi_txretransmitpackets: u64,
    }

    fn convert(info: &TcpConnectionInfo) -> TcpSample {
        TcpSample {
            // TCPS_ESTABLISHED is 4 on both Darwin and Windows.
            state: u32::from(info.tcpi_state),
            // Darwin's smoothed RTT is whole milliseconds.
            rtt_us: info.tcpi_srtt.saturating_mul(1000),
            bytes_in_flight: info.tcpi_snd_sbbytes,
            bytes_retrans: info.tcpi_txretransmitbytes,
            // Darwin exposes no cumulative timeout-episode counter.
            timeout_episodes: None,
            bytes_in: info.tcpi_rxbytes,
            bytes_out: info.tcpi_txbytes,
        }
    }

    impl TcpInfoSource for MacTcpInfo {
        fn sample(&self, socket: RawSocket) -> io::Result<TcpSample> {
            let mut info: TcpConnectionInfo = unsafe { std::mem::zeroed() };
            let mut len = size_of::<TcpConnectionInfo>() as libc::socklen_t;
            // SAFETY: the kernel gets a live struct and may write at most `len`
            // bytes into it; all mirrored fields are plain integers.
            let rc = unsafe {
                libc::getsockopt(
                    socket,
                    libc::IPPROTO_TCP,
                    libc::TCP_CONNECTION_INFO,
                    (&mut info as *mut TcpConnectionInfo).cast(),
                    &mut len,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                return if err.raw_os_error() == Some(libc::ENOPROTOOPT) {
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "TCP_CONNECTION_INFO is not implemented by this kernel",
                    ))
                } else {
                    Err(err)
                };
            }
            if len < size_of::<TcpConnectionInfo>() as libc::socklen_t {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "TCP_CONNECTION_INFO answered with a shorter structure than this build knows",
                ));
            }
            Ok(convert(&info))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::mem::offset_of;
        use std::net::{TcpListener, TcpStream};
        use std::time::{Duration, Instant};

        #[test]
        fn tcp_connection_info_layout_matches_the_sdk() {
            // Measured with clang against this machine's
            // /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/netinet/tcp.h.
            assert_eq!(size_of::<TcpConnectionInfo>(), 112);
            assert_eq!(std::mem::align_of::<TcpConnectionInfo>(), 8);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_state), 0);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_snd_wscale), 1);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_rcv_wscale), 2);
            assert_eq!(offset_of!(TcpConnectionInfo, pad1), 3);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_options), 4);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_flags), 8);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_rto), 12);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_maxseg), 16);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_snd_ssthresh), 20);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_snd_cwnd), 24);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_snd_wnd), 28);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_snd_sbbytes), 32);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_rcv_wnd), 36);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_rttcur), 40);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_srtt), 44);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_rttvar), 48);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_tfo), 52);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_txpackets), 56);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_txbytes), 64);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_txretransmitbytes), 72);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_rxpackets), 80);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_rxbytes), 88);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_rxoutoforderbytes), 96);
            assert_eq!(offset_of!(TcpConnectionInfo, tcpi_txretransmitpackets), 104);
        }

        #[test]
        fn conversion_uses_retransmitted_bytes_and_keeps_absence() {
            let mut info: TcpConnectionInfo = unsafe { std::mem::zeroed() };
            info.tcpi_state = 4;
            info.tcpi_srtt = 12;
            info.tcpi_snd_sbbytes = 8_192;
            info.tcpi_txretransmitbytes = 4_096;
            info.tcpi_txretransmitpackets = 7;
            info.tcpi_rxbytes = 100;
            info.tcpi_txbytes = 200;
            let sample = convert(&info);
            assert_eq!(sample.state, 4);
            assert_eq!(sample.rtt_us, 12_000);
            assert_eq!(sample.bytes_in_flight, 8_192);
            assert_eq!(sample.bytes_retrans, 4_096);
            assert_eq!(sample.timeout_episodes, None);
            assert_eq!((sample.bytes_in, sample.bytes_out), (100, 200));
        }

        #[test]
        fn live_loopback_sampler_reports_rtt_and_growing_bytes() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let mut client = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
            client.set_nodelay(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut server = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "loopback accept timed out");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("loopback accept failed: {e}"),
                }
            };
            server.set_nonblocking(false).unwrap();
            server.set_nodelay(true).unwrap();

            let sampler = MacTcpInfo;
            let sample_ready = |stream: &TcpStream| {
                let ready_by = Instant::now() + Duration::from_secs(2);
                loop {
                    match sampler.sample(stream.as_raw_fd()) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < ready_by, "TCP_CONNECTION_INFO stayed not-ready");
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        other => return other.unwrap(),
                    }
                }
            };
            let mut first = None;
            for attempt in 0..100 {
                client.write_all(&[attempt as u8]).unwrap();
                let mut byte = [0; 1];
                server.read_exact(&mut byte).unwrap();
                std::thread::sleep(Duration::from_millis(20));
                let sample = sample_ready(&server);
                if sample.rtt_us > 0 {
                    first = Some(sample);
                    break;
                }
            }
            let first = first.expect("a loopback request/ack must produce a nonzero srtt");
            let _retransmitted_bytes: u64 = first.bytes_retrans;

            let request = [0x5a; 32];
            client.write_all(&request).unwrap();
            let mut received = [0; 32];
            server.read_exact(&mut received).unwrap();
            server.write_all(&request).unwrap();
            client.read_exact(&mut received).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            let second = sample_ready(&server);
            assert!(second.rtt_us > 0);
            assert!(second.bytes_out > first.bytes_out);
            assert!(second.bytes_in > first.bytes_in);
            println!(
                "live TCP_CONNECTION_INFO: srtt={}us ({}ms), retrans_bytes={}, tx_delta={}, rx_delta={}",
                second.rtt_us,
                second.rtt_us / 1000,
                second.bytes_retrans,
                second.bytes_out - first.bytes_out,
                second.bytes_in - first.bytes_in,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(TcpSample);
    impl TcpInfoSource for Fake {
        fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
            Ok(self.0)
        }
    }

    #[test]
    fn a_sample_round_trips_through_the_source_trait() {
        let s = TcpSample {
            state: 4,
            rtt_us: 12_000,
            bytes_in_flight: 4096,
            bytes_retrans: 2,
            timeout_episodes: Some(1),
            bytes_in: 100,
            bytes_out: 200,
        };
        let got = Fake(s).sample(0).unwrap();
        assert_eq!(got, s);
        assert!(established(&got));
    }

    #[test]
    fn non_established_is_not_a_metric_sample() {
        let s = TcpSample { state: 1, ..Default::default() };
        assert!(!established(&s));
    }

    /// §10.3 (B1): the two questions are not the same question, and the grace
    /// pool asks the one that carries no RTT requirement.
    #[test]
    fn liveness_is_the_tcp_state_alone() {
        // The incident's shape: ESTABLISHED, and no measured round trip because
        // the app never put a request on the wire.
        let idle = TcpSample { state: 4, rtt_us: 0, ..Default::default() };
        assert!(tcp_established(&idle), "an idle socket that never measured an RTT is still a socket");
        assert!(!established(&idle), "while the blame path still needs a measurement");

        let measured = TcpSample { state: 4, rtt_us: 12_000, ..Default::default() };
        assert!(tcp_established(&measured) && established(&measured));

        // 5 is `TCPSTATE_FIN_WAIT_1` for the enum this field holds. `MIB_TCP_STATE`
        // numbers ESTABLISHED as 5, and it is **not** what `TcpSample::state`
        // carries, so the constant must not be "corrected" to match it.
        let closing = TcpSample { state: 5, rtt_us: 12_000, ..Default::default() };
        assert!(!tcp_established(&closing) && !established(&closing));
    }

    #[test]
    fn reapable_is_established_or_close_wait() {
        assert!(tcp_reapable(4), "ESTABLISHED is always reapable");
        assert!(tcp_reapable(TCPSTATE_CLOSE_WAIT), "the peer-closed state is the defect's shape");
        assert!(!tcp_reapable(0), "CLOSED has no socket to close");
        assert!(
            !tcp_reapable(TCPSTATE_FIN_WAIT_1),
            "a half-closed-by-us socket is left to its own copy loop",
        );
        assert!(!tcp_reapable(1) && !tcp_reapable(10), "other states are not reapable");
    }
}
