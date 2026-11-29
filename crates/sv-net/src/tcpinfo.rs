//! Windows TCP_INFO_v0 sampling. The relay is the TCP endpoint, so this is
//! the only honest source of upstream RTT/retransmit/in-flight numbers.

use std::io;

#[cfg(windows)]
use std::os::windows::io::RawSocket;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpSample {
    pub state: u32,
    pub rtt_us: u32,
    pub bytes_in_flight: u32,
    pub bytes_retrans: u64,
    pub timeout_episodes: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

pub trait TcpInfoSource: Send + Sync {
    fn sample(&self, socket: RawSocket) -> io::Result<TcpSample>;
}

pub struct WindowsTcpInfo;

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
            timeout_episodes: info.TimeoutEpisodes as u64,
            bytes_in: info.BytesIn,
            bytes_out: info.BytesOut,
        })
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
            timeout_episodes: 1,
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
}
