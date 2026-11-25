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
}
