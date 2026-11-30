//! The packet interface the forwarding path reads and writes.
//!
//! The relay talks to this trait instead of a concrete device, so the data path
//! can be driven by a queue of canned packets in tests and by the platform's
//! virtual NIC in production. Payloads are whole IP packets with no framing
//! header: a reader strips whatever the OS wraps around them.

/// One packet-level virtual interface.
pub trait TunDevice: Send {
    /// One complete IP packet, no framing header. Blocks per the caller's mode.
    fn receive(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
    /// Writes one IP packet; `packet[0] >> 4` says which family it is.
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()>;
    fn mtu(&self) -> usize;
    fn name(&self) -> &str;
    fn index(&self) -> Option<u32>;
}

/// The utun implementation lives here rather than in `sv-os-mac`, which must
/// not depend on this crate: a trait local to `sv-net` may be implemented for a
/// foreign type, the reverse would be a cycle.
#[cfg(target_os = "macos")]
impl TunDevice for sv_os_mac::tun::Utun {
    fn receive(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // `read_packet` already strips the 4-byte family header and returns the
        // payload length.
        Ok(self.read_packet(buf)?.1)
    }

    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        let family = sv_os_mac::tun::family_of(packet).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "not an IPv4/IPv6 packet")
        })?;
        self.write_packet(family, packet)
    }

    fn mtu(&self) -> usize {
        // Matches the MTU `Utun::configure` writes, so the userspace stack never
        // emits a frame the interface must fragment.
        1280
    }

    fn name(&self) -> &str {
        sv_os_mac::tun::Utun::name(self)
    }

    fn index(&self) -> Option<u32> {
        self.ifindex().ok()
    }
}

/// A device with no OS underneath: packets go in the queue, out the sent log.
#[cfg(test)]
#[derive(Default)]
pub struct FakeTun {
    queue: std::collections::VecDeque<Vec<u8>>,
    sent: Vec<Vec<u8>>,
}

#[cfg(test)]
impl TunDevice for FakeTun {
    fn receive(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let packet = self.queue.pop_front().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::WouldBlock, "no queued packet")
        })?;
        if packet.len() > buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "queued packet does not fit the caller's buffer",
            ));
        }
        buf[..packet.len()].copy_from_slice(&packet);
        Ok(packet.len())
    }

    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        self.sent.push(packet.to_vec());
        Ok(())
    }

    fn mtu(&self) -> usize {
        1500
    }

    fn name(&self) -> &str {
        "fake0"
    }

    fn index(&self) -> Option<u32> {
        Some(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_queued_packet_comes_back_verbatim() {
        let packet: Vec<u8> = vec![0x45, 0x00, 0x00, 0x1b, 0x01, 0x02, 0x03, 0x04];
        let mut tun = FakeTun::default();
        tun.queue.push_back(packet.clone());
        let mut buf = [0u8; 2048];
        let read = tun.receive(&mut buf).unwrap();
        assert_eq!(read, packet.len());
        assert_eq!(&buf[..read], &packet[..]);
    }

    #[test]
    fn send_records_exactly_the_bytes_given() {
        let packet: Vec<u8> = vec![0x60, 0x00, 0x00, 0x00, 0xaa, 0xbb];
        let mut tun = FakeTun::default();
        tun.send(&packet).unwrap();
        assert_eq!(tun.sent, vec![packet]);
    }
}
