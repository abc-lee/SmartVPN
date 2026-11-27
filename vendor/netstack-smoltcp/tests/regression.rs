//! Regression tests that reproduce the bugs found in the static analysis.

use std::time::Duration;

use etherparse::{IpNumber, Ipv4Header, TcpHeader, UdpHeader};
use futures::{SinkExt, StreamExt};
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

use netstack_smoltcp::StackBuilder;

fn make_tcp_syn(src_ip: [u8; 4], src_port: u16, dst_ip: [u8; 4], dst_port: u16, seq: u32) -> Vec<u8> {
    let mut tcp = TcpHeader::new(src_port, dst_port, seq, 65535);
    tcp.syn = true;
    let ip = Ipv4Header::new(
        tcp.header_len() as u16,
        64,
        IpNumber::TCP,
        src_ip,
        dst_ip,
    )
    .unwrap();
    tcp.checksum = tcp.calc_checksum_ipv4(&ip, &[]).unwrap();
    let mut buf = Vec::with_capacity(ip.header_len() + tcp.header_len());
    ip.write(&mut buf).unwrap();
    tcp.write(&mut buf).unwrap();
    buf
}

/// A retransmitted SYN must be delivered to the socket that already owns the
/// 4-tuple, not allocate a second socket plus four 64 KiB buffers. Before the
/// fix, the second SYN produced a second `TcpStream`; the duplicate socket then
/// sat in LISTEN forever because smoltcp has no timeout for LISTEN.
#[tokio::test(flavor = "current_thread")]
async fn duplicate_syn_yields_one_tcp_stream() {
    let (mut stack, runner, _udp, listener) = StackBuilder::default()
        .enable_tcp(true)
        .tcp_buffer_size(16)
        .tcp_recv_buffer_size(1024)
        .tcp_send_buffer_size(1024)
        .build()
        .unwrap();
    let mut listener = listener.expect("tcp listener");
    let runner = tokio::spawn(runner.expect("tcp runner"));

    let syn = make_tcp_syn([10, 0, 0, 1], 40000, [203, 0, 113, 9], 443, 1000);
    stack.send(syn.clone()).await.unwrap();
    stack.send(syn).await.unwrap();

    let first = timeout(Duration::from_millis(500), listener.next())
        .await
        .expect("first SYN should open a stream")
        .expect("listener stays open");
    assert_eq!(first.0.local_addr().port(), 40000);

    let second = timeout(Duration::from_millis(100), listener.next()).await;
    assert!(
        second.is_err(),
        "duplicate SYN created a second socket/stream; the resident socket leaked"
    );

    drop(first);
    runner.abort();
}

/// A SYN that never completes the handshake must be reclaimed at the
/// half-open deadline instead of pinning four 64 KiB buffers for two hours.
#[tokio::test(flavor = "current_thread")]
async fn half_open_socket_is_reaped() {
    let (mut stack, runner, _udp, listener) = StackBuilder::default()
        .enable_tcp(true)
        .tcp_buffer_size(16)
        .tcp_recv_buffer_size(1024)
        .tcp_send_buffer_size(1024)
        .half_open_timeout(Duration::from_millis(50))
        .build()
        .unwrap();
    let mut listener = listener.expect("tcp listener");
    let runner = tokio::spawn(runner.expect("tcp runner"));

    let syn = make_tcp_syn([10, 0, 0, 1], 40001, [203, 0, 113, 9], 443, 2000);
    stack.send(syn).await.unwrap();
    let (mut stream, _, _) = timeout(Duration::from_millis(500), listener.next())
        .await
        .expect("SYN should open a stream")
        .expect("listener stays open");

    let mut byte = [0u8; 1];
    let read = timeout(Duration::from_millis(400), stream.read(&mut byte)).await;
    assert!(
        matches!(read, Ok(Ok(0))),
        "half-open stream was not reaped: {read:?}"
    );

    runner.abort();
}

/// The resident-socket cap is enforced before allocation, not after the
/// listener has already queued an unbounded stream.
#[tokio::test(flavor = "current_thread")]
async fn resident_sockets_are_capped() {
    const CAP: usize = 8;
    let (mut stack, runner, _udp, listener) = StackBuilder::default()
        .enable_tcp(true)
        .tcp_buffer_size(32)
        .tcp_recv_buffer_size(1024)
        .tcp_send_buffer_size(1024)
        .max_resident_sockets(CAP)
        .build()
        .unwrap();
    let mut listener = listener.expect("tcp listener");
    let runner = tokio::spawn(runner.expect("tcp runner"));

    for port in 0..(CAP as u16 * 2) {
        let syn = make_tcp_syn(
            [10, 0, 0, 1],
            41000 + port,
            [203, 0, 113, 9],
            443,
            3000 + port as u32,
        );
        stack.send(syn).await.unwrap();
    }

    let mut seen = 0;
    while timeout(Duration::from_millis(500), listener.next())
        .await
        .is_ok()
    {
        seen += 1;
    }
    assert_eq!(seen, CAP, "resident socket cap was not enforced");

    runner.abort();
}

fn make_udp_ipv4(
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_hdr = UdpHeader::with_ipv4_checksum(
        src_port,
        dst_port,
        &Ipv4Header::new(
            (UdpHeader::LEN + payload.len()) as u16,
            64,
            IpNumber::UDP,
            src_ip,
            dst_ip,
        )
        .unwrap(),
        payload,
    )
    .unwrap();

    let ip_hdr = Ipv4Header::new(
        (UdpHeader::LEN + payload.len()) as u16,
        64,
        IpNumber::UDP,
        src_ip,
        dst_ip,
    )
    .unwrap();

    let mut buf = Vec::with_capacity(Ipv4Header::MIN_LEN + UdpHeader::LEN + payload.len());
    ip_hdr.write(&mut buf).unwrap();
    udp_hdr.write(&mut buf).unwrap();
    buf.extend_from_slice(payload);
    buf
}

/// before(include) a15e0b72bfc72cb032e67138070da01e325d66f8
/// sink_buf is used in `Stack` to hold a slot for sending any pkt
///
/// the original assumption is that the `poll_ready` -> `start_send` -> `poll_flush`
/// are called sequentially so the slot could be reused and will never get blocked.
///
/// but once the user calls `send_all` on `Stack`, which will not immediate flush the pkt(call `poll_flush`),
/// then `sink_buf` is could be Some(pkt), then it will trigger `Poll::Pending` branch in `Stack::poll_ready`,
/// who did not register the waker correctly, so it will got hanged forever.
#[tokio::test(flavor = "current_thread")]
async fn bug1_poll_ready_waker_registered_via_send_all() {
    let (mut stack, _runner, _udp_socket, _tcp) = StackBuilder::default()
        .enable_udp(true)
        .udp_buffer_size(64)
        .stack_buffer_size(64)
        .build()
        .unwrap();

    let pkt1 = make_udp_ipv4([1, 2, 3, 4], 1111, [5, 6, 7, 8], 9999, b"first");
    let pkt2 = make_udp_ipv4([1, 2, 3, 4], 1111, [5, 6, 7, 8], 9999, b"second");

    let mut stream = futures::stream::iter([Ok(pkt1), Ok(pkt2)]);

    let result = timeout(Duration::from_secs(1), stack.send_all(&mut stream)).await;
    // should be ok after the fix
    assert!(result.is_ok());
}
