//! The machine's configured resolvers.
//!
//! `scutil --dns` prints the same resolver list SystemConfiguration holds, in a
//! fixed `key : value` shape, so the parse below is a column read and not a
//! localized message parse. SCDynamicStore would avoid the spawn; it can replace
//! this function later without touching a caller.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

const SCUTIL: &str = "/usr/sbin/scutil";

/// Every nameserver the system would use, in resolver order, without repeats.
/// The scoped section repeats the global one on a single-homed machine, so the
/// de-duplication is what keeps a caller from querying the same address twice.
pub fn resolvers() -> io::Result<Vec<IpAddr>> {
    let out = Command::new(SCUTIL).arg("--dns").output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "{SCUTIL} --dns exited with {}",
            out.status
        )));
    }
    Ok(parse_scutil(&String::from_utf8_lossy(&out.stdout)))
}

/// The `nameserver[<n>] : <address>` lines of a `scutil --dns` dump.
///
/// A link-local resolver is printed with its scope (`%en0`). An `IpAddr` has no
/// field for the scope, so it is dropped: the address is what identifies the
/// resolver, and a caller that has to dial one reads the scope back from the
/// interface. `domain`, `if_index`, `flags`, `reach` and `order` lines carry no
/// address and are skipped; a value that does not parse is skipped too, so one
/// odd line cannot empty the list.
pub fn parse_scutil(text: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.lines() {
        // Split on the first colon: the value of a nameserver line is an IPv6
        // address more often than not, and only the key is colon-free.
        let Some((key, value)) = line.trim().split_once(':') else {
            continue;
        };
        if !is_nameserver_key(key.trim()) {
            continue;
        }
        let raw = value.trim();
        let bare = match raw.split_once('%') {
            Some((addr, _scope)) => addr.trim_end(),
            None => raw,
        };
        let Ok(ip) = bare.parse::<IpAddr>() else {
            continue;
        };
        if seen.insert(ip) {
            out.push(ip);
        }
    }
    out
}

/// `nameserver[0]`, and nothing else: `if_index : 6 (en0)` and a bare
/// `nameserver` are not addresses.
fn is_nameserver_key(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("nameserver[") else {
        return false;
    };
    let Some(index) = rest.strip_suffix(']') else {
        return false;
    };
    !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit())
}

/// Where a packet to one address would go: the interface it leaves by, under both
/// names the rest of the system uses for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Egress {
    /// The interface name, as `ifconfig` and `netstat` print it.
    pub dev: String,
    /// `if_nametoindex(dev)`, the form a route message carries.
    pub index: u32,
    /// The router the matched route names. `None` for an interface route; a
    /// local (the machine's own address) route repeats that address here rather
    /// than naming a router.
    pub gateway: Option<Ipv4Addr>,
}

/// Which interface would carry a packet to `addr`.
///
/// The answer is the kernel's own: an `RTM_GET` address lookup on a route socket
/// is the resolution the kernel performs before it puts a packet on a link, so
/// this reports what would happen rather than a guess over the interface list. It
/// is what makes the resolver list readable in full: an `IpAddr` cannot carry a
/// scope, so asking where a link-local resolver's traffic would go is how a caller
/// learns which interface it belongs to.
pub fn egress(addr: Ipv4Addr) -> io::Result<Egress> {
    let (index, gateway) = crate::route::egress_route(addr)?;
    Ok(Egress {
        dev: crate::route::name_of(index)?,
        index,
        gateway,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// Verbatim `/usr/sbin/scutil --dns` on the development Mac (macOS 15.6,
    /// `192.168.3.1` on `en0`). The scoped section repeats the global one.
    const SCUTIL_DNS: &str = r#"DNS configuration

resolver #1
  nameserver[0] : fe80::8a81:b9ff:fead:26f3%en0
  nameserver[1] : 192.168.3.1
  if_index : 6 (en0)
  flags    : Request A records, Request AAAA records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records, Request AAAA records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

resolver #3
  domain   : 254.169.in-addr.arpa
  options  : mdns
  timeout  : 5
  flags    : Request A records, Request AAAA records
  reach    : 0x00000000 (Not Reachable)
  order    : 300200

resolver #4
  domain   : 8.e.f.ip6.arpa
  options  : mdns
  timeout  : 5
  flags    : Request A records, Request AAAA records
  reach    : 0x00000000 (Not Reachable)
  order    : 300400

resolver #5
  domain   : 9.e.f.ip6.arpa
  options  : mdns
  timeout  : 5
  flags    : Request A records, Request AAAA records
  reach    : 0x00000000 (Not Reachable)
  order    : 300600

resolver #6
  domain   : a.e.f.ip6.arpa
  options  : mdns
  timeout  : 5
  flags    : Request A records, Request AAAA records
  reach    : 0x00000000 (Not Reachable)
  order    : 300800

resolver #7
  domain   : b.e.f.ip6.arpa
  options  : mdns
  timeout  : 5
  flags    : Request A records, Request AAAA records
  reach    : 0x00000000 (Not Reachable)
  order    : 301000

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : fe80::8a81:b9ff:fead:26f3%en0
  nameserver[1] : 192.168.3.1
  if_index : 6 (en0)
  flags    : Scoped, Request A records, Request AAAA records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
"#;

    #[test]
    fn parses_the_real_dump_in_order_without_repeats() {
        assert_eq!(
            parse_scutil(SCUTIL_DNS),
            vec![
                IpAddr::V6("fe80::8a81:b9ff:fead:26f3".parse::<Ipv6Addr>().unwrap()),
                IpAddr::V4(Ipv4Addr::new(192, 168, 3, 1)),
            ]
        );
    }

    #[test]
    fn ignores_lines_that_are_not_a_resolver() {
        let text = "\
DNS configuration\n\
\n\
resolver #1\n\
  domain   : local\n\
  if_index : 6 (en0)\n\
  flags    : Request A records\n\
  reach    : 0x00000000 (Not Reachable)\n\
  order    : 300000\n\
  nameserver : not indexed\n\
  nameserver[0] : 192.168.3.1\n\
  nameserver[1] : not-an-address\n\
  nameserver[2] : 192.168.3.1\n\
  nameserver[3] : 2001:4860:4860::8888   \n\
  nameserver[4]\n\
";
        assert_eq!(
            parse_scutil(text),
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 3, 1)),
                IpAddr::V6("2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap()),
            ]
        );
    }

    /// The resolver list on this machine. What is asserted is that the spawn and
    /// parse path runs; what the network happens to hand out is not pinned.
    #[test]
    fn the_system_resolver_list_reads_on_this_machine() {
        let found = resolvers().expect("/usr/sbin/scutil --dns always runs");
        println!("system resolvers: {found:?}");
    }

    /// Where an address would go, answered by this kernel without root. Loopback
    /// has a route of its own; `203.0.113.9` is TEST-NET-3, which nothing
    /// installs, so its answer is the machine's default route — the same row
    /// `netstat -rn` prints, reached through the routing socket instead.
    #[test]
    fn egress_names_the_interface_and_its_router() {
        let loopback = egress(Ipv4Addr::LOCALHOST).expect("PF_ROUTE RTM_GET needs no root");
        assert_eq!(loopback.dev, "lo0");
        assert_eq!(loopback.index, 1);
        assert_eq!(
            loopback.gateway,
            Some(Ipv4Addr::LOCALHOST),
            "a local route names its own address, not a router"
        );

        let out = egress(Ipv4Addr::new(203, 0, 113, 9)).unwrap();
        // With a TUN capture running, that address is routed into the tun and
        // the default row still names the physical link: the two answers are
        // both correct, so the comparison only holds on an uncaptured machine.
        if out.dev.starts_with("utun") {
            return;
        }
        let default = crate::route::default_route().expect("this machine has a default route");
        assert_eq!(
            (out.index, out.dev.as_str()),
            (default.index, default.dev.as_str()),
            "egress for an unrouted address is the default route's interface"
        );
        assert_eq!(out.gateway, Some(default.gateway));
    }

    /// The pairing the engine needs to ask about: every IPv4 resolver the system
    /// lists has an interface that can reach it.
    #[test]
    fn every_system_resolver_has_an_egress_interface() {
        for resolver in resolvers().unwrap() {
            let IpAddr::V4(addr) = resolver else {
                continue;
            };
            let out = egress(addr).unwrap_or_else(|err| panic!("{addr}: {err}"));
            assert!(!out.dev.is_empty(), "{addr} leaves by some interface");
        }
    }
}
