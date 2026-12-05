//! Keeping to private networks ([`crate::Limits::private_only`]).
//!
//! A cloud on the same private network as the mail server may be reached
//! over plain `http` (`http://hearth:8080/...` between two containers).
//! The bridge sends people's own passwords, so that is only safe while the
//! requests really stay on that network. Saying so in a setting is not
//! enough: a mistyped name, or a name whose DNS answer changes, would send
//! the passwords in clear to wherever it points. So the client itself only
//! connects to private addresses: [`is_private`] says which those are, and
//! [`PrivateResolver`] drops every other answer of a name lookup.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// Whether `address` is on a private network: loopback, the private IPv4
/// ranges (RFC 1918), link-local, the shared range overlay networks and
/// carrier NAT use (100.64.0.0/10, RFC 6598), IPv6 unique local addresses
/// (fc00::/7), or one of those written as an IPv4-mapped IPv6 address.
pub fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_private_v4(v4),
            None => {
                let first = v6.segments()[0];
                v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
            }
        },
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    v4.is_loopback() || v4.is_private() || v4.is_link_local() || (a == 100 && (b & 0xc0) == 64)
}

/// A name resolver that answers private addresses only. A name with none
/// fails to resolve, with an error that says why.
pub(crate) struct PrivateResolver;

impl Resolve for PrivateResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let host = name.as_str().to_owned();
            // The port is the resolver's placeholder; reqwest sets the real
            // one on each address.
            let found = tokio::net::lookup_host((host.as_str(), 0)).await?;
            let private: Vec<SocketAddr> = found.filter(|addr| is_private(addr.ip())).collect();
            if private.is_empty() {
                return Err(format!("{host} has no address on a private network").into());
            }
            Ok(Box::new(private.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_public_addresses() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.9",
            "172.31.255.1",
            "192.168.1.20",
            "169.254.3.4",
            "100.64.0.1",
            "100.127.255.254",
            "::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_private(private.parse().unwrap()), "{private}");
        }
        for public in [
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "192.169.0.1",
            "2001:db8::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_private(public.parse().unwrap()), "{public}");
        }
    }
}
