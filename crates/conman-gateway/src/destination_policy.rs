//! Bounded destination allowlists for provider connection attempts.
//!
//! This module approves concrete socket addresses only. Callers must connect to
//! the returned addresses directly and must not resolve the hostname again.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
};

use serde::Deserialize;
use thiserror::Error;
use url::Host;

pub const MAX_CIDRS_PER_PROTOCOL: usize = 128;
pub const MAX_DNS_NAMES_PER_PROTOCOL: usize = 256;
pub const MAX_PORTS_PER_PROTOCOL: usize = 128;
pub const MAX_DNS_ANSWERS: usize = 16;

#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum DestinationPolicyError {
    #[error("destination policy is invalid")]
    Invalid,
    #[error("destination is not permitted")]
    Denied,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawDestinationPolicy {
    pub ssh: RawProtocolPolicy,
    pub telnet: RawProtocolPolicy,
    pub rdp: RawRdpPolicy,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawProtocolPolicy {
    pub cidrs: Vec<String>,
    pub dns_names: Vec<String>,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRdpPolicy {
    pub cidrs: Vec<String>,
    pub dns_names: Vec<String>,
    pub ports: Vec<u16>,
    #[serde(default)]
    pub allow_redirects: bool,
}

#[derive(Debug, Clone)]
pub struct DestinationPolicy {
    pub ssh: ProtocolPolicy,
    pub telnet: ProtocolPolicy,
    pub rdp: RdpPolicy,
}

#[derive(Debug, Clone)]
pub struct ProtocolPolicy {
    cidrs: Vec<Cidr>,
    dns_names: HashSet<String>,
    ports: HashSet<u16>,
}

#[derive(Debug, Clone)]
pub struct RdpPolicy {
    protocol: ProtocolPolicy,
    pub allow_redirects: bool,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl DestinationPolicy {
    pub fn parse(raw: RawDestinationPolicy) -> Result<Self, DestinationPolicyError> {
        Ok(Self {
            ssh: ProtocolPolicy::parse(raw.ssh)?,
            telnet: ProtocolPolicy::parse(raw.telnet)?,
            rdp: RdpPolicy {
                protocol: ProtocolPolicy::parse(RawProtocolPolicy {
                    cidrs: raw.rdp.cidrs,
                    dns_names: raw.rdp.dns_names,
                    ports: raw.rdp.ports,
                })?,
                allow_redirects: raw.rdp.allow_redirects,
            },
        })
    }

    /// Resolve and authorize a destination, preserving resolver order while
    /// removing duplicate socket addresses. A literal host ignores `answers`.
    pub fn authorize(
        &self,
        protocol: DestinationProtocol,
        host: &str,
        port: u16,
        answers: &[IpAddr],
    ) -> Result<Vec<SocketAddr>, DestinationPolicyError> {
        match protocol {
            DestinationProtocol::Ssh => self.ssh.authorize(host, port, answers),
            DestinationProtocol::Telnet => self.telnet.authorize(host, port, answers),
            DestinationProtocol::Rdp => self.rdp.protocol.authorize(host, port, answers),
        }
    }

    pub fn rdp_redirects_allowed(&self) -> bool {
        self.rdp.allow_redirects
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum DestinationProtocol {
    Ssh,
    Telnet,
    Rdp,
}

impl ProtocolPolicy {
    fn parse(raw: RawProtocolPolicy) -> Result<Self, DestinationPolicyError> {
        if raw.cidrs.len() > MAX_CIDRS_PER_PROTOCOL
            || raw.dns_names.len() > MAX_DNS_NAMES_PER_PROTOCOL
            || raw.ports.len() > MAX_PORTS_PER_PROTOCOL
            || raw.ports.contains(&0)
        {
            return Err(DestinationPolicyError::Invalid);
        }
        let mut cidrs = Vec::with_capacity(raw.cidrs.len());
        for text in raw.cidrs {
            let cidr = Cidr::parse(&text)?;
            if cidrs.contains(&cidr) {
                return Err(DestinationPolicyError::Invalid);
            }
            cidrs.push(cidr);
        }
        let mut dns_names = HashSet::with_capacity(raw.dns_names.len());
        for name in raw.dns_names {
            let canonical = canonical_dns_name(&name)?;
            if !dns_names.insert(canonical) {
                return Err(DestinationPolicyError::Invalid);
            }
        }
        let port_count = raw.ports.len();
        let ports: HashSet<_> = raw.ports.into_iter().collect();
        if ports.len() != port_count {
            return Err(DestinationPolicyError::Invalid);
        }
        Ok(Self {
            cidrs,
            dns_names,
            ports,
        })
    }

    fn authorize(
        &self,
        host: &str,
        port: u16,
        answers: &[IpAddr],
    ) -> Result<Vec<SocketAddr>, DestinationPolicyError> {
        if port == 0 || !self.ports.contains(&port) {
            return Err(DestinationPolicyError::Denied);
        }
        let literal = parse_literal(host)?;
        let addresses = if let Some(ip) = literal {
            vec![normalize_ip(ip)]
        } else {
            let name = canonical_dns_name(host).map_err(|_| DestinationPolicyError::Denied)?;
            if !self.dns_names.contains(&name)
                || answers.is_empty()
                || answers.len() > MAX_DNS_ANSWERS
            {
                return Err(DestinationPolicyError::Denied);
            }
            answers.iter().copied().map(normalize_ip).collect()
        };

        let mut result = Vec::with_capacity(addresses.len());
        let mut seen = HashSet::with_capacity(addresses.len());
        for ip in addresses {
            if !self.address_allowed(ip) {
                return Err(DestinationPolicyError::Denied);
            }
            let addr = SocketAddr::new(ip, port);
            if seen.insert(addr) {
                result.push(addr);
            }
        }
        if result.is_empty() {
            return Err(DestinationPolicyError::Denied);
        }
        Ok(result)
    }

    fn address_allowed(&self, ip: IpAddr) -> bool {
        if ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST) {
            return false;
        }
        let special = special_range(ip);
        self.cidrs.iter().any(|cidr| {
            if !cidr.contains(ip) {
                return false;
            }
            match special {
                Some(range) => cidr.is_subset_of(range),
                None => true,
            }
        })
    }
}

impl Cidr {
    fn parse(text: &str) -> Result<Self, DestinationPolicyError> {
        let (address, prefix) = text
            .split_once('/')
            .ok_or(DestinationPolicyError::Invalid)?;
        if address.contains('/') || prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(DestinationPolicyError::Invalid);
        }
        let ip = IpAddr::from_str(address).map_err(|_| DestinationPolicyError::Invalid)?;
        let parsed_prefix: u8 = prefix
            .parse()
            .map_err(|_| DestinationPolicyError::Invalid)?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if parsed_prefix > max || !is_network_address(ip, parsed_prefix) {
            return Err(DestinationPolicyError::Invalid);
        }
        Ok(Self {
            network: ip,
            prefix: parsed_prefix,
        })
    }

    fn contains(self, candidate: IpAddr) -> bool {
        match (self.network, candidate) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                let mask = mask_v4(self.prefix);
                u32::from(network) & mask == u32::from(candidate) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                let mask = mask_v6(self.prefix);
                u128::from(network) & mask == u128::from(candidate) & mask
            }
            _ => false,
        }
    }

    fn is_subset_of(self, range: Cidr) -> bool {
        self.prefix >= range.prefix && range.contains(self.network)
    }
}

fn canonical_dns_name(value: &str) -> Result<String, DestinationPolicyError> {
    if value.is_empty() || value.len() > 253 || value.ends_with('.') || value.contains('*') {
        return Err(DestinationPolicyError::Invalid);
    }
    let Host::Domain(domain) = Host::parse(value).map_err(|_| DestinationPolicyError::Invalid)?
    else {
        return Err(DestinationPolicyError::Invalid);
    };
    if domain != value
        || !domain.is_ascii()
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(DestinationPolicyError::Invalid);
    }
    Ok(domain.to_owned())
}

fn parse_literal(value: &str) -> Result<Option<IpAddr>, DestinationPolicyError> {
    if let Ok(ip) = value.parse::<IpAddr>() {
        if let IpAddr::V4(v4) = ip
            && v4.to_string() != value
        {
            return Err(DestinationPolicyError::Denied);
        }
        return Ok(Some(ip));
    }
    if value.parse::<u32>().is_ok() || value.parse::<u128>().is_ok() {
        return Err(DestinationPolicyError::Denied);
    }
    Ok(None)
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

fn special_range(ip: IpAddr) -> Option<Cidr> {
    match ip {
        IpAddr::V4(v4) if v4.is_unspecified() => Some(cidr(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32)),
        IpAddr::V4(v4) if v4.is_loopback() => {
            Some(cidr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8))
        }
        IpAddr::V4(v4) if v4.is_link_local() => {
            Some(cidr(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16))
        }
        IpAddr::V6(v6) if v6.is_unspecified() => Some(cidr(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128)),
        IpAddr::V6(v6) if v6.is_loopback() => Some(cidr(IpAddr::V6(Ipv6Addr::LOCALHOST), 128)),
        IpAddr::V6(v6) if v6.is_unicast_link_local() => {
            Some(cidr(IpAddr::V6("fe80::".parse().expect("constant")), 10))
        }
        _ => None,
    }
}

fn cidr(network: IpAddr, prefix: u8) -> Cidr {
    Cidr { network, prefix }
}

fn is_network_address(ip: IpAddr, prefix: u8) -> bool {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) & mask_v4(prefix) == u32::from(v4),
        IpAddr::V6(v6) => u128::from(v6) & mask_v6(prefix) == u128::from(v6),
    }
}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}
fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protocol(cidrs: &[&str], names: &[&str], ports: &[u16]) -> ProtocolPolicy {
        ProtocolPolicy::parse(RawProtocolPolicy {
            cidrs: cidrs.iter().map(|value| (*value).to_owned()).collect(),
            dns_names: names.iter().map(|value| (*value).to_owned()).collect(),
            ports: ports.to_vec(),
        })
        .expect("valid policy")
    }

    #[test]
    fn validates_cidr_network_bits_ranges_limits_and_duplicates() {
        for invalid in [
            "10.0.0.1/24",
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0.0",
            "010.0.0.0/8",
        ] {
            let result = ProtocolPolicy::parse(RawProtocolPolicy {
                cidrs: vec![invalid.to_owned()],
                dns_names: vec![],
                ports: vec![22],
            });
            assert!(result.is_err(), "accepted {invalid}");
        }
        assert!(
            ProtocolPolicy::parse(RawProtocolPolicy {
                cidrs: vec!["10.0.0.0/8".into(), "10.0.0.0/8".into()],
                dns_names: vec![],
                ports: vec![22],
            })
            .is_err()
        );
        assert!(
            ProtocolPolicy::parse(RawProtocolPolicy {
                cidrs: vec![],
                dns_names: vec![],
                ports: vec![0],
            })
            .is_err()
        );
    }

    #[test]
    fn validates_exact_canonical_idna_alabels_and_duplicates() {
        for invalid in [
            "Example.com",
            "bücher.example",
            "example.com.",
            "*.example.com",
            "a..example",
        ] {
            assert!(canonical_dns_name(invalid).is_err(), "accepted {invalid}");
        }
        assert_eq!(
            canonical_dns_name("xn--bcher-kva.example").unwrap(),
            "xn--bcher-kva.example"
        );
        assert!(
            ProtocolPolicy::parse(RawProtocolPolicy {
                cidrs: vec![],
                dns_names: vec!["host.example".into(), "host.example".into()],
                ports: vec![22],
            })
            .is_err()
        );
    }

    #[test]
    fn authorizes_only_all_resolved_addresses_and_keeps_order_without_duplicates() {
        let policy = protocol(&["192.0.2.0/24"], &["host.example"], &[22]);
        let addresses = policy
            .authorize(
                "host.example",
                22,
                &[
                    "192.0.2.3".parse().unwrap(),
                    "192.0.2.2".parse().unwrap(),
                    "192.0.2.3".parse().unwrap(),
                ],
            )
            .unwrap();
        assert_eq!(
            addresses,
            vec![
                "192.0.2.3:22".parse().unwrap(),
                "192.0.2.2:22".parse().unwrap()
            ]
        );
        assert_eq!(
            policy.authorize("host.example", 23, &["192.0.2.3".parse().unwrap()]),
            Err(DestinationPolicyError::Denied)
        );
        assert_eq!(
            policy.authorize(
                "host.example",
                22,
                &[
                    "192.0.2.3".parse().unwrap(),
                    "198.51.100.2".parse().unwrap(),
                ]
            ),
            Err(DestinationPolicyError::Denied)
        );
        assert!(
            policy
                .authorize("other.example", 22, &["192.0.2.3".parse().unwrap()])
                .is_err()
        );
        assert!(policy.authorize("host.example", 22, &[]).is_err());
        let too_many: Vec<_> = (0..=MAX_DNS_ANSWERS)
            .map(|n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n as u8)))
            .collect();
        assert!(policy.authorize("host.example", 22, &too_many).is_err());
    }

    #[test]
    fn literal_ignores_resolver_answers_and_ipv4_mapped_results_are_normalized() {
        let policy = protocol(&["192.0.2.0/24"], &["unused.example"], &[22]);
        assert_eq!(
            policy
                .authorize("192.0.2.4", 22, &["198.51.100.1".parse().unwrap()])
                .unwrap(),
            vec!["192.0.2.4:22".parse().unwrap()]
        );
        let mapped = "::ffff:192.0.2.5".parse().unwrap();
        assert_eq!(
            policy.authorize("unused.example", 22, &[mapped]).unwrap(),
            vec!["192.0.2.5:22".parse().unwrap()]
        );
        assert!(policy.authorize("192.000.002.004", 22, &[]).is_err());
        assert!(policy.authorize("3221225988", 22, &[]).is_err());
    }

    #[test]
    fn broad_cidrs_do_not_enable_special_or_multicast_destinations() {
        let broad = protocol(&["0.0.0.0/0", "::/0"], &[], &[3389]);
        for address in [
            "127.0.0.1",
            "169.254.2.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "::",
        ] {
            let result = broad.authorize(address, 3389, &[]);
            assert!(result.is_err(), "accepted special address {address}");
        }
        assert!(broad.authorize("255.255.255.254", 3389, &[]).is_ok());
        let scoped = protocol(&["127.0.0.0/8", "fe80::/10"], &[], &[3389]);
        assert!(scoped.authorize("127.0.0.1", 3389, &[]).is_ok());
        assert!(scoped.authorize("fe80::1", 3389, &[]).is_ok());
    }

    #[test]
    fn rdp_redirects_are_explicit_and_use_the_same_address_policy() {
        let policy = DestinationPolicy::parse(RawDestinationPolicy {
            ssh: RawProtocolPolicy {
                cidrs: vec![],
                dns_names: vec![],
                ports: vec![],
            },
            telnet: RawProtocolPolicy {
                cidrs: vec![],
                dns_names: vec![],
                ports: vec![],
            },
            rdp: RawRdpPolicy {
                cidrs: vec!["192.0.2.0/24".into()],
                dns_names: vec![],
                ports: vec![3389],
                allow_redirects: true,
            },
        })
        .unwrap();
        assert!(policy.rdp_redirects_allowed());
        assert!(
            policy
                .authorize(DestinationProtocol::Rdp, "192.0.2.4", 3389, &[])
                .is_ok()
        );
        assert!(
            policy
                .authorize(DestinationProtocol::Rdp, "192.0.3.4", 3389, &[])
                .is_err()
        );
    }
}
