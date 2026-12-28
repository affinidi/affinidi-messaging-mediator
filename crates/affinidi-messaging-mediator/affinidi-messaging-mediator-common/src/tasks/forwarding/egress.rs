//! The egress policy for forwarding: which next-hop endpoints this mediator
//! sends to.
//!
//! One policy, applied twice. The mediator vets an advertised endpoint when it
//! decides where a forward goes, so an internal target is refused before
//! anything is queued. The forwarding processor vets it again when it sends,
//! and its resolver checks what the name resolves to then: an answer can
//! change between the two.

use affinidi_net_guard::{Cidr, EgressError, EgressPolicy};
use serde::{Deserialize, Deserializer, Serializer};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The private blocks an allowed range must sit inside: RFC 1918, carrier-grade
/// NAT (`100.64.0.0/10`, common for Kubernetes node ranges) and IPv6
/// unique-local (`fc00::/7`).
const MESH_BLOCKS: [(IpAddr, u8); 5] = [
    (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10),
    (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
];

/// Cloud-metadata addresses inside [`MESH_BLOCKS`]. net-guard never re-admits
/// link-local (`169.254.169.254`, `fe80::/10`) through a range, but these two
/// sit in blocks it does re-admit: Alibaba Cloud's in carrier-grade NAT and
/// AWS's IPv6 IMDS in unique-local space.
const METADATA_IN_MESH_BLOCKS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
];

/// Whether `cidr` is acceptable as an allowed mesh range: inside one of the
/// private blocks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
/// `100.64.0.0/10`, `fc00::/7`), and covering no cloud-metadata address. That
/// rules out `0.0.0.0/0`, `::/0`, public space, IPv4-mapped and NAT64 forms, and a
/// range such as `fd00::/8` or `100.64.0.0/10` that would re-admit metadata.
///
/// # Errors
///
/// Why the range is refused.
pub fn check_mesh_range(cidr: &Cidr) -> Result<(), String> {
    let network = cidr.network();
    let inside_private_block = MESH_BLOCKS.iter().any(|&(block, len)| {
        network.is_ipv4() == block.is_ipv4()
            && cidr.prefix_len() >= len
            && Cidr::new(block, len).is_ok_and(|block| block.contains(network))
    });
    if !inside_private_block {
        return Err(format!(
            "{cidr} is not inside a private block (10.0.0.0/8, 172.16.0.0/12, \
             192.168.0.0/16, 100.64.0.0/10 or fc00::/7)"
        ));
    }
    if let Some(metadata) = METADATA_IN_MESH_BLOCKS
        .iter()
        .find(|&&addr| addr.is_ipv4() == network.is_ipv4() && cidr.contains(addr))
    {
        return Err(format!(
            "{cidr} covers the cloud-metadata address {metadata}; list narrower ranges"
        ));
    }
    Ok(())
}

/// The forwarding egress policy: `https`/`wss` only, globally routable
/// addresses only, no special-use names.
///
/// `allowed_cidrs` (`processors.forwarding.egress_allowed_cidrs`) re-admits
/// private ranges for a deployment whose peer mediators sit on an internal
/// network. Each range must pass [`check_mesh_range`]: inside a private block
/// and covering no cloud-metadata address. net-guard itself never re-admits
/// loopback, link-local, unspecified, multicast or broadcast addresses.
/// It also leaves the scheme and special-use name rules in place: a mesh peer
/// is still reached over `https`/`wss`, by an address or an ordinary DNS name
/// (not `*.internal`, `*.local` or a single label). Empty, the default, is
/// fail-closed.
///
/// A range that fails [`check_mesh_range`] is left out and logged. Config
/// loading already refuses one, so this only guards a `ForwardingConfig` built
/// in code.
///
/// Integration-test builds only (`test-clock`, the fixture-mode marker, never a
/// default and refused in a `mediator` binary) admit loopback and plaintext
/// `http`/`ws`, so the harness can forward between mediators on 127.0.0.1.
pub fn forwarding_egress_policy(allowed_cidrs: &[Cidr]) -> EgressPolicy {
    let ranges = allowed_cidrs
        .iter()
        .copied()
        .filter(|cidr| match check_mesh_range(cidr) {
            Ok(()) => true,
            Err(why) => {
                tracing::error!(
                    "forwarding egress guard: ignoring egress_allowed_cidrs entry: {why}"
                );
                false
            }
        });
    let policy = EgressPolicy::public_internet().allow_cidrs(ranges);
    #[cfg(feature = "test-clock")]
    let policy = policy.with_dev_loopback(
        affinidi_net_guard::DevLoopback::acknowledge_ssrf_protection_disabled_for_loopback(),
    );
    policy
}

/// Vet a next-hop endpoint against `policy` (from
/// [`ForwardingConfig::egress_policy`](super::ForwardingConfig::egress_policy))
/// without any I/O: scheme, userinfo, literal address class and special-use
/// names.
///
/// An address holding a control or bidirectional formatting character is
/// refused too. URL parsing drops or encodes those silently, so the policy
/// would vet a different address from the one that is queued, used as the
/// endpoint's key and shown.
///
/// # Errors
///
/// The policy's refusal, or [`EgressError::InvalidUrl`] for a URL that does
/// not parse or holds such a character.
pub fn vet_forward_endpoint(policy: &EgressPolicy, url: &str) -> Result<(), EgressError> {
    vet_endpoint(policy, url).map(|_| ())
}

/// [`vet_forward_endpoint`], returning the vetted URL for the processor to
/// send to.
pub(crate) fn vet_endpoint(
    policy: &EgressPolicy,
    url: &str,
) -> Result<affinidi_net_guard::VettedUrl, EgressError> {
    if url.chars().any(super::peer_text::alters_display) {
        return Err(EgressError::InvalidUrl(
            "contains a control or bidirectional formatting character".into(),
        ));
    }
    policy.vet(url)
}

/// Parse a comma-separated CIDR list, as `egress_allowed_cidrs` is written in
/// the mediator's all-strings TOML and its environment variable. Blank entries
/// are skipped.
///
/// # Errors
///
/// The first entry that is not a CIDR (`10.20.0.0/16`, `fd00:1234::/32`), or
/// that [`check_mesh_range`] refuses, as text naming it.
pub fn parse_egress_allowed_cidrs(raw: &str) -> Result<Vec<Cidr>, String> {
    raw.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let cidr = entry
                .parse::<Cidr>()
                .map_err(|e| format!("{entry:?} is not a CIDR range such as 10.20.0.0/16: {e}"))?;
            check_mesh_range(&cidr)?;
            Ok(cidr)
        })
        .collect()
}

/// Serde for `ForwardingConfig::egress_allowed_cidrs`: a list of CIDR strings,
/// so the standalone processor's TOML reads `["10.20.0.0/16"]` and a bad entry
/// fails the load.
pub(crate) mod cidr_list {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(cidrs: &[Cidr], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(cidrs.iter().map(ToString::to_string))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Cidr>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|entry| {
                let cidr = entry.parse::<Cidr>().map_err(|e| {
                    serde::de::Error::custom(format!(
                        "egress_allowed_cidrs: {entry:?} is not a CIDR range: {e}"
                    ))
                })?;
                check_mesh_range(&cidr).map_err(|why| {
                    serde::de::Error::custom(format!("egress_allowed_cidrs: {why}"))
                })?;
                Ok(cidr)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{forwarding_egress_policy, parse_egress_allowed_cidrs, vet_forward_endpoint};

    fn vet(allowed: &str, url: &str) -> bool {
        let cidrs = parse_egress_allowed_cidrs(allowed).expect("valid CIDRs");
        vet_forward_endpoint(&forwarding_egress_policy(&cidrs), url).is_ok()
    }

    #[test]
    fn public_targets_pass() {
        for url in [
            "https://mediator.example.com",
            "wss://mediator.example.com/ws",
        ] {
            assert!(vet("", url), "{url}");
        }
    }

    #[test]
    fn internal_targets_are_refused() {
        for url in [
            "https://169.254.169.254/latest/meta-data/",
            "https://100.100.100.200/latest/meta-data/",
            "https://10.0.0.5/inbound",
            "https://192.168.1.10/inbound",
            "https://metadata.internal/inbound",
            "not a url",
        ] {
            assert!(!vet("", url), "{url}");
        }
    }

    /// An allowed range admits its private addresses, and only those.
    #[test]
    fn an_allowed_range_admits_its_private_addresses() {
        let allowed = "10.20.0.0/16, fd00:1234::/32";
        for url in [
            "https://10.20.3.4/inbound",
            "wss://10.20.3.4/ws",
            "https://[fd00:1234::5]/inbound",
        ] {
            assert!(vet(allowed, url), "{url}");
        }
        for url in ["https://10.21.0.1/inbound", "https://192.168.1.10/inbound"] {
            assert!(!vet(allowed, url), "{url}");
        }
    }

    /// The name rules still apply inside an allowed range.
    #[test]
    fn an_allowed_range_never_admits_internal_names() {
        assert!(!vet("10.0.0.0/8", "https://peer.internal/inbound"));
        assert!(!vet("10.0.0.0/8", "https://peer.svc.cluster.local/inbound"));
    }

    /// A range must sit inside a private block and cover no metadata address,
    /// so no accepted configuration can reach cloud metadata.
    #[test]
    fn ranges_that_could_reach_metadata_or_public_space_are_refused() {
        for range in [
            "0.0.0.0/0",
            "::/0",
            "100.64.0.0/10",
            "100.100.0.0/16",
            "fd00::/8",
            "fc00::/7",
            "fd00:ec2::/32",
            "::ffff:0:0/96",
            "::ffff:10.0.0.0/104",
            "64:ff9b::/96",
            "8.8.8.0/24",
            "169.254.0.0/16",
            "127.0.0.0/8",
            "10.0.0.0/7",
        ] {
            assert!(parse_egress_allowed_cidrs(range).is_err(), "{range}");
        }
        for range in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/16",
            "fd00:1234::/32",
        ] {
            assert!(parse_egress_allowed_cidrs(range).is_ok(), "{range}");
        }
    }

    /// A range built in code that config loading would refuse is left out of
    /// the policy rather than widening it.
    #[test]
    fn the_policy_ignores_a_refused_range_built_in_code() {
        let wide: Vec<affinidi_net_guard::Cidr> = vec![
            "fd00::/8".parse().unwrap(),
            "100.64.0.0/10".parse().unwrap(),
        ];
        let policy = forwarding_egress_policy(&wide);
        for url in ["https://[fd00:ec2::254]/", "https://100.100.100.200/"] {
            assert!(vet_forward_endpoint(&policy, url).is_err(), "{url}");
        }
    }

    /// Plaintext stays refused for an allowed range outside `test-clock`.
    #[cfg(not(feature = "test-clock"))]
    #[test]
    fn an_allowed_range_still_needs_tls() {
        assert!(!vet("10.20.0.0/16", "http://10.20.3.4/inbound"));
        assert!(!vet("10.20.0.0/16", "ws://10.20.3.4/ws"));
    }

    #[test]
    fn a_bad_entry_is_named() {
        let err = parse_egress_allowed_cidrs("10.0.0.0/8, nonsense").unwrap_err();
        assert!(err.contains("nonsense"), "{err}");
        assert!(parse_egress_allowed_cidrs("10.0.0.0/33").is_err());
        assert!(parse_egress_allowed_cidrs(" , ").unwrap().is_empty());
    }

    /// URL parsing drops tabs and line breaks silently, so the address as
    /// written would not be the one that was vetted.
    #[test]
    fn an_address_with_control_or_bidi_characters_is_refused() {
        for url in [
            "https://peer.example.com/\ninbound",
            "https://peer.example.com\r\n",
            "https://peer.example.com/in\tbound",
            "https://peer.example.com/\u{1b}[31m",
            "https://peer.example.com/\u{85}x",
            "https://peer.example.com/\u{202e}x",
            "wss://peer.example.com/\u{2066}x",
            "https://peer.example.com/\u{2028}x",
        ] {
            assert!(!vet("", url), "{url:?}");
        }
        for url in [
            "https://peer.example.com",
            "https://peer.example.com:8443/mediator/v1/?a=b%0A&c=d",
            "https://b\u{fc}cher.example/m\u{e9}diateur",
        ] {
            assert!(vet("", url), "{url}");
        }
    }

    /// Loopback and plaintext are admitted in `test-clock` builds only.
    #[cfg(not(feature = "test-clock"))]
    #[test]
    fn loopback_and_plaintext_are_refused() {
        for url in [
            "https://127.0.0.1:7037/inbound",
            "https://[::1]/inbound",
            "https://localhost/inbound",
            "http://mediator.example.com",
            "ws://mediator.example.com/ws",
        ] {
            assert!(!vet("", url), "{url}");
        }
        // Not even through a range built in code.
        let loopback: Vec<affinidi_net_guard::Cidr> = vec!["127.0.0.0/8".parse().unwrap()];
        assert!(
            vet_forward_endpoint(
                &forwarding_egress_policy(&loopback),
                "https://127.0.0.1/inbound"
            )
            .is_err()
        );
    }
}
