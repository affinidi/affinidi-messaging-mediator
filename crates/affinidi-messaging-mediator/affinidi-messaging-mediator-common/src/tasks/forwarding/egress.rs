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

/// The forwarding egress policy: `https`/`wss` only, globally routable
/// addresses only, no special-use names.
///
/// `allowed_cidrs` (`processors.forwarding.egress_allowed_cidrs`) re-admits
/// private ranges for a deployment whose peer mediators sit on an internal
/// network. A range never re-admits loopback, link-local (cloud metadata),
/// unspecified, multicast or broadcast addresses, even when it covers them.
/// It also leaves the scheme and special-use name rules in place: a mesh peer
/// is still reached over `https`/`wss`, by an address or an ordinary DNS name
/// (not `*.internal`, `*.local` or a single label). Empty, the default, is
/// fail-closed.
///
/// Integration-test builds only (`test-clock`, the fixture-mode marker, never a
/// default and refused in a `mediator` binary) admit loopback and plaintext
/// `http`/`ws`, so the harness can forward between mediators on 127.0.0.1.
pub fn forwarding_egress_policy(allowed_cidrs: &[Cidr]) -> EgressPolicy {
    let policy = EgressPolicy::public_internet().allow_cidrs(allowed_cidrs.iter().copied());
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
/// # Errors
///
/// The policy's refusal, or [`EgressError::InvalidUrl`] for a URL that does
/// not parse.
pub fn vet_forward_endpoint(policy: &EgressPolicy, url: &str) -> Result<(), EgressError> {
    policy.vet(url).map(|_| ())
}

/// Parse a comma-separated CIDR list, as `egress_allowed_cidrs` is written in
/// the mediator's all-strings TOML and its environment variable. Blank entries
/// are skipped.
///
/// # Errors
///
/// The first entry that is not a CIDR (`10.20.0.0/16`, `fd00::/8`), as text
/// naming it.
pub fn parse_egress_allowed_cidrs(raw: &str) -> Result<Vec<Cidr>, String> {
    raw.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            entry
                .parse::<Cidr>()
                .map_err(|e| format!("{entry:?} is not a CIDR range such as 10.20.0.0/16: {e}"))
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
                entry.parse::<Cidr>().map_err(|e| {
                    serde::de::Error::custom(format!(
                        "egress_allowed_cidrs: {entry:?} is not a CIDR range: {e}"
                    ))
                })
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
        let allowed = "10.20.0.0/16, fd00::/8";
        for url in [
            "https://10.20.3.4/inbound",
            "wss://10.20.3.4/ws",
            "https://[fd00::5]/inbound",
        ] {
            assert!(vet(allowed, url), "{url}");
        }
        for url in ["https://10.21.0.1/inbound", "https://192.168.1.10/inbound"] {
            assert!(!vet(allowed, url), "{url}");
        }
    }

    /// No range re-admits cloud metadata, and the name rules still apply.
    #[test]
    fn an_allowed_range_never_admits_metadata_or_internal_names() {
        for url in [
            "https://169.254.169.254/latest/meta-data/",
            "https://[fe80::1]/inbound",
            "https://peer.internal/inbound",
        ] {
            assert!(!vet("0.0.0.0/0, ::/0", url), "{url}");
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
        // Not even through an allowed range.
        assert!(!vet("127.0.0.0/8", "https://127.0.0.1/inbound"));
    }
}
