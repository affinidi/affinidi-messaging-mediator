//! The egress policy for forwarding: which next-hop endpoints this mediator
//! sends to.
//!
//! One policy, applied twice. The mediator vets an advertised endpoint when it
//! decides where a forward goes, so an internal target is refused before
//! anything is queued. The forwarding processor vets it again when it sends,
//! and its resolver checks what the name resolves to then: an answer can
//! change between the two.

use affinidi_net_guard::{EgressError, EgressPolicy};
use std::sync::LazyLock;

/// The forwarding egress policy: `https`/`wss` only, globally routable
/// addresses only, no special-use names.
///
/// Deployments running an internal mediator mesh (private-range peers) need an
/// operator-configured allow-list, tracked as a follow-up; the secure default
/// is fail-closed. Integration-test builds only (`test-clock`, the fixture-mode
/// marker, never a default and never a production build) admit loopback and
/// plaintext `http`/`ws`, so the harness can forward between mediators on
/// 127.0.0.1.
pub fn forwarding_egress_policy() -> EgressPolicy {
    let policy = EgressPolicy::public_internet();
    #[cfg(feature = "test-clock")]
    let policy = policy.with_dev_loopback(
        affinidi_net_guard::DevLoopback::acknowledge_ssrf_protection_disabled_for_loopback(),
    );
    policy
}

/// Vet a next-hop endpoint against [`forwarding_egress_policy`] without any
/// I/O: scheme, userinfo, literal address class and special-use names.
///
/// # Errors
///
/// The policy's refusal, or [`EgressError::InvalidUrl`] for a URL that does
/// not parse.
pub fn vet_forward_endpoint(url: &str) -> Result<(), EgressError> {
    static POLICY: LazyLock<EgressPolicy> = LazyLock::new(forwarding_egress_policy);
    POLICY.vet(url).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::vet_forward_endpoint;

    #[test]
    fn public_targets_pass() {
        for url in [
            "https://mediator.example.com",
            "wss://mediator.example.com/ws",
        ] {
            assert!(vet_forward_endpoint(url).is_ok(), "{url}");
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
            assert!(vet_forward_endpoint(url).is_err(), "{url}");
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
            assert!(vet_forward_endpoint(url).is_err(), "{url}");
        }
    }
}
