//! Which of the VTA's transports lead back to this mediator.
//!
//! A VTA names the mediator it is reached through once for TSP and once for
//! DIDComm, and the two may differ. Dialling a transport that names this
//! mediator means dialling ourselves: at boot nobody is listening yet, and
//! later the call takes a session slot of the VTA credential's DID here.
//!
//! The boot ([`vta_bootstrap`](crate::common::config::vta_bootstrap)), the
//! refresh tick and the loopback refresh all ask this module, so they cannot
//! disagree about which transports loop.

use std::time::Duration;

use affinidi_did_common::Document;
use vta_sdk::integration::{AllowedTransports, TransportPreference};
use vta_sdk::protocol::matching::{DIDCOMM_SERVICE_TYPE, Protocol, TSP_SERVICE_TYPE};

/// Where one of the VTA's mediated transports leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    /// The VTA names no mediator for it.
    None,
    /// Through this mediator.
    Us,
    /// Through another mediator.
    Other,
}

/// Where each of the VTA's mediated transports leads.
///
/// Not gated by this build's own `tsp` and `didcomm` features: the VTA SDK
/// dials both whatever the mediator itself serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VtaRoutes {
    tsp: Route,
    didcomm: Route,
}

impl VtaRoutes {
    /// Resolve `vta_did`, with the resolver the SDK dials with, and compare the
    /// mediators its document names with `mediator_did`. Tried twice: when it
    /// fails, the caller has to do without every mediator
    /// ([`Self::UNKNOWN`]).
    pub(crate) async fn resolve(vta_did: &str, mediator_did: &str) -> Result<Self, String> {
        let resolver = vta_sdk::resolver::shared_did_resolver_from_env()
            .await
            .map_err(|e| format!("DID resolver init failed: {e}"))?;
        let resolved = match resolver.resolve(vta_did).await {
            Ok(resolved) => resolved,
            Err(_) => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                resolver
                    .resolve(vta_did)
                    .await
                    .map_err(|e| format!("DID resolution failed: {e}"))?
            }
        };
        Ok(Self::from_document(&resolved.doc, mediator_did))
    }

    /// For a VTA whose document could not be read: either transport may lead
    /// back here. The SDK resolves the VTA's DID again when it dials, so
    /// leaving them allowed could still dial ourselves.
    pub(crate) const UNKNOWN: Self = Self {
        tsp: Route::Us,
        didcomm: Route::Us,
    };

    /// The routes in the VTA's DID document. An empty `mediator_did` (not
    /// known) matches nothing.
    pub(crate) fn from_document(vta: &Document, mediator_did: &str) -> Self {
        // The SDK's own rule when it dials: the first endpoint of the service
        // type that is a DID. Anything else is not a mediator.
        let route = |service_type: &str| {
            let named = vta
                .service
                .iter()
                .filter(|service| service.type_.iter().any(|t| t == service_type))
                .flat_map(|service| service.service_endpoint.get_uris())
                .find(|uri| uri.trim_matches('"').starts_with("did:"));
            match named {
                None => Route::None,
                Some(uri) if same_did(uri.trim_matches('"'), mediator_did) => Route::Us,
                Some(_) => Route::Other,
            }
        };
        Self {
            tsp: route(TSP_SERVICE_TYPE),
            didcomm: route(DIDCOMM_SERVICE_TYPE),
        }
    }

    #[cfg(feature = "tsp")]
    pub(crate) fn tsp_through_us(self) -> bool {
        self.tsp == Route::Us
    }

    #[cfg(feature = "didcomm")]
    pub(crate) fn didcomm_through_us(self) -> bool {
        self.didcomm == Route::Us
    }

    /// Whether any transport leads back to this mediator.
    pub(crate) fn any_through_us(self) -> bool {
        self.tsp == Route::Us || self.didcomm == Route::Us
    }

    /// Whether any transport leads through another mediator, so the VTA can be
    /// reached end to end without dialling ourselves.
    pub(crate) fn any_through_another(self) -> bool {
        self.tsp == Route::Other || self.didcomm == Route::Other
    }

    /// `preference` without the transports that lead back to this mediator.
    /// REST when nothing else is left, also when `preference` rules REST out
    /// (the mediator's own never does): it needs no mediator.
    pub(crate) fn avoiding_ourselves(self, preference: TransportPreference) -> TransportPreference {
        if !self.any_through_us() {
            return preference;
        }
        let allowed = match preference {
            TransportPreference::Allow(allowed) => allowed,
            TransportPreference::DidCommOnly => AllowedTransports::only(Protocol::Didcomm),
            TransportPreference::PreferRest => AllowedTransports::only(Protocol::Rest),
            // `Auto`, and whatever a later SDK adds to this open enum.
            _ => AllowedTransports::ALL,
        };
        allowed
            .iter()
            .filter(|protocol| match protocol {
                Protocol::Tsp => self.tsp != Route::Us,
                Protocol::Didcomm => self.didcomm != Route::Us,
                Protocol::Rest => true,
            })
            .fold(None, |left: Option<AllowedTransports>, protocol| {
                Some(match left {
                    Some(set) => set.and(protocol),
                    None => AllowedTransports::only(protocol),
                })
            })
            .map_or(TransportPreference::PreferRest, TransportPreference::Allow)
    }
}

/// Whether two DIDs or DID URLs name one DID, as far as their text shows.
///
/// A fragment or a query does not change who is dialled: `<did>#auth`, or the
/// `src` of a did:scid, which only says where its log is. A did:webvh, the
/// did:scid with its SCID and the did:web beside its log are one DID too.
/// Names that only a DID document connects (`alsoKnownAs`) are not found.
fn same_did(a: &str, b: &str) -> bool {
    fn bare(did: &str) -> &str {
        did.split(['#', '?']).next().unwrap_or(did)
    }
    /// The SCID and, for did:webvh, the location behind it.
    fn webvh(did: &str) -> Option<(&str, Option<&str>)> {
        if let Some(scid) = did.strip_prefix("did:scid:vh:1:") {
            return Some((scid, None));
        }
        let (scid, location) = did.strip_prefix("did:webvh:")?.split_once(':')?;
        Some((scid, Some(location)))
    }
    fn is_web_name_of(web: &str, other: &str) -> bool {
        web.strip_prefix("did:web:")
            .zip(webvh(other).and_then(|(_, location)| location))
            .is_some_and(|(web, location)| web == location)
    }
    let (a, b) = (bare(a), bare(b));
    if a.is_empty() || b.is_empty() {
        return false;
    }
    a == b
        || webvh(a)
            .zip(webvh(b))
            .is_some_and(|((a, _), (b, _))| a == b)
        || is_web_name_of(a, b)
        || is_web_name_of(b, a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const US: &str = "did:example:this-mediator";
    const OTHER: &str = "did:example:another-mediator";

    fn routes(tsp: Option<&str>, didcomm: Option<&str>, mediator_did: &str) -> VtaRoutes {
        let mut service = Vec::new();
        if let Some(uri) = didcomm {
            service.push(json!({
                "id": "did:example:vta#didcomm", "type": "DIDCommMessaging",
                "serviceEndpoint": [{ "uri": uri, "accept": ["didcomm/v2"] }],
            }));
        }
        if let Some(uri) = tsp {
            service.push(json!({
                "id": "did:example:vta#tsp", "type": "TSPTransport", "serviceEndpoint": uri,
            }));
        }
        let document =
            serde_json::from_value(json!({ "id": "did:example:vta", "service": service }))
                .expect("a DID document");
        VtaRoutes::from_document(&document, mediator_did)
    }

    fn allow(list: &str) -> TransportPreference {
        TransportPreference::Allow(list.parse().unwrap())
    }

    #[test]
    fn each_transport_is_compared_on_its_own() {
        for (tsp, didcomm, us, another) in [
            (None, None, false, false),
            (Some(OTHER), Some(OTHER), false, true),
            (Some(US), None, true, false),
            (None, Some(US), true, false),
            (Some(US), Some(US), true, false),
            (Some(US), Some(OTHER), true, true),
            (Some(OTHER), Some(US), true, true),
            // Not a mediator to route through.
            (Some("https://vta.example.com/tsp"), None, false, false),
        ] {
            let routes = routes(tsp, didcomm, US);
            assert_eq!(routes.any_through_us(), us, "{tsp:?} {didcomm:?}");
            assert_eq!(routes.any_through_another(), another, "{tsp:?} {didcomm:?}");
        }
    }

    #[test]
    fn an_unknown_mediator_did_matches_nothing() {
        assert!(!routes(Some(US), Some(US), "").any_through_us());
    }

    #[test]
    fn every_way_to_write_our_did_is_ours() {
        const WEBVH: &str = "did:webvh:QmUs:mediator.example.com:a";
        for (named, us, same) in [
            (US, US, true),
            ("did:example:this-mediator#auth", US, true),
            ("did:example:this-mediator?versionId=1-Qm", US, true),
            (OTHER, US, false),
            ("did:example:this-mediator-2", US, false),
            (
                "did:scid:vh:1:QmUs?src=a.example/x",
                "did:scid:vh:1:QmUs",
                true,
            ),
            (
                "did:scid:vh:1:QmUs",
                "did:scid:vh:1:QmUs?src=a.example",
                true,
            ),
            ("did:scid:vh:1:QmUs?src=a.example#auth", WEBVH, true),
            (WEBVH, "did:scid:vh:1:QmUs", true),
            ("did:scid:vh:1:QmOther?src=a.example", WEBVH, false),
            ("did:webvh:QmUs:moved.example.com", WEBVH, true),
            ("did:webvh:QmOther:mediator.example.com:a", WEBVH, false),
            ("did:web:mediator.example.com:a", WEBVH, true),
            (WEBVH, "did:web:mediator.example.com:a#auth", true),
            ("did:web:mediator.example.com", WEBVH, false),
            ("did:web:mediator.example.com", "did:scid:vh:1:QmUs", false),
        ] {
            let routes = routes(Some(named), Some(named), us);
            assert_eq!(routes.any_through_us(), same, "{named} for {us}");
            assert_eq!(routes.any_through_another(), !same, "{named} for {us}");
        }
    }

    #[test]
    fn an_unread_document_leaves_rest_only() {
        assert_eq!(
            VtaRoutes::UNKNOWN.avoiding_ourselves(TransportPreference::Auto),
            allow("rest")
        );
    }

    #[test]
    fn only_the_transports_that_loop_are_left_out() {
        let auto = TransportPreference::Auto;
        let avoid = |tsp, didcomm| routes(tsp, didcomm, US).avoiding_ourselves(auto);
        assert_eq!(avoid(Some(OTHER), Some(OTHER)), auto);
        assert_eq!(avoid(Some(US), Some(US)), allow("rest"));
        assert_eq!(avoid(Some(US), Some(OTHER)), allow("didcomm,rest"));
        assert_eq!(avoid(Some(OTHER), Some(US)), allow("tsp,rest"));
    }

    #[test]
    fn a_narrower_preference_stays_narrow_as_long_as_something_is_left() {
        let both = routes(Some(US), Some(US), US);
        let tsp_loops = routes(Some(US), Some(OTHER), US);
        assert_eq!(
            tsp_loops.avoiding_ourselves(allow("tsp,didcomm")),
            allow("didcomm")
        );
        assert_eq!(
            tsp_loops.avoiding_ourselves(TransportPreference::PreferRest),
            allow("rest")
        );
        // Nothing is left of it: REST, which needs no mediator.
        assert_eq!(
            both.avoiding_ourselves(TransportPreference::DidCommOnly),
            TransportPreference::PreferRest
        );
    }
}
