//! The account the VTA loopback refresh reads the VTA's reply from
//! (`tasks::vta_loopback`).
//!
//! The loopback refresh places the `vta/contexts/secrets` request in the VTA's
//! queue as the mediator's VTA credential (a `did:key`), and the VTA answers to
//! that DID: its reply is delivered by the ordinary data plane, so the
//! credential's DID needs an account here, and that account has to admit the
//! VTA. A credential that has never connected to this mediator has no account,
//! which is the state a mediator is in after a re-provision mints it a new
//! credential.
//!
//! The credential is the mediator's own (loaded from its own secrets backend),
//! so the mediator makes sure that account exists. It is created as narrow as
//! the reply allows, and does not take `global_acl_default`:
//!
//! - it may receive messages, delivered directly or forwarded;
//! - its access list is an allowlist naming only the VTA, so no other sender
//!   can reach it, whatever `mediator_acl_mode` says;
//! - it may not send, relay, create invites or take anonymous messages, and it
//!   is not `LOCAL`: nobody can open a session as it (the mediator reads its
//!   queue from the store);
//! - only an admin may change any of that.
//!
//! An account the credential already holds is never changed, whoever made it:
//! the store keeps no record of who created an account, and ACLs that look like
//! this module's are not proof of it. When such an account does not admit the
//! VTA (an operator's own account, a VTA whose DID changed, or a creation cut
//! short before the allowlist was written) the outcome says so, and the caller
//! warns with the fix: an admin adds the VTA to that account's access list.

use affinidi_messaging_mediator_common::{
    did_identity::did_hash,
    errors::MediatorError,
    store::MediatorStore,
    types::acls::{AccessListModeType, MediatorACLSet},
};

/// What [`ensure_vta_reply_account`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyAccount {
    /// The account was created, admitting only the VTA.
    Created,
    /// The account exists, admits the VTA, and was left unchanged.
    Existing,
    /// The account exists but does not admit the VTA, so the VTA's replies
    /// cannot reach it. It was left unchanged: an admin must add the VTA to its
    /// access list.
    ExistingWithoutVta,
}

/// The ACLs of a reply account: receive (direct and forwarded) from the
/// allowlist only, nothing else, and no self-management.
pub fn reply_account_acls() -> MediatorACLSet {
    let mut acls = MediatorACLSet::default();
    // `admin = true` throughout: these set the bits as an admin would, with
    // every self-change flag off.
    let set = |acls: &mut MediatorACLSet| -> Result<(), String> {
        acls.set_access_list_mode(AccessListModeType::ExplicitAllow, false, true)
            .map_err(|e| e.to_string())?;
        acls.set_blocked(false);
        acls.set_local(false);
        acls.set_send_messages(false, false, true)
            .map_err(|e| e.to_string())?;
        acls.set_receive_messages(true, false, true)
            .map_err(|e| e.to_string())?;
        acls.set_send_forwarded(false, false, true)
            .map_err(|e| e.to_string())?;
        acls.set_receive_forwarded(true, false, true)
            .map_err(|e| e.to_string())?;
        acls.set_create_invites(false, false, true)
            .map_err(|e| e.to_string())?;
        acls.set_anon_receive(false, false, true)
            .map_err(|e| e.to_string())?;
        acls.set_self_manage_list(false);
        acls.set_self_manage_send_queue_limit(false);
        acls.set_self_manage_receive_queue_limit(false);
        Ok(())
    };
    // Admin-set bits never refuse; a refusal here is a bug in this function.
    set(&mut acls).expect("an admin may set every ACL bit");
    acls
}

/// Make sure `credential_did` holds an account here that the VTA (`vta_did`)
/// can deliver its reply to. See the module documentation for what is created
/// and when an existing account is touched.
///
/// Nothing is created or changed for any DID but `credential_did`.
pub async fn ensure_vta_reply_account(
    store: &dyn MediatorStore,
    credential_did: &str,
    vta_did: &str,
    access_list_limit: usize,
) -> Result<ReplyAccount, MediatorError> {
    let credential_hash = did_hash(credential_did);
    let vta_hash = did_hash(vta_did);
    let acls = reply_account_acls();

    // One atomic step: an account that already exists is never overwritten.
    if store
        .account_create(&credential_hash, &acls, None, false)
        .await?
        .is_some()
    {
        admit(store, access_list_limit, &credential_hash, &vta_hash).await?;
        return Ok(ReplyAccount::Created);
    }

    // The account already existed. Nothing records who created it, so it is
    // never adopted or changed here: only report whether the VTA can reach it.
    let admits_vta = store
        .delivery_decision(&credential_hash, Some(&vta_hash))
        .await?
        .is_some_and(|d| d.access_list_allows);
    Ok(if admits_vta {
        ReplyAccount::Existing
    } else {
        ReplyAccount::ExistingWithoutVta
    })
}

async fn admit(
    store: &dyn MediatorStore,
    access_list_limit: usize,
    credential_hash: &str,
    vta_hash: &str,
) -> Result<(), MediatorError> {
    let added = store
        .access_list_add(access_list_limit, credential_hash, &[vta_hash.to_string()])
        .await?;
    if added.truncated {
        return Err(MediatorError::InternalError(
            crate::common::error_codes::DB_OPERATION_ERROR,
            "NA".to_string(),
            format!(
                "the access list of the VTA credential's account ({credential_hash}) is full; \
                 the VTA could not be added to it"
            ),
        ));
    }
    Ok(())
}

#[cfg(all(test, feature = "memory-backend"))]
mod tests {
    use super::*;
    use crate::common::authz::{Capability, grants};
    use crate::store::MemoryStore;
    use affinidi_messaging_mediator_common::store::prelude::*;

    const CREDENTIAL: &str = "did:key:z6MkCredential";
    const VTA: &str = "did:example:vta";
    const STRANGER: &str = "did:example:stranger";

    #[test]
    fn the_reply_account_receives_and_does_nothing_else() {
        let acls = reply_account_acls();
        assert!(grants(&acls, Capability::NotBlocked));
        assert!(grants(&acls, Capability::ReceiveMessages));
        assert!(grants(&acls, Capability::ReceiveForwarded));
        for denied in [
            Capability::Local,
            Capability::SendMessages,
            Capability::SendForwarded,
            Capability::CreateInvites,
            Capability::AnonReceive,
        ] {
            assert!(!grants(&acls, denied), "{denied:?} must not be granted");
        }
        assert_eq!(
            acls.get_access_list_mode(),
            (AccessListModeType::ExplicitAllow, false)
        );
        assert!(!acls.get_receive_messages().1 && !acls.get_receive_forwarded().1);
        assert!(!acls.get_self_manage_list());
    }

    #[tokio::test]
    async fn a_missing_account_is_created_admitting_only_the_vta() {
        let store = MemoryStore::new();
        assert_eq!(
            ensure_vta_reply_account(&store, CREDENTIAL, VTA, 100)
                .await
                .unwrap(),
            ReplyAccount::Created
        );
        let hash = did_hash(CREDENTIAL);
        let from_vta = store
            .delivery_decision(&hash, Some(&did_hash(VTA)))
            .await
            .unwrap()
            .unwrap();
        assert!(from_vta.access_list_allows);
        let from_stranger = store
            .delivery_decision(&hash, Some(&did_hash(STRANGER)))
            .await
            .unwrap()
            .unwrap();
        assert!(!from_stranger.access_list_allows);
        let anonymous = store.delivery_decision(&hash, None).await.unwrap().unwrap();
        assert!(!anonymous.access_list_allows);
        // Nothing was created for the VTA or anyone else.
        assert!(!store.account_exists(&did_hash(VTA)).await.unwrap());

        // Once created it is left alone.
        assert_eq!(
            ensure_vta_reply_account(&store, CREDENTIAL, VTA, 100)
                .await
                .unwrap(),
            ReplyAccount::Existing
        );
    }

    #[tokio::test]
    async fn an_operators_account_is_left_unchanged() {
        let store = MemoryStore::new();
        let hash = did_hash(CREDENTIAL);
        let theirs = MediatorACLSet::from_string_ruleset("DENY_ALL,LOCAL").unwrap();
        store
            .account_create(&hash, &theirs, None, false)
            .await
            .unwrap();
        assert_eq!(
            ensure_vta_reply_account(&store, CREDENTIAL, VTA, 100)
                .await
                .unwrap(),
            ReplyAccount::ExistingWithoutVta
        );
        assert_eq!(
            store.get_did_acl(&hash).await.unwrap().unwrap().to_u64(),
            theirs.to_u64()
        );
        assert!(
            !store
                .delivery_decision(&hash, Some(&did_hash(VTA)))
                .await
                .unwrap()
                .unwrap()
                .access_list_allows,
            "the operator's allowlist is not widened"
        );
    }

    #[tokio::test]
    async fn an_account_with_matching_acls_is_not_adopted() {
        let store = MemoryStore::new();
        let hash = did_hash(CREDENTIAL);
        // An operator's account whose ACLs happen to equal the reply account's
        // (or a creation cut short before the allowlist was written, or a VTA
        // whose DID changed): matching ACLs are no proof the mediator made it.
        store
            .account_create(&hash, &reply_account_acls(), None, false)
            .await
            .unwrap();
        assert_eq!(
            ensure_vta_reply_account(&store, CREDENTIAL, VTA, 100)
                .await
                .unwrap(),
            ReplyAccount::ExistingWithoutVta
        );
        assert!(
            !store
                .delivery_decision(&hash, Some(&did_hash(VTA)))
                .await
                .unwrap()
                .unwrap()
                .access_list_allows,
            "the allowlist is not widened"
        );
    }
}
