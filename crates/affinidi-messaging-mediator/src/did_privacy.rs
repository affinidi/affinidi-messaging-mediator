//! `security.did_privacy_mode`: whether the mediator holds DIDs or only their
//! hashes, and what happens when that changes.
//!
//! Accounts, sessions, ACLs, access lists and queues are keyed by the SHA-256
//! of a DID in both modes. The mode decides what the account and access-list
//! Trust Tasks carry in their VID-typed members, and so whether the mediator
//! keeps the DID beside each hash:
//!
//! - `strict` (the default): hashes only. No account or access-list entry
//!   holds a DID.
//! - `permissive`: DIDs only. Every account and access-list entry holds its
//!   DID ([`AuxiliaryStore::did_record_set`]): recorded at login
//!   (`did_privacy::remember`), at start for the mediator and the root admin
//!   ([`record_privileged`](crate::did_privacy::record_privileged)), and when a Trust Task names one
//!   (`trust_tasks::vid_form`).
//!
//! The store records the mode it was last started in. A start in the other
//! mode is refused unless `security.did_privacy_mode_change` confirms that
//! exact change ([`apply_at_start`](crate::did_privacy::apply_at_start)). A confirmed change removes every account
//! but the mediator's and the configured root admin's, with their access
//! lists and queued messages, clears both privileged accounts' access lists
//! and every DID record, and then records the new mode. Nothing kept under one
//! mode is carried into the other: a strict mediator never learns the DIDs of
//! accounts it held as hashes, and a permissive one going back to strict keeps
//! no DID.
//!
//! See `docs/did-privacy-mode.md`.

use crate::SharedData;
use crate::common::config::{Config, DidPrivacyMode, DidPrivacyModeChange};
use affinidi_messaging_mediator_common::{
    did_identity,
    errors::MediatorError,
    store::{MediatorStore, Session},
    types::accounts::AccountType,
};
use std::collections::HashSet;
use tracing::{info, warn};

/// Accounts listed per page while a mode change collects them.
const PAGE: u32 = 100;

/// What a confirmed mode change removed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ModeChangeReport {
    /// Accounts removed, with their access lists and queued messages.
    pub accounts_removed: usize,
    /// DID records removed.
    pub did_records_removed: usize,
}

/// Check the configured mode against the one the store records, before any
/// account is seeded or any request is served.
///
/// - Same mode: nothing happens (a `did_privacy_mode_change` left set is
///   logged and ignored).
/// - No mode recorded: a store from before the setting is in `strict`; a
///   store with no account but the mediator's and the root admin's is new,
///   and takes the configured mode as it is.
/// - A different mode, confirmed by `did_privacy_mode_change`: every account
///   but the privileged two is removed, then the new mode is recorded. A
///   change that stops part-way leaves the old mode recorded, so the same
///   start resumes it.
/// - A different mode, not confirmed: the mediator refuses to start.
pub async fn apply_at_start(
    store: &dyn MediatorStore,
    config: &Config,
) -> Result<Option<ModeChangeReport>, MediatorError> {
    let configured = config.security.did_privacy_mode;
    let confirmed = config.security.did_privacy_mode_change;
    let privileged = privileged_hashes(config);

    let stored = match store.did_privacy_mode_get().await? {
        Some(raw) => Some(raw.parse::<DidPrivacyMode>().map_err(|_| {
            config_error(format!(
                "the store records an unknown did_privacy_mode {raw:?}; it was not written by \
                 this mediator"
            ))
        })?),
        None => None,
    };
    let stored = match stored {
        Some(mode) => mode,
        None if !has_other_accounts(store, &privileged).await? => {
            // A new store: nothing was kept under any mode yet. A store from
            // before the setting with only the two privileged accounts may
            // still hold access-list entries as hashes, which a permissive
            // mediator could not name.
            if configured == DidPrivacyMode::Permissive {
                for did_hash in &privileged {
                    store.access_list_clear(did_hash).await?;
                }
            }
            store.did_privacy_mode_set(configured.as_str()).await?;
            info!(mode = %configured, "DID privacy mode recorded for a new store");
            return Ok(None);
        }
        // Every mediator before this setting kept hashes only.
        None => DidPrivacyMode::Strict,
    };

    if stored == configured {
        store.did_privacy_mode_set(configured.as_str()).await?;
        if let Some(change) = confirmed {
            warn!(
                mode = %configured,
                "security.did_privacy_mode_change = \"{change}\" is set, but the mode is \
                 unchanged; it does nothing. Remove it"
            );
        }
        info!(mode = %configured, "DID privacy mode");
        return Ok(None);
    }

    let change = DidPrivacyModeChange {
        from: stored,
        to: configured,
    };
    if confirmed != Some(change) {
        return Err(config_error(format!(
            "security.did_privacy_mode is \"{configured}\", but this store was last started in \
             \"{stored}\". Changing the mode removes every account except the mediator's and \
             the root admin's, with their access lists and queued messages. To go ahead, stop \
             every other instance on this store and start this one with \
             security.did_privacy_mode_change = \"{change}\" (env DID_PRIVACY_MODE_CHANGE). \
             To keep the accounts, set security.did_privacy_mode back to \"{stored}\". \
             See docs/did-privacy-mode.md"
        )));
    }

    warn!(
        change = %change,
        "Changing the DID privacy mode: removing every account except the mediator's and the \
         root admin's"
    );
    let report = reset_accounts(store, config, &privileged).await?;
    // Written last: until here the store still says the old mode, and the
    // next start with the same confirmation resumes the change.
    store.did_privacy_mode_set(configured.as_str()).await?;
    warn!(
        change = %change,
        accounts_removed = report.accounts_removed,
        did_records_removed = report.did_records_removed,
        "DID privacy mode changed. Remove security.did_privacy_mode_change before the next start"
    );
    Ok(Some(report))
}

/// Remove every account but `privileged`, with the DID multiplexing grants on
/// either side of it, clear the privileged accounts' access lists, and remove
/// every DID record.
async fn reset_accounts(
    store: &dyn MediatorStore,
    config: &Config,
    privileged: &[String],
) -> Result<ModeChangeReport, MediatorError> {
    // Collected first: the listing cursor must not run over accounts being
    // removed, and a Redis `SSCAN` may repeat an account across pages.
    let mut targets: Vec<(String, AccountType)> = Vec::new();
    let mut seen = HashSet::new();
    let mut cursor = 0;
    loop {
        let page = store.account_list(cursor, PAGE).await?;
        for account in page.accounts {
            if privileged.contains(&account.did_hash) || !seen.insert(account.did_hash.clone()) {
                continue;
            }
            targets.push((account.did_hash, account._type));
        }
        if page.cursor == 0 {
            break;
        }
        cursor = page.cursor;
    }

    let system = Session::default();
    let mux_limits = config.limits.mux.store_limits();
    let mut report = ModeChangeReport::default();
    for (did_hash, role) in targets {
        // The store refuses to remove a mediator or root-admin account. Any
        // left from an earlier configuration (a changed `admin_did` or
        // mediator DID) is not one of the two seeded at this start, so it
        // goes like the rest.
        if matches!(role, AccountType::RootAdmin | AccountType::Mediator) {
            store
                .account_set_role(&did_hash, &AccountType::Standard)
                .await?;
        }
        // As `messaging/account/remove` does: a grant names both DIDs, and
        // one left behind would come back to life if the DID registered again.
        // Before the account goes, so a change that stops between the two
        // finds the account, and its grants, again when it resumes.
        if store.supports_mux() {
            affinidi_messaging_mediator_common::store::mux::remove_account(
                store,
                &did_hash,
                &mux_limits,
                now_secs(),
            )
            .await
            .map_err(|e| {
                MediatorError::InternalError(
                    crate::error_codes::INTERNAL_ERROR,
                    "NA".into(),
                    format!(
                        "removing the DID multiplexing grants of {}: {e}",
                        affinidi_messaging_mediator_common::log_pseudonym::hash_pseudonym(
                            &did_hash
                        )
                    ),
                )
            })?;
        }
        if store.account_remove(&system, &did_hash).await? {
            report.accounts_removed += 1;
        }
    }
    for did_hash in privileged {
        store.access_list_clear(did_hash).await?;
    }
    report.did_records_removed = store.did_records_clear().await?;
    Ok(report)
}

/// Whether the store holds any account but the mediator's and the root
/// admin's.
async fn has_other_accounts(
    store: &dyn MediatorStore,
    privileged: &[String],
) -> Result<bool, MediatorError> {
    let mut cursor = 0;
    loop {
        let page = store.account_list(cursor, PAGE).await?;
        if page
            .accounts
            .iter()
            .any(|a| !privileged.contains(&a.did_hash))
        {
            return Ok(true);
        }
        if page.cursor == 0 {
            return Ok(false);
        }
        cursor = page.cursor;
    }
}

/// The hashes of the mediator's DID and the configured root admin's, the two
/// accounts a mode change keeps (they are seeded again at every start).
fn privileged_hashes(config: &Config) -> Vec<String> {
    let mut hashes = vec![config.mediator_did_hash.clone()];
    if !config.admin_did.is_empty() {
        hashes.push(did_identity::did_hash(&config.admin_did));
    }
    hashes
}

/// In permissive mode, record the DIDs of the mediator's own account and the
/// configured root admin, which the configuration holds in full. Run after
/// they are seeded at every start, so the two are never hash-only.
pub async fn record_privileged(
    store: &dyn MediatorStore,
    config: &Config,
) -> Result<(), MediatorError> {
    if config.security.did_privacy_mode != DidPrivacyMode::Permissive {
        return Ok(());
    }
    let mut dids = vec![config.mediator_did.as_str()];
    if !config.admin_did.is_empty() {
        dids.push(config.admin_did.as_str());
    }
    for did in dids {
        let account = did_identity::account_did(did);
        store
            .did_record_set(&did_identity::did_hash(&account), &account)
            .await?;
    }
    Ok(())
}

/// In permissive mode, record the DID of an account that just proved control
/// of it (login, DIDComm v1 mediation). A failure fails the caller: an account
/// without its DID could not be named in a permissive mediator's answers.
pub(crate) async fn remember(state: &SharedData, did: &str) -> Result<(), MediatorError> {
    if state.config.security.did_privacy_mode != DidPrivacyMode::Permissive {
        return Ok(());
    }
    let account = did_identity::account_did(did);
    state
        .database
        .did_record_set(&did_identity::did_hash(&account), &account)
        .await
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn config_error(msg: String) -> MediatorError {
    MediatorError::ConfigError(crate::error_codes::CONFIG_ERROR, "NA".into(), msg)
}
