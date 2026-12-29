//! Re-provisioning a mediator that already has a `mediator.toml`.
//!
//! The VTA handoff flows (phase 2 of a sealed handoff, `--setup-key-file`)
//! are also how an operator recovers a running mediator, e.g. after its VTA
//! rotated keys. That run must install the new secrets and nothing else: the
//! operator's `mediator.toml` is updated in place (see
//! [`crate::config_writer::update_existing_toml`]), never regenerated from
//! the template, and its admin DID is kept unless the run was explicitly
//! asked to change it.

use std::path::{Path, PathBuf};

use crate::app::{AdminMode, WizardConfig};

/// A `mediator.toml` already at the path a re-provision writes to.
pub(crate) struct ExistingConfig {
    /// Where it is (the run's `config_path`).
    pub path: PathBuf,
    /// Its `[server].admin_did`, `did://` stripped. `None` when absent or
    /// empty.
    pub admin_did: Option<String>,
    /// Its top-level `mediator_did` when that is a `did://` literal,
    /// `did://` stripped. `None` when absent, empty or a reference (such as
    /// `aws_parameter_store://`), which a re-provision never rewrites.
    pub mediator_did: Option<String>,
    /// Its `[secrets].backend`, as written.
    pub backend: Option<String>,
}

impl ExistingConfig {
    /// Read the config at `path`. `Ok(None)` when there is no file; an
    /// error when there is one that cannot be read or parsed — a run that
    /// cannot tell what the operator configured must not replace it.
    pub fn load(path: &Path) -> anyhow::Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Failed to read the existing {}: {e}", path.display()))?;
        let doc: toml_edit::DocumentMut = text.parse().map_err(|e| {
            anyhow::anyhow!(
                "Failed to parse the existing {}: {e}. Fix it, or move it aside to write a \
                 fresh configuration.",
                path.display()
            )
        })?;
        let admin_did = doc
            .get("server")
            .and_then(|s| s.get("admin_did"))
            .and_then(|a| a.as_str())
            .map(|a| a.strip_prefix("did://").unwrap_or(a).trim().to_string())
            .filter(|a| !a.is_empty());
        let mediator_did = doc
            .get("mediator_did")
            .and_then(|a| a.as_str())
            .and_then(|a| a.strip_prefix("did://"))
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty());
        let backend = doc
            .get("secrets")
            .and_then(|s| s.get("backend"))
            .and_then(|b| b.as_str())
            .map(str::to_string);
        Ok(Some(Self {
            path: path.to_path_buf(),
            admin_did,
            mediator_did,
            backend,
        }))
    }

    /// `config` with the admin choice resolved against this config.
    ///
    /// The recipe's admin default (`generate`) is a first-setup default: on
    /// a re-provision it would replace the operator's admin DID with a fresh
    /// did:key. So `generate` and `skip` keep the existing admin DID (or,
    /// when the config has none, add none). An explicit choice still wins:
    /// `import` of a DID, or `vta` (the admin follows the VTA credential).
    /// The returned lines say what was decided.
    pub fn resolve_admin(
        &self,
        config: &WizardConfig,
    ) -> anyhow::Result<(WizardConfig, Vec<String>)> {
        let mut config = config.clone();
        let mut notes = Vec::new();
        match (config.admin_did_mode, self.admin_did.as_deref()) {
            // An explicit `skip` asks for no admin, but a re-provision never
            // removes one: refuse rather than keep it against the request.
            (Some(AdminMode::Skip), Some(existing)) => anyhow::bail!(
                "security.admin = \"skip\", but {} names the admin {existing}. A \
                 re-provision does not remove an admin: leave security.admin unset (or \
                 \"generate\") to keep it, or remove admin_did from {} yourself to revoke it.",
                self.path.display(),
                self.path.display()
            ),
            (Some(AdminMode::Generate) | None, Some(existing)) => {
                config.admin_did_mode = Some(AdminMode::Paste);
                config.admin_did = existing.to_string();
                notes.push(format!(
                    "keeping admin_did {existing} from {}",
                    self.path.display()
                ));
            }
            (Some(AdminMode::Generate), None) => {
                config.admin_did_mode = Some(AdminMode::Skip);
                notes.push(format!(
                    "{} has no admin_did; not generating one (set security.admin = \"import\" \
                     with security.admin_did to add one)",
                    self.path.display()
                ));
            }
            _ => {}
        }
        Ok((config, notes))
    }

    /// Whether this config runs as `mediator_did`. A config that names its
    /// DID by reference cannot be compared, and counts as another mediator.
    pub fn is_mediator(&self, mediator_did: &str) -> bool {
        self.mediator_did.as_deref() == Some(mediator_did)
    }

    /// Refuse a re-provision whose minted identity would replace the DIDs
    /// this config already names, unless `allow_identity_change`. Run
    /// before anything is stored, so a refused run leaves the backend and
    /// the config as they were. See
    /// [`crate::config_writer::refuse_identity_change`].
    pub fn check_identity(
        &self,
        mediator_did: &str,
        admin_did: Option<&str>,
        allow_identity_change: bool,
    ) -> anyhow::Result<()> {
        crate::config_writer::refuse_identity_change(
            "mediator_did",
            self.mediator_did.as_deref(),
            mediator_did,
            allow_identity_change,
        )?;
        if let Some(admin) = admin_did {
            crate::config_writer::refuse_identity_change(
                "server.admin_did",
                self.admin_did.as_deref(),
                admin,
                allow_identity_change,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn existing(admin: Option<&str>) -> ExistingConfig {
        ExistingConfig {
            path: PathBuf::from("/etc/mediator/mediator.toml"),
            admin_did: admin.map(str::to_string),
            mediator_did: Some("did:webvh:QmOld:mediator.example.com".into()),
            backend: None,
        }
    }

    fn with_admin(mode: Option<AdminMode>, did: &str) -> WizardConfig {
        WizardConfig {
            admin_did_mode: mode,
            admin_did: did.into(),
            ..WizardConfig::default()
        }
    }

    #[test]
    fn load_reads_the_admin_did_and_refuses_an_unparseable_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mediator.toml");
        assert!(ExistingConfig::load(&path).unwrap().is_none());

        std::fs::write(
            &path,
            "[server]\nadmin_did = \"did://did:webvh:Qm:admin.example.com\"\n",
        )
        .unwrap();
        let loaded = ExistingConfig::load(&path).unwrap().unwrap();
        assert_eq!(
            loaded.admin_did.as_deref(),
            Some("did:webvh:Qm:admin.example.com")
        );

        std::fs::write(&path, "[server]\nadmin_did = \"\"\n").unwrap();
        assert!(
            ExistingConfig::load(&path)
                .unwrap()
                .unwrap()
                .admin_did
                .is_none()
        );

        std::fs::write(&path, "[server\nadmin_did = ").unwrap();
        assert!(ExistingConfig::load(&path).is_err());
    }

    #[test]
    fn the_generate_default_keeps_the_existing_admin() {
        let e = existing(Some("did:webvh:Qm:admin.example.com"));
        for mode in [Some(AdminMode::Generate), None] {
            let (config, notes) = e.resolve_admin(&with_admin(mode, "")).unwrap();
            assert_eq!(config.admin_did_mode, Some(AdminMode::Paste), "{mode:?}");
            assert_eq!(config.admin_did, "did:webvh:Qm:admin.example.com");
            assert_eq!(notes.len(), 1);
        }
    }

    #[test]
    fn no_admin_is_generated_for_a_config_without_one() {
        let (config, _) = existing(None)
            .resolve_admin(&with_admin(Some(AdminMode::Generate), ""))
            .unwrap();
        assert_eq!(config.admin_did_mode, Some(AdminMode::Skip));
    }

    #[test]
    fn an_explicit_admin_choice_is_honoured() {
        let e = existing(Some("did:webvh:Qm:admin.example.com"));
        let (config, notes) = e
            .resolve_admin(&with_admin(Some(AdminMode::Paste), "did:key:z6MkNewAdmin"))
            .unwrap();
        assert_eq!(config.admin_did_mode, Some(AdminMode::Paste));
        assert_eq!(config.admin_did, "did:key:z6MkNewAdmin");
        assert!(notes.is_empty());
        let (config, _) = e
            .resolve_admin(&with_admin(Some(AdminMode::Vta), ""))
            .unwrap();
        assert_eq!(config.admin_did_mode, Some(AdminMode::Vta));
    }

    #[test]
    fn an_explicit_skip_does_not_silently_keep_the_admin() {
        let e = existing(Some("did:webvh:Qm:admin.example.com"));
        let err = e
            .resolve_admin(&with_admin(Some(AdminMode::Skip), ""))
            .unwrap_err();
        assert!(
            err.to_string().contains("does not remove an admin"),
            "{err}"
        );
        // With no admin configured, skip is simply honoured.
        let (config, _) = existing(None)
            .resolve_admin(&with_admin(Some(AdminMode::Skip), ""))
            .unwrap();
        assert_eq!(config.admin_did_mode, Some(AdminMode::Skip));
    }

    #[test]
    fn a_different_identity_is_refused_before_anything_is_stored() {
        let e = existing(Some("did:webvh:Qm:admin.example.com"));
        // The same identity passes.
        e.check_identity(
            "did:webvh:QmOld:mediator.example.com",
            Some("did:webvh:Qm:admin.example.com"),
            false,
        )
        .unwrap();
        // A different mediator DID or admin is refused unless allowed.
        assert!(
            e.check_identity("did:webvh:QmNew:mediator.example.com", None, false)
                .is_err()
        );
        assert!(
            e.check_identity(
                "did:webvh:QmOld:mediator.example.com",
                Some("did:key:z6MkOther"),
                false
            )
            .is_err()
        );
        e.check_identity(
            "did:webvh:QmNew:mediator.example.com",
            Some("did:key:z6MkOther"),
            true,
        )
        .unwrap();
    }
}
