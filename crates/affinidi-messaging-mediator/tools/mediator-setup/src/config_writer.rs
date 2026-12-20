use std::path::Path;

use affinidi_secrets_resolver::secrets::Secret;
use toml_edit::DocumentMut;

use crate::app::WizardConfig;
use crate::app::{Deployment, SecretScheme, SslMode};
use crate::consts::*;

/// Generated cryptographic material from the wizard generators.
///
/// The TOML writer only consumes the fields that affect `mediator.toml`
/// itself (DID, admin DID, SSL paths). Operating keys, the JWT secret,
/// and the admin credential are pushed into the unified secret backend
/// by `main.rs::generate_and_write` and intentionally aren't surfaced
/// through `mediator.toml` at all.
pub struct GeneratedValues {
    /// The mediator's DID string (did:peer:..., did:webvh:..., or vta-minted)
    pub mediator_did: String,
    /// Raw PKCS8 bytes of the JWT signing key. `None` when the operator
    /// chose `provide` mode — the mediator then loads the key from
    /// `MEDIATOR_JWT_SECRET` / `--jwt-secret-file` at boot. Pushed into
    /// the unified backend by main.rs when present; never written to
    /// the config file.
    #[allow(dead_code)] // surfaced by main.rs, not config_writer
    pub jwt_secret: Option<Vec<u8>>,
    /// Admin DID (if generated). Written to `[server].admin_did`.
    pub admin_did: Option<String>,
    /// Admin secret (if generated — displayed to user, not stored in config)
    #[allow(dead_code)] // read in main.rs, not by config_writer
    pub admin_secret: Option<Secret>,
    /// SSL cert path (if self-signed was generated)
    pub ssl_cert_path: Option<String>,
    /// SSL key path (if self-signed was generated)
    pub ssl_key_path: Option<String>,
    /// Where the mediator will read the `did.jsonl` the wizard wrote, as a
    /// `file://` URL ([`runtime_file_url`]) — the file actually written,
    /// not a path relative to wherever the mediator happens to start.
    /// `Some` when `did_method = "did:webvh"` (self-hosted webvh) or a
    /// VTA-managed DID came with a log entry the mediator serves itself.
    /// Drives `[server].did_web_self_hosted`.
    pub did_log_path: Option<String>,
}

/// Where a container deployment mounts the config directory (and so every
/// file the wizard writes next to `mediator.toml`). The Dockerfile and the
/// compose file use the same path.
pub const CONTAINER_CONFIG_DIR: &str = "/etc/mediator/conf";

/// Where a container deployment mounts a `file://` secrets file that lives
/// outside the config directory.
pub const CONTAINER_SECRETS_DIR: &str = "/etc/mediator/secrets";

/// `path`, made absolute against the current directory.
fn absolute(path: &Path) -> std::path::PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

/// The path the mediator sees for a host file the wizard wrote. Outside a
/// container that is the absolute host path. In a container deployment a
/// file inside the config directory is under [`CONTAINER_CONFIG_DIR`], and
/// any other file under [`CONTAINER_SECRETS_DIR`] (the compose file mounts
/// it there).
pub fn runtime_path(config: &WizardConfig, host_path: &Path) -> String {
    let host = absolute(host_path);
    if config.deployment_type != Some(Deployment::Container) {
        return host.to_string_lossy().into_owned();
    }
    let conf_dir = absolute(&config_dir(config));
    match host.strip_prefix(&conf_dir) {
        Ok(rel) => format!("{CONTAINER_CONFIG_DIR}/{}", rel.to_string_lossy()),
        Err(_) => format!(
            "{CONTAINER_SECRETS_DIR}/{}",
            host.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        ),
    }
}

/// [`runtime_path`] as a `file://` URL.
pub fn runtime_file_url(config: &WizardConfig, host_path: &Path) -> String {
    format!("file://{}", runtime_path(config, host_path))
}

/// The host path of the `file://` secrets file, when that is the backend.
pub fn file_backend_host_path(config: &WizardConfig) -> Option<std::path::PathBuf> {
    if config.secret_storage != Some(SecretScheme::File) {
        return None;
    }
    let raw = config.secret_file_path.trim();
    let raw = raw.strip_prefix("file://").unwrap_or(raw);
    Some(absolute(Path::new(raw)))
}

/// The `[secrets].backend` URL written into `mediator.toml` — what the
/// *mediator* opens. Identical to [`build_backend_url`] (what the wizard
/// opens on this host) except for a `file://` backend in a container
/// deployment, which points at the in-container path the compose file
/// mounts the secrets file at.
pub fn runtime_backend_url(config: &WizardConfig) -> String {
    match file_backend_host_path(config) {
        Some(host) if config.deployment_type == Some(Deployment::Container) => {
            let url = format!("file://{}", runtime_path(config, &host));
            if config.secret_file_encrypted {
                format!("{url}?encrypt=1")
            } else {
                url
            }
        }
        _ => build_backend_url(config),
    }
}

/// The default mediator.toml template, embedded at compile time.
/// This is the authoritative source of all config fields and their defaults.
const DEFAULT_TEMPLATE: &str = include_str!("../../../conf/mediator.toml");

/// Redis Lua functions required by the mediator at runtime.
const ATM_FUNCTIONS_LUA: &str = include_str!("../../../conf/atm-functions.lua");

/// Write the mediator configuration file and its non-secret companions.
///
/// Key material is *not* written here — the unified secret backend (opened
/// in `main.rs::provision_secret_backend`, which runs before this) is the
/// sole owner of secret persistence. An earlier revision also wrote a
/// legacy `affinidi_secrets_resolver`-format array to
/// `<config_dir>/secrets.json`; that clobbered the unified backend file
/// whenever `[secrets].storage` pointed at the same path — which the
/// default `conf/secrets.json` always does (affinidi-tdk-rs#354). The legacy write is
/// gone; nothing reads that format anymore.
///
/// Returns the paths written. Both writes are temp + fsync + rename, so an
/// interrupted run leaves the previous file, never a half-written one.
pub fn write_config(
    config: &WizardConfig,
    generated: &GeneratedValues,
) -> anyhow::Result<Vec<std::path::PathBuf>> {
    let toml_content = generate_toml(config, generated)?;

    // Ensure the parent directory exists (created owner-only).
    let path = Path::new(&config.config_path);
    if let Some(parent) = path.parent() {
        crate::secure_fs::create_private_dir_all(parent)?;
    }

    // mediator.toml carries the `[secrets].backend` URL — vault
    // endpoint, AWS region/namespace, etc. Not key material, but
    // enough to mount a targeted attack on the secret backend, so
    // restrict to owner-only on Unix.
    crate::secure_fs::write_sensitive(path, &toml_content)?;

    // Redis Lua functions are public Redis script content — leave
    // at default (world-readable) permissions.
    let lua_path = config_dir(config).join("atm-functions.lua");
    crate::secure_fs::write_public(&lua_path, ATM_FUNCTIONS_LUA)?;

    Ok(vec![path.to_path_buf(), lua_path])
}

/// One field a re-provision changed in an existing `mediator.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigChange {
    /// The dotted key, e.g. `server.admin_did`.
    pub key: &'static str,
    /// The value before, `None` when the key was absent. Display-safe
    /// (a backend URL is redacted).
    pub old: Option<String>,
    /// The value written. Display-safe.
    pub new: String,
}

/// An existing `mediator.toml` with only the identity fields of a
/// re-provision applied.
#[derive(Debug)]
pub struct ConfigUpdate {
    /// The updated document, the operator's comments and layout kept.
    pub content: String,
    /// The fields that changed. Empty when the file needs no rewrite.
    pub changes: Vec<ConfigChange>,
    /// Fields left alone that the operator should look at.
    pub notes: Vec<String>,
}

/// Apply a re-provision to an existing `mediator.toml` (`existing`) instead
/// of regenerating it from the template.
///
/// Re-provisioning an existing mediator — phase 2 of a sealed handoff after
/// the VTA rotated its keys, or a `--setup-key-file` run — installs new
/// secrets. The operator's settings (ACL mode and defaults, CORS,
/// `functions_file`, privacy mode, limits, listen address, …) are not the
/// wizard's to reset, so only the fields that follow the new identity are
/// touched, and only when their value actually differs:
///
/// - `mediator_did`, when it is empty or a `did://` value. A reference
///   (`aws_parameter_store://…`) is left alone and reported in `notes`.
/// - `[secrets].backend`: where this run stored the secrets.
/// - `[server].admin_did`, only when the run resolved an admin DID
///   ([`GeneratedValues::admin_did`] is `Some`). `None` never removes it.
/// - `[server].did_web_self_hosted`, only when the new DID's log is served
///   by this mediator. Otherwise left as it is.
pub fn update_existing_toml(
    existing: &str,
    config: &WizardConfig,
    generated: &GeneratedValues,
    allow_identity_change: bool,
) -> anyhow::Result<ConfigUpdate> {
    use affinidi_messaging_mediator_common::redact::redact_url;

    let mut doc: DocumentMut = existing
        .parse()
        .map_err(|e| anyhow::anyhow!("Failed to parse the existing {}: {e}", config.config_path))?;
    let mut changes = Vec::new();
    let mut notes = Vec::new();

    // ── mediator_did ───────────────────────────────────────────────────
    let new_did = format!("did://{}", generated.mediator_did);
    let current = doc
        .get("mediator_did")
        .and_then(|i| i.as_str())
        .map(str::to_string);
    match current.as_deref() {
        Some(cur) if cur == new_did => {}
        Some(cur) if !cur.is_empty() && !cur.starts_with("did://") => notes.push(format!(
            "mediator_did is a reference ({cur}); left as it is. It must resolve to {}.",
            generated.mediator_did
        )),
        _ => {
            refuse_identity_change(
                "mediator_did",
                current.as_deref(),
                &new_did,
                allow_identity_change,
            )?;
            set_string(doc.as_table_mut(), "mediator_did", &new_did)?;
            changes.push(ConfigChange {
                key: "mediator_did",
                old: current.filter(|c| !c.is_empty()),
                new: new_did,
            });
        }
    }

    // ── [secrets].backend ──────────────────────────────────────────────
    let backend_url = runtime_backend_url(config);
    let secrets = section_mut(&mut doc, "secrets")?;
    let current = secrets
        .get("backend")
        .and_then(|i| i.as_str())
        .map(str::to_string);
    if current.as_deref() != Some(backend_url.as_str()) {
        set_string(secrets, "backend", &backend_url)?;
        changes.push(ConfigChange {
            key: "secrets.backend",
            old: current.as_deref().map(redact_url),
            new: redact_url(&backend_url),
        });
    }

    // ── [server] ───────────────────────────────────────────────────────
    let server = section_mut(&mut doc, "server")?;
    if let Some(admin) = generated.admin_did.as_deref() {
        let current = server
            .get("admin_did")
            .and_then(|i| i.as_str())
            .map(str::to_string);
        let bare = current
            .as_deref()
            .map(|c| c.strip_prefix("did://").unwrap_or(c));
        if bare != Some(admin) {
            let new = format!("did://{admin}");
            refuse_identity_change(
                "server.admin_did",
                current.as_deref(),
                &new,
                allow_identity_change,
            )?;
            set_string(server, "admin_did", &new)?;
            changes.push(ConfigChange {
                key: "server.admin_did",
                old: current.filter(|c| !c.is_empty()),
                new,
            });
        }
    }
    if let Some(self_hosted) = self_hosted_log_value(config, generated) {
        let current = server
            .get("did_web_self_hosted")
            .and_then(|i| i.as_str())
            .map(str::to_string);
        if current.as_deref() != Some(self_hosted.as_str()) {
            set_string(server, "did_web_self_hosted", &self_hosted)?;
            changes.push(ConfigChange {
                key: "server.did_web_self_hosted",
                old: current.as_deref().map(redact_url),
                new: redact_url(&self_hosted),
            });
        }
    }

    Ok(ConfigUpdate {
        content: doc.to_string(),
        changes,
        notes,
    })
}

/// Refuse a re-provision that would replace an identity field the
/// operator's config already sets (`mediator_did`, `server.admin_did`)
/// with a different DID, unless the run was started with
/// `--allow-identity-change`. Filling an empty field is not a change.
/// A re-provision normally keeps both: the VTA re-keys the same DID, and
/// the operator's admin stays theirs. A different one means a different
/// bundle or recipe than intended, and the mediator would silently answer
/// as, or be administered by, someone else.
pub fn refuse_identity_change(
    field: &str,
    current: Option<&str>,
    new: &str,
    allow_identity_change: bool,
) -> anyhow::Result<()> {
    let bare = |d: &str| d.strip_prefix("did://").unwrap_or(d).trim().to_string();
    let Some(current) = current.map(bare).filter(|c| !c.is_empty()) else {
        return Ok(());
    };
    if current == bare(new) || allow_identity_change {
        return Ok(());
    }
    anyhow::bail!(
        "the existing configuration sets {field} = {current}, and this re-provision would \
         replace it with {}. Nothing was written. If that change is intended, re-run with \
         --allow-identity-change; otherwise check the bundle and recipe are the ones for \
         this mediator.",
        bare(new)
    )
}

/// The `[name]` table of `doc`, created when absent. Refuses a key of that
/// name that is not a table rather than replace it.
fn section_mut<'a>(
    doc: &'a mut DocumentMut,
    name: &str,
) -> anyhow::Result<&'a mut toml_edit::Table> {
    let item = doc
        .as_table_mut()
        .entry(name)
        .or_insert_with(|| toml_edit::Item::Table(toml_edit::Table::new()));
    item.as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("[{name}] in the existing config is not a table"))
}

/// Set `key` in `table` to the string `new`, keeping the comment after the
/// old value. Refuses to replace a non-value (a sub-table) of that name.
fn set_string(table: &mut toml_edit::Table, key: &str, new: &str) -> anyhow::Result<()> {
    match table.get_mut(key) {
        Some(item) if item.is_value() => {
            let decor = item.as_value().map(|v| v.decor().clone());
            *item = toml_edit::value(new);
            if let (Some(decor), Some(value)) = (decor, item.as_value_mut()) {
                *value.decor_mut() = decor;
            }
        }
        Some(_) => anyhow::bail!("`{key}` in the existing config is not a value"),
        None => {
            table.insert(key, toml_edit::value(new));
        }
    }
    Ok(())
}

/// Write the Redis Lua functions next to the config unless a copy is
/// already there: an operator may have customised it, and a re-provision
/// leaves the operator's files alone.
pub fn write_lua_if_absent(config: &WizardConfig) -> anyhow::Result<Option<std::path::PathBuf>> {
    let lua_path = config_dir(config).join("atm-functions.lua");
    if lua_path.exists() {
        return Ok(None);
    }
    crate::secure_fs::write_public(&lua_path, ATM_FUNCTIONS_LUA)?;
    Ok(Some(lua_path))
}

/// Get the config directory from the config path.
pub(crate) fn config_dir(config: &WizardConfig) -> std::path::PathBuf {
    dir_of(Path::new(&config.config_path)).to_path_buf()
}

/// The directory holding `config_path`, where every file of a setup is
/// written next to `mediator.toml`.
pub(crate) fn dir_of(config_path: &Path) -> &Path {
    config_path.parent().unwrap_or(Path::new("."))
}

/// Parse the default template and patch in wizard-generated values.
fn generate_toml(config: &WizardConfig, generated: &GeneratedValues) -> anyhow::Result<String> {
    let mut doc: DocumentMut = DEFAULT_TEMPLATE
        .parse()
        .map_err(|e| anyhow::anyhow!("Failed to parse default config template: {e}"))?;

    // ── Top-level fields ───────────────────────────────────────────────
    doc["mediator_did"] = toml_edit::value(format!("did://{}", generated.mediator_did));

    // ── [secrets] ──────────────────────────────────────────────────────
    // Write the unified backend URL. The VTA session (if any) landed keys
    // under well-known names inside this backend via `generate_and_write`;
    // the mediator reads them at startup via `MediatorSecrets`.
    let backend_url = runtime_backend_url(config);
    if let Some(secrets_section) = doc.get_mut("secrets") {
        secrets_section["backend"] = toml_edit::value(&backend_url);
    }

    // ── [server] ───────────────────────────────────────────────────────
    if let Some(server) = doc.get_mut("server") {
        server["listen_address"] = toml_edit::value(&config.listen_address);
        server["api_prefix"] = toml_edit::value(&config.api_prefix);
        let mut cidrs = toml_edit::Array::new();
        for cidr in &config.trust_xff_cidrs {
            cidrs.push(cidr.as_str());
        }
        server["trust_xff_cidrs"] = toml_edit::value(cidrs);

        if let Some(ref admin_did) = generated.admin_did {
            server["admin_did"] = toml_edit::value(format!("did://{admin_did}"));
        } else {
            // Comment out admin_did
            server.as_table_like_mut().map(|t| t.remove("admin_did"));
        }

        if let Some(self_hosted) = self_hosted_log_value(config, generated) {
            server["did_web_self_hosted"] = toml_edit::value(self_hosted);
        } else {
            server
                .as_table_like_mut()
                .map(|t| t.remove("did_web_self_hosted"));
        }
    }

    // ── [database] ─────────────────────────────────────────────────────
    // The legacy `[database]` section is always written so a wizard
    // run that picks Fjall today and switches to Redis later doesn't
    // need the operator to fill in a URL from scratch.
    if let Some(db) = doc.get_mut("database") {
        db["database_url"] = toml_edit::value(&config.database_url);
    }

    // ── [storage] ──────────────────────────────────────────────────────
    // Storage backend selector — added after the legacy `[database]`
    // section so the rendered TOML reads top-down: identity, secrets,
    // (optional) bundled-redis URL, then the actual backend choice.
    //
    // - `backend = "redis"` (default): mediator uses `[database]`.
    // - `backend = "fjall"`: mediator opens an embedded LSM at
    //   `data_dir`; `[database]` is ignored entirely.
    {
        // Find or insert the [storage] table.
        if doc.get("storage").is_none() {
            doc["storage"] = toml_edit::Item::Table(toml_edit::Table::new());
        }
        let storage = doc.get_mut("storage").expect("just inserted");
        storage["backend"] = toml_edit::value(&config.storage_backend);
        if config.storage_backend == crate::consts::STORAGE_BACKEND_FJALL {
            storage["data_dir"] = toml_edit::value(&config.fjall_data_dir);
        } else {
            // Strip a stale data_dir if the operator switched back to
            // Redis on a re-run.
            if let Some(table) = storage.as_table_like_mut() {
                table.remove("data_dir");
            }
        }
    }

    // ── [didcomm_v1] ───────────────────────────────────────────────────
    // Aries RFC 0019 support. Written only when the operator enabled it, so a
    // v2-only mediator.toml stays exactly as it was — and a re-run that turns
    // v1 off strips the section rather than leaving a stale `enabled = true`.
    {
        if config.didcomm_v1_enabled {
            if doc.get("didcomm_v1").is_none() {
                doc["didcomm_v1"] = toml_edit::Item::Table(toml_edit::Table::new());
            }
            let v1 = doc.get_mut("didcomm_v1").expect("just inserted");
            v1["enabled"] = toml_edit::value(true);
            v1["allow_unauthenticated_forwards"] =
                toml_edit::value(config.didcomm_v1_allow_unauthenticated_forwards);
        } else {
            doc.remove("didcomm_v1");
        }
    }

    // ── [security] ─────────────────────────────────────────────────────
    if let Some(sec) = doc.get_mut("security") {
        // A new mediator refuses Trust Tasks that fail their acceptance
        // checks. The mediator's own default stays `warn` for existing
        // configs whose clients predate signing; a deployment that must serve
        // such clients (affinidi-messaging-sdk older than 0.26.13) can set
        // `warn` here.
        sec["trust_task_verification"] = toml_edit::value("enforce");
        // SSL
        match config.ssl_mode {
            None | Some(SslMode::None) => {
                sec["use_ssl"] = toml_edit::value("false");
            }
            Some(SslMode::Existing) => {
                sec["use_ssl"] = toml_edit::value("true");
                sec["ssl_certificate_file"] = toml_edit::value(&config.ssl_cert_path);
                sec["ssl_key_file"] = toml_edit::value(&config.ssl_key_path);
            }
            Some(SslMode::SelfSigned) => {
                sec["use_ssl"] = toml_edit::value("true");
                let cert = generated
                    .ssl_cert_path
                    .as_deref()
                    .unwrap_or("keys/end.cert");
                let key = generated.ssl_key_path.as_deref().unwrap_or("keys/end.key");
                sec["ssl_certificate_file"] = toml_edit::value(cert);
                sec["ssl_key_file"] = toml_edit::value(key);
            }
        }

        // JWT signing secret is no longer a config field — it lives in the
        // unified `[secrets]` backend under `mediator/jwt/secret`.

        // Network posture — Open by default. Always overwrite the
        // template's hard-coded trio so the wizard's choice (or the
        // recipe's `[security].network_mode`) is what lands in the
        // generated config; otherwise the template's historical
        // closed-mode defaults would silently shadow Open.
        match config.network_mode.as_str() {
            crate::consts::NETWORK_MODE_CLOSED => {
                sec["mediator_acl_mode"] = toml_edit::value("explicit_allow");
                sec["global_acl_default"] =
                    toml_edit::value("DENY_ALL,LOCAL,SEND_MESSAGES,RECEIVE_MESSAGES");
                sec["local_direct_delivery_allowed"] = toml_edit::value("true");
            }
            crate::consts::NETWORK_MODE_OPEN => {
                sec["mediator_acl_mode"] = toml_edit::value("explicit_deny");
                sec["global_acl_default"] = toml_edit::value("ALLOW_ALL");
                sec["local_direct_delivery_allowed"] = toml_edit::value("true");
            }
            // Never guess an access policy: an unrecognised mode (the recipe
            // loader already refuses one) must not fall back to an open ACL.
            other => anyhow::bail!(
                "Unknown network mode '{other}': expected '{}' or '{}'",
                crate::consts::NETWORK_MODE_OPEN,
                crate::consts::NETWORK_MODE_CLOSED
            ),
        }

        // CORS policy. `none` (default) leaves `cors_allow_origin` unset
        // so the mediator's default-closed posture applies — actively
        // remove any key the template ships so a recipe round-trip can
        // turn an allowlist back off. `any` emits `*`; `list` emits the
        // validated allowlist verbatim.
        match config.cors_mode.as_str() {
            crate::consts::CORS_MODE_ANY => {
                sec["cors_allow_origin"] = toml_edit::value("*");
            }
            crate::consts::CORS_MODE_LIST => {
                sec["cors_allow_origin"] = toml_edit::value(&config.cors_domains);
            }
            // `none` and any unrecognised value → no cross-origin access.
            _ => {
                if let Some(table) = sec.as_table_mut() {
                    table.remove("cors_allow_origin");
                }
            }
        }
    }

    Ok(doc.to_string())
}

/// The `[server].did_web_self_hosted` value for this setup, or `None` when
/// the mediator must not serve its own DID log.
///
/// Two conditions must both hold:
///   1. A `did.jsonl` was written next to the config (either the did:webvh
///      self-host generator or the VTA-managed serverless path).
///   2. The DID's host matches the public URL host — i.e. this mediator can
///      plausibly serve `/.well-known/did.json` for that DID. When the VTA
///      delegates webvh hosting to a different domain, the mediator must
///      not advertise itself as the authority.
///
/// The value points the runtime at the published log target when the
/// recipe set one: every supported `did_log_target` scheme (`s3://`,
/// `aws_parameter_store://`, `file://`) is readable by the runtime's
/// `read_document`, and on ephemeral compute the local `did.jsonl` dies with
/// the one-shot setup task while the published object survives. Without a
/// target, the local copy is the only source there is — named by the path it
/// was written to (or its in-container path), so it does not depend on the
/// directory the mediator is started from.
fn self_hosted_log_value(config: &WizardConfig, generated: &GeneratedValues) -> Option<String> {
    let should_self_host = generated.did_log_path.is_some()
        && self_host_domain_match(&generated.mediator_did, &config.public_url);
    if !should_self_host {
        return None;
    }
    Some(
        config
            .did_log_target
            .as_deref()
            .or(generated.did_log_path.as_deref())
            .unwrap_or_default()
            .to_string(),
    )
}

/// True when the mediator's DID and the public URL resolve to the same
/// host. Drives whether the wizard activates `did_web_self_hosted` —
/// when both sides agree on the host, this mediator can serve
/// `/.well-known/did.json[l]` for that DID; otherwise some other server
/// is the authority and the field stays commented.
///
/// Comparison is case-insensitive (DNS hosts are case-insensitive) and
/// strips ports, so `https://mediator.example.com:7037` matches
/// `did:webvh:SCID:mediator.example.com`. Returns `false` whenever
/// either input fails to parse or yields no host.
fn self_host_domain_match(mediator_did: &str, public_url: &str) -> bool {
    match (webvh_did_host(mediator_did), url_host(public_url.trim())) {
        (Some(d), Some(u)) => d.eq_ignore_ascii_case(&u),
        _ => false,
    }
}

/// Extract the host segment from a `did:webvh:SCID:host[:port][:path…]`
/// DID. The webvh spec puts the SCID at position 2 and the host at
/// position 3; everything after that is path. A `did:scid:vh:1` DID URL
/// names its log's did:webvh form in its `src`, so its host is that form's.
/// Returns `None` for other DIDs, a did:scid with no `src`, or malformed
/// inputs.
fn webvh_did_host(did: &str) -> Option<String> {
    if did.starts_with("did:scid:") {
        let webvh = didwebvh_rs::DIDWebVHState::convert_scid_id_to_webvh_id(did)?;
        return webvh_did_host(&webvh);
    }
    let stripped = did.strip_prefix("did:webvh:")?;
    let mut parts = stripped.splitn(3, ':');
    let _scid = parts.next()?;
    let host_with_port = parts.next()?;
    // `host[%3Aport]` — webvh percent-encodes the port separator. Only
    // the host portion is meaningful for the domain match.
    let host = host_with_port
        .split_once("%3A")
        .or_else(|| host_with_port.split_once("%3a"))
        .map(|(h, _)| h)
        .unwrap_or(host_with_port);
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Drop any HTTP path from a URL, returning `<scheme>://<host>[:<port>]`.
/// A did:webvh resolves to `<url>/.well-known/did.jsonl`, so a trailing
/// `/mediator/v1` on the operator's public URL must not reach the DID
/// identifier or the VTA's `CreateDidWebvhRequest.url`. Unparseable input
/// is returned unchanged.
pub(crate) fn strip_url_path(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut u) => {
            u.set_path("");
            u.to_string().trim_end_matches('/').to_string()
        }
        Err(_) => raw.to_string(),
    }
}

/// Parse the host out of a public URL. Accepts bare hosts (`example.com`)
/// and full URLs (`https://example.com:7037/path`). Returns `None` when
/// the input is empty or has no parseable host.
fn url_host(url: &str) -> Option<String> {
    if url.is_empty() {
        return None;
    }
    // Try as-is first; if there's no scheme, retry with `https://`
    // so callers don't need to normalise. `url::Url::parse` requires a
    // scheme; without one a bare host like `mediator.example.com` would
    // be rejected, even though it's the form a recipe author may write.
    let parsed = url::Url::parse(url)
        .or_else(|_| url::Url::parse(&format!("https://{url}")))
        .ok()?;
    parsed.host_str().map(|h| h.to_string())
}

/// Build a well-formed `file://` backend URL from the operator's storage
/// path.
///
/// The mediator's `SecretStore` parser treats a `file://` URL per RFC 3986:
/// the segment between `//` and the next `/` is the *authority*, not part of
/// the path. So a relative `file://conf/secrets.json` parses to
/// authority=`conf`, path=`/secrets.json` — the mediator opens `/secrets.json`
/// at the filesystem root, silently writing outside the working directory as
/// root and failing the backend probe with `permission denied` for everyone
/// else (affinidi-tdk-rs#350).
///
/// A correct local URL needs an empty authority and an absolute path:
/// `file:///<abs>` (three slashes). We get there by resolving the path to
/// absolute against the current working directory before formatting — an
/// already-absolute path contributes its own leading `/`, yielding the third
/// slash. We also tolerate an operator pasting a full `file://` URL into the
/// path prompt by stripping a leading `file://` scheme first.
fn file_backend_url(raw_path: &str, encrypted: bool) -> String {
    // Tolerate a `file://`-prefixed value in the path field: `file:///abs`
    // strips to `/abs` (absolute), `file://rel` strips to `rel` (relative).
    let path_str = raw_path.trim();
    let path_str = path_str.strip_prefix("file://").unwrap_or(path_str);
    let path = std::path::Path::new(path_str);

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        // Resolve against the wizard's working directory so the secrets file
        // lands where the operator expects. If `current_dir` is unavailable
        // (e.g. the dir was deleted), fall back to the raw path — the probe
        // will then surface a clear error rather than us guessing.
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => path.to_path_buf(),
        }
    };

    let absolute = absolute.to_string_lossy();
    if encrypted {
        format!("file://{absolute}?encrypt=1")
    } else {
        format!("file://{absolute}")
    }
}

/// Construct the `[secrets].backend` URL from the wizard's per-backend
/// config choices. Mirrors the URL shape the mediator's `SecretStore`
/// parser accepts. `vta://` is no longer supported as a storage scheme —
/// when the operator has a VTA session, the admin credential goes into
/// whichever real backend they chose, not into the VTA itself.
///
/// Public so `generate_and_write` (in `main.rs`) can open the *same*
/// backend the mediator will read at startup before writing the config
/// file — that way provisioning failures surface to the operator rather
/// than only being discovered when the mediator next boots.
pub fn build_backend_url(config: &WizardConfig) -> String {
    let Some(scheme) = config.secret_storage else {
        // Not chosen yet (a TUI summary before the Key Storage step): the
        // keyring default the deployment defaults pick.
        return format!("keyring://{DEFAULT_KEYRING_SERVICE}");
    };
    match scheme {
        SecretScheme::File => {
            file_backend_url(&config.secret_file_path, config.secret_file_encrypted)
        }
        SecretScheme::Keyring => format!("keyring://{}", config.secret_keyring_service),
        SecretScheme::Aws => format!(
            "aws_secrets://{}/{}",
            config.secret_aws_region, config.secret_aws_namespace
        ),
        SecretScheme::Gcp => format!(
            "gcp_secrets://{}/{}",
            config.secret_gcp_project, config.secret_gcp_namespace
        ),
        SecretScheme::Azure => format!("azure_keyvault://{}", config.secret_azure_vault),
        SecretScheme::Vault => vault_backend_url(config),
        SecretScheme::K8s => {
            if config.secret_k8s_namespace.is_empty() {
                format!("k8s://{}", config.secret_k8s_secret_name)
            } else {
                format!(
                    "k8s://{}/{}",
                    config.secret_k8s_namespace, config.secret_k8s_secret_name
                )
            }
        }
    }
}

/// Assemble a `vault://` URL including any non-default auth-method and
/// transport query parameters. Defaults are omitted, so a plain
/// token-auth setup renders the same compact URL as before and a recipe
/// round-trip (parse → fields → build) stays stable.
fn vault_backend_url(config: &WizardConfig) -> String {
    use affinidi_messaging_mediator_common::secrets::{
        VAULT_DEFAULT_APPROLE_MOUNT, VAULT_DEFAULT_JWT_PATH, VAULT_DEFAULT_K8S_MOUNT,
    };
    let mut url = format!(
        "vault://{}/{}",
        config.secret_vault_endpoint, config.secret_vault_mount
    );
    let mut params: Vec<String> = Vec::new();
    match config.secret_vault_auth.as_str() {
        "kubernetes" => {
            params.push("auth=kubernetes".to_string());
            if !config.secret_vault_role.is_empty() {
                params.push(format!("role={}", config.secret_vault_role));
            }
            if !config.secret_vault_k8s_mount.is_empty()
                && config.secret_vault_k8s_mount != VAULT_DEFAULT_K8S_MOUNT
            {
                params.push(format!("k8s_mount={}", config.secret_vault_k8s_mount));
            }
            if !config.secret_vault_jwt_path.is_empty()
                && config.secret_vault_jwt_path != VAULT_DEFAULT_JWT_PATH
            {
                params.push(format!("jwt_path={}", config.secret_vault_jwt_path));
            }
        }
        "approle" => {
            params.push("auth=approle".to_string());
            if !config.secret_vault_approle_mount.is_empty()
                && config.secret_vault_approle_mount != VAULT_DEFAULT_APPROLE_MOUNT
            {
                params.push(format!(
                    "approle_mount={}",
                    config.secret_vault_approle_mount
                ));
            }
        }
        // "token" or empty → default auth, no `auth=` query parameter.
        _ => {}
    }
    if !config.secret_vault_namespace.is_empty() {
        params.push(format!("namespace={}", config.secret_vault_namespace));
    }
    if config.secret_vault_insecure {
        params.push("insecure=1".to_string());
    }
    if !config.secret_vault_ca_cert.is_empty() {
        params.push(format!("ca_cert={}", config.secret_vault_ca_cert));
    }
    if !params.is_empty() {
        url.push('?');
        url.push_str(&params.join("&"));
    }
    url
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{AdminMode, Deployment, DidMethod, SecretScheme, SslMode, VtaMode};

    // ── build_backend_url parametric coverage ─────────────────────────
    //
    // Six backend variants × two `?encrypt=1` modes for file://. Three
    // downstream call sites trust this output verbatim
    // (`generate_and_write`, `phase1_emit_request`, `phase2_apply`),
    // so a typo in any branch silently misroutes secret storage.

    #[test]
    fn build_backend_url_file_relative_resolves_to_absolute_three_slash() {
        // The expected path and build_backend_url both read the CWD, which
        // other tests change; hold the lock so they read the same one.
        let _cwd = crate::cwd_lock();
        // A relative path must be resolved against the CWD into a
        // three-slash `file:///<abs>` URL — a bare `file://conf/secrets.json`
        // is RFC-malformed (authority=`conf`) and opens `/secrets.json` (affinidi-tdk-rs#350).
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::File),
            secret_file_path: "conf/secrets.json".into(),
            secret_file_encrypted: false,
            ..WizardConfig::default()
        };
        let expected = format!(
            "file://{}",
            std::env::current_dir()
                .unwrap()
                .join("conf/secrets.json")
                .display()
        );
        let url = build_backend_url(&cfg);
        assert_eq!(url, expected);
        // Empty authority: exactly three slashes, then an absolute path.
        assert!(url.starts_with("file:///"), "must be three-slash: {url}");
    }

    #[test]
    fn build_backend_url_file_absolute_passes_through() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::File),
            secret_file_path: "/var/lib/mediator/secrets.json".into(),
            secret_file_encrypted: false,
            ..WizardConfig::default()
        };
        assert_eq!(
            build_backend_url(&cfg),
            "file:///var/lib/mediator/secrets.json"
        );
    }

    #[test]
    fn build_backend_url_file_tolerates_pasted_file_url() {
        // An operator who pastes a full `file://` URL into the path prompt
        // must not get a double-prefixed `file://file:///…`.
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::File),
            secret_file_path: "file:///var/lib/mediator/secrets.json".into(),
            secret_file_encrypted: false,
            ..WizardConfig::default()
        };
        assert_eq!(
            build_backend_url(&cfg),
            "file:///var/lib/mediator/secrets.json"
        );
    }

    #[test]
    fn build_backend_url_file_encrypted_appends_query() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::File),
            secret_file_path: "/var/lib/mediator/secrets.json".into(),
            secret_file_encrypted: true,
            ..WizardConfig::default()
        };
        assert_eq!(
            build_backend_url(&cfg),
            "file:///var/lib/mediator/secrets.json?encrypt=1"
        );
    }

    #[test]
    fn build_backend_url_keyring() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::Keyring),
            secret_keyring_service: "affinidi-mediator-prod".into(),
            ..WizardConfig::default()
        };
        assert_eq!(build_backend_url(&cfg), "keyring://affinidi-mediator-prod");
    }

    #[test]
    fn build_backend_url_aws_concatenates_region_and_namespace() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::Aws),
            secret_aws_region: "us-east-1".into(),
            secret_aws_namespace: "mediator/prod".into(),
            ..WizardConfig::default()
        };
        assert_eq!(
            build_backend_url(&cfg),
            "aws_secrets://us-east-1/mediator/prod"
        );
    }

    #[test]
    fn build_backend_url_gcp_concatenates_project_and_namespace() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::Gcp),
            secret_gcp_project: "affinidi-prod".into(),
            secret_gcp_namespace: "mediator-keys".into(),
            ..WizardConfig::default()
        };
        assert_eq!(
            build_backend_url(&cfg),
            "gcp_secrets://affinidi-prod/mediator-keys"
        );
    }

    #[test]
    fn build_backend_url_azure_uses_vault_field() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::Azure),
            secret_azure_vault: "mediator.vault.azure.net".into(),
            ..WizardConfig::default()
        };
        assert_eq!(
            build_backend_url(&cfg),
            "azure_keyvault://mediator.vault.azure.net"
        );
    }

    #[test]
    fn build_backend_url_vault_concatenates_endpoint_and_mount() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::Vault),
            secret_vault_endpoint: "vault.example.com:8200".into(),
            secret_vault_mount: "secret/mediator".into(),
            ..WizardConfig::default()
        };
        assert_eq!(
            build_backend_url(&cfg),
            "vault://vault.example.com:8200/secret/mediator"
        );
    }

    #[test]
    fn build_backend_url_vault_token_auth_omits_query() {
        // Explicit token auth (or empty) renders the same compact URL as
        // before — no `?auth=token`.
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::Vault),
            secret_vault_endpoint: "vault.internal".into(),
            secret_vault_mount: "secret/mediator".into(),
            secret_vault_auth: "token".into(),
            ..WizardConfig::default()
        };
        assert_eq!(
            build_backend_url(&cfg),
            "vault://vault.internal/secret/mediator"
        );
    }

    #[test]
    fn build_backend_url_vault_kubernetes_auth() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::Vault),
            secret_vault_endpoint: "vault.internal".into(),
            secret_vault_mount: "secret/mediator".into(),
            secret_vault_auth: "kubernetes".into(),
            secret_vault_role: "mediator".into(),
            // Backend-default mount/jwt_path are omitted from the URL.
            secret_vault_k8s_mount: "kubernetes".into(),
            secret_vault_namespace: "team-a".into(),
            ..WizardConfig::default()
        };
        assert_eq!(
            build_backend_url(&cfg),
            "vault://vault.internal/secret/mediator?auth=kubernetes&role=mediator&namespace=team-a"
        );
    }

    #[test]
    fn build_backend_url_vault_kubernetes_custom_mount_and_insecure() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::Vault),
            secret_vault_endpoint: "vault.internal".into(),
            secret_vault_mount: "secret/mediator".into(),
            secret_vault_auth: "kubernetes".into(),
            secret_vault_role: "med".into(),
            secret_vault_k8s_mount: "k8s-prod".into(),
            secret_vault_insecure: true,
            ..WizardConfig::default()
        };
        assert_eq!(
            build_backend_url(&cfg),
            "vault://vault.internal/secret/mediator?auth=kubernetes&role=med&k8s_mount=k8s-prod&insecure=1"
        );
    }

    #[test]
    fn build_backend_url_vault_approle_auth() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::Vault),
            secret_vault_endpoint: "vault.internal".into(),
            secret_vault_mount: "secret/mediator".into(),
            secret_vault_auth: "approle".into(),
            secret_vault_approle_mount: "my-approle".into(),
            ..WizardConfig::default()
        };
        assert_eq!(
            build_backend_url(&cfg),
            "vault://vault.internal/secret/mediator?auth=approle&approle_mount=my-approle"
        );
    }

    #[test]
    fn build_backend_url_k8s_with_namespace() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::K8s),
            secret_k8s_namespace: "affinidi".into(),
            secret_k8s_secret_name: "mediator-secrets".into(),
            ..WizardConfig::default()
        };
        assert_eq!(build_backend_url(&cfg), "k8s://affinidi/mediator-secrets");
    }

    #[test]
    fn build_backend_url_k8s_without_namespace() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::K8s),
            secret_k8s_namespace: String::new(),
            secret_k8s_secret_name: "mediator-secrets".into(),
            ..WizardConfig::default()
        };
        assert_eq!(build_backend_url(&cfg), "k8s://mediator-secrets");
    }

    /// A `vault://…?auth=kubernetes` URL survives the recipe round-trip
    /// (build → parse-back → build) unchanged.
    #[test]
    fn vault_kubernetes_url_round_trips_through_recipe() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::Vault),
            secret_vault_endpoint: "vault.internal".into(),
            secret_vault_mount: "secret/mediator".into(),
            secret_vault_auth: "kubernetes".into(),
            secret_vault_role: "mediator".into(),
            secret_vault_namespace: "team-a".into(),
            ..WizardConfig::default()
        };
        let url = build_backend_url(&cfg);
        let mut round = WizardConfig::default();
        crate::recipe::apply_secrets_storage(&url, &mut round).unwrap();
        assert_eq!(build_backend_url(&round), url);
    }

    /// A `k8s://` URL survives the recipe round-trip unchanged.
    #[test]
    fn k8s_url_round_trips_through_recipe() {
        let cfg = WizardConfig {
            secret_storage: Some(SecretScheme::K8s),
            secret_k8s_namespace: "affinidi".into(),
            secret_k8s_secret_name: "mediator-secrets".into(),
            ..WizardConfig::default()
        };
        let url = build_backend_url(&cfg);
        let mut round = WizardConfig::default();
        crate::recipe::apply_secrets_storage(&url, &mut round).unwrap();
        assert_eq!(build_backend_url(&round), url);
    }

    #[test]
    fn build_backend_url_unset_scheme_is_the_keyring_default() {
        // Before the Key Storage step has run there is no scheme; the
        // writer names the keyring default the deployment defaults pick.
        // (`string://`, `vta://` and unknown schemes no longer reach a
        // `WizardConfig`: the recipe loader refuses them.)
        let cfg = WizardConfig {
            secret_storage: None,
            ..WizardConfig::default()
        };
        assert_eq!(build_backend_url(&cfg), "keyring://affinidi-mediator");
    }

    /// An operator's live config: every non-default setting the sealed
    /// phase-2 recovery used to reset (2026-12-20 staging incident).
    const OPERATOR_CONFIG: &str = r#"# operator header comment
mediator_did = "did://did:webvh:QmOld:mediator.example.com"

[secrets]
backend = "aws_secrets://us-east-1/prod/mediator/"

[server]
listen_address = "0.0.0.0:8080"
api_prefix = "/"
# the operator's own admin
admin_did = "did://did:webvh:QmAdmin:admin.example.com"

[database]
database_url = "redis://redis.internal/"
functions_file = "/opt/mediator/atm-functions.lua"

[security]
mediator_acl_mode = "explicit_deny"
global_acl_default = "ALLOW_ALL"
cors_allow_origin = "*" # wide open on purpose
did_privacy_mode = "off"
"#;

    fn reprovision_config() -> WizardConfig {
        WizardConfig {
            config_path: "/srv/mediator/conf/mediator.toml".into(),
            secret_storage: Some(SecretScheme::Aws),
            secret_aws_region: "us-east-1".into(),
            secret_aws_namespace: "prod/mediator/".into(),
            // Setup defaults that must not reach the existing file.
            network_mode: NETWORK_MODE_CLOSED.into(),
            cors_mode: CORS_MODE_NONE.into(),
            listen_address: "0.0.0.0:7037".into(),
            admin_did_mode: Some(AdminMode::Generate),
            ..WizardConfig::default()
        }
    }

    #[test]
    fn update_existing_toml_changes_only_the_identity() {
        let config = reprovision_config();
        let generated = GeneratedValues {
            mediator_did: "did:webvh:QmNew:mediator.example.com".into(),
            admin_did: None,
            ..test_generated()
        };
        // A different mediator DID is refused unless the run allows it, and
        // nothing is produced to write.
        let err = update_existing_toml(OPERATOR_CONFIG, &config, &generated, false).unwrap_err();
        assert!(err.to_string().contains("--allow-identity-change"), "{err}");
        assert!(err.to_string().contains("mediator_did"), "{err}");

        let update = update_existing_toml(OPERATOR_CONFIG, &config, &generated, true).unwrap();
        assert_eq!(
            update.changes,
            vec![ConfigChange {
                key: "mediator_did",
                old: Some("did://did:webvh:QmOld:mediator.example.com".into()),
                new: "did://did:webvh:QmNew:mediator.example.com".into(),
            }]
        );
        let expected = OPERATOR_CONFIG.replace("QmOld", "QmNew");
        assert_eq!(update.content, expected, "nothing else may change");
    }

    #[test]
    fn update_existing_toml_with_the_same_identity_is_a_no_op() {
        let config = reprovision_config();
        let generated = GeneratedValues {
            mediator_did: "did:webvh:QmOld:mediator.example.com".into(),
            admin_did: Some("did:webvh:QmAdmin:admin.example.com".into()),
            ..test_generated()
        };
        let update = update_existing_toml(OPERATOR_CONFIG, &config, &generated, false).unwrap();
        assert!(update.changes.is_empty(), "{:?}", update.changes);
        assert_eq!(update.content, OPERATOR_CONFIG);
    }

    #[test]
    fn update_existing_toml_reports_an_explicit_admin_and_backend_change() {
        let mut config = reprovision_config();
        config.secret_aws_namespace = "mediator-v2/".into();
        let generated = GeneratedValues {
            mediator_did: "did:webvh:QmOld:mediator.example.com".into(),
            admin_did: Some("did:key:z6MkVtaCredential".into()),
            ..test_generated()
        };
        // Replacing the operator's admin is refused unless the run allows it.
        let err = update_existing_toml(OPERATOR_CONFIG, &config, &generated, false).unwrap_err();
        assert!(err.to_string().contains("server.admin_did"), "{err}");

        let update = update_existing_toml(OPERATOR_CONFIG, &config, &generated, true).unwrap();
        let keys: Vec<_> = update.changes.iter().map(|c| c.key).collect();
        assert_eq!(keys, vec!["secrets.backend", "server.admin_did"]);
        let doc: toml::Value = toml::from_str(&update.content).unwrap();
        assert_eq!(
            doc["server"]["admin_did"].as_str(),
            Some("did://did:key:z6MkVtaCredential")
        );
        assert_eq!(
            doc["secrets"]["backend"].as_str(),
            Some("aws_secrets://us-east-1/mediator-v2/")
        );
        assert_eq!(
            doc["security"]["global_acl_default"].as_str(),
            Some("ALLOW_ALL")
        );
        // The comment above the key survives the rewrite.
        assert!(
            update
                .content
                .contains("# the operator's own admin\nadmin_did")
        );
    }

    #[test]
    fn update_existing_toml_leaves_a_mediator_did_reference_alone() {
        let existing = OPERATOR_CONFIG.replace(
            "did://did:webvh:QmOld:mediator.example.com",
            "aws_parameter_store:///mediator/did",
        );
        let generated = GeneratedValues {
            mediator_did: "did:webvh:QmNew:mediator.example.com".into(),
            admin_did: None,
            ..test_generated()
        };
        let update =
            update_existing_toml(&existing, &reprovision_config(), &generated, false).unwrap();
        assert!(update.changes.is_empty());
        assert_eq!(update.content, existing);
        assert_eq!(update.notes.len(), 1);
        assert!(update.notes[0].contains("did:webvh:QmNew"));
    }

    #[test]
    fn refuse_identity_change_allows_filling_an_empty_field() {
        assert!(refuse_identity_change("mediator_did", None, "did://did:a", false).is_ok());
        assert!(refuse_identity_change("mediator_did", Some(""), "did://did:a", false).is_ok());
        assert!(
            refuse_identity_change("mediator_did", Some("did://did:a"), "did://did:a", false)
                .is_ok()
        );
        assert!(
            refuse_identity_change("mediator_did", Some("did:a"), "did://did:b", false).is_err()
        );
        assert!(refuse_identity_change("mediator_did", Some("did:a"), "did://did:b", true).is_ok());
    }

    fn test_generated() -> GeneratedValues {
        GeneratedValues {
            mediator_did: "did:peer:2.Vtest.Etest".into(),
            jwt_secret: Some(b"test_jwt_secret_pkcs8".to_vec()),
            admin_did: Some("did:key:z6MkTest".into()),
            admin_secret: None,
            ssl_cert_path: None,
            ssl_key_path: None,
            did_log_path: None,
        }
    }

    #[test]
    fn a_new_mediator_enforces_trust_task_checks() {
        let toml = generate_toml(&WizardConfig::default(), &test_generated()).unwrap();
        assert!(
            toml.contains("trust_task_verification = \"enforce\""),
            "{toml}"
        );
        assert!(!toml.contains("trust_task_verification = \"warn\""));
    }

    #[test]
    fn open_network_mode_emits_explicit_deny_trio() {
        // Open is the wizard default — the trio is `explicit_deny` /
        // `ALLOW_ALL` / `local_direct_delivery_allowed = "true"`. Asserts
        // that the writer overwrites the template's hard-coded closed
        // trio, not just appends.
        let config = WizardConfig {
            network_mode: crate::consts::NETWORK_MODE_OPEN.into(),
            ..WizardConfig::default()
        };
        let toml = generate_toml(&config, &test_generated()).unwrap();
        assert!(toml.contains("mediator_acl_mode = \"explicit_deny\""));
        assert!(toml.contains("global_acl_default = \"ALLOW_ALL\""));
        assert!(toml.contains("local_direct_delivery_allowed = \"true\""));
        // Closed trio must NOT survive — match the assignment value,
        // not the bare token (which appears in the template's `### ACL
        // logic mode: explicit_deny | explicit_allow` doc comment).
        assert!(!toml.contains("mediator_acl_mode = \"explicit_allow\""));
        assert!(!toml.contains("\"DENY_ALL,LOCAL,SEND_MESSAGES,RECEIVE_MESSAGES\""));
    }

    #[test]
    fn closed_network_mode_emits_explicit_allow_trio() {
        let config = WizardConfig {
            network_mode: crate::consts::NETWORK_MODE_CLOSED.into(),
            ..WizardConfig::default()
        };
        let toml = generate_toml(&config, &test_generated()).unwrap();
        assert!(toml.contains("mediator_acl_mode = \"explicit_allow\""));
        assert!(
            toml.contains("global_acl_default = \"DENY_ALL,LOCAL,SEND_MESSAGES,RECEIVE_MESSAGES\"")
        );
        assert!(toml.contains("local_direct_delivery_allowed = \"true\""));
        // Open trio must NOT survive.
        assert!(!toml.contains("global_acl_default = \"ALLOW_ALL\""));
        assert!(!toml.contains("mediator_acl_mode = \"explicit_deny\""));
    }

    #[test]
    fn unknown_network_mode_is_refused_not_opened() {
        // An unrecognised mode must never fall back to an open ACL.
        let config = WizardConfig {
            network_mode: "totally-not-a-real-mode".into(),
            ..WizardConfig::default()
        };
        let err = generate_toml(&config, &test_generated()).unwrap_err();
        assert!(err.to_string().contains("Unknown network mode"), "{err}");
    }

    #[test]
    fn cors_mode_none_leaves_origin_unset() {
        // Default-closed: no active `cors_allow_origin` assignment lands
        // in the generated config (the template only carries it as a
        // commented example).
        let config = WizardConfig {
            cors_mode: crate::consts::CORS_MODE_NONE.into(),
            ..WizardConfig::default()
        };
        let toml = generate_toml(&config, &test_generated()).unwrap();
        assert!(
            !toml.contains("\ncors_allow_origin ="),
            "expected no active cors_allow_origin assignment, got:\n{toml}"
        );
    }

    #[test]
    fn cors_mode_any_emits_wildcard() {
        let config = WizardConfig {
            cors_mode: crate::consts::CORS_MODE_ANY.into(),
            ..WizardConfig::default()
        };
        let toml = generate_toml(&config, &test_generated()).unwrap();
        assert!(toml.contains("cors_allow_origin = \"*\""));
    }

    #[test]
    fn cors_mode_list_emits_domains_verbatim() {
        let config = WizardConfig {
            cors_mode: crate::consts::CORS_MODE_LIST.into(),
            cors_domains: "https://app.affinidi.com,https://*.affinidi.com".into(),
            ..WizardConfig::default()
        };
        let toml = generate_toml(&config, &test_generated()).unwrap();
        assert!(
            toml.contains(
                "cors_allow_origin = \"https://app.affinidi.com,https://*.affinidi.com\""
            )
        );
    }

    /// The `[didcomm_v1]` section is written only when enabled, and a re-run
    /// that turns it off strips it — leaving a stale `enabled = true` behind
    /// would keep the mediator accepting v1 traffic the operator just disabled.
    /// Every key the wizard writes is one the mediator reads — the mediator
    /// warns on any it does not recognise (Keyring VTI-06), so a wizard that
    /// wrote one would greet every new operator with a false alarm.
    #[test]
    fn generated_config_has_no_unknown_keys() {
        let variants = [
            WizardConfig::default(),
            WizardConfig {
                cors_mode: crate::consts::CORS_MODE_LIST.into(),
                cors_domains: "https://app.example.com".into(),
                didcomm_v1_enabled: true,
                network_mode: crate::consts::NETWORK_MODE_CLOSED.into(),
                ..WizardConfig::default()
            },
        ];
        for config in variants {
            let toml = generate_toml(&config, &test_generated()).unwrap();
            let (_, unknown) = affinidi_messaging_mediator_config::env::parse_config(&toml)
                .expect("generated config parses");
            assert!(unknown.is_empty(), "wizard wrote unknown keys: {unknown:?}");
        }
    }

    #[test]
    fn didcomm_v1_section_is_written_only_when_enabled() {
        let base = WizardConfig {
            config_path: "conf/mediator.toml".into(),
            deployment_type: Some(Deployment::Local),
            didcomm_enabled: true,
            did_method: Some(DidMethod::Peer),
            secret_storage: None,
            ssl_mode: Some(SslMode::None),
            database_url: DEFAULT_REDIS_URL.into(),
            admin_did_mode: Some(AdminMode::Generate),
            listen_address: DEFAULT_LISTEN_ADDR.into(),
            ..WizardConfig::default()
        };

        // Off (the default): no section at all, so a v2-only config is untouched.
        let toml = generate_toml(&base, &test_generated()).unwrap();
        assert!(!toml.contains("[didcomm_v1]"));

        // On, forwards still authenticated.
        let enabled = WizardConfig {
            didcomm_v1_enabled: true,
            ..base.clone()
        };
        let toml = generate_toml(&enabled, &test_generated()).unwrap();
        assert!(toml.contains("[didcomm_v1]"));
        assert!(toml.contains("enabled = true"));
        assert!(toml.contains("allow_unauthenticated_forwards = false"));

        // On, with the Aries-compatible posture explicitly chosen.
        let anon = WizardConfig {
            didcomm_v1_enabled: true,
            didcomm_v1_allow_unauthenticated_forwards: true,
            ..base.clone()
        };
        let toml = generate_toml(&anon, &test_generated()).unwrap();
        assert!(toml.contains("allow_unauthenticated_forwards = true"));
    }

    #[test]
    fn test_generate_toml_preserves_all_fields() {
        let config = WizardConfig {
            config_path: "conf/mediator.toml".into(),
            deployment_type: Some(Deployment::Local),
            use_vta: false,
            vta_mode: None,
            didcomm_enabled: true,
            tsp_enabled: false,
            did_method: Some(DidMethod::Peer),
            public_url: String::new(),
            secret_storage: None,
            ssl_mode: Some(SslMode::None),
            ssl_cert_path: String::new(),
            ssl_key_path: String::new(),
            database_url: DEFAULT_REDIS_URL.into(),
            admin_did_mode: Some(AdminMode::Generate),
            listen_address: DEFAULT_LISTEN_ADDR.into(),
            ..WizardConfig::default()
        };

        let toml = generate_toml(&config, &test_generated()).unwrap();

        // Verify wizard-set values
        assert!(toml.contains("mediator_did = \"did://did:peer:2.Vtest.Etest\""));
        assert!(toml.contains("use_ssl = \"false\""));
        assert!(toml.contains("database_url = \"redis://127.0.0.1/\""));
        assert!(toml.contains("admin_did = \"did://did:key:z6MkTest\""));
        // JWT signing secret is now a well-known key in the backend, not a
        // config field.
        assert!(!toml.contains("jwt_authorization_secret"));
        assert!(toml.contains("[secrets]"));
        assert!(toml.contains("backend ="));

        // Verify fields from template that wizard doesn't touch are preserved
        assert!(toml.contains("database_timeout"));
        assert!(toml.contains("[streaming]"));
        assert!(toml.contains("[did_resolver]"));
        assert!(toml.contains("[limits]"));
        assert!(toml.contains("[processors.forwarding]"));
        assert!(toml.contains("[processors.message_expiry_cleanup]"));
        assert!(toml.contains("block_anonymous_outer_envelope"));
        assert!(toml.contains("force_session_did_match"));

        // VTA section should be removed for did:peer —
        // check that the section header line is gone (credential/context fields removed)
        assert!(!toml.contains("credential = "));
        assert!(!toml.contains("context = "));
    }

    /// Round-trip drift guard (mediator T19): every wizard-generated config must
    /// deserialize into the mediator's shared `ConfigRaw` schema. The wizard
    /// renders TOML from a commented template via `toml_edit` (so operators keep
    /// the inline docs); this proves that output still matches the types the
    /// mediator actually parses, so the wizard and the mediator can't silently
    /// drift apart. Covers the renderer's main branches (network mode, storage
    /// backend, CORS, secret backend, VTA vs self-hosted).
    #[test]
    fn generated_config_parses_as_shared_config_schema() {
        use crate::consts;
        use affinidi_messaging_mediator_config::ConfigRaw;

        let cases: Vec<(&str, WizardConfig)> = vec![
            (
                "open / redis / string-backend",
                WizardConfig {
                    network_mode: consts::NETWORK_MODE_OPEN.into(),
                    secret_storage: None,
                    database_url: consts::DEFAULT_REDIS_URL.into(),
                    listen_address: consts::DEFAULT_LISTEN_ADDR.into(),
                    ..WizardConfig::default()
                },
            ),
            (
                "closed / fjall / cors-list",
                WizardConfig {
                    network_mode: consts::NETWORK_MODE_CLOSED.into(),
                    storage_backend: consts::STORAGE_BACKEND_FJALL.into(),
                    fjall_data_dir: "./data".into(),
                    cors_mode: consts::CORS_MODE_LIST.into(),
                    cors_domains: "https://app.affinidi.com".into(),
                    ..WizardConfig::default()
                },
            ),
            (
                "vta-online",
                WizardConfig {
                    use_vta: true,
                    vta_mode: Some(VtaMode::Online),
                    did_method: Some(DidMethod::Vta),
                    secret_storage: None,
                    ..WizardConfig::default()
                },
            ),
        ];

        for (label, cfg) in cases {
            let generated = test_generated();
            let toml = generate_toml(&cfg, &generated)
                .unwrap_or_else(|e| panic!("[{label}] generate_toml failed: {e}"));
            let parsed: ConfigRaw = toml::from_str(&toml).unwrap_or_else(|e| {
                panic!(
                    "[{label}] wizard output must parse as the mediator's ConfigRaw schema: {e}\n\
                     --- generated ---\n{toml}"
                )
            });
            // Spot-check that wizard-set values survived the round trip.
            assert!(
                parsed.mediator_did.contains(&generated.mediator_did),
                "[{label}] mediator_did round-trips into the schema"
            );
            assert!(
                !parsed.secrets.backend.is_empty(),
                "[{label}] secrets.backend is populated"
            );
        }
    }

    /// Config-equivalence guard (mediator T22): the flag shorthands of
    /// `--non-interactive` and the same values in a `--from <recipe>` must
    /// produce the SAME `mediator.toml`. Both now go through one recipe
    /// (`headless::build`), so this holds by construction; the test keeps it
    /// that way.
    #[test]
    fn cli_and_recipe_paths_produce_identical_config() {
        use clap::Parser;
        let args = crate::cli::Args::parse_from([
            "mediator-setup",
            "--non-interactive",
            "--did-method",
            "peer",
            "--protocol",
            "didcomm",
            "--secret-storage",
            "keyring",
            "--admin",
            "generate",
        ]);
        let built = crate::headless::build(&args, crate::headless::Mode::Flags).expect("flags");
        let cli_config = crate::recipe::to_wizard_config(&built.recipe).expect("flags -> config");

        // The same setup expressed as a recipe.
        let recipe_toml = r#"
[deployment]
type = "local"
protocols = ["didcomm"]

[identity]
did_method = "did:peer"

[secrets]
storage = "keyring://"

[security]
admin = "generate"
"#;
        let recipe: crate::recipe::BuildRecipe = toml::from_str(recipe_toml).expect("parse recipe");
        let recipe_config = crate::recipe::to_wizard_config(&recipe).expect("recipe -> config");

        let generated = test_generated();
        assert_eq!(
            generate_toml(&cli_config, &generated).expect("cli generate_toml"),
            generate_toml(&recipe_config, &generated).expect("recipe generate_toml"),
            "the --non-interactive and --from <recipe> paths must render identical \
             mediator.toml for the same setup",
        );
    }

    #[test]
    fn test_generate_toml_vta() {
        let config = WizardConfig {
            config_path: "conf/mediator.toml".into(),
            deployment_type: Some(Deployment::Server),
            use_vta: true,
            vta_mode: Some(VtaMode::Online),
            didcomm_enabled: true,
            tsp_enabled: false,
            did_method: Some(DidMethod::Vta),
            public_url: String::new(),
            secret_storage: None,
            ssl_mode: Some(SslMode::None),
            ssl_cert_path: String::new(),
            ssl_key_path: String::new(),
            database_url: "redis://redis.example.com/".into(),
            admin_did_mode: Some(AdminMode::Generate),
            listen_address: DEFAULT_LISTEN_ADDR.into(),
            ..WizardConfig::default()
        };

        let generated = GeneratedValues {
            mediator_did: "vta://mediator".into(),
            jwt_secret: Some(b"test_jwt".to_vec()),
            admin_did: Some("did:key:z6MkTest".into()),
            admin_secret: None,
            ssl_cert_path: None,
            ssl_key_path: None,
            did_log_path: None,
        };

        let toml = generate_toml(&config, &generated).unwrap();
        // `[secrets]` replaces the old `[vta]` + `mediator_secrets`
        // plumbing — the VTA session is recorded in the unified secret
        // backend via the admin credential, not as a config-file section.
        assert!(toml.contains("[secrets]"));
        assert!(toml.contains("backend ="));
        assert!(toml.contains("database_url = \"redis://redis.example.com/\""));
    }

    #[test]
    fn test_ssl_self_signed() {
        let config = WizardConfig {
            ssl_mode: Some(SslMode::SelfSigned),
            did_method: Some(DidMethod::Peer),
            secret_storage: None,
            ..WizardConfig::default()
        };
        let generated = GeneratedValues {
            ssl_cert_path: Some("keys/end.cert".into()),
            ssl_key_path: Some("keys/end.key".into()),
            ..test_generated()
        };
        let toml = generate_toml(&config, &generated).unwrap();
        assert!(toml.contains("use_ssl = \"true\""));
        assert!(toml.contains("ssl_certificate_file = \"keys/end.cert\""));
        assert!(toml.contains("ssl_key_file = \"keys/end.key\""));
    }

    #[test]
    fn test_ssl_existing_certificates() {
        let config = WizardConfig {
            ssl_mode: Some(SslMode::Existing),
            ssl_cert_path: "/etc/ssl/cert.pem".into(),
            ssl_key_path: "/etc/ssl/key.pem".into(),
            did_method: Some(DidMethod::Peer),
            secret_storage: None,
            ..WizardConfig::default()
        };
        let toml = generate_toml(&config, &test_generated()).unwrap();
        assert!(toml.contains("use_ssl = \"true\""));
        assert!(toml.contains("ssl_certificate_file = \"/etc/ssl/cert.pem\""));
        assert!(toml.contains("ssl_key_file = \"/etc/ssl/key.pem\""));
    }

    #[test]
    fn test_no_admin_did_removes_field() {
        let config = WizardConfig {
            admin_did_mode: Some(AdminMode::Skip),
            did_method: Some(DidMethod::Peer),
            secret_storage: None,
            ..WizardConfig::default()
        };
        let generated = GeneratedValues {
            admin_did: None,
            admin_secret: None,
            ..test_generated()
        };
        let toml = generate_toml(&config, &generated).unwrap();
        // admin_did should not appear as a key=value (may appear in comments)
        assert!(!toml.contains("admin_did = \"did://"));
    }

    /// True when the rendered TOML contains an *active* (uncommented)
    /// `did_web_self_hosted = ...` line. The template's commented
    /// fallback (`# did_web_self_hosted = ...`) is intentionally
    /// ignored — assertions about wizard behaviour care about the
    /// active key, not the documentation comment.
    fn has_active_did_web_self_hosted(toml: &str) -> bool {
        toml.lines()
            .any(|line| line.trim_start().starts_with("did_web_self_hosted"))
    }

    #[test]
    fn test_trust_xff_cidrs_are_written_to_the_server_section() {
        let config = WizardConfig {
            trust_xff_cidrs: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
            ..WizardConfig::default()
        };
        let toml = generate_toml(&config, &test_generated()).unwrap();
        assert!(toml.contains("trust_xff_cidrs = [\"10.0.0.0/8\", \"2001:db8::/32\"]"));

        let default = generate_toml(&WizardConfig::default(), &test_generated()).unwrap();
        assert!(default.contains("trust_xff_cidrs = []"));
    }

    #[test]
    fn test_webvh_self_host_with_matching_domain_activates_line() {
        // did:webvh self-host generator always produces a DID whose
        // host segment is the public URL host (the SCID is computed
        // from the very same domain). The wizard must activate
        // `did_web_self_hosted` so the mediator serves
        // `/.well-known/did.jsonl` for its own DID.
        let config = WizardConfig {
            did_method: Some(DidMethod::Webvh),
            secret_storage: None,
            public_url: "https://mediator.example.com".into(),
            ..WizardConfig::default()
        };
        let generated = GeneratedValues {
            mediator_did: "did:webvh:QmScid:mediator.example.com".into(),
            did_log_path: Some("file:///srv/conf/did.jsonl".into()),
            ..test_generated()
        };
        let toml = generate_toml(&config, &generated).unwrap();
        assert!(has_active_did_web_self_hosted(&toml));
        assert!(toml.contains("did_web_self_hosted = \"file:///srv/conf/did.jsonl\""));
    }

    #[test]
    fn test_did_log_target_becomes_did_web_self_hosted() {
        // When the recipe publishes the log (`[output].did_log_target`),
        // the generated mediator.toml must point `did_web_self_hosted` at
        // that same target — not at the local `./conf/did.jsonl`, which on
        // ephemeral compute dies with the one-shot setup task. This is the
        // whole point of the shared target grammar: the string the wizard
        // writes is the string the runtime reads, with no hand-editing.
        let config = WizardConfig {
            did_method: Some(DidMethod::Webvh),
            secret_storage: None,
            public_url: "https://mediator.example.com".into(),
            did_log_target: Some("s3://my-bucket/mediator/did.jsonl?region=eu-west-1".into()),
            ..WizardConfig::default()
        };
        let generated = GeneratedValues {
            mediator_did: "did:webvh:QmScid:mediator.example.com".into(),
            did_log_path: Some("file:///srv/conf/did.jsonl".into()),
            ..test_generated()
        };
        let toml = generate_toml(&config, &generated).unwrap();
        assert!(has_active_did_web_self_hosted(&toml));
        assert!(toml.contains(
            "did_web_self_hosted = \"s3://my-bucket/mediator/did.jsonl?region=eu-west-1\""
        ));
        // Only the template's commented fallback may still mention the local
        // file — no *active* line may point at it.
        assert!(!toml.lines().any(|line| {
            line.trim_start()
                .starts_with("did_web_self_hosted = \"file://")
        }));
    }

    #[test]
    fn test_did_log_target_without_self_host_stays_commented() {
        // A publish target alone must not activate the line: if the DID's
        // host doesn't match the public URL, this mediator is not the
        // authority for the log no matter where it was published.
        let config = WizardConfig {
            did_method: Some(DidMethod::Vta),
            secret_storage: None,
            public_url: "https://mediator.example.com".into(),
            did_log_target: Some("s3://my-bucket/mediator/did.jsonl".into()),
            ..WizardConfig::default()
        };
        let generated = GeneratedValues {
            mediator_did: "did:webvh:QmScid:webvh.vta-host.com".into(),
            did_log_path: Some("file:///srv/conf/did.jsonl".into()),
            ..test_generated()
        };
        let toml = generate_toml(&config, &generated).unwrap();
        assert!(!has_active_did_web_self_hosted(&toml));
    }

    #[test]
    fn test_webvh_with_mismatched_domain_leaves_commented() {
        // VTA-managed path: VTA mints a DID hosted on a different
        // webvh server. Even though a `did.jsonl` lands next to the
        // config, the mediator must NOT advertise itself as the
        // authority — leaving the line commented protects against
        // serving stale content for someone else's DID.
        let config = WizardConfig {
            did_method: Some(DidMethod::Vta),
            secret_storage: None,
            public_url: "https://mediator.example.com".into(),
            ..WizardConfig::default()
        };
        let generated = GeneratedValues {
            mediator_did: "did:webvh:QmScid:webvh.vta-host.com".into(),
            did_log_path: Some("file:///srv/conf/did.jsonl".into()),
            ..test_generated()
        };
        let toml = generate_toml(&config, &generated).unwrap();
        assert!(!has_active_did_web_self_hosted(&toml));
        // Comment line from the template should still be present so the
        // operator can flip it later if they take over hosting.
        assert!(toml.contains("# did_web_self_hosted"));
    }

    #[test]
    fn test_webvh_with_matching_domain_but_no_jsonl_stays_commented() {
        // Defensive: domain-match alone isn't enough — there has to
        // be a did.jsonl on disk for the line to point at.
        let config = WizardConfig {
            did_method: Some(DidMethod::Vta),
            secret_storage: None,
            public_url: "https://mediator.example.com".into(),
            ..WizardConfig::default()
        };
        let generated = GeneratedValues {
            mediator_did: "did:webvh:QmScid:mediator.example.com".into(),
            did_log_path: None,
            ..test_generated()
        };
        let toml = generate_toml(&config, &generated).unwrap();
        assert!(!has_active_did_web_self_hosted(&toml));
    }

    #[test]
    fn test_webvh_with_empty_public_url_stays_commented() {
        // `public_url` may be unset (e.g. minimal recipe). Without
        // both sides we fail closed and leave the line commented.
        let config = WizardConfig {
            did_method: Some(DidMethod::Webvh),
            secret_storage: None,
            public_url: String::new(),
            ..WizardConfig::default()
        };
        let generated = GeneratedValues {
            mediator_did: "did:webvh:QmScid:mediator.example.com".into(),
            did_log_path: Some("file:///srv/conf/did.jsonl".into()),
            ..test_generated()
        };
        let toml = generate_toml(&config, &generated).unwrap();
        assert!(!has_active_did_web_self_hosted(&toml));
    }

    #[test]
    fn test_webvh_domain_match_is_case_insensitive_and_strips_port() {
        // DNS hosts are case-insensitive; bind ports on the public URL
        // shouldn't break the equality check.
        let config = WizardConfig {
            did_method: Some(DidMethod::Webvh),
            secret_storage: None,
            public_url: "https://Mediator.Example.com:7037".into(),
            ..WizardConfig::default()
        };
        let generated = GeneratedValues {
            mediator_did: "did:webvh:QmScid:mediator.example.com".into(),
            did_log_path: Some("file:///srv/conf/did.jsonl".into()),
            ..test_generated()
        };
        let toml = generate_toml(&config, &generated).unwrap();
        assert!(has_active_did_web_self_hosted(&toml));
    }

    #[test]
    fn test_non_webvh_removes_self_hosted() {
        let config = WizardConfig {
            did_method: Some(DidMethod::Peer),
            secret_storage: None,
            ..WizardConfig::default()
        };
        let toml = generate_toml(&config, &test_generated()).unwrap();
        // should not appear as an active key=value (commented form may
        // still survive from the template)
        assert!(!has_active_did_web_self_hosted(&toml));
    }

    // ── self_host_domain_match unit tests ─────────────────────────────

    #[test]
    fn self_host_domain_match_basic_match() {
        assert!(self_host_domain_match(
            "did:webvh:QmScid:mediator.example.com",
            "https://mediator.example.com",
        ));
    }

    #[test]
    fn self_host_domain_match_bare_host_in_url() {
        // Recipe authors may write a bare host without scheme.
        assert!(self_host_domain_match(
            "did:webvh:QmScid:mediator.example.com",
            "mediator.example.com",
        ));
    }

    #[test]
    fn self_host_domain_match_strips_port_and_path() {
        assert!(self_host_domain_match(
            "did:webvh:QmScid:mediator.example.com",
            "https://mediator.example.com:7037/mediator/v1/",
        ));
    }

    #[test]
    fn self_host_domain_match_case_insensitive() {
        assert!(self_host_domain_match(
            "did:webvh:QmScid:Mediator.Example.com",
            "https://mediator.example.COM",
        ));
    }

    #[test]
    fn self_host_domain_match_rejects_different_hosts() {
        assert!(!self_host_domain_match(
            "did:webvh:QmScid:webvh.vta-host.com",
            "https://mediator.example.com",
        ));
    }

    #[test]
    fn self_host_domain_match_rejects_non_webvh_did() {
        // did:peer / did:key DIDs have no host — fail closed.
        assert!(!self_host_domain_match(
            "did:peer:2.Vtest.Etest",
            "https://mediator.example.com",
        ));
        assert!(!self_host_domain_match(
            "did:key:z6MkTest",
            "https://mediator.example.com",
        ));
    }

    #[test]
    fn self_host_domain_match_rejects_empty_inputs() {
        assert!(!self_host_domain_match("", "https://mediator.example.com"));
        assert!(!self_host_domain_match(
            "did:webvh:QmScid:mediator.example.com",
            "",
        ));
        assert!(!self_host_domain_match("", ""));
    }

    #[test]
    fn webvh_did_host_handles_percent_encoded_port() {
        // Per webvh spec the port separator is percent-encoded as
        // `%3A`. The host-only comparison should drop the port.
        assert_eq!(
            webvh_did_host("did:webvh:QmScid:localhost%3A8000"),
            Some("localhost".to_string())
        );
        assert_eq!(
            webvh_did_host("did:webvh:QmScid:localhost%3a8000"),
            Some("localhost".to_string())
        );
    }

    #[test]
    fn webvh_did_host_handles_path_segments() {
        // webvh DIDs may carry path segments after the host — e.g.
        // `did:webvh:SCID:host:tenant:subpath`. The first segment
        // after the SCID is the host (port may be percent-encoded).
        assert_eq!(
            webvh_did_host("did:webvh:QmScid:mediator.example.com:tenant:abc"),
            Some("mediator.example.com".to_string())
        );
    }

    #[test]
    fn webvh_did_host_reads_a_did_scid_src() {
        assert_eq!(
            webvh_did_host("did:scid:vh:1:QmScid?src=mediator.example.com"),
            Some("mediator.example.com".into())
        );
        assert_eq!(
            webvh_did_host("did:scid:vh:1:QmScid?src=localhost:8000/tenant"),
            Some("localhost".into())
        );
        // A bare did:scid names no host.
        assert_eq!(webvh_did_host("did:scid:vh:1:QmScid"), None);
        assert!(self_host_domain_match(
            "did:scid:vh:1:QmScid?src=mediator.example.com",
            "https://mediator.example.com/mediator/v1"
        ));
    }

    #[test]
    fn webvh_did_host_returns_none_for_malformed() {
        assert_eq!(webvh_did_host("did:peer:2.Vtest"), None);
        assert_eq!(webvh_did_host("did:webvh:onlyone"), None);
        assert_eq!(webvh_did_host(""), None);
    }

    #[test]
    fn test_all_secret_storage_refs() {
        // Unified model: every backend choice becomes a single
        // `[secrets].backend = "<url>"` in mediator.toml. `string://` and
        // `vta://` are no longer storage backends (string:// dropped;
        // vta:// is a key *source*, not a store).
        // The file:// backend resolves its (default, relative) path against
        // the CWD into a three-slash absolute URL (affinidi-tdk-rs#350), so compute the
        // expected value the same way rather than hard-coding it.
        // Same lock the `CwdGuard`s take: this reads the process-wide current
        // directory, which another test would otherwise be free to relocate
        // between this line and `generate_toml`'s own resolution below.
        let _cwd = crate::cwd_lock();
        let file_backend = format!(
            "file://{}",
            std::env::current_dir()
                .unwrap()
                .join(crate::consts::DEFAULT_SECRET_FILE_PATH)
                .display()
        );
        let cases = [
            (SecretScheme::File, file_backend.as_str()),
            (SecretScheme::Keyring, "keyring://affinidi-mediator"),
            (SecretScheme::Aws, "aws_secrets://us-east-1/mediator/"),
        ];
        for (storage, expected_backend) in cases {
            let config = WizardConfig {
                did_method: Some(DidMethod::Peer),
                secret_storage: Some(storage),
                ..WizardConfig::default()
            };
            let toml = generate_toml(&config, &test_generated()).unwrap();
            assert!(
                toml.contains(&format!("backend = \"{expected_backend}\"")),
                "storage={}: expected backend=\"{expected_backend}\" in output",
                storage.prefix()
            );
        }
    }

    #[test]
    fn test_listen_address_set() {
        let config = WizardConfig {
            listen_address: "127.0.0.1:9090".into(),
            did_method: Some(DidMethod::Peer),
            secret_storage: None,
            ..WizardConfig::default()
        };
        let toml = generate_toml(&config, &test_generated()).unwrap();
        assert!(toml.contains("listen_address = \"127.0.0.1:9090\""));
    }
}
