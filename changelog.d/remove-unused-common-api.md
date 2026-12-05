### Breaking — Unused `mediator-common` methods removed

- `MediatorSecrets::from_url_async`, `MediatorSecrets::store_arc`,
  `MediatorSecrets::delete_entry`, `MediatorSecrets::delete_admin_credential`
  and `DeletionAuthority::principal_did_hash` are removed. Nothing in the
  mediator or its known consumers called them. Replacements:
  `MediatorSecrets::new(open_store_async(url).await?)`,
  `Arc::clone(secrets.store())` and `secrets.store().delete(key)`.
