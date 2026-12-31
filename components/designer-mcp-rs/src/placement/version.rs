//! Explicit startup authority for a closed artificial database and repository.
//! No path, expected UUID, actor, or version is accepted in a tool call.
use super::*;
use crate::{
    profile::{uuid, with_held},
    session::database_id,
    storage::repository::history::report,
};
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

const AUTHORITY: &str = "REPORT_HISTORY_PROFILE";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Binding {
    root: PathBuf,
    owner_sha256: String,
    database_id: [u64; 2],
    repository_id: [u64; 2],
    root_uuid: String,
    actor_sha256: String,
    peer_sha256: String,
    comment_sha256: String,
    plan_fingerprint: String,
    #[serde(default, deserialize_with = "resource_scope")]
    resource_hashes: Option<Hashes>,
    version: u64,
}

// An omitted map requests a direct comparison. An explicit null, an empty
// map or malformed entries must never silently turn off supplied pins.
fn resource_scope<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Hashes>, D::Error> {
    let pins = Hashes::deserialize(d)?;
    if pins.is_empty() || pins.len() > 7 || !pins.iter().all(|(name, hash)| {
        uuid(name.strip_suffix(".0").unwrap_or(name)) && hex(hash, 64)
    }) {
        return Err(serde::de::Error::custom(AUTHORITY));
    }
    Ok(Some(pins))
}

#[cfg(test)]
#[test]
fn report_history_only_omission_enables_unpinned_comparison() {
    let mut profile = json!({
        "root":"exercise", "ownerSha256":"a".repeat(64), "rootUuid":"root",
        "databaseId":[1,2], "repositoryId":[1,3], "actorSha256":"a".repeat(64),
        "peerSha256":"b".repeat(64), "commentSha256":"c".repeat(64),
        "planFingerprint":"d".repeat(64), "version":3
    });
    assert!(serde_json::from_value::<Binding>(profile.clone()).unwrap().resource_hashes.is_none());
    let part = "10000000-0000-4000-8000-000000000001.0";
    for bad in [Value::Null, json!({}), json!({"file":"e".repeat(64)}),
        json!({(part):"short"}), json!({(format!("{part}.0")):"e".repeat(64)})] {
        profile["resourceHashes"] = bad;
        assert!(serde_json::from_value::<Binding>(profile.clone()).is_err());
    }
    profile["resourceHashes"] = json!({(part):"e".repeat(64)});
    assert!(serde_json::from_value::<Binding>(profile).unwrap().resource_hashes.is_some());
}

impl Binding {
    pub(super) fn validate(&self) -> Check<()> {
        let id = self.root.file_name().and_then(|v| v.to_str()).ok_or(AUTHORITY)?;
        need(
            hex(id, 32) && uuid(&self.root_uuid)
                && self.database_id != self.repository_id
                && self.database_id[1] > 0 && self.repository_id[1] > 0
                && self.actor_sha256 != self.peer_sha256
                && matches!(self.version, 2 | 3)
                && [&self.owner_sha256, &self.actor_sha256, &self.peer_sha256,
                    &self.comment_sha256, &self.plan_fingerprint].iter().all(|v| hex(v, 64)),
            AUTHORITY,
        )?;
        local(&self.root)?;
        let bytes = pinned(&self.root.join("owner.json"), &self.owner_sha256, 4096)?;
        let owner: Value = serde_json::from_slice(&bytes).map_err(|_| AUTHORITY)?;
        need(
            owner["kind"] == "artificial-filedb" && owner["id"] == id
                && owner["pid"].as_u64().is_some_and(|p| p > 0)
                && owner["nonce"].as_str().is_some_and(|p| hex(p, 64)),
            AUTHORITY,
        )
    }

    pub(super) fn verify(
        &self, plan: &Value, fingerprint: &str, recheck: impl FnOnce() -> Check<()>,
    ) -> Check<Value> {
        self.validate()?;
        need(self.plan_fingerprint == fingerprint
            && plan["rootPermission"] == (self.version == 2), "REPORT_HISTORY_PLAN")?;
        let members: Hashes = serde_json::from_value(plan["members"].clone()).map_err(|_| SCOPE)?;
        let hashes: Hashes = serde_json::from_value(plan["savedHashes"].clone()).map_err(|_| SCOPE)?;
        let open = |relative: &str| {
            let path = self.root.join(relative);
            local(&path)?;
            OpenOptions::new().read(true).share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)
                .map_err(|_| "REPOSITORY_BUSY")
        };
        with_held(open("database/1Cv8.1CD")?, |db| {
            need(database_id(db)? == self.database_id, "REPOSITORY_DATABASE_FILE")?;
            with_held(open("repository/1cv8ddb.1CD")?, |repo| {
                need(database_id(repo)? == self.repository_id, "REPOSITORY_STORAGE_FILE")?;
                let proof = report::inspect(db, repo, &report::Request {
                    objects: &self.root.join("repository/data/objects"), hashes: &hashes,
                    pins: self.resource_hashes.as_ref(),
                    version: self.version, members: &members, root: &self.root_uuid,
                    actor: &self.actor_sha256, peer: &self.peer_sha256, comment: &self.comment_sha256,
                })?;
                self.validate()?;
                recheck()?;
                Ok(proof)
            })
        })
    }
}
