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
pub(super) mod commit;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Binding {
    root: PathBuf,
    owner_sha256: String,
    database_id: [u64; 2],
    #[serde(default, deserialize_with = "peer_file")]
    peer_database_id: Option<[u64; 2]>,
    repository_id: [u64; 2],
    root_uuid: String,
    actor_sha256: String,
    peer_sha256: String,
    comment_sha256: String,
    plan_fingerprint: String,
    #[serde(default, deserialize_with = "resource_scope")]
    resource_hashes: Option<Hashes>,
    preparation: Option<Preparation>,
    commit: Option<commit::Authority>,
    staging: Option<commit::staging::Grant>,
    receive: Option<commit::receive::Grant>,
    version: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Preparation {
    previous_pack: Option<[String;2]>,
    capture_sha256: String,
    previous_version_sha256: String,
    previous_comment_sha256: Option<String>,
    previous_resource_hashes: Hashes,
}

// Only omission selects the original, unbound second account.
fn peer_file<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<[u64; 2]>, D::Error> {
    <[u64;2]>::deserialize(d).map(Some)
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
    let mut invalid_peer = profile.clone();
    invalid_peer["peerDatabaseId"]=Value::Null;
    assert!(serde_json::from_value::<Binding>(invalid_peer).is_err());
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
    fn validate_peer(&self) -> Check<()> {
        if let Some(id) = self.peer_database_id {
            need(self.version == 3 && id[1] > 0 && id != self.database_id
                && id != self.repository_id && (self.can_stage() || self.can_commit() || self.can_receive()), AUTHORITY)?;
        }
        Ok(())
    }

    pub(super) fn matches_parent(&self, root: &str) -> bool {
        self.version == 3 && self.root_uuid == root
    }

    pub(super) fn can_stage(&self) -> bool {
        self.staging.is_some()
    }

    pub(super) fn can_receive(&self) -> bool {
        self.receive.is_some()
    }

    pub(super) fn can_commit(&self) -> bool {
        self.commit.is_some()
    }

    pub(super) fn can_prepare(&self) -> bool {
        self.preparation.is_some()
    }

    pub(super) fn validate(&self) -> Check<()> {
        self.validate_peer()?;
        if let Some(get) = &self.receive {
            get.validate(self)?;
        }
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
        if let Some(grant) = &self.staging {
            need(self.preparation.is_none() && self.commit.is_none() && self.resource_hashes.is_none(),AUTHORITY)?;
            grant.validate(self)?;
        }
        if let Some(p) = self.preparation.as_ref().or_else(||self.staging.as_ref().map(|g|&g.baseline)) {
            if let Some([id,h]) = &p.previous_pack {
                need(self.version == 2 && hex(id,40) && hex(h,64),AUTHORITY)?;
            }
            need(hex(&p.capture_sha256,64) && hex(&p.previous_version_sha256,64)
                && (self.can_stage() || self.resource_hashes.as_ref().is_some_and(|pins|
                    pins.len() == if self.version == 2 { 7 } else { 4 }))
                && p.previous_resource_hashes.len() == (self.version-1) as usize
                && p.previous_resource_hashes.iter().all(|(name,h)|
                    uuid(name.strip_suffix(".0").unwrap_or(name)) && hex(h,64))
                && match &p.previous_comment_sha256 {
                    Some(h) => self.version == 3 && hex(h,64),
                    None => self.version == 2,
                }, AUTHORITY)?;
        }
        if let Some(permission) = &self.commit {
            permission.validate(self)?;
        }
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
        &self, plan: &Value, fingerprint: &str, prepare: bool, recheck: impl FnOnce() -> Check<()>,
    ) -> Check<Value> {
        self.verify_pinned(plan,fingerprint,prepare,None,None,recheck)
    }

    fn verify_pinned(
        &self, plan: &Value, fingerprint: &str, prepare: bool,
        head: Option<&str>, compared: Option<&str>, recheck: impl FnOnce() -> Check<()>,
    ) -> Check<Value> {
        need(!self.can_stage(),SCOPE)?;
        self.observe(plan,fingerprint,prepare.then_some(report::Step::Prepare),head,compared,false,recheck)
    }

    fn observe(
        &self, plan:&Value, fingerprint:&str, step:Option<report::Step<'_>>,
        head:Option<&str>, compared:Option<&str>, received:bool, recheck:impl FnOnce() -> Check<()>,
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
                let observe = |peer: Option<report::VerifiedPeer>| {
                    let request = report::Request {
                        paired: peer.as_ref(),
                        compared,
                        objects: &self.root.join("repository/data/objects"), hashes: &hashes,
                        pins: self.resource_hashes.as_ref(),
                        version: self.version, members: &members, root: &self.root_uuid,
                        actor: &self.actor_sha256, peer: &self.peer_sha256, comment: &self.comment_sha256,
                    };
                    let mut proof = if let Some(step) = step {
                        let p = self.preparation.as_ref().or_else(||self.staging.as_ref().map(|g|&g.baseline))
                            .ok_or(AUTHORITY)?;
                        let before: Hashes = serde_json::from_value(plan["beforeHashes"].clone())
                            .map_err(|_| SCOPE)?;
                        let registration=self.registration(plan,p)?;
                        if self.can_stage() && plan.get("savedParent").is_some() {
                            need(registration.is_some(),MISMATCH)?;
                        }
                        let baseline = report::Baseline {
                            registration:registration.as_deref(),
                            pack:p.previous_pack.as_ref(),
                            capture:&p.capture_sha256,head:head.unwrap_or(&p.previous_version_sha256),
                            comment:p.previous_comment_sha256.as_deref().unwrap_or(""),
                            resources:&p.previous_resource_hashes,before:&before,
                        };
                        let result=if matches!(step,report::Step::Prepare) {
                            report::prepare(db,repo,&request,&baseline)?
                        } else {
                            need(self.can_stage(),SCOPE)?;
                            report::stage(db,repo,&request,&baseline,step)?
                        };
                        need(self.registration(plan,p)?==registration,DRIFT)?;
                        result
                    } else {
                        report::inspect(db,repo,&request)?
                    };
                    self.validate()?;
                    recheck()?;
                    if let Some(peer) = peer {
                        proof["peerDatabaseId"] = json!(self.peer_database_id);
                        proof["peerBaselineVerified"] = json!(!received);
                        if received {
                            proof["peerReceivedVerified"] = json!(true);
                            proof["peerRoot"] = json!(peer.marker);
                        }
                        proof["peerRead"] = peer.read;
                    }
                    Ok(proof)
                };
                if let Some(id) = self.peer_database_id {
                    need(plan.get("savedParent").is_some(), "REPORT_PEER_BASELINE")?;
                    with_held(open("peer/1Cv8.1CD")?, |file| {
                        need(database_id(file)? == id, "REPOSITORY_PEER_FILE")?;
                        let previous = self.peer_baseline()?;
                        let hashes: Hashes = serde_json::from_value(previous["savedResourceHashes"].clone())
                            .map_err(|_| "REPORT_PEER_BASELINE")?;
                        let updated = if received {
                            need(self.can_receive(), SCOPE)?;
                            Some(self.resource_hashes.as_ref().ok_or(SCOPE)?)
                        } else { None };
                        let checked = report::verify_peer(file, &self.root_uuid, &members, hashes, updated)?;
                        observe(Some(checked))
                    })
                } else {
                    observe(None)
                }
            })
        })
    }
}
