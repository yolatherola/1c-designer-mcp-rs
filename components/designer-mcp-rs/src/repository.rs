//! Startup authority for one closed, local, two-client artificial repository.
//! No path, expected owner, version or class comes from a tool argument.
use crate::{
    profile::{self, hex, local, pinned, uuid, with_held},
    resource::{Check, need},
    session::database_id,
    storage::repository,
};
use serde::Deserialize;
pub(crate) mod actions;
pub(crate) mod head;
pub(crate) mod observation;
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

#[test]
fn capture_requires_startup_authority_and_only_accepts_a_target() {
    use crate::{CAPTURE, STATUS, Server, ServerHandler};
    let s = Server {
        identity: None,
        profile: None,
        editor: None,
        unknown: false.into(),
    };
    assert!(s.get_tool(CAPTURE).is_none());
    assert_eq!(
        s.call(STATUS, json!({})).unwrap()["repository_operations"]["configured"],
        false
    );
    for key in [
        "path",
        "owner",
        "version",
        "classUuid",
        "force",
        "repository",
        "actorSha256",
        "client",
    ] {
        let mut a = json!({"nocache":true,"objectUuid":"00000000-0000-0000-0000-000000000001"});
        a[key] = json!("x");
        assert_eq!(
            s.call(CAPTURE, a).unwrap_err()["code"],
            "REPOSITORY_ARGUMENTS"
        );
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Target {
    pub object_uuid: String,
    pub class_uuid: String,
    pub version: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Settings {
    root: PathBuf,
    platform_exe: PathBuf,
    owner_sha256: String,
    lab_sha256: String,
    fixture_sha256: String,
    client: String,
    database_id: [u64; 2],
    repository_id: [u64; 2],
    root_uuid: String,
    actor_sha256: String,
    targets: [Target; 2],
    actions: Option<actions::Plan>,
    latest: Option<actions::latest::Grant>,
}
pub(crate) struct Reader {
    path: PathBuf,
    pin: String,
    p: Settings,
}
fn checked(path: &Path, pin: &str) -> Check<Value> {
    serde_json::from_slice(&pinned(path, pin, 65536)?).map_err(|_| "REPOSITORY_FILE")
}
impl Reader {
    pub fn open(args: &[OsString]) -> Check<Self> {
        need(
            args.len() == if args.first().is_some_and(|s| s == "--repository-latest") { 12 } else { 4 }
                && (args[0] == "--repository-captures"
                    || args[0] == "--repository-actions"
                    || args[0] == "--repository-change"
                    || args[0] == "--repository-latest")
                && args[2] == "--sha256",
            "REPOSITORY_OPTIONS",
        )?;
        let path = PathBuf::from(&args[1]);
        let pin = args[3].to_str().ok_or("REPOSITORY_PIN")?.to_owned();
        let p: Settings = serde_json::from_slice(&pinned(&path, &pin, 65536)?)
            .map_err(|_| "REPOSITORY_PROFILE")?;
        need(
            matches!(p.client.as_str(), "database" | "peer")
                && hex(&p.actor_sha256, 64)
                && uuid(&p.root_uuid)
                && p.repository_id != p.database_id
                && p.targets[0].object_uuid != p.targets[1].object_uuid
                && p.targets.iter().all(|t| {
                    uuid(&t.object_uuid)
                        && uuid(&t.class_uuid)
                        && t.object_uuid != t.class_uuid
                        && t.object_uuid != p.root_uuid
                        && (1..=9999999999).contains(&t.version)
                }),
            "REPOSITORY_SCOPE",
        )?;
        let mut reader = Self { path, pin, p };
        need(
            reader.p.actions.is_some() == (args[0] == "--repository-actions" || args[0] == "--repository-change")
                && reader.p.latest.is_some() == (args[0] == "--repository-latest")
                && reader.change_enabled() == (args[0] == "--repository-change"),
            "REPOSITORY_MODE",
        )?;
        if let Some(plan) = &reader.p.actions {
            plan.validate(&reader.p)?;
        }
        if reader.latest_enabled() {
            reader.bind_latest(args)?;
        }
        reader.check()?;
        Ok(reader)
    }

    fn check(&self) -> Check<[PathBuf; 2]> {
        pinned(&self.path, &self.pin, 65536)?;
        let p = &self.p;
        let root = &p.root;
        local(root)?;
        let owner = checked(&root.join("owner.json"), &p.owner_sha256)?;
        let fixture = checked(&root.join("fixture.json"), &p.fixture_sha256)?;
        let lab = checked(&root.join("lab.json"), &p.lab_sha256)?;
        let repo = root.join("fixture-repository");
        need(
            owner["artificial"] == true
                && owner["root"] == json!(root)
                && owner["database"] == json!(root.join("database"))
                && fixture["root"] == json!(root)
                && fixture["repo"] == json!(repo)
                && fixture["peer"] == json!(root.join("peer"))
                && fixture["task"].as_str().is_some_and(|s| !s.is_empty())
                && lab["task"] == fixture["task"]
                && lab["exe"] == json!(p.platform_exe)
                && p.platform_exe.file_name().is_some_and(|s| s == "1cv8.exe"),
            "REPOSITORY_FIXTURE",
        )?;
        pinned(&p.platform_exe, profile::PLATFORM, 64 * 1024 * 1024)?;
        for marker in ["review.json", "phase-in-progress", "phase-in-progress.json"] {
            need(
                matches!(fs::symlink_metadata(root.join(marker)),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
                "WORKSPACE_PENDING",
            )?;
        }
        let db = root.join(&p.client).join("1Cv8.1CD");
        let storage = repo.join("1cv8ddb.1CD");
        local(&db)?;
        local(&storage)?;
        Ok([db, storage])
    }

    pub fn read(&self, id: &str) -> Check<Value> {
        let version = if self.change_enabled() && id == self.p.targets[0].object_uuid {
            Some(self.module_version()?)
        } else {
            None
        };
        self.read_at(id, version)
    }
    fn read_at(&self, id: &str, version: Option<u64>) -> Check<Value> {
        self.inspect_selected(id, version, None)
    }
    fn inspect_selected(&self, id: &str, version: Option<u64>, main: Option<bool>) -> Check<Value> {
        let p = &self.p;
        let target = p
            .targets
            .iter()
            .find(|t| t.object_uuid == id)
            .ok_or("REPOSITORY_SCOPE")?;
        let selected = Target {
            object_uuid: target.object_uuid.clone(),
            class_uuid: target.class_uuid.clone(),
            version: version.unwrap_or(target.version),
        };
        let paths = self.check()?;
        let open = |path: &Path| {
            OpenOptions::new()
                .read(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
                .map_err(|_| "REPOSITORY_BUSY")
        };
        with_held(open(&paths[0])?, |db| {
            need(
                database_id(db)? == p.database_id,
                "REPOSITORY_DATABASE_FILE",
            )?;
            with_held(open(&paths[1])?, |repo| {
                need(
                    database_id(repo)? == p.repository_id,
                    "REPOSITORY_STORAGE_FILE",
                )?;
                let mut result = repository::inspect(
                    db,
                    repo,
                    &p.root_uuid,
                    &p.actor_sha256,
                    &selected,
                    p.actions.as_ref().map(|plan| plan.login.as_str()),
                )?;
                let mut form_source = None;
                let mut seal = None;
                if id == p.targets[0].object_uuid
                    && let Some(plan) = &p.actions
                    && (plan.change.is_some() || plan.managed_report_form.is_some())
                {
                    let scope = repository::history::Scope {
                        root: &p.root,
                        root_uuid: &p.root_uuid,
                        module: id,
                        document: &p.targets[1].object_uuid,
                        actor: &p.actor_sha256,
                        comment: plan.change.as_ref().map_or("", |c| c.comment.as_str()),
                        next: plan.change.as_ref().map_or("", |c| c.next_sha256.as_str()),
                    };
                    let usage = |v: &Value| v["physicalBytesRead"].as_u64().ok_or("REPOSITORY_BUDGET");
                    let mut repo_bytes = usage(&result["repositoryRead"])?;
                    let history = if let Some(form) = &plan.managed_report_form {
                        let grant = if let Some(main) = main {
                            let sealed = self.saved_form_receipt()?;
                            let parent = repository::inspect(db, repo, &p.root_uuid,
                                &p.actor_sha256, &p.targets[1], Some(&plan.login))?;
                            check_form_records(&result, &parent, &sealed)?;
                            repo_bytes = repo_bytes.checked_add(usage(&parent["repositoryRead"])?)
                                .ok_or("REPOSITORY_BUDGET")?;
                            let used = usage(&result["databaseRead"])?
                                .checked_add(usage(&parent["databaseRead"])?).ok_or("REPOSITORY_BUDGET")?;
                            let reviewed=plan.saved_resources(&sealed,id)?;
                            seal = Some(sealed);
                            Some(repository::history::report::FormRead {
                                pair:self.saved_grant(main, used)?, reviewed,
                            })
                        } else { None };
                        let (history, source) = repository::history::report::existing_form(
                            db, repo, selected.version, &scope, &form.report, &form.name, &form.initial_pack, grant,
                        )?;
                        form_source = source;
                        history
                    } else {
                        repository::history::inspect(repo, selected.version, &scope)?
                    };
                    need(
                        usage(&history["read"])?.checked_add(repo_bytes).is_some_and(|n| n <= 1048576),
                        "REPOSITORY_BUDGET",
                    )?;
                    result["history"] = history;
                }
                if let Some(main) = main {
                    need(
                        selected.version == 2
                            && result["actorVerified"] == true
                            && result["capture"] == "free"
                            && result["history"]["newVersionMembers"] == json!([id])
                            && result["history"]["authorAndCommentVerified"] == true,
                        "SAVED_COMMIT_SCOPE",
                    )?;
                    if let Some(sealed) = seal {
                        check_form_history(&result["history"], &sealed)?;
                        need(sealed == self.saved_form_receipt()?, "SAVED_COMMIT_DRIFT")?;
                        result = form_source.ok_or("SAVED_COMMIT_SCOPE")?;
                    } else {
                        result = self.committed_pair(db, id, &result, main)?;
                    }
                }
                need(
                    self.check()? == paths
                        && database_id(db)? == p.database_id
                        && database_id(repo)? == p.repository_id,
                    "REPOSITORY_CHANGED",
                )?;
                Ok(result)
            })
        })
    }
}

// Require the exact two revisions observed at commit. A later capture or
// a free but different parent revision invalidates the saved binding.
fn check_form_records(target: &Value, parent: &Value, sealed: &Value) -> Check<()> {
    for (name, current) in [("target", target), ("control", parent)] {
        need(current["actorVerified"] == true && current["capture"] == "free"
            && current["recordSha256"].as_str().is_some_and(|v| hex(v, 64))
            && current["recordSha256"] == sealed[name]["recordSha256"],
            "SAVED_COMMIT_DRIFT")?;
    }
    Ok(())
}

#[cfg(test)]
mod saved_form_tests {
    use super::*;

    #[test]
    fn both_committed_records_must_remain_free_and_identical() {
        let form = json!({"capture":"free","actorVerified":true,"recordSha256":"a".repeat(64)});
        let parent = json!({"recordSha256":"b".repeat(64),"capture":"free","actorVerified":true});
        let sealed = json!({"target":form,"control":parent});
        check_form_records(&form, &parent, &sealed).unwrap();
        for (key, value) in [
            ("actorVerified", json!(false)),
            ("capture", json!("owned")),
            ("capture", json!("other")),
            ("recordSha256", json!("c".repeat(64))),
            ("recordSha256", Value::Null),
        ] {
            let mut changed = form.clone();
            changed[key] = value.clone();
            assert!(check_form_records(&changed, &parent, &sealed).is_err());
            changed = parent.clone();
            changed[key] = value;
            assert!(check_form_records(&form, &changed, &sealed).is_err());
        }
        assert!(check_form_records(&parent, &form, &sealed).is_err());
    }

    #[test]
    fn committed_history_binds_both_revisions_parent_body_and_exact_members() {
        let history = json!({"versionRecordSha256":"v2","baseHistorySha256":"v1",
            "parentUuid":"report","content":{"savedResources":{"body":"A"}},
            "newVersionMembers":["form"]});
        let sealed = json!({"target":{"history":history}});
        check_form_history(&history, &sealed).unwrap();
        for key in history.as_object().unwrap().keys() {
            let mut changed = history.clone();
            changed[key] = json!("different");
            assert!(check_form_history(&changed, &sealed).is_err());
            changed[key] = Value::Null;
            assert!(check_form_history(&changed, &json!({"target":{"history":changed}})).is_err());
        }
        let mut changed = history.clone();
        changed["content"]["savedResources"]["body"] = json!("B");
        assert!(check_form_history(&changed, &sealed).is_err());
        changed = history;
        changed["newVersionMembers"] = json!(["form","report"]);
        assert!(check_form_history(&changed, &sealed).is_err());
    }
}

fn check_form_history(current: &Value, sealed: &Value) -> Check<()> {
    for key in ["versionRecordSha256","baseHistorySha256","parentUuid","content","newVersionMembers"] {
        need(!current[key].is_null() && current[key] == sealed["target"]["history"][key],
            "SAVED_COMMIT_DRIFT")?;
    }
    Ok(())
}
