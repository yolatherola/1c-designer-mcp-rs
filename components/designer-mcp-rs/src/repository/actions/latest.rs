//! Global latest on a closed artificial pair with a stale common module.
//! Authority comes from the operator at startup, never from tool arguments.
use super::*;
use std::os::windows::fs::MetadataExt;

const PREPARE: &str = "prepare_repository_latest";
const SYNC: &str = "sync_repository_latest";
const PROBE: &str = "inspect_latest_preconditions";
pub(crate) const STATUS: &str = "repository_latest_status";
pub(crate) const TOOLS: [&str; 4] = [PREPARE, SYNC, STATUS, PROBE];
const DRIFT: &str = "LATEST_SCOPE_DRIFT";
const CLAIM: &str = "latest-claim";
const COMMAND: &str = "/ConfigurationRepositoryUpdateCfg";

pub(crate) fn tool(name: &str) -> Option<Tool> {
    let key = TOOLS.iter().copied().find(|t| *t == name)?;
    let mut schema = json!({"type":"object","additionalProperties":false,"required":["request_key"],
        "properties":{"request_key":{"type":"string","pattern":"^[a-f0-9]{32}$"}}});
    if name == SYNC {
        schema["properties"]["fingerprint"] = json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
        schema["required"] = json!(["request_key", "fingerprint"]);
    }
    Some(Tool::new(key,match key {
        PREPARE=>"Seal one local request only, without contacting 1C.",
        SYNC=>"Receive the latest change once on one owned stale lab client, preserving its document capture.",
        PROBE=>"Inspect the exact lab pair before dispatch. No 1C launch.",
        _=>"Read the local receipt only. Never resumes an interrupted operation."
    },schema.as_object()?.clone()).with_annotations(
        ToolAnnotations::new().read_only(matches!(key,STATUS|PROBE)).destructive(key==SYNC)
            .idempotent(key!=SYNC).open_world(false)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PeerIdentity {
    database_id: [u64; 2],
    actor_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Grant {
    peer: PeerIdentity,
    before: BTreeMap<String, String>,
    after: BTreeMap<String, String>,
    source_sha256: String,
    target_sha256: String,
    key: String,
    comment: String,
    #[serde(skip)]
    authority: Option<Authority>,
}

struct Authority {
    runtime: PathBuf,
    runtime_sha256: String,
    permit_sha256: String,
    original: [u64; 3],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Permit {
    schema: u8,
    operation_id: String,
    profile_sha256: String,
    runtime_sha256: String,
    original: [u64; 3],
    allow_global_latest: bool,
    expected_head: u64,
    expected_changes: [String; 1],
    preserve: [String; 1],
    saved_before: String,
    saved_after: String,
}

impl Permit {
    fn validate(&self, reader: &Reader, key: &str, runtime: &str) -> Check<()> {
        let g = reader.grant()?;
        let [target, protected] = &reader.p.targets;
        need(
            self.schema == 1
                && self.allow_global_latest
                && self.expected_head == 2
                && self.operation_id == key
                && self.operation_id == g.key
                && hex(key, 32)
                && self.profile_sha256 == reader.pin
                && hex(&reader.pin, 64)
                && self.runtime_sha256 == runtime
                && hex(runtime, 64)
                && self.expected_changes[0] == target.object_uuid
                && self.preserve[0] == protected.object_uuid
                && self.saved_before == g.source_sha256
                && self.saved_after == g.target_sha256
                && self.original.iter().all(|v| *v > 0),
            "LATEST_PERMISSION",
        )
    }
}

impl Reader {
    pub(crate) fn latest_enabled(&self) -> bool {
        self.p.latest.is_some()
    }
    fn grant(&self) -> Check<&Grant> {
        self.p.latest.as_ref().ok_or(SCOPE)
    }
    fn authority(&self) -> Check<&Authority> {
        self.grant()?.authority.as_ref().ok_or("LATEST_PERMISSION")
    }

    pub(crate) fn bind_latest(&mut self, args: &[OsString]) -> Check<()> {
        need(
            args.len() == 12
                && args[4] == "--one-operation"
                && args[6] == "--filedb-runtime"
                && args[8] == "--filedb-sha256"
                && args[10] == "--approve-global-latest",
            "LATEST_ARGUMENTS",
        )?;
        let key = args[5].to_str().ok_or(SCOPE)?;
        let runtime = PathBuf::from(&args[7]);
        let runtime_sha256 = args[9].to_str().ok_or(SCOPE)?.to_owned();
        let permit_sha256 = args[11]
            .to_str()
            .filter(|s| hex(s, 64))
            .ok_or(SCOPE)?
            .to_owned();
        self.check_latest()?;
        let path = self.p.root.join("latest-permit.json");
        let bytes = pinned(&path, &permit_sha256, 16384)?;
        let permit: Permit = serde_json::from_slice(&bytes).map_err(|_| "LATEST_PERMISSION")?;
        permit.validate(self, key, &runtime_sha256)?;
        self.p.latest.as_mut().ok_or(SCOPE)?.authority = Some(Authority {
            runtime,
            runtime_sha256,
            permit_sha256,
            original: permit.original,
        });
        Ok(())
    }

    fn check_latest(&self) -> Check<()> {
        let p = &self.p;
        let g = self.grant()?;
        let peer = &g.peer;
        let files = paths("UnifiedCommonModule", "UnifiedDocument");
        let mut next = g.before.clone();
        next.insert(files[1].clone(), g.target_sha256.clone());
        let root_name = p.root.file_name().and_then(|n| n.to_str()).ok_or(SCOPE)?;
        let lab = root_name
            .strip_prefix("owned-existing-designer-")
            .ok_or(SCOPE)?;
        need(
            hex(lab, 32)
                && self.path == p.root.join("latest-profile.json")
                && p.client == "database"
                && p.actions.is_none()
                && peer.actor_sha256 != p.actor_sha256
                && hex(&peer.actor_sha256, 64)
                && peer.database_id != p.database_id
                && peer.database_id != p.repository_id
                && [p.database_id, p.repository_id, peer.database_id]
                    .iter()
                    .all(|v| v[1] != 0)
                && p.targets[0].class_uuid == MODULE
                && p.targets[1].class_uuid == DOCUMENT
                && p.targets[0].version == 2
                && p.targets[1].version == 1
                && g.before.len() == 4
                && files
                    .iter()
                    .all(|n| g.before.get(n).is_some_and(|s| hex(s, 64)))
                && g.before[&files[1]] == g.source_sha256
                && next == g.after
                && next != g.before
                && !g.comment.trim().is_empty()
                && g.comment.len() <= 256
                && hex(&g.key, 32)
                && hex(&g.target_sha256, 64),
            SCOPE,
        )
    }
    fn sample_latest(&self, received: bool) -> Check<Value> {
        self.check_latest()?;
        let [db_path, repo_path] = self.check()?;
        let p = &self.p;
        let g = self.grant()?;
        let a = self.authority()?;
        pinned(&p.root.join("latest-permit.json"), &a.permit_sha256, 16384)?;
        let peer_path = p.root.join("peer/1Cv8.1CD");
        need(
            crate::session::approved_runtime(&pinned(&a.runtime, &a.runtime_sha256, 16384)?)?
                == p.platform_exe,
            DRIFT,
        )?;
        exact_files(&p.root.join("primary-stale"), &g.before)?;
        exact_files(&p.root.join("peer-committed"), &g.after)?;
        for (dir, files) in [("primary-stale", &g.before), ("peer-committed", &g.after)] {
            let names = paths("UnifiedCommonModule", "UnifiedDocument");
            for (i, (kind, name)) in [
                ("CommonModule", "UnifiedCommonModule"),
                ("Document", "UnifiedDocument"),
            ]
            .into_iter()
            .enumerate()
            {
                let file = &names[2 * i];
                identity(
                    &pinned(&p.root.join(dir).join(file), &files[file], 65536)?,
                    kind,
                    name,
                    &p.targets[i].object_uuid,
                )?;
            }
        }
        let check = |db: &File, peer: &File, repo: &File| -> Check<()> {
            for (i, f) in [db, peer, repo].iter().enumerate() {
                single_file(f)?;
                need(
                    database_id(f)? == [p.database_id, g.peer.database_id, p.repository_id][i],
                    DRIFT,
                )?;
                if !received {
                    need(
                        f.metadata().map_err(|_| DRIFT)?.last_write_time() == a.original[i],
                        "LATEST_FILES_CHANGED",
                    )?;
                }
            }
            Ok(())
        };
        with_held(receive::exclusive(&db_path)?, |db| {
            with_held(receive::exclusive(&peer_path)?, |peer| {
                with_held(receive::exclusive(&repo_path)?, |repo| {
                    check(db, peer, repo)?;
                    let [target, control] = &p.targets;
                    let scope = repository::history::Scope {
                        root: &p.root,
                        root_uuid: &p.root_uuid,
                        module: &target.object_uuid,
                        document: &control.object_uuid,
                        actor: &g.peer.actor_sha256,
                        comment: &g.comment,
                        next: &g.target_sha256,
                    };
                    let history = repository::history::inspect(repo, 2, &scope)?;
                    need(
                        history["newVersionMembers"] == json!([target.object_uuid])
                            && history["authorAndCommentVerified"] == true,
                        DRIFT,
                    )?;
                    let mut records = vec![];
                    for (object, own, other) in
                        [(target, "free", "free"), (control, "owned", "foreign")]
                    {
                        let a = repository::inspect(
                            db,
                            repo,
                            &p.root_uuid,
                            &p.actor_sha256,
                            object,
                            Some("LabOne"),
                        )?;
                        let b = repository::inspect(
                            peer,
                            repo,
                            &p.root_uuid,
                            &g.peer.actor_sha256,
                            object,
                            Some("LabTwo"),
                        )?;
                        need(
                            a["capture"] == own
                                && b["capture"] == other
                                && a["actorVerified"] == true
                                && b["actorVerified"] == true
                                && a["recordSha256"] == b["recordSha256"],
                            "LATEST_CAPTURE",
                        )?;
                        records.push(a["recordSha256"].clone());
                    }
                    let module = |file: &mut File| {
                        crate::storage::repository_module(
                            file,
                            &target.object_uuid,
                            "UnifiedCommonModule",
                        )
                    };
                    let saved = received.then_some(&g.target_sha256);
                    need(
                        module(db)? == json!({"CONFIG":g.source_sha256,"CONFIGSAVE":saved}),
                        "LATEST_SOURCE",
                    )?;
                    need(
                        module(peer)? == json!({"CONFIG":null,"CONFIGSAVE":g.target_sha256}),
                        "LATEST_PEER",
                    )?;
                    let doc = crate::storage::protected_document(db, &control.object_uuid)?;
                    check(db, peer, repo)?;
                    Ok(
                        json!({"document":doc,"records":records,"version":2,"members":history["newVersionMembers"],
                    "head":history["versionRecordSha256"],"history":history["baseHistorySha256"],
                    "applied":g.source_sha256,"published":g.target_sha256,"capture":"owned"}),
                    )
                })
            })
        })
    }
    fn request_latest(&self) -> Check<Value> {
        Ok(
            json!({"profile":self.pin,"permit":self.authority()?.permit_sha256,"request_key":self.grant()?.key,"command":[COMMAND],
            "scope":"repository-global-latest-preserve-captures","automaticRetry":false}),
        )
    }
    fn recorded_latest(&self, request: &Value) -> Check<Value> {
        let dir = self.p.root.join(CLAIM);
        let fingerprint = hash(request)?;
        let key = &self.grant()?.key;
        let prepared = self.p.root.join("latest-prepared.json");
        if absent(&dir)? {
            if absent(&prepared)? {
                return Err("REQUEST_NOT_FOUND");
            }
            need(load(&prepared)? == *request, DRIFT)?;
            return Ok(
                json!({"request_key":key,"status":"prepared","fingerprint":fingerprint,
                             "automaticRetry":false,"writeAuthorized":false}),
            );
        }
        let verify = || -> Check<Value> {
            let _guard = directory(&dir)?;
            need(
                load(&prepared)? == *request && load(&dir.join("request.json"))? == *request,
                UNKNOWN,
            )?;
            let info = load(&dir.join("process.json"))?;
            let before = load(&dir.join("before.json"))?;
            let after = load(&dir.join("after.json"))?;
            let exit = load(&dir.join("exit.json"))?;
            let result = json!({"status":"succeeded","request_key":key,"fingerprint":fingerprint,
                "automaticRetry":false,"resultKnown":true,"writeAuthorized":false,"getCount":1,
                "version":2,"capturePreserved":true,"appliedUnchanged":true,
                "beforeSha256":hash(&before)?,"processSha256":hash(&info)?,"exitSha256":hash(&exit)?});
            need(
                before == after
                    && before["capture"] == "owned"
                    && before["version"] == 2
                    && before["members"] == json!([self.p.targets[0].object_uuid])
                    && before["published"] == self.grant()?.target_sha256
                    && before["applied"] == self.grant()?.source_sha256
                    && info["fingerprint"] == fingerprint
                    && info["before"] == hash(&before)?
                    && exit == json!({"exit":0,"closed":true,"process":hash(&info)?})
                    && load(&dir.join("verified.json"))? == result,
                UNKNOWN,
            )?;
            Ok(result)
        };
        verify().map_err(|_| UNKNOWN)
    }
    fn execute_latest(&self, request: &Value, before: &Value) -> Check<()> {
        let dir = self.p.root.join(CLAIM);
        let _dir = directory(&dir)?;
        let mut guards = vec![];
        for leaf in ["local", "roaming", "temp"] {
            let path = dir.join(leaf);
            fs::create_dir(&path).map_err(|_| UNKNOWN)?;
            guards.push(directory(&path)?);
        }
        let fingerprint = persist(&dir.join("request.json"), request.clone())?;
        let initial = persist(&dir.join("before.json"), before.clone())?;
        let p = &self.p;
        let fixture = checked(&p.root.join("fixture.json"), &p.fixture_sha256)?;
        let nonce = fixture["nonce"]
            .as_str()
            .filter(|s| hex(s, 32))
            .ok_or(SCOPE)?;
        let command = vec![
            "DESIGNER".into(),
            "/F".into(),
            path(&p.root.join("database"))?,
            "/ConfigurationRepositoryF".into(),
            path(&p.root.join("fixture-repository"))?,
            "/ConfigurationRepositoryN".into(),
            "LabOne".into(),
            "/ConfigurationRepositoryP".into(),
            nonce[..10].to_owned(),
            COMMAND.into(),
            "/UseHwLicenses+".into(),
            "/DisableStartupDialogs".into(),
            "/DisableStartupMessages".into(),
            "/DisableUnrecoverableErrorMessage".into(),
            "/Out".into(),
            path(&dir.join("get.private.log"))?,
        ];
        for file in ["request.json", "before.json"] {
            guards.push(held(&dir.join(file))?);
        }
        guards.push(held(&p.root.join("latest-prepared.json"))?);
        guards.push(held(&self.path)?);
        guards.push(held(&p.root.join("latest-permit.json"))?);
        guards.push(held(&self.authority()?.runtime)?);
        need(
            absent(&dir.join("get.private.log"))?
                && load(&p.root.join("latest-prepared.json"))? == *request
                && load(&dir.join("request.json"))? == *request
                && load(&dir.join("before.json"))? == *before
                && self.sample_latest(false)? == *before,
            DRIFT,
        )?;
        let (child, pid, birth) = launch_in(&p.platform_exe, &dir, &command, Some(&dir))?;
        let info = json!({"pid":pid,"birth":birth,"fingerprint":fingerprint,"before":initial});
        let process = persist(&dir.join("process.json"), info.clone())?;
        let _owned = Process::open(pid, &birth, Some(&p.platform_exe))?;
        let mut code = 0;
        // SAFETY: this is the owned handle returned by our one launch, not a PID lookup.
        let known = unsafe {
            WaitForSingleObject(child.as_raw_handle(), 180000) == 0
                && GetExitCodeProcess(child.as_raw_handle(), &mut code) != 0
        };
        // SAFETY: consume and close the handle once, including on timeout.
        let closed = unsafe { CloseHandle(child.into_raw_handle()) } != 0;
        need(known && closed, UNKNOWN)?;
        let exit = persist(
            &dir.join("exit.json"),
            json!({"exit":code,"closed":true,"process":process}),
        )?;
        need(code == 0, UNKNOWN)?;
        after::gone(&info)?;
        let result = self.sample_latest(true)?;
        persist(&dir.join("after.json"), result.clone())?;
        need(result == *before, DRIFT)?;
        persist(
            &dir.join("verified.json"),
            json!({"status":"succeeded","request_key":self.grant()?.key,
            "fingerprint":fingerprint,"automaticRetry":false,"resultKnown":true,"writeAuthorized":false,
            "getCount":1,"version":2,"capturePreserved":true,"appliedUnchanged":true,
            "beforeSha256":initial,"processSha256":process,"exitSha256":exit}),
        )?;
        Ok(())
    }
    pub(crate) fn latest(&self, name: &str, args: &Value) -> Check<Value> {
        self.check_latest()?;
        let request = self.request_latest()?;
        let base = json!({"request_key":self.grant()?.key});
        let fingerprint = hash(&request)?;
        let prepared = self.p.root.join("latest-prepared.json");
        let claim = self.p.root.join(CLAIM);
        if name == SYNC {
            need(
                *args == json!({"request_key":self.grant()?.key,"fingerprint":fingerprint}),
                ARG,
            )?;
            if !absent(&claim)? {
                self.recorded_latest(&request).map_err(|_| UNKNOWN)?;
                return Err("LATEST_ALREADY_CLAIMED");
            }
            need(
                !absent(&prepared)? && load(&prepared)? == request,
                "LATEST_NOT_PREPARED",
            )?;
            crate::session::environment::check_private()?;
            let before = self.sample_latest(false)?;
            fs::create_dir(&claim).map_err(|_| UNKNOWN)?;
            self.execute_latest(&request, &before)
                .map_err(|_| UNKNOWN)?;
        } else {
            need(
                *args == base && matches!(name, STATUS | PROBE | PREPARE),
                ARG,
            )?;
            if name == PROBE {
                need(absent(&claim)?, "LATEST_ALREADY_CLAIMED")?;
                let proof = self.sample_latest(false)?;
                return Ok(
                    json!({"status":"verified","seal":hash(&proof)?,"capture":"owned","head":2,
                    "writeAuthorized":false,"automaticRetry":false}),
                );
            }
            if name == PREPARE && absent(&claim)? && absent(&prepared)? {
                persist(&prepared, request.clone())?;
            }
        }
        self.recorded_latest(&request)
    }
}

#[cfg(test)]
mod interrupted {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fixture() -> Reader {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("latest-journal-{}-{nonce}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let settings = || Settings {
            root: root.clone(),
            platform_exe: root.join("missing.exe"),
            owner_sha256: String::new(),
            lab_sha256: String::new(),
            fixture_sha256: String::new(),
            client: "database".to_owned(),
            database_id: [1, 2],
            repository_id: [1, 3],
            root_uuid: String::new(),
            actor_sha256: String::new(),
            targets: [MODULE, DOCUMENT].map(|class| Target {
                object_uuid: class.to_owned(),
                class_uuid: class.to_owned(),
                version: 1,
            }),
            actions: None,
            latest: None,
        };
        let mut p = settings();
        p.latest = Some(Grant {
            peer: PeerIdentity {
                database_id: [1, 4],
                actor_sha256: "d".repeat(64),
            },
            before: BTreeMap::new(),
            after: BTreeMap::new(),
            source_sha256: "1".repeat(64),
            target_sha256: "2".repeat(64),
            key: "f".repeat(32),
            comment: String::new(),
            authority: Some(Authority {
                runtime: root.join("missing.json"),
                runtime_sha256: "b".repeat(64),
                permit_sha256: "c".repeat(64),
                original: [1, 2, 3],
            }),
        });
        Reader {
            path: root.join("missing.json"),
            pin: "a".repeat(64),
            p,
        }
    }

    #[test]
    fn incomplete_claim_and_torn_record_never_reopen_the_request() {
        let reader = fixture();
        let root = &reader.p.root;
        let prepared = root.join("latest-prepared.json");
        let claim = root.join(CLAIM);
        let request = reader.request_latest().unwrap();
        assert_eq!(reader.recorded_latest(&request), Err("REQUEST_NOT_FOUND"));
        persist(&prepared, request.clone()).unwrap();
        assert_eq!(
            reader.recorded_latest(&request).unwrap()["status"],
            "prepared"
        );
        fs::create_dir(&claim).unwrap();
        assert_eq!(reader.recorded_latest(&request), Err(UNKNOWN));
        let torn = claim.join("request.json");
        let _file = install(&torn, "{").unwrap();
        drop(_file);
        for _ in 0..2 {
            assert_eq!(reader.recorded_latest(&request), Err(UNKNOWN));
            assert_eq!(fs::read(&torn).unwrap(), b"{");
            assert_eq!(fs::read_dir(&claim).unwrap().count(), 1);
            assert!(!absent(&claim).unwrap());
        }
        let reply = failure(UNKNOWN);
        assert_eq!(reply["automaticRetry"], false);
        assert_eq!(reply["resultKnown"], false);
        assert_eq!(reply["status"], "unknown");
        assert!(reader.check_latest().is_err());
        fs::remove_file(torn).unwrap();
        fs::remove_dir(claim).unwrap();
        fs::remove_file(prepared).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn permission_is_for_one_exact_change_and_a_different_protected_object() {
        let reader = fixture();
        let k = "f".repeat(32);
        let runtime = "b".repeat(64);
        let value = json!({"schema":1,"allowGlobalLatest":true,"expectedHead":2,"original":[1,2,3],
            "operationId":k,"profileSha256":reader.pin,"runtimeSha256":runtime,
            "expectedChanges":[MODULE],"preserve":[DOCUMENT],
            "savedBefore":"1".repeat(64),"savedAfter":"2".repeat(64)});
        let accepts = |v: Value| {
            serde_json::from_value::<Permit>(v)
                .is_ok_and(|p| p.validate(&reader, &k, &runtime).is_ok())
        };
        assert!(accepts(value.clone()));
        for (field, replacement) in [
            ("operationId", json!("d".repeat(32))),
            ("profileSha256", json!("c".repeat(64))),
            ("runtimeSha256", json!("a".repeat(64))),
            ("original", json!([1, 0, 3])),
            ("expectedHead", json!(3)),
            ("allowGlobalLatest", json!(false)),
            ("expectedChanges", json!([MODULE, DOCUMENT])),
            ("expectedChanges", json!([DOCUMENT])),
            ("preserve", json!([])),
            ("preserve", json!([MODULE])),
            ("savedBefore", json!("2".repeat(64))),
            ("savedAfter", json!("1".repeat(64))),
            ("force", json!(true)),
            ("recursive", json!(true)),
        ] {
            let mut bad = value.clone();
            bad[field] = replacement;
            assert!(!accepts(bad), "accepted {field}");
        }
        fs::remove_dir(&reader.p.root).unwrap();
    }
}
