//! Observations only. Each operator-owned journal belongs to one closed lab pair.
//! A key is spent before either database is opened. Never repair a partial claim.
use super::*;
use crate::session::{persist, prepare::directory};
use designer_mcp::sha256;
use rmcp::model::{Tool, ToolAnnotations};
use std::{fs::File, io::Read, time::{SystemTime, UNIX_EPOCH}};

pub(crate) const READ: &str = "read_repository_head";
const STATUS: &str = "read_repository_head_status";
pub(crate) const TOOLS: [&str; 2] = [READ, STATUS];
const AUTH: &str = "HEAD_PROFILE";
const REVIEW: &str = "RETAIN_FOR_DIAGNOSIS";
const MAX: u64 = 8192;
const JOURNAL: &str = "head-observations";

pub(crate) fn tool(name: &str) -> Option<Tool> {
    let (key, message) = match name {
        READ => (READ, "Observe the latest version of the closed lab pair once per key. A repeat is historical."),
        STATUS => (STATUS, "Read an existing receipt only. Never opens the databases."),
        _ => return None,
    };
    let schema = json!({"type":"object","additionalProperties":false,"required":["request_key"],
        "properties":{"request_key":{"type":"string","pattern":"^[a-f0-9]{32}$"}}});
    Some(Tool::new(key, message, schema.as_object()?.clone()).with_annotations(
        ToolAnnotations::new().read_only(true).destructive(false).idempotent(true).open_world(false),
    ))
}

pub(crate) fn status() -> Value {
    json!({"configured":true,"readOnly":true,"artificialFileDB":true,"durable_status_tool":STATUS,
        "tools":TOOLS,"automaticRetry":false,"applyAllowed":false})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Profile {
    version: u8,
    root: PathBuf,
    owner_sha256: String,
    database_id: [u64; 2],
    repository_id: [u64; 2],
    journal_id: [u64; 2],
    root_uuid: String,
    actor_sha256: String,
    peer_sha256: String,
}

pub(crate) struct Reader {
    cfg: Profile,
    journal: PathBuf,
    pin: String,
}

fn exclusive(path: &Path) -> Check<File> {
    local(path)?;
    let f = OpenOptions::new().read(true).share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path).map_err(|_| REVIEW)?;
    profile::single_file(&f)?;
    Ok(f)
}

fn utc(ms: u64) -> Check<String> {
    need((1_500_000_000_000..4_102_444_800_000).contains(&ms), REVIEW)?;
    let ticks = 116_444_736_000_000_000 + ms * 10_000;
    crate::runtime::utc(&format!("{ticks:016x}"))
}

fn response(state: &str, code: &str) -> Value {
    json!({"scope":"isolated-file-repository-head","status":state,"code":code,
        "readOnly":true,"automaticRetry":false,"repositoryBindingVerified":false,
        "currentCapturesVerified":false,"applyAllowed":false,"resourcesClosed":state != "unknown",
        "freshObservationPerformed":false})
}

impl Reader {
    pub(crate) fn open(args: &[OsString]) -> Check<Self> {
        need(args.len() == 4 && args[0] == "--repository-head" && args[2] == "--sha256", AUTH)?;
        let path = PathBuf::from(&args[1]);
        let pin = args[3].to_str().filter(|s| hex(s, 64)).ok_or(AUTH)?.to_owned();
        let cfg: Profile = serde_json::from_slice(&pinned(&path, &pin, MAX)?).map_err(|_| AUTH)?;
        let journal = cfg.root.join(JOURNAL);
        need(path == journal.join("profile.json") && cfg.version == 1
            && cfg.root.parent().and_then(Path::file_name).is_some_and(|s| s == "report-acceptance")
            && cfg.database_id != cfg.repository_id && cfg.actor_sha256 != cfg.peer_sha256
            && uuid(&cfg.root_uuid) && hex(&cfg.owner_sha256, 64)
            && hex(&cfg.actor_sha256, 64) && hex(&cfg.peer_sha256, 64)
            && [cfg.database_id, cfg.repository_id, cfg.journal_id].iter().all(|id| id[1] > 0), AUTH)?;
        let reader = Self { cfg, journal, pin };
        reader.check()?;
        Ok(reader)
    }

    fn check(&self) -> Check<()> {
        let c = &self.cfg;
        let id = c.root.file_name().and_then(|s| s.to_str()).ok_or(AUTH)?;
        let bytes = pinned(&c.root.join("owner.json"), &c.owner_sha256, 4096)?;
        let owner: Value = serde_json::from_slice(&bytes).map_err(|_| AUTH)?;
        need(hex(id, 32) && owner["id"] == id && owner["kind"] == "artificial-filedb"
            && owner["pid"].as_u64().is_some_and(|p| p > 0)
            && owner["nonce"].as_str().is_some_and(|p| hex(p, 64))
            && database_id(&directory(&self.journal)?)? == c.journal_id, AUTH)
    }

    fn sample(&self) -> Check<Value> {
        let c = &self.cfg;
        let _db = directory(&c.root.join("database"))?;
        let _repo = directory(&c.root.join("repository"))?;
        with_held(exclusive(&c.root.join("database/1Cv8.1CD"))?, |db| {
            need(database_id(db)? == c.database_id, AUTH)?;
            with_held(exclusive(&c.root.join("repository/1cv8ddb.1CD"))?, |repo| {
                need(database_id(repo)? == c.repository_id, AUTH)?;
                repository::history::head(db, repo, &c.root_uuid, &c.actor_sha256, &c.peer_sha256)
            })
        })
    }

    fn intent(&self, key: &str) -> Value {
        json!({"version":1,"profile":self.pin,"key":key,"automaticRetry":false})
    }

    fn seal(&self, key: &str, data: &Value) -> Value {
        let hash = sha256(json!([self.pin, key, data]).to_string().as_bytes());
        json!({"data":data,"digest":hash})
    }

    fn receipt(&self, key: &str) -> Check<Value> {
        let slot = self.journal.join(key);
        let _slot = directory(&slot)?;
        let read = |file: &str| profile::bounded(&slot.join(file), MAX);
        need(read("intent.json")? == self.intent(key).to_string().as_bytes(), REVIEW)?;
        let raw = read("result.json")?;
        let record: Value = serde_json::from_slice(&raw).map_err(|_| REVIEW)?;
        let data = &record["data"];
        need(data.as_object().is_some_and(|m| m.len() == 5)
            && data["headVersionObserved"].as_u64().is_some_and(|n| (1..=9_999_999_999).contains(&n))
            && data["versionRecordSha256"].as_str().is_some_and(|s| hex(s, 64))
            && ["databaseBytesRead", "repositoryBytesRead"].iter().all(|&k|
                data[k].as_u64().is_some_and(|n| (1..=2_097_152).contains(&n)))
            && raw == self.seal(key, data).to_string().as_bytes(), REVIEW)?;
        let mut out = response("ok", "HEAD_OBSERVED");
        out["observedUtc"] = utc(data["ms"].as_u64().ok_or(REVIEW)?)?.into();
        out["requestKey"] = key.into();
        out["source"] = "local-1cd-versions-index".into();
        for field in ["headVersionObserved","versionRecordSha256","databaseBytesRead","repositoryBytesRead"] {
            out[field] = data[field].clone();
        }
        out["replayed"] = true.into();
        Ok(out)
    }

    fn observe(&self, key: &str, query: bool, sample: impl FnOnce() -> Check<Value>) -> Check<Value> {
        let _root = directory(&self.cfg.root)?;
        let _journal = directory(&self.journal)?;
        // Serialize processes on the immutable startup profile, including the
        // scan for abandoned requests. Do not reacquire on a sharing violation.
        with_held(exclusive(&self.journal.join("profile.json"))?, |file| {
            let mut raw = Vec::new();
            file.take(MAX + 1).read_to_end(&mut raw).map_err(|_| AUTH)?;
            need(raw.len() <= MAX as usize && sha256(&raw) == self.pin, AUTH)?;
            self.check()?;
            let slot = self.journal.join(key);
            if slot.try_exists().map_err(|_| REVIEW)? {
                return self.receipt(key);
            }
            if query {
                return Ok(response("refused", "REQUEST_NOT_FOUND"));
            }
            for marker in ["retained.json", "phase-in-progress.json", "review.json"] {
                need(!self.cfg.root.join(marker).try_exists().map_err(|_| REVIEW)?, REVIEW)?;
            }
            for (i, entry) in fs::read_dir(&self.journal).map_err(|_| REVIEW)?.enumerate() {
                need(i < 256, REVIEW)?;
                let name = entry.map_err(|_| REVIEW)?.file_name().into_string().map_err(|_| REVIEW)?;
                if name != "profile.json" {
                    need(hex(&name, 32), REVIEW)?;
                    self.receipt(&name)?;
                }
            }
            fs::create_dir(&slot).map_err(|_| REVIEW)?;
            let _slot = directory(&slot)?;
            persist(&slot.join("intent.json"), self.intent(key))?;
            let mut data = sample()?;
            let ms = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| REVIEW)?.as_millis();
            data["ms"] = json!(ms);
            self.check()?;
            persist(&slot.join("result.json"), self.seal(key, &data))?;
            let mut out = self.receipt(key)?;
            out["freshObservationPerformed"] = true.into();
            out["replayed"] = false.into();
            Ok(out)
        })
    }

    pub(crate) fn call(&self, name: &str, args: Value) -> Result<Value, Value> {
        let key = args["request_key"].as_str().unwrap_or_default();
        if !TOOLS.contains(&name) || !hex(key, 32) || args != json!({"request_key":key}) {
            return Err(response("refused", "REQUEST_REJECTED"));
        }
        match self.observe(key, name == STATUS, || self.sample()) {
            Ok(out) if out["status"] == "ok" => Ok(out),
            Ok(out) => Err(out),
            Err(_) => Err(response("unknown", REVIEW)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Server, ServerHandler};

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn lab(label: &str, test: impl FnOnce(Reader, &[OsString])) {
        let base = std::env::temp_dir().join(format!("head-test-{}-{label}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let root = base.join("report-acceptance").join(A);
        let journal = root.join(JOURNAL);
        fs::create_dir_all(&journal).unwrap();
        let owner = persist(&root.join("owner.json"), json!({"kind":"artificial-filedb",
            "nonce":"c".repeat(64),"pid":std::process::id(),"id":A})).unwrap();
        let file = journal.join("profile.json");
        let pin = persist(&file, json!({"version":1,"root":root,"ownerSha256":owner,
            "databaseId":[1,2],"repositoryId":[1,3],"rootUuid":"00000000-0000-0000-0000-000000000001",
            "actorSha256":"a".repeat(64),"peerSha256":"b".repeat(64),
            "journalId":database_id(&directory(&journal).unwrap()).unwrap()})).unwrap();
        let args = ["--repository-head".into(), file.into_os_string(), "--sha256".into(), pin.into()];
        test(Reader::open(&args).unwrap(), &args);
        fs::remove_dir_all(base).unwrap();
    }

    fn result(v: u64) -> Check<Value> {
        Ok(json!({"headVersionObserved":v,"versionRecordSha256":"d".repeat(64),
            "databaseBytesRead":224,"repositoryBytesRead":540}))
    }

    #[test]
    fn head_is_opt_in_and_takes_only_a_key() {
        let s = Server { identity: None, profile: None, editor: None, unknown: false.into() };
        assert!(TOOLS.iter().all(|n| s.get_tool(n).is_none()));
        lab("scope", |r, args| {
            let mut bad = args.to_owned();
            bad[3] = "d".repeat(64).into();
            assert!(Reader::open(&bad).is_err());
            for input in [json!({"request_key":A,"path":"other"}), json!({"request_key":"../"}),
                json!({"request_key":A.to_uppercase()}), json!({})] {
                assert_eq!(r.call(READ,input).unwrap_err()["code"], "REQUEST_REJECTED");
            }
            assert_eq!(r.call(STATUS,json!({"request_key":A})).unwrap_err()["code"], "REQUEST_NOT_FOUND");
            assert!(!r.journal.join(A).exists());
        });
    }

    #[test]
    fn head_repeat_is_historical_after_advance_and_restart() {
        lab("history", |r, args| {
            let first = r.observe(A,false,|| result(2)).unwrap();
            assert_eq!(first["freshObservationPerformed"],true);
            let next = Reader::open(args).unwrap();
            assert_eq!(next.observe(B,false,|| result(3)).unwrap()["headVersionObserved"],3);
            for name in TOOLS {
                let out = next.call(name,json!({"request_key":A})).unwrap();
                assert_eq!(out["headVersionObserved"],2);
                assert_eq!(out["observedUtc"],first["observedUtc"]);
                assert_eq!(out["freshObservationPerformed"],false);
                assert_eq!(out["replayed"],true);
            }
        });
    }

    #[test]
    fn head_retains_failed_claim_and_excludes_a_competing_reader() {
        lab("pending", |r, args| {
            let other = Reader::open(args).unwrap();
            assert!(r.observe(A,false,|| {
                assert!(other.observe(B,false,|| panic!()).is_err());
                Err("INTERRUPTED")
            }).is_err());
            let next = Reader::open(args).unwrap();
            for key in [A,B] {
                assert!(next.observe(key,false,|| panic!()).is_err());
            }
            assert_eq!(next.call(STATUS,json!({"request_key":A})).unwrap_err()["status"],"unknown");
            assert!(r.journal.join(A).join("intent.json").is_file());
            assert!(!r.journal.join(B).exists());
        });
    }

    #[test]
    fn head_refuses_receipt_corruption_and_owner_drift() {
        lab("drift", |r, args| {
            r.observe(A,false,|| result(2)).unwrap();
            fs::write(r.journal.join(A).join("result.json"),b"{}").unwrap();
            assert!(r.observe(A,true,|| panic!()).is_err());
            assert!(r.observe(B,false,|| panic!()).is_err());
            fs::write(r.cfg.root.join("owner.json"),b"{}").unwrap();
            assert!(Reader::open(args).is_err());
            assert!(r.observe(B,true,|| panic!()).is_err());
        });
    }
}
