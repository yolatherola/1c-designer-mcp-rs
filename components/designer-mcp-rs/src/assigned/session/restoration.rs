//! Read-only owner check for the fixed 13-module assigned exercise.
//! It never chooses an executable, sends a command to Designer or grants a retry.
use super::{prepared, present, Record, MAX_PROFILE};
use crate::assigned::{hex, require, Error, Preflight, Result};
use serde_json::{json, Value};
use std::{collections::BTreeSet, ffi::OsStr, process::Output};

/// Verified historical evidence only. This is not a reservation or a save.
#[derive(Debug)]
pub struct Restoration {
    pub launch: String,
    pub session: String,
    pub head: String,
}

fn check(ok: bool) -> Result<()> {
    require(ok, Error::Unknown)
}

fn digest(v: &Value) -> Result<&str> {
    v.as_str().filter(|s| hex(s, 64)).ok_or(Error::Unknown)
}

fn evidence(history: &Value, launch: String, session: String) -> Result<Restoration> {
    let head = digest(&history["head"])?.to_owned();
    check(history == &json!({"automaticRetry":false,"confirmed":26,"restored":13,
        "saved_files":30,"launch":launch,"profile":session,"head":head}))?;
    Ok(Restoration { launch, session, head })
}

fn handoff(targets: &Value, seal: &str, state: &Value, record: &Value) -> Result<()> {
    let proof = &record["proof"];
    let targets = targets.as_object().ok_or(Error::Unknown)?;
    check(targets.len() == 13 && record["state"] == *state && proof["seal"] == seal)?;
    for key in ["restored", "flags"] {
        check(proof[key].as_object().is_some_and(|m| m.len() == targets.len()))?;
    }
    for (uid, target) in targets {
        let initial = digest(&target["initial"])?;
        let changes = target["changes"].as_array().ok_or(Error::Unknown)?;
        check(changes.len() == 2 && digest(&changes[0]["candidate"])? != initial
            && changes[1]["candidate"] == initial && proof["restored"][uid] == initial
            && proof["flags"][uid] == 36)?;
    }
    let ids = proof["operations"].as_array().ok_or(Error::Unknown)?;
    let mut seen = BTreeSet::new();
    check(ids.len() == 26 && ids.iter().all(|v| v.as_str()
        .and_then(|s| s.strip_prefix("existingedit"))
        .is_some_and(|id| hex(id, 32) && seen.insert(id))))
}

fn response(stdout: &[u8], history: &Value) -> Result<()> {
    let line = stdout.strip_suffix(b"\n").ok_or(Error::Unknown)?;
    let expected = json!({"status":"verified_saved_files","launched":false,"evidence":history});
    check(line.strip_suffix(b"\r").unwrap_or(line) == expected.to_string().as_bytes())
}

impl Preflight {
    /// Review one already closed exercise in the original, exclusive workspace.
    /// Use the independently retained SHA-256 from the successful close, never
    /// a hash computed from the directory under review. The trusted owner must
    /// pass the arguments unchanged to the original pinned server with a clean
    /// environment and return its complete output. No MCP input is accepted.
    /// On any failure preserve the records for diagnosis. Never retry a write.
    pub fn review_exit(
        &self,
        close_pin: &str,
        review: impl FnOnce([&OsStr; 8]) -> std::io::Result<Output>,
    ) -> Result<Restoration> {
        self.review_once(close_pin, review).map_err(|_| Error::Unknown)
    }

    fn review_once(
        &self,
        close_pin: &str,
        review: impl FnOnce([&OsStr; 8]) -> std::io::Result<Output>,
    ) -> Result<Restoration> {
        let root = &self.root;
        let clear = || {
            for name in ["unknown.json", "interrupted.json", "retained.json", "review.json",
                "broker-unknown.json", "rust-handoff.pending", "rust-exit.json"] {
                check(!present(&root.join(name))?)?;
            }
            Ok(())
        };
        check(hex(close_pin, 64))?;
        clear()?;
        let close = Record::pinned(&root.join("rust-close.json"), close_pin, MAX_PROFILE)?;
        let receipt = close.profile()?;
        let bindings = &receipt["bindings"];
        check(receipt["automaticRetry"] == false && receipt["images"].as_u64().is_some_and(|n| n > 10))?;
        digest(&receipt["audit"])?;
        digest(&bindings["ledger"])?;
        let controller = Record::open(&root.join("rust-controller.json"), 4096)?;
        let control = controller.profile()?;
        check(control["automaticRetry"] == false && control["guard"] == self.server
            && control["seal"] == self.installation && control["prepared"] == self.prepared)?;
        // Recreate the approval from the original launch, DB, owner and targets.
        // Keep the entire chain locked until the independent review returns.
        let (_locks, launch, session) = prepared::inputs(root, &control, self.approval())?;
        let history = &bindings["history"];
        let result = evidence(history, launch, session)?;
        let live = Record::pinned(&root.join("rust-session.json"), &result.session, MAX_PROFILE)?.profile()?;
        let state = json!({"pid":live["pid"],"birth":live["birth"]});
        check(bindings["state"] == state && live["root"] == json!(root)
            && live["targets"] == *self.targets())?;
        let transfer = Record::pinned(&root.join("handoff.json"), digest(&bindings["handoff"])?, 1 << 20)?;
        handoff(self.targets(), &self.installation, &state, &transfer.profile()?)?;
        let _proof = Record::pinned(&root.join("proof.json"), digest(&bindings["proof"])?, 1 << 20)?;
        let after = Record::open(&root.join("rust-after.json"), MAX_PROFILE)?;
        let closed = Record::open(&root.join("closed.json"), 4096)?;
        let verified = Record::open(&root.join("verified.json"), 4096)?;
        check(after.profile()? == *history && closed.profile()? == json!({"exit":0,"denied":[]})
            && verified.profile()? == json!({"unchanged":30,"denied":[]}))?;
        let path = root.join("launch.json");
        let out = review([OsStr::new("--review-owned-exit"), path.as_os_str(),
            OsStr::new("--sha256"), OsStr::new(&result.launch),
            OsStr::new("--session"), OsStr::new(&result.session),
            OsStr::new("--head"), OsStr::new(&result.head)]).map_err(|_| Error::Unknown)?;
        check(out.status.success() && out.stderr.is_empty())?;
        response(&out.stdout, history)?;
        clear()?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256;

    fn fixture() -> (Value, String, Value, Value) {
        let seal = sha256(b"fixture");
        let state = json!({"pid":17,"birth":"0000000000000011"});
        let mut targets = json!({});
        let mut proof = json!({"seal":seal,"operations":[]});
        for i in 0..13u8 {
            let uid = i.to_string();
            let initial = sha256(&[i]);
            targets[&uid] = json!({"initial":initial,
                "changes":[{"candidate":sha256(&[i,1])},{"candidate":initial}]});
            proof["flags"][&uid] = json!(36);
            proof["restored"][&uid] = json!(initial);
        }
        for i in 0..26 {
            proof["operations"].as_array_mut().unwrap().push(json!(format!("existingedit{i:032x}")));
        }
        (targets, seal, state.clone(), json!({"state":state,"proof":proof}))
    }

    #[test]
    fn checks_every_restored_target_and_unique_acknowledgement() {
        let (targets, seal, state, record) = fixture();
        handoff(&targets, &seal, &state, &record).unwrap();
        for (ptr, bad) in [
            ("/proof/seal",json!(sha256(b"foreign"))), ("/state/pid",json!(29)),
            ("/proof/operations/25",record["proof"]["operations"][0].clone()),
            ("/proof/operations/0",json!("")), ("/proof/flags/8",json!(32)),
            ("/proof/restored/12",record["proof"]["restored"]["9"].clone()),
        ] {
            let mut other = record.clone();
            *other.pointer_mut(ptr).unwrap() = bad;
            assert!(handoff(&targets, &seal, &state, &other).is_err());
        }
        let mut extra = record.clone();
        extra["proof"]["restored"]["13"] = json!(sha256(b"extra"));
        assert!(handoff(&targets, &seal, &state, &extra).is_err());
        for v in [Value::Null, json!([]), json!([{},{}]),
            json!([{"candidate":targets["0"]["initial"]},{"candidate":targets["0"]["initial"]}]),
            json!([{"candidate":sha256(b"edit")},{"candidate":sha256(b"drift")}])] {
            let mut wrong = targets.clone();
            wrong["0"]["changes"] = v;
            assert!(handoff(&wrong, &seal, &state, &record).is_err());
        }
    }

    #[test]
    fn binds_the_review_to_one_history_without_a_retry_or_launch() {
        let launch = sha256(b"launch");
        let session = sha256(b"session");
        let head = sha256(b"head");
        let history = json!({"automaticRetry":false,"confirmed":26,"restored":13,
            "saved_files":30,"launch":launch,"profile":session,"head":head});
        let read = |h: &Value| evidence(h, launch.clone(), session.clone());
        assert_eq!(read(&history).unwrap().head, head);
        for (key, bad) in [("launch",json!(session)),("profile",json!(launch)),
            ("confirmed",json!(25)),("saved_files",json!(31)),("restored",json!(12)),
            ("automaticRetry",json!(true)),("head",Value::Null),("pending",json!(true))] {
            let mut other = history.clone();
            other[key] = bad;
            assert!(read(&other).is_err());
        }
        let ok = json!({"status":"verified_saved_files","launched":false,"evidence":history});
        for ending in ["\n", "\r\n"] {
            response(format!("{ok}{ending}").as_bytes(), &history).unwrap();
        }
        for s in [format!("{ok}"), format!("{ok}\n{ok}\n"),
            format!("{ok}\n").replace(&head,&session),
            format!("{ok}\n").replace("false","true"),
            format!("{ok}\n").replacen('{',"{\"launched\":false,",1)] {
            assert!(response(s.as_bytes(), &history).is_err());
        }
    }
}
