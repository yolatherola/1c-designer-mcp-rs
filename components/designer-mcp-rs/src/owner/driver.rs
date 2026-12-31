//! Public sessions, captures, write receipts and warnings belong to Rust.
//! The private transport receives one selected operation and no public tokens.
use super::*;
use crate::{
    editor::{ATTACH, DETACH, EDIT, READ},
    journal::Intent,
    profile::{local, single_file},
};
use std::{fs::OpenOptions, io::Seek, os::windows::fs::OpenOptionsExt};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

fn token() -> Check<String> {
    Ok(format!(
        "{:032x}",
        windows::core::GUID::new()
            .map_err(|_| "EDITOR_ID")?
            .to_u128()
    ))
}

pub(super) struct Dispatch {
    key: String,
    operation: String,
    pending: String,
}

impl Dispatch {
    pub(super) fn start(stage: &Path, edit: &Intent, operation: String) -> Check<Self> {
        need(
            hex(&edit.key, 32) && component(&operation, "existingedit"),
            "DRIVER_CLAIM",
        )?;
        let path = stage.join(format!("edit-{}.json", edit.key));
        let pending = crate::session::persist(
            &path,
            json!({"fingerprint":edit.fingerprint,
            "state":"dispatched","operationId":operation,"expected":edit.expected,
            "candidate":edit.candidate,"sourceBodyPersisted":false}),
        )?;
        Ok(Self {
            key: edit.key.clone(),
            operation,
            pending,
        })
    }

    fn finish(&self, stage: &Path, key: &str, result: &Value) -> Check<String> {
        need(
            self.key == key
                && self.operation == result["operation_id"]
                && result["status"] == "applied"
                && result["resultKnown"] == true
                && result["sourceWrites"] == 1,
            "DRIVER_OPERATION",
        )?;
        local(stage)?;
        let path = stage.join(format!("edit-{key}.json"));
        finalize(&path, &self.pending, |row| {
            need(
                row["candidate"] == result["sha256"] && row["operationId"] == self.operation,
                "DRIVER_RESULT",
            )?;
            row["result"] = result.clone();
            row["result"]
                .as_object_mut()
                .ok_or("DRIVER_RESULT")?
                .remove("session_may_have_unsaved_changes");
            Ok(())
        })
    }
}

pub(super) fn finalize(
    path: &Path,
    pending: &str,
    update: impl FnOnce(&mut Value) -> Check<()>,
) -> Check<String> {
    local(path)?;
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| "DRIVER_OPEN")?;
    single_file(&f)?;
    let mut raw = Vec::new();
    (&mut f)
        .take(65537)
        .read_to_end(&mut raw)
        .map_err(|_| "DRIVER_READ")?;
    need(sha256(&raw) == pending, "DRIVER_DRIFT")?;
    let mut row = parse(&raw)?;
    need(row["state"] == "dispatched", "DRIVER_RESULT")?;
    update(&mut row)?;
    row["state"] = json!("completed");
    let bytes = row.to_string().into_bytes();
    f.rewind()
        .and_then(|_| f.write_all(&bytes))
        .and_then(|_| f.set_len(bytes.len() as u64))
        .and_then(|_| f.sync_all())
        .map_err(|_| "DRIVER_SYNC")?;
    Ok(sha256(&bytes))
}

pub(super) fn control(
    name: &str,
    args: &Value,
    seq: u64,
    claim: Option<&Intent>,
    dispatch: Option<&Dispatch>,
) -> Check<Value> {
    match (name, claim, dispatch) {
        (ATTACH | DETACH, None, None) => Ok(json!({})),
        (crate::editor::COMPILE, None, None) => Ok(
            json!({"sequence":seq,"uid":args["object_uuid"],"expected_sha256":args["expected_sha256"]}),
        ),
        (READ, None, None) => Ok(json!({"sequence":seq,"uid":args["object_uuid"]})),
        (EDIT, Some(i), Some(d)) if i.key == d.key => {
            Ok(json!({"uid":i.uid,"sequence":seq,"operation":d.operation,
            "request_key":i.key,"version":i.version,"expected_sha256":i.expected,"candidate":i.candidate,
            "start_utf16":i.start,"end_utf16":i.stop,"replacement":args["replacement"]}))
        }
        _ => Err("DRIVER_REQUEST"),
    }
}

fn witness(name: &str, a: &Value) -> Check<Value> {
    match name {
        ATTACH => Ok(json!({"connected":true})),
        wire::OPEN => Ok(json!({"sequence":a["sequence"]})),
        READ | crate::editor::COMPILE => Ok(json!({"sequence":a["sequence"]})),
        EDIT => Ok(json!({"sequence":a["sequence"],"operation":a["operation"]})),
        DETACH if a.get("frame").is_some() => {
            Ok(json!({"disconnected":true,"sequence":a["sequence"]}))
        }
        DETACH => Ok(json!({"disconnected":true})),
        "confirm" => Ok(json!({"observed":a["operation"],"digest":a["digest"]})),
        _ => Err("DRIVER_ACK"),
    }
}
pub(super) fn check_ack(name: &str, a: &Value, b: &Value) -> Check<()> {
    need(witness(name, a)? == *b, "DRIVER_ACK")
}
// The same adapter handles ordinary and managed forms. Advertise the
// registry kind once, even when the profile contains multiple objects.
fn supported(targets: &BTreeMap<String, Target>) -> Check<Vec<&str>> {
    let mut by_id = BTreeMap::new();
    for t in targets.values() {
        let id = t.wire["adapter_id"]
            .as_u64()
            .filter(|n| (1..=255).contains(n))
            .ok_or("DRIVER_ADAPTER")?;
        need(
            by_id
                .insert(id, t.kind.as_str())
                .is_none_or(|kind| kind == t.kind),
            "DRIVER_ADAPTER",
        )?;
    }
    let mut seen = std::collections::BTreeSet::new();
    Ok(by_id
        .into_values()
        .filter(|&kind| seen.insert(kind))
        .collect())
}
pub(super) fn answer(
    name: &str,
    args: &Value,
    cfg: &Settings,
    dirty: bool,
    a: &Value,
    result: &Value,
) -> Check<Value> {
    check_ack(name, a, &result["body"])?;
    let checked = &result["checked"];
    let mut body = match name {
        ATTACH => {
            let kinds = supported(&cfg.targets)?;
            json!({"status":"connected","session_id":token()?,"native_binding_verified":true,
                "process_id":cfg.pid,"supported_modules":kinds,"configurationSaves":0,"databaseUpdates":0})
        }
        crate::editor::COMPILE => json!({"status":"returned"}),
        READ => {
            let uid = a["uid"].as_str().ok_or("DRIVER_TARGET")?;
            let t = cfg.targets.get(uid).ok_or("DRIVER_TARGET")?;
            let flags = checked["beforeFlags"].as_u64().ok_or("DRIVER_FLAGS")?;
            json!({"status":"captured","session_id":args["session_id"],"capture_id":token()?,
                "object_uuid":uid,"module_kind":t.kind,"class_uuid":t.wire["class_uuid"],
                "property_uuid":t.wire["property_uuid"],"parent_uuid":t.wire["parent_uuid"],
                "form_type":t.form_type,"source_domain":"editor_live","sha256":checked["sourceSha256"],
                "offset":0,"pageSource":"rust","dirty":flags&4!=0,"writable":flags&32!=0 && flags&16==0})
        }
        EDIT => {
            json!({"status":"applied","operation_id":a["operation"],"sha256":checked["sourceSha256"],
            "sourceWrites":checked["sourceWrites"],"configurationSaves":0,"databaseUpdates":0,
            "resultKnown":true,"native_code":checked["code"]})
        }
        DETACH => {
            json!({"status":"disconnected","originalProcessClosed":false,"nativeBindingsRetainedUntilOriginalExit":true})
        }
        _ => return Err("DRIVER_REQUEST"),
    };
    body["session_may_have_unsaved_changes"] =
        json!(dirty || name == EDIT || body["dirty"] == true);
    Ok(body)
}

impl Channel {
    pub(super) fn witness(&self, phase: &str) -> Check<()> {
        let d = self.dispatch.as_ref().ok_or("DRIVER_MISSING")?;
        self.managed
            .as_ref()
            .ok_or("AUDIT_REQUIRED")?
            .witness(phase, &d.pending)
    }
    pub fn finish_response(&mut self, key: &str, body: &Value) -> Check<()> {
        if self.nonce.is_none() {
            return Ok(());
        }
        let d = self.dispatch.as_ref().ok_or("DRIVER_MISSING")?;
        let digest = d.finish(&self.stage, key, body)?;
        self.managed
            .as_ref()
            .ok_or("AUDIT_REQUIRED")?
            .witness("complete", &digest)?;
        let a = json!({"operation":d.operation,"key":key,"digest":digest});
        self.counter += 1;
        let request = json!({"id":self.counter,"name":"confirm","arguments":a});
        let (response, _) = self.dispatch(Job::Direct(request, None))?;
        check_ack("confirm", &a, &response["body"])?;
        need(self.journal(key, body)? == digest, "DRIVER_RECEIPT")?;
        self.dispatch = None;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_form_adapters_are_advertised_once_in_registry_order() {
        let target = |id: u64, kind: &str| Target {
            kind: kind.into(),
            wire: json!({"adapter_id":id}),
            form_type: Value::Null,
            initial: String::new(),
            changes: vec![],
        };
        let mut targets = BTreeMap::from([
            ("a".into(), target(8, "Report.Form")),
            ("b".into(), target(2, "CommonModule")),
            ("c".into(), target(8, "Report.Form")),
        ]);
        assert_eq!(
            supported(&targets).unwrap(),
            ["CommonModule", "Report.Form"]
        );
        targets.insert("d".into(), target(8, "Other"));
        assert_eq!(supported(&targets), Err("DRIVER_ADAPTER"));
    }
    #[test]
    fn pending_record_is_single_use_and_drift_stops_completion() {
        let stage = std::env::temp_dir().join(format!("driver-{}", token().unwrap()));
        std::fs::create_dir(&stage).unwrap();
        let edit = Intent {
            key: token().unwrap(),
            fingerprint: "a".repeat(64),
            uid: token().unwrap(),
            sequence: 3,
            version: 1,
            flags: 32,
            expected: "b".repeat(64),
            candidate: "c".repeat(64),
            start: 0,
            stop: 0,
            replacement: "d".repeat(64),
        };
        let op = format!("existingedit{}", token().unwrap());
        let pending = Dispatch::start(&stage, &edit, op.clone()).unwrap();
        assert!(Dispatch::start(&stage, &edit, op.clone()).is_err());
        let result = json!({"status":"applied","operation_id":op,"resultKnown":true,
            "sha256":edit.candidate,"sourceWrites":1,"session_may_have_unsaved_changes":true});
        let path = stage.join(format!("edit-{}.json", edit.key));
        let original = std::fs::read(&path).unwrap();
        assert_eq!(
            pending.finish(&stage, "other", &result),
            Err("DRIVER_OPERATION")
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
        std::fs::write(&path, b"{}").unwrap();
        assert_eq!(
            pending.finish(&stage, &edit.key, &result),
            Err("DRIVER_DRIFT")
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(stage).unwrap();
    }
    #[test]
    fn public_tokens_and_page_options_stay_local() {
        let a = json!({"session_id":"local","capture_id":"private","object_uuid":"uid","count":1,"offset":120});
        for name in [ATTACH, DETACH] {
            assert_eq!(control(name, &a, 2, None, None), Ok(json!({})))
        }
        assert_eq!(
            control(READ, &a, 2, None, None),
            Ok(json!({"sequence":2,"uid":"uid"}))
        );
        assert!(control(EDIT, &a, 2, None, None).is_err());
        let t = token().unwrap();
        assert!(hex(&t, 32) && t != token().unwrap());
    }
    #[test]
    fn observer_cannot_supply_a_public_result_or_skip_confirmation() {
        let a = json!({"operation":"x","sequence":4,"digest":"h"});
        for forged in [
            json!({"sequence":5,"operation":"x"}),
            json!({"sequence":4,"operation":"y"}),
            json!({"sequence":4,"operation":"x","status":"applied"}),
            json!({}),
        ] {
            assert!(check_ack(EDIT, &a, &forged).is_err());
        }
        assert!(check_ack("confirm", &a, &witness(EDIT, &a).unwrap()).is_err());
        assert!(check_ack("confirm", &a, &json!({"observed":"x","digest":"wrong"})).is_err());
        assert!(check_ack(READ, &a, &json!({"sequence":4,"text":"unexpected"})).is_err());
    }
}
