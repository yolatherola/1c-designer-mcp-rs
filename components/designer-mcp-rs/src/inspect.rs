//! Offline evidence check for a closed trial. This never grants a retry or
//! clears any reservation, even when all observed readbacks agree.
use crate::{
    journal::{Intent, NAME},
    owner::Settings,
    profile::{bounded, hex, pinned, uuid},
    resource::{Check, need},
};
use designer_mcp::sha256;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    path::Path,
};

fn parse(raw: &[u8]) -> Check<Value> {
    serde_json::from_slice(raw).map_err(|_| "INSPECT_JSON")
}
fn audit_link(root: &Path, a: &Value, last: &mut Option<(u64, String)>) -> Check<()> {
    let Some(link) = a.get("audit") else {
        return need(last.is_none(), "LOG_AUDIT_MISSING");
    };
    let index = link["index"]
        .as_u64()
        .filter(|n| (2..256).contains(n))
        .ok_or("LOG_AUDIT_INDEX")?;
    let seal = link["sha256"]
        .as_str()
        .filter(|s| hex(s, 64))
        .ok_or("LOG_AUDIT_PIN")?;
    let begin = last.as_ref().map_or(0, |(n, _)| *n + 1);
    need(begin <= index, "LOG_AUDIT_SEQUENCE")?;
    let mut previous = last.as_ref().map_or(Value::Null, |(_, p)| json!(p));
    for i in begin..=index {
        let bytes = bounded(&root.join("rust-audit").join(format!("{i:03}.json")), 4096)?;
        let event = parse(&bytes)?;
        need(event["previous"] == previous, "LOG_AUDIT_CHAIN")?;
        previous = json!(sha256(&bytes));
        if i == index {
            need(
                previous == seal
                    && event["phase"] == "edit"
                    && event["edit"] == json!([a["key"], a["operation"]]),
                "LOG_AUDIT_EDIT",
            )?;
        } else {
            need(event["phase"] != "edit", "LOG_AUDIT_EXTRA")?;
        }
    }
    *last = Some((index, seal.to_owned()));
    Ok(())
}
pub(crate) fn records(raw: &[u8], pin: &str) -> Check<(Vec<Value>, String)> {
    need(!raw.is_empty() && raw.ends_with(b"\n"), "LOG_TORN")?;
    let mut previous = pin.to_string();
    let mut rows = Vec::new();
    for line in raw.split_inclusive(|&b| b == b'\n') {
        need(line.len() <= 4096 && rows.len() < 3073, "LOG_BOUND")?;
        let row = parse(line)?;
        need(
            row["previous"] == previous
                && row.as_object().is_some_and(|o| o.len() == 3)
                && row.to_string().as_bytes() == &line[..line.len() - 1],
            "LOG_CHAIN",
        )?;
        previous = sha256(line);
        rows.push(row);
    }
    need(
        rows[0]["phase"] == "bound" && rows[0]["data"] == json!({"version":1,"profile":pin}),
        "LOG_HEADER",
    )?;
    Ok((rows, previous))
}
fn receipt(stage: &Path, seq: u64, code: u64, edit: &Intent, event: &Value) -> Check<Value> {
    let file = stage.join(format!("command-{seq:06}.json"));
    let row = parse(&bounded(&file, 65536)?)?;
    need(
        row["sequence"] == seq
            && row["operation"] == code
            && row["code"] == 0
            && row["state"] == "completed"
            && row["sourceBodyPersisted"] == false
            && row["objectUuid"] == edit.uid
            && row["sourceSha256"] == edit.candidate
            && row["sourceWrites"] == u64::from(code == 2)
            && event["sequence"] == seq
            && event["key"] == edit.key
            && event["native"] == sha256(row.to_string().as_bytes()),
        "LOG_NATIVE",
    )?;
    Ok(row)
}

pub fn run(args: &[OsString]) -> Check<Value> {
    let [flag, path, tag, pin, tail @ ..] = args else {
        return Err("INSPECT_ARGS");
    };
    let pin = pin.to_str().ok_or("PIN")?;
    need(
        flag == "--inspect-editor" && tag == "--sha256" && hex(pin, 64),
        "INSPECT_ARGS",
    )?;
    let cfg: Settings = serde_json::from_slice(&pinned(Path::new(path), pin, 1024 * 1024)?)
        .map_err(|_| "INSPECT_PROFILE")?;
    let (root, stage) = cfg.evidence()?;
    let path = root.join(NAME);
    let raw = bounded(&path, 4 * 1024 * 1024)?;
    let (rows, head) = records(&raw, pin)?;
    let mut audit_head = None;
    let monitored = root
        .join("rust-audit")
        .try_exists()
        .map_err(|_| "LOG_AUDIT_ACCESS")?;
    let trusted = match tail {
        [] => false,
        [tag, value] if tag == "--head" => {
            need(value.to_str() == Some(head.as_str()), "LOG_HEAD")?;
            true
        }
        _ => return Err("INSPECT_ARGS"),
    };
    let mut keys = HashSet::new();
    let mut operations = HashSet::new();
    let mut steps = HashMap::<String, usize>::new();
    let mut last = 0;
    let mut pending = Value::Null;
    let mut matched = 0;
    for group in rows[1..].chunks(3) {
        need(group[0]["phase"] == "reserved", "LOG_ORDER")?;
        let edit: Intent =
            serde_json::from_value(group[0]["data"].clone()).map_err(|_| "LOG_INTENT")?;
        let target = cfg.targets.get(&edit.uid).ok_or("LOG_TARGET")?;
        let step = steps.entry(edit.uid.clone()).or_default();
        let grant = target.changes.get(*step).ok_or("LOG_PERMISSION")?;
        let base = if *step == 0 {
            &target.initial
        } else {
            &target.changes[*step - 1].candidate
        };
        need(
            uuid(&edit.uid)
                && hex(&edit.key, 32)
                && keys.insert(edit.key.clone())
                && hex(&edit.fingerprint, 64)
                && edit.sequence > last
                && edit.sequence <= u32::MAX as u64
                && &edit.expected == base
                && edit.candidate == grant.candidate
                && edit.replacement == grant.replacement
                && edit.start == grant.start
                && edit.stop == grant.stop,
            "LOG_PERMISSION",
        )?;
        let Some(ack) = group.get(1) else {
            pending = json!({"phase":"reserved","sequence":edit.sequence,"object_uuid":edit.uid});
            break;
        };
        let a = &ack["data"];
        need(monitored == a.get("audit").is_some(), "LOG_AUDIT_MISSING")?;
        audit_link(&root, a, &mut audit_head)?;
        let operation = a["operation"].as_str().ok_or("LOG_OPERATION")?;
        need(
            ack["phase"] == "acknowledged"
                && operations.insert(operation)
                && operation
                    .strip_prefix("existingedit")
                    .is_some_and(|s| hex(s, 32)),
            "LOG_OPERATION",
        )?;
        let native = receipt(&stage, edit.sequence, 2, &edit, a)?;
        let owner = parse(&pinned(
            &stage.join(format!("edit-{}.json", edit.key)),
            a["owner"].as_str().ok_or("LOG_OWNER")?,
            65536,
        )?)?;
        need(
            owner["operationId"] == operation
                && owner["state"] == "completed"
                && owner["expected"] == edit.expected
                && owner["candidate"] == edit.candidate
                && owner["result"]["sourceWrites"] == 1
                && owner["result"]["resultKnown"] == true
                && owner["result"]["configurationSaves"] == 0
                && owner["result"]["databaseUpdates"] == 0
                && owner["result"]["sha256"] == edit.candidate
                && owner["sourceBodyPersisted"] == false
                && native["expectedSha256"] == edit.expected
                && native["replacementSha256"] == edit.replacement
                && native["target"] == target.wire
                && native["beforeFlags"] == edit.flags
                && native["captureVersion"] == edit.version
                && native["startUtf16"] == edit.start
                && native["endUtf16"] == edit.stop,
            "LOG_OWNER",
        )?;
        let Some(read) = group.get(2) else {
            pending =
                json!({"phase":"acknowledged","operation_id":operation,"object_uuid":edit.uid});
            break;
        };
        last = edit.sequence + 1;
        let r = &read["data"];
        let check = receipt(&stage, last, 1, &edit, r)?;
        need(
            read["phase"] == "confirmed"
                && r["operation"] == operation
                && r["uid"] == edit.uid
                && r["source"] == edit.candidate
                && check["target"] == target.wire
                && check["beforeFlags"] == native["afterFlags"]
                && check["afterFlags"] == check["beforeFlags"],
            "LOG_CONFIRMATION",
        )?;
        *step += 1;
        matched += 1;
    }
    need(raw == bounded(&path, 4 * 1024 * 1024)?, "LOG_DRIFT")?;
    let known = trusted && pending.is_null();
    Ok(
        json!({"status":if known {"verified_history"} else {"unknown"},
        "verified_head":trusted,"head":head,"matching_readbacks":matched,"pending":pending,
        "records":rows.len(),"needs_review":!known,"automaticRetry":false,
        "retryAuthorized":false,"permissionsChanged":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_missing_or_unordered_audit_links_before_path_access() {
        let root = Path::new("not-a-workspace");
        let pin = sha256(b"prior");
        let mut last = Some((4, pin.clone()));
        assert_eq!(
            audit_link(root, &json!({}), &mut last),
            Err("LOG_AUDIT_MISSING")
        );
        for i in [0, 1, 256] {
            assert_eq!(
                audit_link(root, &json!({"audit":{"index":i,"sha256":pin}}), &mut last),
                Err("LOG_AUDIT_INDEX")
            );
        }
        assert_eq!(
            audit_link(root, &json!({"audit":{"index":4,"sha256":pin}}), &mut last),
            Err("LOG_AUDIT_SEQUENCE")
        );
        assert_eq!(
            audit_link(
                root,
                &json!({"audit":{"index":5,"sha256":"bad"}}),
                &mut last
            ),
            Err("LOG_AUDIT_PIN")
        );
        assert_eq!(last, Some((4, pin)));
    }
    #[test]
    fn rejects_torn_repeated_or_moved_records() {
        let pin = sha256(b"test");
        let first = format!(
            "{}\n",
            json!({"phase":"bound","previous":pin,"data":{"profile":pin,"version":1}})
        );
        let next = format!(
            "{}\n",
            json!({"phase":"reserved","previous":sha256(first.as_bytes()),"data":{}})
        );
        let raw = format!("{first}{next}");
        assert_eq!(
            records(raw.as_bytes(), &pin).unwrap().1,
            sha256(next.as_bytes())
        );
        for bad in [
            raw.trim_end().to_string(),
            format!("{raw}{next}"),
            format!("{next}{first}"),
            raw.replace("bound", "other"),
            raw.replace("\"data\":{}", "\"data\":{},\"data\":{}"),
        ] {
            assert!(records(bad.as_bytes(), &pin).is_err());
        }
    }
}
