//! Read-only verification of the Rust-controlled change protocol. No controller,
//! platform process, repository access, retry, lease release or repair.
use super::control::digest;
use super::*;

const INVALID: &str = "CONTROL_HISTORY";
const OPTIONS: &str = "CONTROL_INSPECT_ARGS";

fn checked(v: &Value, name: &str, n: usize) -> Check<String> {
    let value = field(v, name)?;
    need(hex(value, n), INVALID)?;
    Ok(value.into())
}

fn phases(rows: &[Value]) -> Check<&'static str> {
    let names = ["bound", "reserved", "acknowledged", "confirmed"];
    need(
        (1..=4).contains(&rows.len())
            && rows.iter().zip(names).all(|(r, phase)| r["phase"] == phase),
        INVALID,
    )?;
    Ok(names[rows.len() - 1])
}

fn finished(b: &Bound<()>, rows: &[Value], session: &str, expected_ack: Option<&str>) -> Check<()> {
    let p = &b.plan;
    let intent: Intent = serde_json::from_value(rows[1]["data"].clone()).map_err(|_| INVALID)?;
    let seq = p.initial_sequence + 3;
    need(
        p.approved
            && hex(&intent.key, 32)
            && hex(&intent.fingerprint, 64)
            && intent.uid == b.uid
            && intent.sequence == seq
            && intent.version == 1
            && intent.flags == 32
            && intent.expected == p.expected
            && intent.candidate == p.candidate
            && intent.start == p.start
            && intent.stop == p.end
            && intent.replacement == sha256(p.replacement.as_bytes()),
        INVALID,
    )?;
    let archive = pinned(&b.root.join("open.bsl"), &p.expected, 524288)?;
    let text = Capture::from_verified_reply(
        String::from_utf8(archive).map_err(|_| INVALID)?,
        &p.expected,
        1,
        32,
    )
    .map_err(|_| INVALID)?;
    proposal(
        &Snapshot {
            uid: b.uid.clone(),
            source: p.expected.clone(),
            text,
            version: 1,
            sequence: seq - 1,
            flags: 32,
        },
        p,
    )?;
    let mut first = b.receipt(seq - 2, 1)?;
    let second = b.receipt(seq - 1, 1)?;
    witness::check_read(&first, &p.expected, 1, 32)?;
    first["sequence"] = json!(seq - 1);
    need(first == second, INVALID)?;
    let edit = b.receipt(seq, 2)?;
    let confirm = b.receipt(seq + 1, 1)?;
    witness::check_read(&confirm, &p.candidate, 2, 36)?;

    let dir = b.root.join("attempt");
    let ack_raw = bytes(&dir.join("edit-ack.json"), 65536)?;
    need(
        expected_ack.is_none_or(|pin| pin == sha256(&ack_raw)),
        "CONTROL_ACK_PIN",
    )?;
    let ack = json_bytes(&ack_raw)?;
    let key = checked(&ack, "key", 32)?;
    let proof = json_bytes(&bytes(&b.stage.join(format!("edit-{key}.json")), 65536)?)?;
    verify_ack(&intent, &edit, &proof)?;
    if b.plan.coordination.is_some() {
        need(key == intent.key, INVALID)?;
        coordinate::review(b, &intent, &proof)?;
    }
    let operation = field(&proof, "operationId")?;
    need(
        operation
            .strip_prefix("existingedit")
            .is_some_and(|s| hex(s, 32)),
        INVALID,
    )?;
    let intent_pin = checked(&ack, "intentSha256", 64)?;
    need(
        control::ack(&intent_pin, &ack, &edit, &proof)? == ack
            && rows[2]["data"]
                == json!({"key":intent.key,"native":digest(&edit),"operation":operation,
               "owner":digest(&proof),"sequence":seq})
            && rows[3]["data"]
                == json!({"key":intent.key,"native":digest(&confirm),"operation":operation,
               "sequence":seq+1,"source":p.candidate,"uid":b.uid}),
        INVALID,
    )?;

    let saved = file(&dir.join("edit-intent.json"), &intent_pin)?;
    let a = checked(&saved, "firstFile", 64)?;
    let z = checked(&saved, "secondFile", 64)?;
    let left = file(&b.root.join("fresh-0.json"), &a)?;
    let right = file(&b.root.join("fresh-1.json"), &z)?;
    let identity = &left["item"]["session"];
    let index = &left["item"]["index"];
    let process = file(&b.root.join("process.json"), &p.process)?;
    need(
        identity["pid"] == process["pid"]
            && identity["birth"] == process["birth"]
            && identity["object"] == b.uid
            && identity["session"] == session
            && hex(field(identity, "lease")?, 64)
            && index["case"] == "own"
            && index["module"] == b.uid
            && index["selected"] == p.baseline
            && index["version"] == 1
            && index["processSha256"] == p.process
            && index["writeAuthorized"] == false
            && index["automaticRetry"] == false,
        INVALID,
    )?;
    control::inspect_pair(&left, &right, identity, &second, index)?;
    if control::server(p) {
        control::check_rounds(&left, &right)?;
    }
    need(
        saved
            == json!({"first":digest(&left["item"]),"second":digest(&right["item"]),
        "firstFile":a,"secondFile":z,"session":digest(identity),"module":b.uid,
        "selected":p.baseline,"profile":b.pin,"request":intent.fingerprint,
        "sequence":seq,"change":intent.key}),
        INVALID,
    )
}

fn report(
    b: &Bound<()>,
    raw: &[u8],
    head_pin: Option<&str>,
    ack_pin: Option<&str>,
) -> Check<Value> {
    let control::Mode::Rust { session, closed, .. } = &b.plan.control else {
        return Err(INVALID);
    };
    need(
        b.root
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| owner::component(n, "owned-existing-designer-"))
            && hex(session, 64)
            && hex(closed, 64),
        INVALID,
    )?;
    let profile = file(&b.root.join("capture-profile.json"), &b.plan.observation)?;
    let fixture = file(&b.root.join("owner.json"), field(&profile, "ownerSha256")?)?;
    need(
        fixture["artificial"] == true
            && fixture["root"] == json!(b.root)
            && fixture["database"] == json!(b.root.join("database")),
        INVALID,
    )?;
    let manifest = file(&b.stage.join("manifest.json"), &b.plan.manifest)?;
    need(
        manifest["artificial"] == true && manifest["wireVersion"] == 2,
        INVALID,
    )?;
    let adapters = file(
        &b.stage.join("existing_module_adapters.json"),
        field(&manifest["assets"], "existing_module_adapters.json")?,
    )?;
    witness::adapter(&adapters, &b.plan.wire)?;
    let baseline = control::initial_sample(b, closed)?;
    let (rows, head) = crate::inspect::records(raw, &b.pin)?;
    need(head_pin.is_none_or(|h| h == head), "LOG_HEAD")?;
    let phase = phases(&rows)?;
    let done = phase == "confirmed";
    let denied = !b.plan.approved
        && phase == "bound"
        && matches!(baseline["case"].as_str(), Some("free" | "foreign"));
    if done {
        need(baseline["case"] == "own", INVALID)?;
        finished(b, &rows, session, ack_pin)?;
    } else if denied {
        coordinate::initial(b)?;
        need(ack_pin.is_none(), OPTIONS)?;
        owner::no_file(&b.root.join("attempt"))?;
        if control::server(&b.plan) {
            for name in ["fresh-0.json", "fresh-1.json", "open.bsl", "confirm.bsl"] {
                owner::no_file(&b.root.join(name))?;
            }
        }
        let read = b.receipt(b.plan.initial_sequence + 1, 1)?;
        witness::check_read(&read, &b.plan.expected, 1, 16)?;
    }
    let mut held = false;
    for name in [
        "review.json",
        "retained.json",
        "phase-in-progress",
        "phase-in-progress.json",
        "save-intent.json",
    ] {
        held |= owner::no_file(&b.root.join(name)).is_err();
    }
    if done || denied {
        for n in 1..=b.plan.initial_sequence {
            let opened = b.receipt(n, 4)?;
            need(
                opened["target"] == json!({})
                    && opened["captureVersion"] == 0
                    && opened["beforeFlags"] == 0
                    && opened["afterFlags"] == 0
                    && opened["sourceSha256"] == sha256(b""),
                INVALID,
            )?;
        }
        let next = b.plan.initial_sequence + if done { 5 } else { 2 };
        let end = json_bytes(&bytes(&b.path(next), 65536)?)?;
        need(
            end["sequence"] == next
                && end["operation"] == 3
                && end["code"] == 0
                && end["state"] == "completed"
                && end["sourceWrites"] == 0
                && end["sourceBodyPersisted"] == false,
            INVALID,
        )?;
        owner::no_file(&b.path(next + 1))?;
    }
    let trusted = head_pin.is_some() && (denied || (done && ack_pin.is_some())) && !held;
    Ok(
        json!({"status":if trusted {"verified_history"} else {"unknown"},
        "phase":phase,"verified_head":head_pin.is_some(),"verified_ack":done && ack_pin.is_some(),
        "matching_readbacks":u8::from(done),"needs_review":!trusted,
        "permissionsChanged":false,"automaticRetry":false,"retryAuthorized":false,
        "writeAuthorized":false,"leaseReleased":false}),
    )
}

pub(crate) fn run(args: &[OsString]) -> Check<Value> {
    let [flag, path, tag, pin, tail @ ..] = args else {
        return Err(OPTIONS);
    };
    let hash = |arg: &OsString| {
        arg.to_str()
            .filter(|s| hex(s, 64))
            .map(str::to_owned)
            .ok_or(OPTIONS)
    };
    need(
        flag == "--inspect-editor-change" && tag == "--sha256",
        OPTIONS,
    )?;
    let (head, ack) = match tail {
        [] => (None, None),
        [k, h] if k == "--head" => (Some(hash(h)?), None),
        [k, h, t, a] if k == "--head" && t == "--ack-sha256" => (Some(hash(h)?), Some(hash(a)?)),
        _ => return Err(OPTIONS),
    };
    let pin = hash(pin)?;
    let check = || {
        let b = Bound::<()>::load(Path::new(path), &pin, |_| Ok(()))?;
        let raw = bytes(&b.root.join(crate::journal::NAME), 16384)?;
        let result = report(&b, &raw, head.as_deref(), ack.as_deref())?;
        Ok::<_, &'static str>((result, raw))
    };
    let a = check()?;
    need(a == check()?, "CONTROL_HISTORY_DRIFT")?;
    Ok(a.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_single_ordered_attempt_can_finish() {
        let mut rows = vec![];
        for name in ["bound", "reserved", "acknowledged", "confirmed"] {
            rows.push(json!({"phase":name}));
            assert_eq!(phases(&rows), Ok(name));
        }
        let mut wrong = rows.clone();
        wrong.swap(1, 2);
        assert!(phases(&wrong).is_err());
        rows.push(json!({"phase":"reserved"}));
        assert!(phases(&rows).is_err());
        assert!(phases(&[]).is_err());
    }
    #[test]
    fn inspection_cannot_mutate_or_accept_an_unbound_ack() {
        for option in ["--ack-sha256", "--release", "--force", "--retry"] {
            let args = [
                "--inspect-editor-change",
                "x",
                "--sha256",
                &"0".repeat(64),
                option,
                &"a".repeat(64),
            ]
            .map(OsString::from);
            assert_eq!(run(&args), Err(OPTIONS));
        }
    }
}
