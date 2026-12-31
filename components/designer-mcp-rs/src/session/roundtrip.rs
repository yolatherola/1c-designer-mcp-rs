//! Verify the entire fixed artificial editor exercise, including unmodified reads.
//! All checks happen before the owner can authorize a normal close.
use super::*;

pub(super) const FILE: &str = "rust-roundtrip.json";
pub(super) const PENDING: &str = "rust-handoff.pending";
pub(super) fn enabled(scope: &Scope) -> bool {
    scope.observed() && !scope.assets.contains_key("roundtrip.py")
}

type Targets = BTreeMap<String, Target>;
use super::compiler::Revision;

pub(super) fn schedule<'a>(
    targets: &'a Targets,
    common: &'a str,
    compiler: Option<Revision>,
) -> Vec<(u64, &'a str, usize)> {
    let mut list = Vec::new();
    if compiler == Some(Revision::Initial) {
        list.extend([(1, common, 0), (5, common, 0), (1, common, 0)]);
    }
    for uid in targets.keys() {
        list.push((1, uid.as_str(), 0));
    }
    for phase in 0..2 {
        if phase == 1 && compiler == Some(Revision::Edited) {
            list.extend([(1, common, 1), (5, common, 1), (1, common, 1)]);
        }
        for uid in targets.keys() {
            list.push((1, uid, phase));
            list.push((2, uid, phase));
            list.push((1, uid, phase + 1));
        }
        list.push((3, common, 0));
    }
    for uid in targets.keys() {
        list.push((1, uid, 2));
    }
    list.push((3, common, 0));
    list
}

fn control(row: &Value, uid: &str) -> Check<()> {
    need(
        row["objectUuid"] == uid
            && row["target"] == json!({})
            && row["captureVersion"] == 0
            && row["sourceSha256"] == sha256(b"")
            && row["beforeFlags"] == 0
            && row["afterFlags"] == 0,
        "TRIP_CONTROL",
    )
}

fn commands(
    targets: &Targets,
    common: &str,
    rows: &[Value],
    compiler: Option<Revision>,
) -> Check<(Vec<String>, Value)> {
    need(
        targets.len() == 13
            && targets.contains_key(common)
            && (108 + 3 * usize::from(compiler.is_some())..=117).contains(&rows.len()),
        "TRIP_COUNT",
    )?;
    let sequence = schedule(targets, common, compiler);
    let opens = rows.len() - sequence.len();
    let mut flags = serde_json::Map::new();
    let mut edits = Vec::new();
    let mut changed_flags = 36;
    for (i, row) in rows.iter().enumerate() {
        let edit = row["operation"] == 2;
        need(
            row["sequence"] == i + 1
                && row["state"] == "completed"
                && row["sourceBodyPersisted"] == false
                && row["sourceWrites"] == u64::from(edit)
                && row["code"] == if i + 1 < opens { 101 } else { 0 },
            "TRIP_COMMAND",
        )?;
        if row["operation"] == 5 {
            let revision = compiler.ok_or("TRIP_COMPILER")?;
            let digest = revision.digest(&targets[common])?;
            need(
                revision.allowed_sequence((i + 1) as u64)
                    && row["expectedSha256"] == digest
                    && row["replacementSha256"] == sha256(digest.as_bytes())
                    && row["startUtf16"] == 0
                    && row["endUtf16"] == 0,
                "TRIP_COMPILER",
            )?;
        } else if !edit {
            need(
                row.get("expectedSha256") == Some(&Value::Null)
                    && row["startUtf16"] == 0
                    && row["endUtf16"] == 0
                    && row["replacementSha256"] == sha256(b""),
                "TRIP_READ_ONLY",
            )?;
        }
        if i < opens {
            need(row["operation"] == 4, "TRIP_OPEN")?;
            control(row, common)?;
            continue;
        }
        let (op, uid, phase) = sequence[i - opens];
        need(
            row["operation"] == op && row["objectUuid"] == uid,
            "TRIP_ORDER",
        )?;
        if op == 3 {
            control(row, common)?;
            continue;
        }
        let t = &targets[uid];
        need(
            t.changes.len() == 2 && row["target"] == t.wire && row["captureVersion"] == phase + 1,
            "TRIP_TARGET",
        )?;
        let initial = &t.initial;
        let expected = if phase == 1 {
            &t.changes[0].candidate
        } else {
            initial
        };
        let ok_flag = |v: &Value, n: usize| match n {
            0 => v == 32,
            1 => v == if uid == common { changed_flags } else { 36 },
            _ => v == 32 || v == 36,
        };
        need(ok_flag(&row["beforeFlags"], phase), "TRIP_FLAG")?;
        if op == 5 {
            let rev = compiler.ok_or("TRIP_COMPILER")?;
            let after = u32::try_from(row["afterFlags"].as_u64().ok_or("TRIP_COMPILER")?)
                .map_err(|_| "TRIP_COMPILER")?;
            need(
                rev.phase() == phase
                    && row["beforeFlags"] == rev.before()
                    && rev.flags(rev.before(), after)
                    && row["sourceSha256"] == *expected,
                "TRIP_COMPILER",
            )?;
            if rev == Revision::Edited {
                changed_flags = after;
            }
        } else if edit {
            let previous = &rows[i - 1];
            let grant = &t.changes[phase];
            need(
                previous["objectUuid"] == uid
                    && previous["operation"] == 1
                    && previous["sourceSha256"] == *expected
                    && row["expectedSha256"] == *expected
                    && previous["afterFlags"] == row["beforeFlags"]
                    && previous["captureVersion"] == row["captureVersion"]
                    && row["startUtf16"] == grant.start
                    && row["endUtf16"] == grant.stop
                    && row["replacementSha256"] == grant.replacement
                    && row["sourceSha256"] == grant.candidate
                    && ok_flag(&row["afterFlags"], phase + 1),
                "TRIP_EDIT",
            )?;
            edits.push(grant.candidate.clone());
        } else {
            need(
                row["sourceSha256"] == *expected && row["beforeFlags"] == row["afterFlags"],
                "TRIP_READ",
            )?;
            if phase == 2 {
                flags.insert(uid.to_owned(), row["afterFlags"].clone());
            }
        }
    }
    need(edits.len() == 26 && flags.len() == 13, "TRIP_END")?;
    Ok((edits, Value::Object(flags)))
}

fn journal(entry: &Value, command: &Value) -> Check<String> {
    let id = field(entry, "operationId")?;
    let candidate = field(command, "sourceSha256")?;
    need(
        id.strip_prefix("existingedit").is_some_and(|s| hex(s, 32))
            && entry["state"] == "completed"
            && entry["sourceBodyPersisted"] == false
            && entry["expected"] == command["expectedSha256"]
            && entry["candidate"] == candidate
            && entry["result"]
                == json!({"status":"applied","operation_id":id,"sha256":candidate,
            "sourceWrites":1,"configurationSaves":0,"databaseUpdates":0,"resultKnown":true,
            "native_code":0}),
        "TRIP_JOURNAL",
    )?;
    Ok(id.into())
}

fn bundle(scope: &Scope) -> Check<Value> {
    sources::check(scope)?;
    let c = &scope.config;
    let install = pin_json(&c.root.join("install.json"), &c.seal)?;
    let mut hashes = BTreeMap::new();
    let mut entries = BTreeMap::new();
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(&scope.stage).map_err(|_| "TRIP_DIR")? {
        let name = entry
            .map_err(|_| "TRIP_DIR")?
            .file_name()
            .into_string()
            .map_err(|_| "TRIP_NAME")?;
        if name.starts_with("command-") || name.starts_with("edit-") || name == "disconnect.json" {
            need(names.insert(name) && names.len() <= 144, "TRIP_EXCESS")?;
        }
    }
    let mut load = |name: &str| -> Check<Value> {
        let raw = bounded(&scope.stage.join(name), 65536)?;
        hashes.insert(name.to_owned(), sha256(&raw));
        parse(&raw)
    };
    need(names.remove("disconnect.json"), "TRIP_DISCONNECT")?;
    let last = load("disconnect.json")?;
    let count = last["sequence"].as_u64().ok_or("TRIP_LENGTH")?;
    need(
        (108..=117).contains(&count) && last["status"] == "disconnected",
        "TRIP_LENGTH",
    )?;
    let mut rows = Vec::new();
    for n in 1..=count {
        let name = format!("command-{n:06}.json");
        need(names.remove(&name), "TRIP_MISSING")?;
        rows.push(load(&name)?);
    }
    let (edits, flags) = commands(
        &c.targets,
        field(&install, "syntax")?,
        &rows,
        scope.compiler,
    )?;
    let compile_pin = if scope.compiler.is_some() {
        Some(super::compiler::review(scope, &rows)?)
    } else {
        None
    };
    need(names.len() == 26, "TRIP_ENTRIES")?;
    for name in names {
        need(
            name.strip_prefix("edit-")
                .and_then(|v| v.strip_suffix(".json"))
                .is_some_and(|v| hex(v, 32)),
            "TRIP_NAME",
        )?;
        let item = load(&name)?;
        need(
            entries
                .insert(field(&item, "candidate")?.to_owned(), item)
                .is_none(),
            "TRIP_DUPLICATE",
        )?;
    }
    let mut ids = Vec::new();
    for (digest, cmd) in edits
        .iter()
        .zip(rows.iter().filter(|v| v["operation"] == 2))
    {
        let item = entries.remove(digest).ok_or("TRIP_UNMATCHED")?;
        let id = journal(&item, cmd)?;
        need(!ids.contains(&id), "TRIP_REPEAT")?;
        ids.push(id);
    }
    need(entries.is_empty() && ids.len() == 26, "TRIP_UNMATCHED")?;
    let mut trip = json!({"profile":scope.pin,"operations":ids,"flags":flags,"trace":hashes});
    if let Some(pin) = compile_pin {
        trip["compileReceipt"] = json!(pin);
    }
    Ok(trip)
}

// A check belongs to exactly one connection. It consumes two reads and
// one compiler command, reducing the opening budget by the same amount.
pub(super) fn boundaries(mode: Option<Revision>, end: u64) -> Check<[u64; 3]> {
    let extra = 3 * u64::from(mode.is_some());
    need((108 + extra..=117).contains(&end), "CLIENT_BOUNDARY")?;
    let second = 40 + 3 * u64::from(mode == Some(Revision::Edited));
    Ok([end - 14 - second, end - 14, end])
}
pub(super) fn boundary(
    mode: Option<Revision>,
    index: usize,
    seq: u64,
    previous: Option<u64>,
) -> bool {
    // At most ten possible totals, depending on initial readiness.
    (108..=117).any(|end| {
        boundaries(mode, end).is_ok_and(|b| {
            b.get(index) == Some(&seq)
                && index.checked_sub(1).and_then(|n| b.get(n)).copied() == previous
        })
    })
}
fn reconnects(
    state: &Value,
    last: &Value,
    requests: &[Value],
    mode: Option<Revision>,
) -> Check<()> {
    let end = last["sequence"].as_u64().ok_or("TRANSFER_SEQUENCE")?;
    need(
        (108..=117).contains(&end)
            && last["pid"] == state["pid"]
            && last["birth"] == state["birth"]
            && last["status"] == "disconnected"
            && last["originalProcessClosed"] == false
            && last["nativeBindingsRetainedUntilOriginalExit"] == true,
        "TRANSFER_DISCONNECT",
    )?;
    // Two batches of 13 read/edit/read groups, then 13 final reads.
    let [first, second, _] = boundaries(mode, end)?;
    let mut previous = BTreeSet::from([0, first, second]);
    for request in requests {
        let seq = request["previousSequence"]
            .as_u64()
            .ok_or("TRANSFER_SEQUENCE")?;
        need(
            previous.remove(&seq)
                && request
                    == &json!({"pid":state["pid"],"birth":state["birth"],
                    "previousSequence":seq,"sourceWrites":0,"acknowledgedReconnect":false}),
            "TRANSFER_REQUEST",
        )?;
    }
    need(previous.is_empty(), "TRANSFER_COUNT")
}

// Freeze the entire stage while the final disconnect is still being verified.
// The transport may publish the complete file at EOF, never assemble its contents.
fn handoff(scope: &Scope, trip: &Value) -> Check<Value> {
    let c = &scope.config;
    let state = parse(&bounded(&scope.dir.join("process.json"), 4096)?)?;
    let name = scope
        .stage
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("TRANSFER_DIR")?;
    let prefix = format!("build/{name}/");
    let mut trace = manifest(&trip["trace"], 144)?;
    for (path, pin) in &scope.assets {
        if let Some(key) = path.strip_prefix(&prefix) {
            need(
                trace.insert(key.into(), pin.clone()).is_none(),
                "TRANSFER_COLLISION",
            )?;
        }
    }
    let end = pin_json(
        &scope.stage.join("disconnect.json"),
        trace.get("disconnect.json").ok_or("TRANSFER_END")?,
    )?;
    let mut hosts = Vec::new();
    let mut attempts = Vec::new();
    let mut connected = false;
    for entry in fs::read_dir(&scope.stage).map_err(|_| "TRANSFER_DIR")? {
        let path = entry.map_err(|_| "TRANSFER_DIR")?.path();
        let key = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("TRANSFER_NAME")?;
        if trace.contains_key(key) {
            continue;
        }
        let raw = bounded(&path, 4096)?;
        let row = parse(&raw)?;
        match key {
            "attach-intent.json" if row["previousSequence"] == 0 => attempts.push(row),
            "attach-receipt.json" if row == json!({"status":"connected"}) => connected = true,
            _ if key
                .strip_prefix("reconnect-")
                .and_then(|n| n.strip_suffix(".json"))
                .is_some_and(|id| hex(id, 32))
                && row["previousSequence"] != 0 =>
            {
                attempts.push(row)
            }
            _ if key.starts_with("host-") && key.ends_with(".json") => {
                need(
                    row.as_object().is_some_and(|v| v.len() == 2),
                    "TRANSFER_HOST",
                )?;
                hosts.push((key.to_owned(), row));
            }
            _ => return Err("TRANSFER_EXTRA"),
        }
        need(hosts.len() <= 3 && attempts.len() <= 3, "TRANSFER_COUNT")?;
        trace.insert(key.to_owned(), sha256(&raw));
    }
    need(connected, "TRANSFER_CONNECTION")?;
    reconnects(&state, &end, &attempts, scope.compiler)?;
    after::transport_history(&hosts, 3, &end)?;
    for (_, host) in hosts {
        after::gone(&host)?;
    }
    exact_files(&scope.stage, &trace)?;
    let restored: BTreeMap<_, _> = c.targets.iter().map(|(uid, t)| (uid, &t.initial)).collect();
    Ok(json!({"state":state,"trace":trace,"proof":{"seal":c.seal,
        "operations":trip["operations"],"flags":trip["flags"],"restored":restored}}))
}

pub(super) fn check_pending(scope: &Scope) -> Check<Value> {
    let root = &scope.config.root;
    let mut expected = bundle(scope)?;
    expected["clientRegistry"] = json!(client::receipt(scope)?);
    let original = handoff(scope, &expected)?;
    let pin = sha256(&serde_json::to_vec(&original).map_err(|_| "TRANSFER_ENCODING")?);
    expected["handoff"] = json!(pin);
    need(
        pin_json(&root.join(PENDING), &pin)? == original
            && parse(&bounded(&root.join(FILE), M)?)? == expected,
        "TRANSFER_PENDING",
    )?;
    Ok(original)
}

pub(super) fn finish(scope: &Scope) -> Check<()> {
    let root = &scope.config.root;
    let mut trip = bundle(scope)?;
    if scope.rust_client {
        trip["clientRegistry"] = json!(client::receipt(scope)?);
    }
    if scope.rust_handoff {
        no_file(&root.join("handoff.json"))?;
        let value = handoff(scope, &trip)?;
        trip["handoff"] = json!(persist(&root.join(PENDING), value)?);
    }
    persist(&root.join(FILE), trip)?;
    Ok(())
}

pub(super) fn review(scope: &Scope, published: &Value) -> Check<()> {
    if scope.supervisor.is_some() {
        dispatch::supervisor::review(scope)?;
    }
    let proof = &published["proof"];
    let mut expected = bundle(scope)?;
    if scope.rust_client {
        expected["clientRegistry"] = json!(client::receipt(scope)?);
    }
    if scope.rust_handoff {
        let root = &scope.config.root;
        no_file(&root.join(PENDING))?;
        let original = handoff(scope, &expected)?;
        let pin = sha256(&serde_json::to_vec(&original).map_err(|_| "TRANSFER_ENCODING")?);
        need(
            published == &original && pin_json(&root.join("handoff.json"), &pin)? == original,
            "TRANSFER_DRIFT",
        )?;
        expected["handoff"] = json!(pin);
    }
    need(
        proof["flags"] == expected["flags"] && proof["operations"] == expected["operations"],
        "TRIP_HANDOFF",
    )?;
    if enabled(scope) {
        let observed = parse(&bounded(&scope.config.root.join(FILE), M)?)?;
        need(observed == expected, "TRIP_DRIFT")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reconnects_bind_both_boundaries_and_original_identity() {
        let state = json!({"pid":7,"birth":"0000000000000001"});
        for last in 108..=117 {
            let end = json!({"pid":7,"birth":state["birth"],"sequence":last,
                "status":"disconnected","originalProcessClosed":false,
                "nativeBindingsRetainedUntilOriginalExit":true});
            let items = [last - 14, 0, last - 54].map(|seq| {
                json!({"pid":7,"birth":state["birth"],
                "previousSequence":seq,"sourceWrites":0,"acknowledgedReconnect":false})
            });
            reconnects(&state, &end, &items, None).unwrap();
            assert!(reconnects(&state, &end, &items[..2], None).is_err());
            for i in 0..3 {
                for (field, value) in [
                    ("pid", json!(8)),
                    ("birth", json!("other")),
                    (
                        "previousSequence",
                        items[(i + 1) % 3]["previousSequence"].clone(),
                    ),
                    ("sourceWrites", json!(1)),
                    ("extra", json!(true)),
                    ("acknowledgedReconnect", json!(true)),
                ] {
                    let mut bad = items.clone();
                    bad[i][field] = value;
                    assert!(reconnects(&state, &end, &bad, None).is_err());
                }
            }
            for (field, value) in [
                ("pid", json!(8)),
                ("birth", Value::Null),
                ("sequence", json!(1)),
                ("status", json!("unknown")),
                ("originalProcessClosed", json!(true)),
                ("nativeBindingsRetainedUntilOriginalExit", json!(false)),
            ] {
                let mut bad = end.clone();
                bad[field] = value;
                assert!(reconnects(&state, &bad, &items, None).is_err());
            }
        }
    }
    #[test]
    fn reconnects_follow_the_actual_compiler_session_and_startup_budget() {
        let (targets, _) = example();
        for mode in [None, Some(Revision::Initial), Some(Revision::Edited)] {
            let rows = schedule(&targets, "00", mode);
            for opens in 0..=11 {
                let expected = rows
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.0 == 3)
                    .map(|(i, _)| (i + 1 + opens) as u64)
                    .collect::<Vec<_>>();
                let actual = boundaries(mode, *expected.last().unwrap());
                if opens == 0 || opens > if mode.is_some() { 7 } else { 10 } {
                    assert!(actual.is_err());
                    continue;
                }
                assert_eq!(actual.unwrap().as_slice(), expected.as_slice());
                for (i, seq) in expected.iter().enumerate() {
                    let prev = i.checked_sub(1).map(|p| expected[p]);
                    assert!(boundary(mode, i, *seq, prev));
                    if i > 0 {
                        assert!(!boundary(mode, i, seq + 1, prev));
                    }
                }
            }
        }
        assert!(boundary(Some(Revision::Edited), 1, 98, Some(55)));
        assert!(!boundary(Some(Revision::Initial), 1, 98, Some(55)));
        assert!(!boundary(Some(Revision::Edited), 1, 98, Some(58)));
    }

    fn example() -> (Targets, Vec<Value>) {
        let mut targets = Targets::new();
        for i in 0..13 {
            let t = serde_json::from_value(json!({"kind":"Report","wire":{"adapter_id":i},
              "form_type":null,"initial":"original","changes":[
              {"start":0,"stop":0,"candidate":"edited","replacement":"prefix"},
              {"start":0,"stop":49,"candidate":"original","replacement":sha256(b"")}]}))
            .unwrap();
            targets.insert(format!("{i:02}"), t);
        }
        let mut rows = vec![];
        for (op, uid, phase) in [(4, "00", 0)]
            .into_iter()
            .chain(schedule(&targets, "00", None))
        {
            let t = &targets[uid];
            let before = if phase == 1 { "edited" } else { "original" };
            let after = if op == 2 && phase == 0 {
                "edited"
            } else if op == 2 {
                "original"
            } else {
                before
            };
            let mut r = json!({"operation":op,"objectUuid":uid,"code":0,"sequence":rows.len()+1,
                "state":"completed","sourceWrites":u64::from(op==2),"sourceBodyPersisted":false,
                "target":{},"startUtf16":0,"endUtf16":0,"expectedSha256":null,
                "sourceSha256":sha256(b""),"replacementSha256":sha256(b""),
                "captureVersion":0,"beforeFlags":0,"afterFlags":0});
            if op <= 2 {
                r["target"] = t.wire.clone();
                r["beforeFlags"] = json!(if phase == 0 { 32 } else { 36 });
                r["afterFlags"] = json!(if op == 2 || phase > 0 { 36 } else { 32 });
                r["captureVersion"] = json!(phase + 1);
                r["sourceSha256"] = json!(after);
                if op == 2 {
                    r["expectedSha256"] = json!(before);
                    r["endUtf16"] = json!(t.changes[phase].stop);
                    r["replacementSha256"] = json!(t.changes[phase].replacement);
                }
            }
            rows.push(r);
        }
        (targets, rows)
    }

    #[test]
    fn compiler_requires_exact_read_sandwich_and_separate_profile() {
        let (targets, mut rows) = example();
        let mode = Some(Revision::Initial);
        assert!(commands(&targets, "00", &rows, mode).is_err());
        let read = rows[1].clone();
        let mut check = read.clone();
        check["operation"] = json!(5);
        check["expectedSha256"] = json!(targets["00"].initial);
        check["replacementSha256"] = json!(sha256(targets["00"].initial.as_bytes()));
        rows.splice(1..1, [read.clone(), check, read]);
        for (i, row) in rows.iter_mut().enumerate() {
            row["sequence"] = json!(i + 1);
        }
        assert!(commands(&targets, "00", &rows, None).is_err());
        commands(&targets, "00", &rows, mode).unwrap();
        for i in 1..=3 {
            for k in [
                "operation",
                "objectUuid",
                "sourceWrites",
                "target",
                "beforeFlags",
                "afterFlags",
                "captureVersion",
                "sourceSha256",
                "expectedSha256",
                "replacementSha256",
            ] {
                let mut bad = rows.clone();
                bad[i][k] = json!("changed");
                assert!(commands(&targets, "00", &bad, mode).is_err());
            }
        }
    }
    #[test]
    fn edited_check_binds_both_reads_and_the_subsequent_restore_to_exact_flags() {
        let (targets, mut rows) = example();
        let mode = Some(Revision::Edited);
        let pos = 54;
        let before = rows[pos].clone();
        assert_eq!(before["sourceSha256"], "edited");
        let mut check = before.clone();
        check["operation"] = json!(5);
        check["expectedSha256"] = json!("edited");
        check["replacementSha256"] = json!(sha256(b"edited"));
        rows.splice(pos..pos, [before.clone(), check, before]);
        for (i, r) in rows.iter_mut().enumerate() {
            r["sequence"] = json!(i + 1);
        }
        commands(&targets, "00", &rows, mode).unwrap();
        assert!(commands(&targets, "00", &rows, Some(Revision::Initial)).is_err());
        for row in &mut rows[pos + 1..=pos + 4] {
            if row["operation"] != 5 {
                row["beforeFlags"] = json!(32);
            }
            if row["operation"] != 2 {
                row["afterFlags"] = json!(32);
            }
        }
        commands(&targets, "00", &rows, mode).unwrap();
        for (i, key, value) in [
            (0, "beforeFlags", json!(32)),
            (1, "captureVersion", json!(1)),
            (1, "expectedSha256", json!("original")),
            (1, "afterFlags", json!(36)),
            (2, "sourceSha256", json!("original")),
            (3, "afterFlags", json!(36)),
            (4, "beforeFlags", json!(36)),
            (6, "beforeFlags", json!(32)),
        ] {
            let mut bad = rows.clone();
            bad[pos + i][key] = value;
            assert!(commands(&targets, "00", &bad, mode).is_err());
        }
    }
    #[test]
    fn full_schedule_rejects_changes_at_every_position() {
        let (targets, mut rows) = example();
        let verify = |r: &[Value]| commands(&targets, "00", r, None);
        assert_eq!(verify(&rows).unwrap().0.len(), 26);
        for i in 0..rows.len() {
            for key in [
                "sequence",
                "state",
                "operation",
                "objectUuid",
                "code",
                "target",
                "beforeFlags",
                "afterFlags",
                "captureVersion",
                "sourceSha256",
                "sourceWrites",
                "sourceBodyPersisted",
                "replacementSha256",
                "endUtf16",
            ] {
                let old = rows[i][key].take();
                assert!(verify(&rows).is_err(), "accepted row {i} without {key}");
                rows[i][key] = old;
            }
        }
        assert!(verify(&rows[1..]).is_err());
        assert!(verify(&rows[..rows.len() - 1]).is_err());
    }

    #[test]
    fn known_outcome_has_no_save_or_update() {
        let id = "existingedit00112233445566778899001122334455";
        let cmd = json!({"expectedSha256":"a","sourceSha256":"b"});
        let mut row = json!({"operationId":id,"state":"completed","sourceBodyPersisted":false,
          "expected":"a","candidate":"b","result":{"status":"applied","operation_id":id,"sha256":"b",
          "sourceWrites":1,"configurationSaves":0,"databaseUpdates":0,"resultKnown":true,"native_code":0}});
        assert_eq!(journal(&row, &cmd).unwrap(), id);
        for (k, v) in [
            ("configurationSaves", json!(1)),
            ("databaseUpdates", json!(1)),
            ("resultKnown", json!(false)),
            ("sourceWrites", json!(2)),
            ("native_code", json!(101)),
            ("operation_id", json!("foreign")),
        ] {
            let original = row["result"][k].take();
            row["result"][k] = v;
            assert!(journal(&row, &cmd).is_err());
            row["result"][k] = original;
        }
        row["sourceBodyPersisted"] = json!(true);
        assert!(journal(&row, &cmd).is_err());
    }
}
