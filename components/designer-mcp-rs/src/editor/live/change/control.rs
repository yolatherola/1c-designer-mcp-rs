//! Two matching owner observations, a write-once attempt and an ACK bound to it.
//! These records do not substitute for the native CAS or the server journal.
use super::*;
use crate::{profile::local, session::persist};

#[derive(Default, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub(super) enum Mode {
    #[default]
    External,
    Rust {
        session: String,
        closed: String,
        #[serde(default)]
        review: Review,
    },
}

#[derive(Default, Deserialize)]
pub(super) enum Review {
    #[default]
    Files,
    Server,
}

pub(super) fn server(plan: &Plan) -> bool {
    matches!(plan.control, Mode::Rust { review: Review::Server, .. })
}

pub(super) fn archive(root: &Path, step: &str, body: &str, pin: &str) -> Check<()> {
    let name = match step {
        "open" => "open.bsl",
        "confirm" => "confirm.bsl",
        _ => return Err("CONTROL_ARCHIVE_STEP"),
    };
    let raw = body.as_bytes();
    need(raw.len() <= 524288 && sha256(raw) == pin, "CONTROL_ARCHIVE_SOURCE")?;
    let written = crate::session::persist_bytes(&root.join(name), raw)?;
    need(written == pin, "CONTROL_ARCHIVE_VERIFY")
}

pub(super) fn digest(v: &Value) -> String {
    sha256(v.to_string().as_bytes())
}

pub(super) fn initial_sample<T>(b: &Bound<T>, closed: &str) -> Check<Value> {
    let v = file(&b.root.join("before-launch.json"), closed)?;
    need(
        v["module"] == b.uid
            && v["selected"] == b.plan.baseline
            && v["version"] == b.version
            && b.version == 1
            && v["writeAuthorized"] == false
            && v["automaticRetry"] == false
            && v.get("processSha256") == Some(&Value::Null)
            && v["proof"]["passes"] == 2
            && v["proof"]["byteBudget"] == 2097152
            && v["proof"]["physicalBytesRead"]
                .as_u64()
                .is_some_and(|n| (1..=2097152).contains(&n))
            && v["proof"]["distinctReadRanges"]
                .as_u64()
                .is_some_and(|n| n > 0)
            && hex(field(&v["proof"], "rangeSha256")?, 64),
        "CONTROL_BASELINE",
    )?;
    Ok(v)
}

pub(super) fn initial(b: &Bound, owned: bool) -> Check<()> {
    if let Mode::Rust { session, closed, .. } = &b.plan.control {
        need(hex(session, 64) && hex(closed, 64), "CONTROL_PINS")?;
        if server(&b.plan) {
            owner::no_file(&b.root.join("open.bsl"))?;
            owner::no_file(&b.root.join("confirm.bsl"))?;
        }
        let baseline = initial_sample(b, closed)?;
        let current = witness::paired(b.sample()?, b.sample()?, true)?;
        need(
            current["case"] == baseline["case"]
                && (current["case"] == "own") == owned
                && current["selected"] == baseline["selected"],
            "CONTROL_OWNER",
        )?;
        for name in [
            "attempt",
            "fresh-0.json",
            "fresh-1.json",
            "save-intent.json",
        ] {
            owner::no_file(&b.root.join(name))?;
        }
    }
    Ok(())
}

pub(super) fn inspect_pair(
    left: &Value,
    right: &Value,
    session: &Value,
    read: &Value,
    index: &Value,
) -> Check<()> {
    let n = |v: &Value| v.as_u64().ok_or("CONTROL_CLOCK");
    need(
        0 < n(&left["start"])?
            && n(&left["start"])? < n(&left["end"])?
            && n(&left["end"])? < n(&right["start"])?
            && n(&right["start"])? < n(&right["end"])?,
        "CONTROL_ORDER",
    )?;
    let item = json!({"session":session,"read":read,"index":index});
    need(
        left["item"] == item && right["item"] == item,
        "CONTROL_DRIFT",
    )
}

pub(super) struct Pending {
    root: PathBuf,
    closed: String,
    first: String,
    second: String,
    intent: String,
}

impl Pending {
    pub(super) fn pin(&self) -> &str {
        &self.intent
    }

    fn intact(&self) -> Check<()> {
        for (name, pin) in [
            ("before-launch.json", &self.closed),
            ("fresh-0.json", &self.first),
            ("fresh-1.json", &self.second),
            ("attempt/edit-intent.json", &self.intent),
        ] {
            pinned(&self.root.join(name), pin, 65536)?;
        }
        owner::no_file(&self.root.join("save-intent.json"))
    }

    pub(super) fn verify(&self) -> Check<()> {
        self.intact()?;
        owner::no_file(&self.root.join("attempt/edit-ack.json"))
    }

    pub(super) fn acknowledge(&self, reply: &Value, row: &Value, proof: &Value) -> Check<String> {
        self.verify()?;
        let receipt = ack(&self.intent, reply, row, proof)?;
        persist(&self.root.join("attempt/edit-ack.json"), receipt)
    }

    pub(super) fn verify_ack(&self, pin: &str) -> Check<()> {
        self.intact()?;
        pinned(&self.root.join("attempt/edit-ack.json"), pin, 65536)?;
        Ok(())
    }
}

pub(super) fn ack(pin: &str, reply: &Value, row: &Value, proof: &Value) -> Check<Value> {
    let expected = json!({"code":0,"sourceWrites":1,"beforeFlags":32,"afterFlags":36});
    need(
        reply["intentSha256"] == pin
            && reply["receipt"] == expected
            && ["code", "sourceWrites", "beforeFlags", "afterFlags"]
                .iter()
                .all(|k| row[*k] == expected[*k]),
        "CONTROL_ACK",
    )?;
    Ok(
        json!({"intentSha256":pin,"receipt":expected,"native":digest(row),"owner":digest(proof),
              "operation":field(proof,"operationId")?,"key":field(reply,"key")?}),
    )
}

fn create(root: &Path, intent: Value) -> Check<String> {
    local(root)?;
    let dir = root.join("attempt");
    std::fs::create_dir(&dir).map_err(|_| "CONTROL_ATTEMPT_EXISTS")?;
    persist(&dir.join("edit-intent.json"), intent)
}

const REVIEWS: [&str; 2] = ["review_first", "review_second"];

pub(super) fn check_rounds(left: &Value, right: &Value) -> Check<()> {
    for (record, step) in [left, right].into_iter().zip(REVIEWS) {
        need(
            record["step"] == step && hex(field(record, "challengeSha256")?, 64),
            "CONTROL_ROUND",
        )?;
    }
    need(left["challengeSha256"] != right["challengeSha256"], "CONTROL_REPLAY")
}

// Both observation intervals are measured here. No peer-supplied timestamp,
// path or receipt hash can select the contents of a server-created file.
fn collect(
    mut query: impl FnMut(&str) -> Check<Value>,
    mut expected: impl FnMut() -> Check<Value>,
) -> Check<[Value; 2]> {
    let clock = Instant::now();
    let tick = || clock.elapsed().as_nanos() as u64 + 1;
    let mut records = [Value::Null, Value::Null];
    for (record, step) in records.iter_mut().zip(REVIEWS) {
        let start = tick();
        let answer = query(step)?;
        let challenge = field(&answer, "challenge")?;
        need(answer["step"] == step && hex(challenge, 32)
             && answer.as_object().is_some_and(|o| o.len() == 4)
             && answer["sequence"].is_u64(), "CONTROL_REPLY")?;
        let item = expected()?;
        need(answer["item"] == item, "CONTROL_DRIFT")?;
        *record = json!({"start":start,"end":tick(),"item":item,"step":step,
                         "challengeSha256":sha256(challenge.as_bytes())});
    }
    check_rounds(&records[0], &records[1])?;
    Ok(records)
}

fn store_pair(root: &Path, records: [Value; 2]) -> Check<(String, String)> {
    let [left, right] = records;
    let first = persist(&root.join("fresh-0.json"), left)?;
    let second = persist(&root.join("fresh-1.json"), right)?;
    Ok((first, second))
}

pub(super) fn prepare(b: &Bound, link: &Link, intent: &Intent) -> Check<Option<Pending>> {
    let Mode::Rust { session, closed, review } = &b.plan.control else {
        return Ok(None);
    };
    need(
        b.plan.approved && initial_sample(b, closed)?["case"] == "own",
        "OWN_REQUIRED",
    )?;
    for name in [
        "attempt",
        "fresh-0.json",
        "fresh-1.json",
        "save-intent.json",
    ] {
        owner::no_file(&b.root.join(name))?;
    }
    // A review is not an edit. It must leave the native sequence untouched.
    let before = witness::prefix(b, 2)?;
    let read = before.last().ok_or(BAD)?;
    let process = file(&b.root.join("process.json"), &b.plan.process)?;
    let lease = file(&b.plan.registry.with_extension("lease"), &b.plan.lease)?;
    let identity = json!({"pid":process["pid"],"birth":process["birth"],"object":b.uid,
                          "session":session,"lease":sha256(field(&lease,"owner")?.as_bytes())});
    let sample = || {
        let current = witness::paired(b.sample()?, b.sample()?, true)?;
        need(current["case"] == "own"
            && current["selected"] == b.plan.baseline
            && current["module"] == b.uid
            && current["processSha256"] == b.plan.process,
            "CONTROL_OWNER")?;
        need(witness::prefix(b, 2)? == before, "CONTROL_COMMAND_DRIFT")?;
        Ok(current)
    };
    let request = |step: &str| link.request(step, intent.sequence, &b.pin);
    let (first, second) = match review {
        Review::Files => {
            let reply = request("review")?;
            (field(&reply, "first")?.to_owned(), field(&reply, "second")?.to_owned())
        }
        Review::Server => {
            let records = collect(request, || {
                Ok(json!({"session":identity,"read":read,"index":sample()?}))
            })?;
            inspect_pair(&records[0], &records[1], &identity, read, &records[0]["item"]["index"])?;
            store_pair(&b.root, records)?
        }
    };
    need(
        hex(&first, 64) && hex(&second, 64) && first != second,
        "CONTROL_REVIEW",
    )?;
    let left = file(&b.root.join("fresh-0.json"), &first)?;
    let right = file(&b.root.join("fresh-1.json"), &second)?;
    let current = sample()?;
    inspect_pair(&left, &right, &identity, read, &current)?;
    let data = json!({"first":digest(&left["item"]),"second":digest(&right["item"]),
        "firstFile":first,"secondFile":second,"session":digest(&identity),
        "module":b.uid,"selected":b.plan.baseline,"profile":b.pin,
        "request":intent.fingerprint,"sequence":intent.sequence,"change":intent.key});
    let intent = create(&b.root, data)?;
    Ok(Some(Pending {
        root: b.root.clone(),
        closed: closed.clone(),
        first,
        second,
        intent,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn archive_only_verified_text_at_fixed_names_once() {
        let root = std::env::temp_dir().join(format!("owner-{}", crate::saved::token().unwrap()));
        std::fs::create_dir(&root).unwrap();
        let text = "// Проверка 🦀\r\n";
        let pin = sha256(text.as_bytes());
        assert!(archive(&root, "refresh", text, &pin).is_err());
        assert!(archive(&root, "open", "different", &pin).is_err());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        for step in ["open", "confirm"] {
            archive(&root, step, text, &pin).unwrap();
            assert!(archive(&root, step, text, &pin).is_err());
            let path = root.join(format!("{step}.bsl"));
            assert_eq!(std::fs::read(&path).unwrap(), text.as_bytes());
            std::fs::remove_file(path).unwrap();
        }
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn server_rounds_require_matching_fresh_evidence() {
        let item = json!({"session":{"pid":4},"read":{"sequence":9},"index":{"case":"own"}});
        let response = |step: &str| json!({"step":step,"sequence":10,"item":item,
            "challenge":if step == REVIEWS[0] {"a".repeat(32)} else {"b".repeat(32)}});
        let good = || Ok(item.clone());
        let pair = collect(|step| Ok(response(step)), good).unwrap();
        check_rounds(&pair[0], &pair[1]).unwrap();
        assert!(check_rounds(&pair[1], &pair[0]).is_err());
        for (key, wrong) in [
            ("item", json!({"index":{"case":"foreign"}})),
            ("challenge", json!("a".repeat(32))),
            ("step", json!(REVIEWS[0])),
            ("first", json!("0".repeat(64))),
            ("start", json!(1)),
        ] {
            let result = collect(|step| {
                let mut reply = response(step);
                if step == REVIEWS[1] {
                    reply[key] = wrong.clone();
                }
                Ok(reply)
            }, good);
            assert!(result.is_err(), "{key}");
        }
        let mut calls = 0;
        let lost = collect(|step| {
            calls += 1;
            if calls == 2 { return Err("CHANGE_TIMEOUT"); }
            Ok(response(step))
        }, good);
        assert_eq!(lost, Err("CHANGE_TIMEOUT"));
        assert_eq!(calls, 2);
        let mut reads = 0;
        let drift = collect(|step| Ok(response(step)), || {
            reads += 1;
            if reads == 2 { return Err("CONTROL_COMMAND_DRIFT"); }
            good()
        });
        assert_eq!(drift, Err("CONTROL_COMMAND_DRIFT"));
    }

    #[test]
    fn partial_review_cannot_overwrite_or_reserve() {
        let root = std::env::temp_dir().join(format!("owner-{}", crate::saved::token().unwrap()));
        std::fs::create_dir(&root).unwrap();
        let right = root.join("fresh-1.json");
        let pin = persist(&right, json!({"already":"present"})).unwrap();
        let pair = [json!({"n":1}), json!({"n":2})];
        assert!(store_pair(&root, pair.clone()).is_err());
        assert!(store_pair(&root, pair.clone()).is_err());
        assert_eq!(file(&right, &pin).unwrap()["already"], "present");
        assert_eq!(file(&root.join("fresh-0.json"), &digest(&pair[0])).unwrap(), pair[0]);
        assert!(!root.join("attempt").exists());
        std::fs::remove_file(root.join("fresh-0.json")).unwrap();
        std::fs::remove_file(right).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn only_a_pinned_explicit_review_mode_selects_server_collection() {
        let mut profile = json!({"kind":"Rust","closed":"c","session":"s"});
        let decode = |v: &Value| serde_json::from_value::<Mode>(v.clone());
        assert!(matches!(decode(&profile), Ok(Mode::Rust { review: Review::Files, .. })));
        profile["review"] = json!("Server");
        assert!(matches!(decode(&profile), Ok(Mode::Rust { review: Review::Server, .. })));
        profile["review"] = json!("skip");
        assert!(decode(&profile).is_err());
    }

    #[test]
    fn contradictory_or_reordered_observations_do_not_reach_dispatch() {
        let session = json!({"pid":1,"birth":"b","session":"s","lease":"l","object":"o"});
        let read = json!({"sourceSha256":"a","sequence":2});
        let index = json!({"case":"own","selected":"d"});
        let left = json!({"item":{"session":session,"read":read,"index":index},"start":1,"end":2});
        let mut right = left.clone();
        right["start"] = json!(3);
        right["end"] = json!(4);
        inspect_pair(&left, &right, &session, &read, &index).unwrap();
        assert!(inspect_pair(&right, &left, &session, &read, &index).is_err());
        assert!(inspect_pair(&left, &left, &session, &read, &index).is_err());
        for (block, field) in [
            ("session", "birth"),
            ("session", "lease"),
            ("read", "sourceSha256"),
            ("index", "case"),
            ("index", "selected"),
        ] {
            let mut bad = right.clone();
            bad["item"][block][field] = json!("foreign");
            assert!(inspect_pair(&left, &bad, &session, &read, &index).is_err());
            // Two identical stale observations are not a fresh observation.
            let mut stale = left.clone();
            stale["item"] = bad["item"].clone();
            assert!(inspect_pair(&stale, &bad, &session, &read, &index).is_err());
        }
    }

    #[test]
    fn one_attempt_and_one_exact_ack_even_if_a_reply_is_lost() {
        let root = std::env::temp_dir().join(format!("owner-{}", crate::saved::token().unwrap()));
        std::fs::create_dir(&root).unwrap();
        let write = |name| persist(&root.join(name), json!({"state":name})).unwrap();
        let closed = write("before-launch.json");
        let first = write("fresh-0.json");
        let second = write("fresh-1.json");
        let intent = create(&root, json!({"key":"attempt"})).unwrap();
        let p = Pending {
            root: root.clone(),
            closed,
            first,
            second,
            intent,
        };
        p.verify().unwrap();
        assert!(create(&root, json!({})).is_err());
        let row = json!({"code":0,"sourceWrites":1,"beforeFlags":32,"afterFlags":36});
        let proof = json!({"operationId":"op"});
        let reply = json!({"intentSha256":p.pin(),"receipt":row,"key":"k"});
        for key in ["intentSha256", "receipt", "key"] {
            let mut bad = reply.clone();
            bad[key] = Value::Null;
            assert!(p.acknowledge(&bad, &row, &proof).is_err());
        }
        let mut bad = reply.clone();
        bad["receipt"]["configurationSaves"] = json!(1);
        assert!(p.acknowledge(&bad, &row, &proof).is_err());
        let pin = p.acknowledge(&reply, &row, &proof).unwrap();
        assert!(p.acknowledge(&reply, &row, &proof).is_err());
        p.verify_ack(&pin).unwrap();
        std::fs::write(root.join("fresh-1.json"), b"changed").unwrap();
        assert!(p.verify_ack(&pin).is_err());
        for path in [
            "before-launch.json",
            "fresh-0.json",
            "fresh-1.json",
            "attempt/edit-intent.json",
            "attempt/edit-ack.json",
        ] {
            std::fs::remove_file(root.join(path)).unwrap();
        }
        std::fs::remove_dir(root.join("attempt")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
