//! Independent, read-only witness for the controller. No channel, journal
//! creation, operation dispatch, or authority to turn an observation into a write.
use super::*;

pub(super) fn adapter(table: &Value, wire: &Value) -> Check<()> {
    let mut matching = table["adapters"].as_array().ok_or(BAD)?.iter()
        .filter(|a| a["id"] == 2);
    let entry = matching.next().ok_or("CHANGE_ADAPTER")?;
    need(table["schemaVersion"] == 2 && matching.next().is_none()
        && entry["kind"] == "CommonModule" && entry["propertyName"] == "Module"
        && entry["classUuid"] == wire["class_uuid"]
        && entry["propertyUuid"] == wire["property_uuid"], "CHANGE_ADAPTER")
}

pub(super) fn check_read(row: &Value, expected: &str, version: u32, flags: u32) -> Check<()> {
    need(row["sourceSha256"] == expected && row["captureVersion"] == version
         && row["afterFlags"] == flags && row["beforeFlags"] == (0x63000000 | flags)
         && row["startUtf16"] == 0 && row["endUtf16"] == 0
         && row.get("expectedSha256") == Some(&Value::Null)
         && row["replacementSha256"] == sha256(b""), "CHANGE_READBACK")
}

fn compare_reads(mut first: Value, second: &Value) -> Check<()> {
    first["sequence"] = second["sequence"].clone();
    need(first == *second, "CHANGE_READ_PAIR")
}

pub(super) fn prefix(b: &Bound, count: u64) -> Check<Vec<Value>> {
    let p = &b.plan;
    let base = p.initial_sequence;
    let mut rows = Vec::new();
    for seq in 1..=base {
        let v = b.receipt(seq, 4)?;
        need(v["target"] == json!({}) && v["beforeFlags"] == 0 && v["afterFlags"] == 0
             && v["captureVersion"] == 0 && v["sourceSha256"] == sha256(b"")
             && v["startUtf16"] == 0 && v["endUtf16"] == 0
             && v["replacementSha256"] == sha256(b"")
             && v.get("expectedSha256") == Some(&Value::Null), "CHANGE_PREFIX")?;
        rows.push(v);
    }
    for i in 1..=count.min(2) {
        let row = b.receipt(base + i, 1)?;
        check_read(&row, &p.expected, 1, 32)?;
        if i == 2 {
            compare_reads(rows.last().ok_or(BAD)?.clone(), &row)?;
        }
        rows.push(row);
    }
    if count >= 2 {
        // The archived preimage is independent of the text supplied over the pipe.
        let raw = pinned(&b.root.join("open.bsl"), &p.expected, 524288)?;
        let text = Capture::from_verified_reply(String::from_utf8(raw).map_err(|_| BAD)?,
                                                &p.expected, 1, 32).map_err(|_| BAD)?;
        let snap = Snapshot {uid:b.uid.clone(), source:p.expected.clone(), text, version:1,
                             sequence:base+2, flags:32};
        let replacement = proposal(&snap, p)?;
        if count == 3 {
            let edit = b.receipt(base + 3, 2)?;
            need(edit["beforeFlags"] == 32 && edit["afterFlags"] == 36
                 && edit["startUtf16"] == p.start && edit["endUtf16"] == p.end
                 && edit["expectedSha256"] == p.expected && edit["sourceSha256"] == p.candidate
                 && edit["replacementSha256"] == replacement && edit["captureVersion"] == 1,
                 "CHANGE_WITNESS_EDIT")?;
            rows.push(edit);
        }
    }
    owner::no_file(&b.path(base + count + 1))?;
    Ok(rows)
}

pub(super) fn paired(a: Value, b: Value, active: bool) -> Check<Value> {
    need(a == b && a["writeAuthorized"] == false && a["automaticRetry"] == false
         && a["databaseRead"].is_null() == active && a["processSha256"].is_null() != active
         && a["version"] == 1 && hex(field(&a, "sampleSha256")?,64), "WITNESS_DRIFT")?;
    let case = match field(&a,"capture")? {
        "owned" => "own", "foreign" => "foreign", "free" => "free", _ => return Err(BAD),
    };
    // Two independent opens, each with a separate 1 MiB budget and re-read.
    // Equal range sets count once, actual transferred bytes count twice.
    let mut proof = a["repositoryRead"].clone();
    let bytes = proof["physicalBytesRead"].as_u64().ok_or(BAD)?;
    need(proof["byteBudget"] == 1048576 && (1..=1048576).contains(&bytes)
         && proof["distinctReadRanges"].as_u64().is_some_and(|n| n > 0)
         && hex(field(&proof,"rangeSha256")?,64), "WITNESS_BUDGET")?;
    proof["byteBudget"] = json!(2097152);
    proof["physicalBytesRead"] = json!(bytes * 2);
    proof["passes"] = json!(2);
    Ok(json!({"case":case,"module":a["objectUuid"],"version":a["version"],
        "selected":a["sampleSha256"],"proof":proof,"writeAuthorized":false,
        "automaticRetry":false,"processSha256":a["processSha256"]}))
}

fn depth(step: &OsString) -> Check<u64> {
    match step.to_str() {
        Some("open") => Ok(0), Some("refresh") => Ok(1), Some("apply") => Ok(2),
        Some("confirm") => Ok(3), _ => Err("WITNESS_STEP"),
    }
}

pub(crate) fn run(args: &[OsString]) -> Check<Value> {
    let [flag, path, tag, digest, tail @ ..] = args else {return Err(BAD)};
    let pin = digest.to_str().ok_or(BAD)?;
    need(flag == "--editor-change-witness" && tag == "--sha256" && hex(pin,64), BAD)?;
    match tail {
        [] => {
            need(Path::new(path).file_name().is_some_and(|n| n=="capture-profile.json"), BAD)?;
            let opts = ["--observe-editor-capture".into(), path.clone(), tag.clone(), digest.clone()];
            paired(observation::run(&opts)?, observation::run(&opts)?, false)
        }
        [option, step] if option == "--step" => {
            let count = depth(step)?;
            let b = Bound::open(Path::new(path), pin)?;
            let first = b.sample()?;
            need(count == 0 || (b.plan.approved && first["capture"] == "owned"), "OWN_REQUIRED")?;
            let rows = prefix(&b, count)?;
            let result = paired(first, b.sample()?, true)?;
            need(rows == prefix(&b, count)?, "WITNESS_COMMAND_DRIFT")?;
            Ok(result)
        }
        _ => Err(BAD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_read_includes_high_bits_and_all_other_fields() {
        let row = json!({"sequence":2,"captureVersion":1,"afterFlags":32,"beforeFlags":0x63000020,
            "sourceSha256":"a","expectedSha256":null,"startUtf16":0,"endUtf16":0,
            "replacementSha256":sha256(b"")});
        check_read(&row, "a", 1, 32).unwrap();
        let mut next = row.clone();
        next["sequence"] = json!(3);
        compare_reads(row.clone(), &next).unwrap();
        next["beforeFlags"] = json!(32);
        assert!(check_read(&next,"a",1,32).is_err());
        assert!(compare_reads(row, &next).is_err());
    }
    #[test]
    fn registry_requires_one_matching_property() {
        let wire = json!({"class_uuid":"c","property_uuid":"p"});
        let entry = json!({"id":2,"kind":"CommonModule","propertyName":"Module",
            "classUuid":"c","propertyUuid":"p"});
        let mut table = json!({"schemaVersion":2,"adapters":[entry]});
        adapter(&table,&wire).unwrap();
        table["adapters"][0]["propertyUuid"] = json!("other");
        assert!(adapter(&table,&wire).is_err());
        table["adapters"] = json!([entry,entry]);
        assert!(adapter(&table,&wire).is_err());
    }
    #[test]
    fn observations_are_not_write_permissions() {
        let sample = json!({"capture":"owned","objectUuid":"o","sampleSha256":"d".repeat(64),
            "version":1,"writeAuthorized":false,"automaticRetry":false,
            "databaseRead":null,"processSha256":"a".repeat(64),
            "repositoryRead":{"physicalBytesRead":50,"distinctReadRanges":2,
                "byteBudget":1048576,"rangeSha256":"b".repeat(64)}});
        let out = paired(sample.clone(),sample.clone(),true).unwrap();
        assert_eq!(out["proof"]["physicalBytesRead"],100);
        assert_eq!(out["writeAuthorized"], false);
        assert!(paired(sample.clone(),sample.clone(),false).is_err());
        for key in ["capture","processSha256","version","sampleSha256","repositoryRead"] {
            let mut other = sample.clone();
            other[key] = Value::Null;
            assert!(paired(sample.clone(),other,true).is_err());
        }
        for step in ["save","retry","write",""] {
            assert!(depth(&step.into()).is_err());
        }
    }
}
