//! Independent, read-only witness for the opt-in editor. Its only output is
//! a bounded JSON receipt on stdout. Only the original server can settle.
use super::*;
use std::{
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    sync::mpsc,
};

const DIR: &str = "native-observer";
const PHASES: [&str; 3] = ["reserve", "ack", "complete"];

fn phase_index(phase: &str) -> Check<usize> {
    PHASES
        .iter()
        .position(|&s| s == phase)
        .ok_or("OBSERVER_PHASE")
}
fn pending(path: &Path, owner: &str) -> Check<Rows> {
    // Use a separate connection and a distinct predicate from the writer.
    // The caller holds a deny-write handle until after this check.
    let db = Database::open(path, 1)?;
    db.query("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN")?;
    let rows = db.query(
        "SELECT generation,operation_id,request_key,target,intent,
       CASE WHEN result IS NULL THEN '<pending>' ELSE result END
       FROM operations ORDER BY generation",
    )?;
    let last = rows.last().ok_or("OBSERVER_EMPTY")?;
    let n = rows.len().to_string();
    let authority = db.query("SELECT owner,generation,'','','','' FROM authority")?;
    need(
        authority.len() == 1
            && authority[0][0] == owner
            && authority[0][1] == n
            && last[0] == n
            && last[5] == "<pending>"
            && component(&last[1], "existingedit")
            && hex(&last[2], 32)
            && crate::profile::uuid(&last[3]),
        "OBSERVER_OWNER",
    )?;
    let leases = db.query(
        "SELECT resource,operation_id,'','','','' FROM execution_leases ORDER BY resource",
    )?;
    need(
        leases.len() == 2
            && leases[0][0] == "editor-write"
            && leases[1][0] == format!("object:{}", last[3])
            && leases.iter().all(|l| l[1] == last[1]),
        "OBSERVER_LEASES",
    )?;
    let unknown =
        db.query("SELECT operation_id,'','','','','' FROM operations WHERE result IS NULL")?;
    need(
        unknown.len() == 1 && unknown[0][0] == last[1],
        "OBSERVER_PENDING",
    )?;
    db.query("COMMIT")?;
    db.finish()?;
    Ok(rows)
}

fn check_edit(
    scope: &Scope,
    desc: &BTreeMap<String, Value>,
    row: &[String],
    phase: &str,
) -> Check<String> {
    let [generation, op, key, uid, intent, _] = row else {
        return Err("OBSERVER_ROW");
    };
    let n = generation.parse::<usize>().map_err(|_| "OBSERVER_ORDER")?;
    need(
        (1..=26).contains(&n) && scope.config.targets.keys().nth((n - 1) % 13) == Some(uid),
        "OBSERVER_ORDER",
    )?;
    let t = &scope.config.targets[uid];
    let grant = &t.changes[(n - 1) / 13];
    let prior = if n <= 13 {
        &t.initial
    } else {
        &t.changes[0].candidate
    };
    let item = parse(intent.as_bytes())?;
    let seq = item["sequence"].as_u64().ok_or("OBSERVER_SEQUENCE")?;
    need(
        (2..=4096).contains(&seq)
            && item["target"] == desc[uid]
            && item["key"] == *key
            && item["expected"] == *prior
            && item["candidate"] == grant.candidate
            && item["start"] == grant.start
            && item["stop"] == grant.stop
            && item["units"].as_u64().is_some_and(|u| u <= 524288),
        "OBSERVER_GRANT",
    )?;
    let before = read(&scope.stage.join(format!("command-{:06}.json", seq - 1)))?;
    need(
        before["sequence"] == seq - 1
            && before["state"] == "completed"
            && before["operation"] == 1
            && before["objectUuid"] == *uid
            && before["target"] == t.wire
            && before["code"] == 0
            && before["sourceWrites"] == 0
            && before["sourceBodyPersisted"] == false
            && before["sourceSha256"] == *prior
            && before["captureVersion"] == item["version"]
            && before["beforeFlags"] == before["afterFlags"]
            && matches!(before["afterFlags"].as_u64(), Some(32 | 36)),
        "OBSERVER_CAPTURE",
    )?;
    let path = scope.stage.join(format!("command-{seq:06}.json"));
    if phase == "reserve" {
        no_file(&path)?;
    } else {
        let ack = read(&path)?;
        need(
            ack["state"] == "completed"
                && ack["code"] == 0
                && ack["sourceWrites"] == 1
                && ack["sourceBodyPersisted"] == false
                && ack["operation"] == 2
                && ack["sequence"] == seq
                && ack["objectUuid"] == *uid
                && ack["target"] == t.wire
                && ack["expectedSha256"] == *prior
                && ack["sourceSha256"] == grant.candidate
                && ack["captureVersion"] == item["version"]
                && ack["beforeFlags"] == before["afterFlags"]
                && matches!(ack["afterFlags"].as_u64(), Some(32 | 36))
                && ack["startUtf16"] == grant.start
                && ack["endUtf16"] == grant.stop
                && ack["replacementSha256"] == grant.replacement,
            "OBSERVER_ACK",
        )?;
    }
    let raw = bounded(&scope.stage.join(format!("edit-{key}.json")), 65536)?;
    let file = parse(&raw)?;
    need(
        file["operationId"] == *op
            && file["sourceBodyPersisted"] == false
            && file["expected"] == *prior
            && file["candidate"] == grant.candidate
            && hex(field(&file, "fingerprint")?, 64),
        "OBSERVER_INTENT",
    )?;
    if phase == "complete" {
        need(
            file["state"] == "completed"
                && file["result"]
                    == json!({"status":"applied","operation_id":op,
            "sha256":grant.candidate,"sourceWrites":1,"configurationSaves":0,"databaseUpdates":0,
            "resultKnown":true,"native_code":0}),
            "OBSERVER_RESULT",
        )?;
    } else {
        need(
            file["state"] == "dispatched" && file.get("result").is_none(),
            "OBSERVER_DISPATCH",
        )?;
    }
    Ok(sha256(&raw))
}

fn receipt(row: &[String], owner: &str, phase: &str, digest: &str, journal: &str) -> Check<Value> {
    let [generation, op, key, uid, intent, _] = row else {
        return Err("OBSERVER_ROW");
    };
    let n = generation.parse::<usize>().map_err(|_| "OBSERVER_INDEX")?;
    need(
        (1..=26).contains(&n) && hex(digest, 64) && hex(journal, 64),
        "OBSERVER_INPUT",
    )?;
    Ok(
        json!({"operation":op,"key":key,"phase":phase,"generation":n,
        "resources":["editor-write",format!("object:{uid}")],"pending":true,
        "owner":owner,"ledger":digest,"intent":sha256(intent.as_bytes()),"journal":journal}),
    )
}

fn name(n: usize, phase: &str) -> String {
    format!("{n:02}-{phase}.json")
}

fn prior(
    scope: &Scope,
    row: &[String],
    owner: &str,
    digest: &str,
    phase: &str,
    journal: &str,
) -> Check<()> {
    let n = row[0].parse::<usize>().map_err(|_| "OBSERVER_INDEX")?;
    let directory = scope.dir.join(DIR);
    let mut previous = None;
    for &p in &PHASES[..phase_index(phase)?] {
        let v = read(&directory.join(name(n, p)))?;
        let pin = field(&v, "journal")?.to_owned();
        need(
            v == receipt(row, owner, p, digest, &pin)?
                && previous.as_ref().is_none_or(|h| h == &pin)
                && (phase != "ack" || pin == journal),
            "OBSERVER_PRIOR",
        )?;
        previous = Some(pin);
    }
    no_file(&directory.join(name(n, phase)))
}

pub(crate) fn observe_edit(args: &[OsString]) -> Check<Value> {
    let [flag, path, tag, pin, phase] = args else {
        return Err("OBSERVER_ARGUMENTS");
    };
    need(
        flag == "--observe-owned-edit" && tag == "--sha256",
        "OBSERVER_ARGUMENTS",
    )?;
    let phase = phase.to_str().ok_or("OBSERVER_PHASE")?;
    phase_index(phase)?;
    let mut scope = Scope::sealed(Path::new(path), pin.to_str().ok_or("OBSERVER_PIN")?)?;
    let c = &scope.config;
    need(c.rust_coordinator && scope.observed(), "OBSERVER_PROFILE")?;
    let root = &c.root;
    no_file(&root.join("closed.json"))?;
    no_file(&root.join("rust-close.json"))?;
    let state = read(&scope.dir.join("process.json"))?;
    let pid =
        u32::try_from(state["pid"].as_u64().ok_or("OBSERVER_PID")?).map_err(|_| "OBSERVER_PID")?;
    let process = Process::open(pid, field(&state, "birth")?, Some(&scope.platform))?;
    scope.service = Some(Process::open(c.service_pid, &c.service_birth, None)?);
    let start = read(&root.join("rust-start.json"))?;
    need(
        start["profile"] == scope.pin
            && start["monitor"] == 1
            && start["automaticRetry"] == false
            && read(&root.join("rust-born.json"))?["state"] == state
            && read(&root.join("ready.json"))?["observer"] == "rust",
        "OBSERVER_BINDING",
    )?;
    scope.observe(false)?;
    let (held, path, digest) = lock(&scope)?;
    let (owner, desc) = context(&scope, &state)?;
    let rows = pending(&path, &owner)?;
    let (row, history) = rows.split_last().ok_or("OBSERVER_EMPTY")?;
    let ids = history.iter().map(|r| r[1].clone()).collect::<Vec<_>>();
    verify_rows(&scope, &desc, &history.to_vec(), &ids)?;
    let journal = check_edit(&scope, &desc, row, phase)?;
    prior(&scope, row, &owner, &digest, phase, &journal)?;
    process.verify()?;
    scope.service.as_ref().ok_or("OBSERVER_SERVICE")?.verify()?;
    let value = receipt(row, &owner, phase, &digest, &journal)?;
    drop(held);
    Ok(value)
}

impl Live {
    pub(in crate::session) fn witness(
        &self,
        scope: &Scope,
        phase: &str,
        journal: &str,
    ) -> Check<()> {
        let row = self.pending.as_ref().ok_or("OBSERVER_UNCLAIMED")?;
        let n = self.data.len() + 1;
        need(
            row[0] == n.to_string() && scope.observed(),
            "OBSERVER_PROFILE",
        )?;
        let dir = scope.dir.join(DIR);
        if n == 1 && phase == "reserve" {
            fs::create_dir(&dir).map_err(|_| "OBSERVER_USED")?;
        }
        local(&dir)?;
        let expected = receipt(row, &self.owner, phase, &self.digest, journal)?;
        prior(scope, row, &self.owner, &self.digest, phase, journal)?;
        let (held, _, digest) = lock(scope)?;
        need(
            digest == self.digest && identity(&held)? == identity(&self.identity)?,
            "OBSERVER_DRIFT",
        )?;
        // Never start an executable named by a caller or by the profile.
        let mut cmd = Command::new(std::env::current_exe().map_err(|_| "OBSERVER_EXE")?);
        cmd.arg("--observe-owned-edit")
            .arg(&scope.path)
            .arg("--sha256")
            .arg(&scope.pin)
            .arg(phase)
            .stdin(Stdio::null())
            .creation_flags(0x08000000);
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("ledger-observer".into())
            .spawn(move || {
                let _ = tx.send(cmd.output());
            })
            .map_err(|_| "OBSERVER_THREAD")?;
        let output = rx
            .recv_timeout(Duration::from_secs(30))
            .map_err(|_| "OBSERVER_TIMEOUT")?
            .map_err(|_| "OBSERVER_PROCESS")?;
        need(
            output.status.success()
                && output.stderr.is_empty()
                && output.stdout == format!("{expected}\n").as_bytes(),
            "OBSERVER_RESPONSE",
        )?;
        self.verify(scope)?;
        persist(&dir.join(name(n, phase)), expected)?;
        drop(held);
        Ok(())
    }
}

pub(super) fn review(scope: &Scope, owner: &str, rows: &Rows) -> Check<()> {
    let directory = scope.dir.join(DIR);
    let mut files = BTreeMap::new();
    for (index, row) in rows.iter().enumerate() {
        let mut digest = None;
        let mut dispatched = None;
        for phase in PHASES {
            let path = name(index + 1, phase);
            let bytes = bounded(&directory.join(&path), 4096)?;
            let value = parse(&bytes)?;
            let pin = field(&value, "ledger")?.to_owned();
            let journal = field(&value, "journal")?.to_owned();
            need(
                value == receipt(row, owner, phase, &pin, &journal)?
                    && digest.as_ref().is_none_or(|p| p == &pin),
                "OBSERVER_HISTORY",
            )?;
            if phase == "complete" {
                pinned(
                    &scope.stage.join(format!("edit-{}.json", row[2])),
                    &journal,
                    65536,
                )?;
            } else {
                need(
                    dispatched.as_ref().is_none_or(|h| h == &journal),
                    "OBSERVER_HISTORY",
                )?;
                dispatched = Some(journal);
            }
            digest = Some(pin);
            files.insert(path, sha256(&bytes));
        }
    }
    exact_files(&directory, &files)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn observer_has_no_write_or_general_sql_option() {
        for phase in ["retry", "edit", "force", "confirm", ""] {
            let args =
                ["--observe-owned-edit", "bad", "--sha256", "bad", phase].map(OsString::from);
            assert_eq!(observe_edit(&args), Err("OBSERVER_PHASE"));
        }
        assert!(observe_edit(&[]).is_err());
    }
    #[test]
    fn receipts_bind_operation_lease_and_journal() {
        let row = ["1", "operation", "key", "uid", "intent", "<pending>"].map(str::to_string);
        let receipt_for = |r: &[String], phase: &str, s: &str| {
            receipt(r, "owner", phase, &"b".repeat(64), s).unwrap()
        };
        let a = "a".repeat(64);
        let expected = receipt_for(&row, "reserve", &a);
        for i in 1..5 {
            let mut other = row.clone();
            other[i].push('x');
            assert_ne!(receipt_for(&other, "reserve", &a), expected);
        }
        assert_ne!(receipt_for(&row, "ack", &a), expected);
        assert_ne!(receipt_for(&row, "reserve", &"c".repeat(64)), expected);
    }
}
