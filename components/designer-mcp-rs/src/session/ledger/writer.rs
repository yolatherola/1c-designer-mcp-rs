//! Single-use SQLite coordinator for a fresh, explicitly opted-in fixture.
//! No general SQL interface, no resume and no lease release on transport loss.
use super::*;
use crate::journal::Intent;

const BEGIN: &str = "PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;
    PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;";
const SCHEMA:&str="CREATE TABLE authority(owner TEXT PRIMARY KEY,generation INTEGER NOT NULL);
    CREATE TABLE operations(generation INTEGER PRIMARY KEY,operation_id TEXT UNIQUE NOT NULL,
        request_key TEXT UNIQUE NOT NULL,target TEXT NOT NULL,intent TEXT NOT NULL,result TEXT);
    CREATE TABLE execution_leases(resource TEXT PRIMARY KEY,operation_id TEXT NOT NULL REFERENCES operations(operation_id));";

// Values are UTF-8 bytes encoded as SQLite hex literals. No untrusted character
// is ever copied to the SQL parser, including quotes in serialized JSON.
fn literal(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("CAST(X'");
    for b in value.bytes() {
        write!(&mut out, "{b:02x}").expect("String formatting");
    }
    out.push_str("' AS TEXT)");
    out
}

fn transaction(path: &Path, change: impl FnOnce(&Database) -> Check<()>) -> Check<()> {
    let db = Database::open(path, 2)?;
    db.query(BEGIN)?;
    change(&db)?;
    db.query("COMMIT").map_err(|_| "LEDGER_COMMIT_UNKNOWN")?;
    db.finish()
}

fn expect(db: &Database, owner: &str, data: &Rows, pending: bool) -> Check<()> {
    need(
        data.len() <= 26 && (!pending || !data.is_empty()),
        "WRITER_GENERATION",
    )?;
    let claim = db.query("SELECT owner,generation,'','','','' FROM authority")?;
    need(
        claim.len() == 1 && claim[0][0] == owner && claim[0][1] == data.len().to_string(),
        "WRITER_OWNER",
    )?;
    let operations=db.query("SELECT generation,operation_id,request_key,target,intent,
        CASE WHEN result IS NULL THEN '<pending>' ELSE result END FROM operations ORDER BY generation")?;
    need(&operations == data, "WRITER_HISTORY")?;
    let leases = db.query(
        "SELECT resource,operation_id,'','','','' FROM execution_leases ORDER BY resource",
    )?;
    if pending {
        let last = data.last().ok_or("WRITER_PENDING")?;
        need(
            leases.len() == 2
                && leases[0][0] == "editor-write"
                && leases[1][0] == format!("object:{}", last[3])
                && leases.iter().all(|l| l[1] == last[1])
                && last[5] == "<pending>",
            "WRITER_LEASES",
        )?;
        let unknown =
            db.query("SELECT operation_id,'','','','','' FROM operations WHERE result IS NULL")?;
        need(
            unknown.len() == 1 && unknown[0][0] == last[1],
            "WRITER_RESULT",
        )?;
    } else {
        need(
            leases.is_empty() && data.iter().all(|r| r[5] != "<pending>"),
            "WRITER_BUSY",
        )?;
    }
    Ok(())
}

pub(super) fn initialize(scope: &Scope, state: &Value) -> Check<()> {
    let (owner, _) = context(scope, state)?;
    let dir = scope.dir.join("coordination");
    create(&dir, &owner)
}
fn create(dir: &Path, owner: &str) -> Check<()> {
    fs::create_dir(&dir).map_err(|_| "WRITER_USED")?;
    local(&dir)?;
    let path = dir.join("state.db");
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(3)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
        .map_err(|_| "WRITER_CREATE")?;
    single_file(&file)?;
    transaction(&path, |db| {
        db.query(SCHEMA)?;
        db.query(&format!(
            "INSERT INTO authority VALUES({},0)",
            literal(owner)
        ))?;
        expect(db, owner, &vec![], false)
    })?;
    drop(file);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let id = windows::core::GUID::new().unwrap().to_u128();
            let dir = std::env::temp_dir().join(format!("designer-test-{id:032x}"));
            create(&dir, "test").unwrap();
            Self(dir)
        }
        fn path(&self) -> PathBuf {
            self.0.join("state.db")
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.path());
            let _ = fs::remove_dir(&self.0);
        }
    }
    fn pending() -> Vec<String> {
        ["1", "op", "key", "uid", "строка ' с кавычками", "<pending>"]
            .map(str::to_string)
            .to_vec()
    }

    #[test]
    fn single_edit_survives_lost_ack_or_failed_final_check() {
        let owner = "a".repeat(64);
        let data = json!({"key":"b".repeat(32),
            "target":{"uid":"e4c1369b-0bcf-4656-9448-14a08fd0cd67"}});
        for outcome in ["lost", "drift", "wrong", "confirmed"] {
            let root = std::env::temp_dir().join(format!("owner-{}",crate::saved::token().unwrap()));
            fs::create_dir(&root).unwrap();
            let claim = SingleEdit::claim(&root, &owner, &data).unwrap();
            claim.verify().unwrap();
            let operation = claim.operation().to_owned();
            let row = claim.row.clone();
            let mut proof = json!({"state":"completed","operationId":operation,
                "result":{"operation_id":operation,"status":"applied","resultKnown":true}});
            let db = root.join("coordination/state.db");
            assert!(OpenOptions::new().write(true).open(&db).is_err());
            assert!(SingleEdit::claim(&root, &owner, &data).is_err());
            assert!(SingleEdit::review(&root, &owner, &data, &proof).is_err());
            match outcome {
                "lost" => drop(claim),
                "drift" => assert_eq!(claim.complete(&proof, || Err("SOURCE_DRIFT")),
                                      Err("SOURCE_DRIFT")),
                "wrong" => {
                    proof["operationId"] = json!("existingedit00000000000000000000000000000000");
                    assert_eq!(claim.complete(&proof, || Ok(())), Err("WRITER_ACK"));
                }
                _ => claim.complete(&proof, || Ok(())).unwrap(),
            }
            if outcome == "confirmed" {
                SingleEdit::review(&root, &owner, &data, &proof).unwrap();
                assert!(SingleEdit::review(&root, &"c".repeat(64), &data, &proof).is_err());
                proof["result"]["status"] = json!("different");
                assert!(SingleEdit::review(&root, &owner, &data, &proof).is_err());
            } else {
                let check = Database::open(&db, 1).unwrap();
                expect(&check, &owner, &vec![row], true).unwrap();
                check.finish().unwrap();
            }
            assert!(SingleEdit::claim(&root, &owner, &data).is_err());
            fs::remove_file(db).unwrap();
            fs::remove_dir(root.join("coordination")).unwrap();
            fs::remove_dir(root).unwrap();
        }
    }
    #[test]
    fn missing_response_keeps_both_leases_on_disk() {
        let s = Scratch::new();
        let p = s.path();
        let row = pending();
        transaction(&p, |db| reserve(db, "test", &vec![], &row)).unwrap();
        assert_eq!(create(&s.0, "test"), Err("WRITER_USED"));
        assert_eq!(
            transaction(&p, |db| reserve(db, "test", &vec![], &row)),
            Err("WRITER_OWNER")
        );
        let mut other = row.clone();
        other[1] = "different".into();
        assert_eq!(
            transaction(&p, |db| settle(db, "test", &vec![], &other, "ok")),
            Err("WRITER_HISTORY")
        );
        let db = Database::open(&p, 1).unwrap();
        expect(&db, "test", &vec![row], true).unwrap();
        db.finish().unwrap();
    }
    #[test]
    fn one_completion_only_and_no_unrelated_release() {
        let s = Scratch::new();
        let p = s.path();
        let mut row = pending();
        transaction(&p, |db| reserve(db, "test", &vec![], &row)).unwrap();
        transaction(&p, |db| settle(db, "test", &vec![], &row, "ok")).unwrap();
        assert!(transaction(&p, |db| settle(db, "test", &vec![], &row, "ok")).is_err());
        row[5] = "ok".into();
        let db = Database::open(&p, 1).unwrap();
        expect(&db, "test", &vec![row], false).unwrap();
        db.finish().unwrap();
    }
    #[test]
    fn contested_reservation_and_foreign_resource_stop_before_settlement() {
        let s = Scratch::new();
        let p = s.path();
        let row = pending();
        let busy = Database::open(&p, 2).unwrap();
        busy.query(BEGIN).unwrap();
        assert!(transaction(&p, |db| reserve(db, "test", &vec![], &row)).is_err());
        expect(&busy, "test", &vec![], false).unwrap();
        busy.finish().unwrap();
        transaction(&p, |db| reserve(db, "test", &vec![], &row)).unwrap();
        transaction(&p, |db| {
            db.query("INSERT INTO execution_leases VALUES('foreign','op')")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(
            transaction(&p, |db| settle(db, "test", &vec![], &row, "ok")),
            Err("WRITER_LEASES")
        );
        let db = Database::open(&p, 1).unwrap();
        assert_eq!(
            db.query("SELECT resource,'','','','','' FROM execution_leases")
                .unwrap()
                .len(),
            3
        );
    }
}

fn reserve(db: &Database, owner: &str, prior: &Rows, row: &[String]) -> Check<()> {
    expect(db, owner, prior, false)?;
    need(
        row.len() == 6 && row[0] == (prior.len() + 1).to_string() && row[5] == "<pending>",
        "WRITER_RESERVE",
    )?;
    let [id, key, target, intent] = [1, 2, 3, 4].map(|i| literal(&row[i]));
    let resource = literal(&format!("object:{}", row[3]));
    db.query(&format!(
        "INSERT INTO operations VALUES({},{id},{key},{target},{intent},NULL);
        INSERT INTO execution_leases VALUES('editor-write',{id}),({resource},{id});
        UPDATE authority SET generation=generation+1;",
        prior.len() + 1
    ))?;
    let mut data = prior.clone();
    data.push(row.to_vec());
    expect(db, owner, &data, true)
}
fn settle(db: &Database, owner: &str, prior: &Rows, row: &[String], terminal: &str) -> Check<()> {
    let mut data = prior.clone();
    data.push(row.to_vec());
    expect(db, owner, &data, true)?;
    let id = literal(&row[1]);
    let result = literal(terminal);
    db.query(&format!(
        "UPDATE operations SET result={result} WHERE operation_id={id} AND result IS NULL;
        DELETE FROM execution_leases WHERE operation_id={id};"
    ))?;
    data.last_mut().ok_or("WRITER_MISSING")?[5] = terminal.to_owned();
    expect(db, owner, &data, false)
}

/// A separate, one-operation ledger for a sealed common-module session.
/// The immutable handle blocks other writers until a verified readback.
/// Dropping it never settles the operation or removes its durable leases.
pub(crate) struct SingleEdit {
    root: PathBuf,
    owner: String,
    row: Vec<String>,
    held: File,
    pin: String,
}

impl SingleEdit {
    fn record(operation: &str, intent: &Value) -> Check<Vec<String>> {
        let key = field(intent, "key")?;
        let uid = field(&intent["target"], "uid")?;
        need(hex(key, 32) && crate::profile::uuid(uid)
            && operation.strip_prefix("existingedit").is_some_and(|id| hex(id, 32)),
            "WRITER_BINDING")?;
        Ok(vec!["1".into(), operation.into(), key.into(), uid.into(),
                intent.to_string(), "<pending>".into()])
    }

    pub(crate) fn claim(root: &Path, owner: &str, intent: &Value) -> Check<Self> {
        need(hex(owner, 64), "WRITER_OWNER")?;
        let operation = format!("existingedit{}", crate::saved::token()?);
        let row = Self::record(&operation, intent)?;
        local(root)?;
        create(&root.join("coordination"), owner)?;
        let (held, path, pin) = lock_at(root)?;
        let anchor = OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).share_mode(3)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path).map_err(|_| "LEDGER_BIND")?;
        single_file(&anchor)?;
        need(identity(&anchor)? == identity(&held)?, "LEDGER_DRIFT")?;
        drop(held);
        transaction(&path, |db| {
            pinned(&path, &pin, 2 * M)?;
            reserve(db, owner, &vec![], &row)
        })?;
        let (held, _, pin) = lock_at(root)?;
        need(identity(&anchor)? == identity(&held)?, "LEDGER_DRIFT")?;
        let claim = Self { root:root.into(), owner:owner.into(), row, held, pin };
        claim.verify()?;
        Ok(claim)
    }

    pub(crate) fn operation(&self) -> &str { &self.row[1] }

    pub(crate) fn verify(&self) -> Check<()> {
        let (held, path, pin) = lock_at(&self.root)?;
        need(self.pin == pin && identity(&held)? == identity(&self.held)?, "LEDGER_DRIFT")?;
        let db = Database::open(&path, 1)?;
        expect(&db, &self.owner, &vec![self.row.clone()], true)?;
        db.finish()
    }

    pub(crate) fn complete(self, proof: &Value, check: impl FnOnce() -> Check<()>) -> Check<()> {
        self.verify()?;
        need(proof["operationId"] == self.operation() && proof["state"] == "completed"
            && proof["result"]["operation_id"] == self.operation()
            && proof["result"]["status"] == "applied" && proof["result"]["resultKnown"] == true,
            "WRITER_ACK")?;
        let path = self.root.join("coordination/state.db");
        let anchor = OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).share_mode(3)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path).map_err(|_| "LEDGER_BIND")?;
        single_file(&anchor)?;
        need(identity(&anchor)? == identity(&self.held)?, "LEDGER_DRIFT")?;
        drop(self.held);
        let result = proof["result"].to_string();
        transaction(&path, |db| {
            pinned(&path, &self.pin, 2 * M)?;
            check()?;
            settle(db, &self.owner, &vec![], &self.row, &result)
        })?;
        let (held, path, _) = lock_at(&self.root)?;
        need(identity(&anchor)? == identity(&held)?, "LEDGER_DRIFT")?;
        let mut row = self.row;
        row[5] = result;
        need(rows(&path, &self.owner, 1)? == vec![row], "WRITER_RESULT")
    }

    pub(crate) fn review(root: &Path, owner: &str, intent: &Value, proof: &Value) -> Check<()> {
        let mut row = Self::record(field(proof,"operationId")?, intent)?;
        row[5] = proof["result"].to_string();
        let (_held, path, _) = lock_at(root)?;
        need(rows(&path, owner, 1)? == vec![row], "WRITER_HISTORY")
    }
}

impl Live {
    pub(in crate::session) fn claim(
        &mut self,
        scope: &Scope,
        edit: &Intent,
        units: usize,
    ) -> Check<String> {
        need(
            scope.config.rust_coordinator
                && self.pending.is_none()
                && self.data.len() < 26
                && scope.config.targets.keys().nth(self.data.len() % 13) == Some(&edit.uid)
                && hex(&edit.key, 32)
                && !self.data.iter().any(|r| r[2] == edit.key),
            "WRITER_PENDING",
        )?;
        self.verify(scope)?;
        let target = self.desc.get(&edit.uid).ok_or("WRITER_TARGET")?;
        let grant = scope.config.targets.get(&edit.uid).ok_or("WRITER_TARGET")?;
        let n = self.data.iter().filter(|r| r[3] == edit.uid).count();
        let change = grant.changes.get(n).ok_or("WRITER_LIMIT")?;
        let expected = if n == 0 {
            &grant.initial
        } else {
            &grant.changes[n - 1].candidate
        };
        need(
            edit.expected == *expected
                && edit.candidate == change.candidate
                && change.start == edit.start
                && change.stop == edit.stop
                && change.replacement == edit.replacement
                && edit.sequence > 1,
            "WRITER_GRANT",
        )?;
        let prior = read(
            &scope
                .stage
                .join(format!("command-{:06}.json", edit.sequence - 1)),
        )?;
        need(
            prior["state"] == "completed"
                && prior["operation"] == 1
                && prior["objectUuid"] == edit.uid
                && prior["sourceWrites"] == 0
                && prior["sourceSha256"] == edit.expected
                && prior["afterFlags"] == edit.flags
                && prior["target"] == grant.wire
                && prior["captureVersion"] == edit.version
                && prior["sequence"] == edit.sequence - 1
                && prior["code"] == 0,
            "WRITER_CAPTURE",
        )?;
        no_file(
            &scope
                .stage
                .join(format!("command-{:06}.json", edit.sequence)),
        )?;
        no_file(&scope.stage.join(format!("edit-{}.json", edit.key)))?;
        let intent = json!({"key":edit.key,"target":target,"sequence":edit.sequence,"version":edit.version,
            "expected":edit.expected,"candidate":edit.candidate,"start":edit.start,"stop":edit.stop,"units":units});
        let id = windows::core::GUID::new()
            .map_err(|_| "WRITER_OPERATION")?
            .to_u128();
        let row = vec![
            (self.data.len() + 1).to_string(),
            format!("existingedit{id:032x}"),
            edit.key.clone(),
            edit.uid.clone(),
            intent.to_string(),
            "<pending>".to_owned(),
        ];
        let path = scope.dir.join("coordination/state.db");
        transaction(&path, |db| {
            // Repeat the byte check with the SQLite write lock held.
            pinned(&path, &self.digest, 2 * M)?;
            reserve(db, &self.owner, &self.data, &row)
        })?;
        let (held, _, digest) = lock(scope)?;
        need(
            identity(&held)? == identity(&self.identity)?,
            "LEDGER_DRIFT",
        )?;
        let operation = row[1].clone();
        self.pending = Some(row);
        self.digest = digest;
        Ok(operation)
    }
    pub(in crate::session) fn complete(
        &mut self,
        scope: &Scope,
        key: &str,
        operation: &str,
        receipt: &str,
    ) -> Check<()> {
        self.verify(scope)?;
        let mut row = self.pending.clone().ok_or("WRITER_NO_CLAIM")?;
        need(
            scope.config.rust_coordinator && row[1] == operation && row[2] == key,
            "WRITER_WRONG_CLAIM",
        )?;
        let ack = parse(&pinned(
            &scope.stage.join(format!("edit-{key}.json")),
            receipt,
            65536,
        )?)?;
        let intent = parse(row[4].as_bytes())?;
        need(
            ack["expected"] == intent["expected"]
                && ack["candidate"] == intent["candidate"]
                && ack["operationId"] == operation
                && ack["state"] == "completed",
            "WRITER_ACK",
        )?;
        let result = ack["result"].to_string();
        row[5] = result.clone();
        let mut candidate = self.data.clone();
        candidate.push(row.clone());
        let mut ids = self.operations.clone();
        ids.push(operation.to_owned());
        // Editor has already checked the transport response and native ACK.
        // Match every descriptor and independent receipt before releasing.
        verify_rows(scope, &self.desc, &candidate, &ids)?;
        if scope.observed() {
            super::observer::review(scope, &self.owner, &candidate)?;
        }
        row[5] = "<pending>".to_owned();
        let path = scope.dir.join("coordination/state.db");
        transaction(&path, |db| {
            pinned(&path, &self.digest, 2 * M)?;
            pinned(
                &scope.stage.join(format!("edit-{key}.json")),
                receipt,
                65536,
            )?;
            settle(db, &self.owner, &self.data, &row, &result)
        })?;
        self.advance(scope, key, operation)?;
        self.pending = None;
        Ok(())
    }
}
