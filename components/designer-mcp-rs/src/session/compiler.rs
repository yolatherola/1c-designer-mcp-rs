//! One server-context syntax check per owned fixture. The installation selects
//! the exact revision before the database exists. Clients cannot change it.
use super::*;

const INTENT: &str = "compiler-intent.json";
const RESULT: &str = "compiler-result.json";
const BAD: &str = "COMPILER_DIAGNOSTICS";
const UNKNOWN: &str = "COMPILER_UNKNOWN";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Revision {
    Initial,
    Edited,
}
impl Revision {
    pub(super) fn profile(install: &Value) -> Check<Option<Self>> {
        match install.get("compiler") {
            None => Ok(None),
            Some(v) if v == "rust-command-56-v1" => Ok(Some(Self::Initial)),
            Some(v) if v == "rust-command-56-edited-v1" => Ok(Some(Self::Edited)),
            _ => Err("COMPILER_PROFILE"),
        }
    }
    pub(crate) fn phase(self) -> usize {
        usize::from(self == Self::Edited)
    }
    pub(crate) fn before(self) -> u32 {
        if self == Self::Initial { 32 } else { 36 }
    }
    pub(crate) fn flags(self, before: u32, after: u32) -> bool {
        before == self.before() && (after == before || after == 32)
    }
    // At most seven startup attempts. Each of the thirteen targets has
    // one initial read and one read/edit/read, followed by disconnect.
    pub(crate) fn allowed_sequence(self, seq: u64) -> bool {
        let offset = if self == Self::Initial { 0 } else { 13 * 4 + 1 };
        (offset + 3..=offset + 9).contains(&seq)
    }
    pub(crate) fn digest(self, t: &Target) -> Check<&str> {
        match self {
            Self::Initial => Ok(&t.initial),
            Self::Edited => t
                .changes
                .first()
                .map(|g| g.candidate.as_str())
                .filter(|s| *s != t.initial)
                .ok_or("COMPILER_GRANT"),
        }
    }
}

fn coordinate(s: &str) -> Check<u32> {
    need(
        (1..=7).contains(&s.len()) && !s.starts_with('0') && s.bytes().all(|c| c.is_ascii_digit()),
        BAD,
    )?;
    s.parse().map_err(|_| BAD)
}

fn diagnostics(raw: &[u8], name: &str) -> Check<Value> {
    need(!raw.is_empty() && raw.len() <= 65536, BAD)?;
    let text = crate::resource::utf8(raw)?;
    need(
        text.encode_utf16().count() <= 8192 && !text.contains('\u{feff}'),
        BAD,
    )?;
    let mut errors = Vec::new();
    let mut success = false;
    let mut continuation = false;
    for line in text.lines() {
        need(
            !line.is_empty()
                && line.encode_utf16().count() <= 4096
                && !line.chars().any(|c| c.is_control() && c != '\t')
                && !success,
            BAD,
        )?;
        let trimmed = line.trim();
        if matches!(
            trimmed,
            "Синтаксических ошибок не обнаружено!"
                | "Синтаксических ошибок не обнаружено."
                | "No syntax errors found!"
                | "No syntax errors found."
        ) {
            need(errors.is_empty(), BAD)?;
            success = true;
            continue;
        }
        if continuation && !trimmed.starts_with('{') && trimmed.contains("<<?>>") {
            continuation = false;
            continue;
        }
        let (location, msg) = trimmed
            .strip_prefix('{')
            .and_then(|v| v.split_once(")}:"))
            .ok_or(BAD)?;
        let (module, position) = location.rsplit_once('(').ok_or(BAD)?;
        need(
            module == format!("ОбщийМодуль.{name}.Модуль")
                || module == format!("CommonModule.{name}.Module"),
            BAD,
        )?;
        let (row, col) = position.split_once(',').ok_or(BAD)?;
        let msg = msg.trim();
        need(
            !msg.is_empty()
                && !msg.contains("<<?>>")
                && msg.chars().count() <= 2048
                && errors.len() < 64,
            BAD,
        )?;
        let lower = msg.to_lowercase().replace(['_', ' ', '-'], "");
        let filtered = if [
            "password",
            "пароль",
            "ibconnection",
            "dbpwd",
            "authorization",
            "apikey",
        ]
        .iter()
        .any(|p| lower.contains(p))
        {
            "[diagnostic text redacted]"
        } else {
            msg
        };
        errors.push(json!({"line":coordinate(row)?,"column":coordinate(col.trim_start())?,"message":filtered}));
        continuation = true;
    }
    need(success == errors.is_empty(), BAD)?;
    Ok(json!(errors))
}

fn read_log(s: &Scope) -> Check<Vec<u8>> {
    let path = s.dir.join("process.log");
    match path.try_exists() {
        Ok(true) => bounded(&path, M),
        Ok(false) => {
            no_file(&path)?;
            Ok(vec![])
        }
        Err(_) => Err(UNKNOWN),
    }
}
fn request(s: &Scope, n: u64, prefix: &[u8]) -> Check<Value> {
    let id = s.control_target.as_deref().ok_or(UNKNOWN)?;
    let t = s.config.targets.get(id).ok_or(UNKNOWN)?;
    let revision = s.compiler.ok_or(UNKNOWN)?;
    need(
        s.supervisor.is_some()
            && t.kind == "CommonModule"
            && t.wire["adapter_id"] == 2
            && revision.allowed_sequence(n),
        UNKNOWN,
    )?;
    let mut intent = json!({"profile":s.pin,"sequence":n,"command":56,"objectUuid":id,"sourceSha256":revision.digest(t)?,
        "context":"Server","prefixBytes":prefix.len(),"prefixSha256":sha256(prefix),"automaticRetry":false});
    if revision == Revision::Edited {
        intent["captureVersion"] = json!(2);
        intent["initialSha256"] = json!(t.initial);
    }
    Ok(intent)
}
pub(super) fn verify_intent(s: &Scope, n: u64) -> Check<()> {
    let root = &s.config.root;
    no_file(&root.join(RESULT))?;
    let wanted = request(s, n, &read_log(s)?)?;
    need(
        parse(&bounded(&root.join(INTENT), 4096)?)? == wanted,
        UNKNOWN,
    )
}
fn result(s: &Scope, n: u64, prefix: &[u8], tail: &[u8], after: u32) -> Check<Value> {
    let intent = request(s, n, prefix)?;
    let revision = s.compiler.ok_or(UNKNOWN)?;
    need(revision.flags(revision.before(), after), UNKNOWN)?;
    let edited = revision == Revision::Edited;
    let path = s.config.root.join(INTENT);
    let intent_pin = sha256(&serde_json::to_vec(&intent).map_err(|_| UNKNOWN)?);
    pin_json(&path, &intent_pin)?;
    let uid = field(&intent, "objectUuid")?;
    let mut found = None;
    for (file, pin) in &s.files {
        if let Some(name) = file
            .strip_prefix("CommonModules/")
            .and_then(|v| v.strip_suffix(".xml"))
        {
            need(
                !name.contains('/') && name.chars().all(|c| c.is_alphanumeric() || c == '_'),
                UNKNOWN,
            )?;
            let raw = pinned(&s.dir.join("baseline").join(file), pin, M)?;
            let xml =
                roxmltree::Document::parse(crate::resource::utf8(&raw)?).map_err(|_| UNKNOWN)?;
            if xml
                .root_element()
                .first_element_child()
                .and_then(|e| e.attribute("uuid"))
                == Some(uid)
            {
                need(found.replace(name).is_none(), UNKNOWN)?;
            }
        }
    }
    let errors = diagnostics(tail, found.ok_or(UNKNOWN)?)?;
    let answer = json!({"status":if errors==json!([]){"passed"}else{"failed"},"diagnostics":errors,
        "objectUuid":uid,"objectType":"CommonModule","sourceDomain":"EditorBuffer","context":"Server",
        "platformVersion":"8.3.18.1208","sourceSha256":intent["sourceSha256"],"resultKnown":true,
        "resourcesReleased":true,"automaticRetry":false,"session_may_have_unsaved_changes":edited,
        "trace":{"method":"owned-filedb-frntend-syntaxcheck-command-56","targetedModuleCount":1,
        "fullConfigurationPass":false,"fullConfigurationExport":false,"fullConfigurationSnapshot":false,
        "nativeCommandNumber":56,"nativeCommandAttempts":1,"editorDirtyBefore":edited,"editorDirtyAfter":after==36,
        "bufferPreserved":true,"savedVersionChecked":false}});
    Ok(
        json!({"intent":intent_pin,"suffixBytes":tail.len(),"suffixSha256":sha256(tail),"answer":answer}),
    )
}
impl Active {
    pub(crate) fn compiler_uid(&self) -> Option<&str> {
        self.scope
            .control_target
            .as_deref()
            .filter(|_| self.scope.compiler.is_some())
    }
    pub(crate) fn compiler_revision(&self) -> Option<Revision> {
        self.scope.compiler
    }
    pub(crate) fn start_compile(&self, n: u64) -> Check<Vec<u8>> {
        let s = &self.scope;
        self.running()?;
        sources::check(s)?;
        let prefix = read_log(s)?;
        persist(&s.config.root.join(INTENT), request(s, n, &prefix)?)?;
        Ok(prefix)
    }
    pub(crate) fn finish_compile(&self, n: u64, prefix: &[u8], after: u32) -> Check<Value> {
        let s = &self.scope;
        self.running()?;
        std::thread::sleep(std::time::Duration::from_millis(250));
        let log = read_log(s)?;
        let tail = log.strip_prefix(prefix).ok_or(UNKNOWN)?;
        let proof = result(s, n, prefix, tail, after)?;
        sources::check(s)?;
        self.running()?;
        need(read_log(s)? == log, UNKNOWN)?;
        persist(&s.config.root.join(RESULT), proof.clone())?;
        Ok(proof["answer"].clone())
    }
}
pub(super) fn review(s: &Scope, rows: &[Value]) -> Check<String> {
    let n = rows
        .iter()
        .position(|v| v["operation"] == 5)
        .ok_or(UNKNOWN)?
        + 1;
    let root = &s.config.root;
    let a = parse(&bounded(&root.join(INTENT), 4096)?)?;
    let raw = bounded(&root.join(RESULT), M)?;
    let receipt = parse(&raw)?;
    let offset = a["prefixBytes"]
        .as_u64()
        .filter(|v| *v <= M)
        .ok_or(UNKNOWN)? as usize;
    let len = receipt["suffixBytes"]
        .as_u64()
        .filter(|v| *v <= 65536)
        .ok_or(UNKNOWN)? as usize;
    let log = read_log(s)?;
    let (prefix, tail) = log.get(..offset + len).ok_or(UNKNOWN)?.split_at(offset);
    let after =
        u32::try_from(rows[n - 1]["afterFlags"].as_u64().ok_or(UNKNOWN)?).map_err(|_| UNKNOWN)?;
    need(
        receipt == result(s, n as u64, prefix, tail, after)?,
        UNKNOWN,
    )?;
    Ok(sha256(&raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compiler_revision_is_selected_only_by_explicit_installation() {
        assert_eq!(Revision::profile(&json!({})), Ok(None));
        for bad in [
            Value::Null,
            json!(true),
            json!(2),
            json!("edited"),
            json!("rust-command-56-edited-v2"),
        ] {
            assert_eq!(
                Revision::profile(&json!({"compiler":bad})),
                Err("COMPILER_PROFILE")
            );
        }
        for (name, rev, start) in [
            ("rust-command-56-v1", Revision::Initial, 3),
            ("rust-command-56-edited-v1", Revision::Edited, 56),
        ] {
            assert_eq!(Revision::profile(&json!({"compiler":name})), Ok(Some(rev)));
            for n in 0..=118 {
                assert_eq!(rev.allowed_sequence(n), (start..start + 7).contains(&n));
            }
            for (before, after) in [(0, 0), (32, 36), (36, 0), (36, 4), (40, 32)] {
                assert!(!rev.flags(before, after));
            }
        }
        assert!(!Revision::Initial.flags(36, 32));
        assert!(!Revision::Edited.flags(32, 32));
    }
    #[test]
    fn bounded_native_output() {
        let parse = |s: &str| diagnostics(s.as_bytes(), "A");
        let ok = "Синтаксических ошибок не обнаружено!";
        assert_eq!(parse(&format!("\u{feff}{ok}\r\n")).unwrap(), json!([]));
        let err = "{ОбщийМодуль.A.Модуль(3, 1)}: Ошибка";
        assert_eq!(
            parse(&format!("{err}\r\n<<?>>raw\r\n")).unwrap(),
            json!([{"line":3,"column":1,"message":"Ошибка"}])
        );
        let en = "{CommonModule.A.Module(1,2)}: API-Key=test";
        assert_eq!(
            parse(en).unwrap()[0]["message"],
            "[diagnostic text redacted]"
        );
        for v in [
            "",
            "unknown",
            "<<?>>x",
            "{CommonModule.B.Module(1,2)}: Bad",
            "{CommonModule.A.Module(0,2)}: Bad",
            &format!("{ok}\n{err}"),
            &format!("{err}\n{ok}"),
            &format!("{ok}\n{ok}"),
            &format!("{err}\n").repeat(65),
        ] {
            assert!(parse(v).is_err());
        }
    }
}
