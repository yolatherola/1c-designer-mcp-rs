//! Bound only to the retained process of a new synthetic session.
use super::*;
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE},
    System::Diagnostics::ToolHelp::*,
};

fn legacy(name: &str) -> bool {
    ["core_as", "core.as", "snegopat", "angelscript"]
        .iter()
        .any(|s| name.contains(s))
}

pub(super) fn images(scope: &Scope, pid: u32, bound: bool) -> Check<usize> {
    let mut count = 0;
    let mut rust = 0;
    // SAFETY: module metadata for the retained owned process only. The snapshot
    // is owned and MODULEENTRY32W is initialized with its correct byte size.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        need(snap != INVALID_HANDLE_VALUE, "CLOSE_IMAGES")?;
        let snap = OwnedHandle::from_raw_handle(snap);
        let mut item = MODULEENTRY32W {
            dwSize: size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        need(
            Module32FirstW(snap.as_raw_handle(), &mut item) != 0,
            "CLOSE_IMAGES",
        )?;
        loop {
            let end = item
                .szExePath
                .iter()
                .position(|v| *v == 0)
                .ok_or("CLOSE_PATH")?;
            let path = PathBuf::from(
                String::from_utf16(&item.szExePath[..end]).map_err(|_| "CLOSE_PATH")?,
            );
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("CLOSE_IMAGE")?
                .to_ascii_lowercase();
            need(item.th32ProcessID == pid && !legacy(&name), "CLOSE_LEGACY")?;
            if !bound {
                need(!name.contains("rustpilot"), "EARLY_LIBRARY")?;
            }
            if name == "rustpilot.dll" {
                need(path == scope.stage.join("rustpilot.dll"), "CLOSE_LIBRARY")?;
                rust += 1;
            }
            if count == 0 {
                need(path == scope.platform, "CLOSE_PLATFORM")?;
            }
            count += 1;
            if Module32NextW(snap.as_raw_handle(), &mut item) == 0 {
                need(GetLastError() == ERROR_NO_MORE_FILES, "CLOSE_ENUM")?;
                break;
            }
        }
    }
    need(count > 10 && rust == usize::from(bound), "CLOSE_IMAGES")?;
    Ok(count)
}

const DIR: &str = "rust-audit";
pub(super) fn last(scope: &Scope) -> Check<String> {
    let dir = scope.config.root.join(DIR);
    local(&dir)?;
    let n = fs::read_dir(&dir)
        .map_err(|_| "AUDIT_DIRECTORY")?
        .take(257)
        .count();
    need((1..=256).contains(&n), "AUDIT_COUNT")?;
    Ok(sha256(&bounded(
        &dir.join(format!("{:03}.json", n - 1)),
        4096,
    )?))
}

fn observation(scope: &Scope, state: &Value, count: usize, bound: bool) -> Value {
    json!({"total":count,"legacy":[],"rust":bound,"state":state,"launch":scope.pin,
           "library":if bound {Some(&scope.config.library)} else {None}})
}
pub(super) fn out(scope: &Scope, state: &Value, count: usize) -> Check<()> {
    persist(
        &scope.config.root.join("images-out.json"),
        observation(scope, state, count, true),
    )?;
    Ok(())
}
pub(super) struct Monitor {
    state: Value,
    ledger: ledger::Live,
    pins: Vec<String>,
    bound: bool,
    attached: bool,
}
impl Monitor {
    pub(super) fn witness(&self, scope: &Scope, phase: &str, journal: &str) -> Check<()> {
        need(self.attached, "AUDIT_ATTACH")?;
        self.ledger.witness(scope, phase, journal)
    }
    pub(super) fn claim(
        &mut self,
        scope: &Scope,
        edit: &crate::journal::Intent,
        units: usize,
    ) -> Check<String> {
        need(self.attached, "AUDIT_ATTACH")?;
        self.ledger.claim(scope, edit, units)
    }
    pub(super) fn complete(
        &mut self,
        scope: &Scope,
        pid: u32,
        key: &str,
        id: &str,
        receipt: &str,
    ) -> Check<()> {
        need(self.attached && self.pins.len() < 256, "AUDIT_EDIT")?;
        let count = images(scope, pid, true)?;
        self.ledger.complete(scope, key, id, receipt)?;
        self.record(scope, "edit", count, Some((key, id)))
    }
    pub(super) fn head(&self) -> Check<(usize, String)> {
        let i = self.pins.len().checked_sub(1).ok_or("AUDIT_MISSING")?;
        Ok((i, self.pins[i].clone()))
    }
    pub(super) fn start(scope: &Scope, pid: u32, birth: &str) -> Check<Self> {
        let state = json!({"pid":pid,"birth":birth});
        let ledger = ledger::Live::bind(scope, &state)?;
        let count = images(scope, pid, false)?;
        fs::create_dir(scope.config.root.join(DIR)).map_err(|_| "AUDIT_DIRECTORY")?;
        persist(
            &scope.config.root.join("images-cold.json"),
            observation(scope, &state, count, false),
        )?;
        let mut this = Self {
            state,
            ledger,
            pins: vec![],
            bound: false,
            attached: false,
        };
        this.record(scope, "cold", count, None)?;
        Ok(this)
    }
    fn record(
        &mut self,
        scope: &Scope,
        phase: &str,
        count: usize,
        edit: Option<(&str, &str)>,
    ) -> Check<()> {
        need(self.pins.len() < 256, "AUDIT_LIMIT")?;
        let path = scope
            .config
            .root
            .join(DIR)
            .join(format!("{:03}.json", self.pins.len()));
        let body = json!({"launch":scope.pin,"state":self.state,"phase":phase,"images":count,"ledger":self.ledger.digest(),
           "previous":self.pins.last(),"edit":edit});
        self.pins.push(persist(&path, body)?);
        Ok(())
    }
    pub(super) fn verify(&self, scope: &Scope, pid: u32) -> Check<()> {
        self.ledger.verify(scope)?;
        images(scope, pid, self.bound)?;
        let index = self.pins.len().checked_sub(1).ok_or("AUDIT_MISSING")?;
        pinned(
            &scope.config.root.join(DIR).join(format!("{index:03}.json")),
            &self.pins[index],
            4096,
        )?;
        Ok(())
    }
    pub(super) fn received(
        &mut self,
        scope: &Scope,
        pid: u32,
        name: &str,
        args: &Value,
        result: &Value,
    ) -> Check<()> {
        use crate::editor::{ATTACH, DETACH, EDIT, READ};
        match name {
            ATTACH => {
                need(
                    !self.attached && result["status"] == "connected",
                    "AUDIT_ATTACH",
                )?;
                let count = images(scope, pid, true)?;
                self.ledger.verify(scope)?;
                if !self.bound {
                    persist(
                        &scope.config.root.join("images-in.json"),
                        observation(scope, &self.state, count, true),
                    )?;
                }
                self.record(scope, "attach", count, None)?;
                self.bound = true;
                self.attached = true;
            }
            EDIT => {
                need(self.attached && result["status"] == "applied", "AUDIT_EDIT")?;
                let key = field(args, "request_key")?;
                let operation = field(result, "operation_id")?;
                if scope.config.rust_coordinator {
                    // Settle only after Editor independently checks the native ACK.
                    return self.ledger.verify(scope);
                }
                self.ledger.advance(scope, key, operation)?;
                self.record(
                    scope,
                    "edit",
                    images(scope, pid, true)?,
                    Some((key, operation)),
                )?;
            }
            DETACH => {
                need(
                    self.attached && result["status"] == "disconnected",
                    "AUDIT_DETACH",
                )?;
                self.ledger.verify(scope)?;
                self.record(scope, "detach", images(scope, pid, true)?, None)?;
                if super::roundtrip::enabled(scope) && self.pins.len() == 33 {
                    super::roundtrip::finish(scope)?;
                }
                self.attached = false;
            }
            READ | crate::editor::COMPILE => need(self.attached, "AUDIT_READ")?,
            _ => return Err("AUDIT_TOOL"),
        }
        Ok(())
    }
}

fn snapshot(scope: &Scope, state: &Value, name: &str, bound: bool) -> Check<u64> {
    let v = parse(&bounded(&scope.config.root.join(name), 4096)?)?;
    let count = v["total"].as_u64().ok_or("AUDIT_IMAGES")?;
    need(
        count > 10 && v == observation(scope, state, count as usize, bound),
        "AUDIT_IMAGES",
    )?;
    Ok(count)
}

pub(super) fn review(
    scope: &Scope,
    state: &Value,
    records: &[Value],
    boundaries: &[usize],
) -> Check<String> {
    let cold = snapshot(scope, state, "images-cold.json", false)?;
    let first = snapshot(scope, state, "images-in.json", true)?;
    let dir = scope.config.root.join(DIR);
    local(&dir)?;
    let mut edits = records
        .iter()
        .filter(|r| r["phase"] == "acknowledged")
        .map(|r| &r["data"]);
    let mut previous = Value::Null;
    let mut ledger = Value::Null;
    let mut attached = false;
    let mut end = 0;
    let mut files = BTreeMap::new();
    let disconnects = boundaries.len();
    let mut applied = 0;
    let expected = 1 + 2 * disconnects + 26;
    need(disconnects > 0 && expected <= 256, "AUDIT_COUNT")?;
    for i in 0..expected {
        let name = format!("{i:03}.json");
        let bytes = bounded(&dir.join(&name), 4096)?;
        let v = parse(&bytes)?;
        let count = v["images"].as_u64().ok_or("AUDIT_IMAGES")?;
        need(
            v["launch"] == scope.pin
                && v["state"] == *state
                && v["previous"] == previous
                && count > 10
                && hex(field(&v, "ledger")?, 64),
            "AUDIT_BINDING",
        )?;
        match field(&v, "phase")? {
            "cold" if i == 0 && count == cold => ledger = v["ledger"].clone(),
            "attach" if !attached && i > 0 && (i != 1 || count == first) => attached = true,
            "edit" if attached => {
                let ack = edits.next().ok_or("AUDIT_EXTRA")?;
                need(
                    v["edit"] == json!([ack["key"], ack["operation"]])
                        && ledger != v["ledger"]
                        && ack["audit"] == json!({"index":i,"sha256":sha256(&bytes)}),
                    "AUDIT_EDIT",
                )?;
                ledger = v["ledger"].clone();
                applied += 1;
            }
            "detach" if attached => {
                need(boundaries.get(end) == Some(&applied), "AUDIT_DISCONNECT")?;
                attached = false;
                end += 1;
            }
            _ => return Err("AUDIT_PHASE"),
        }
        need(
            v["ledger"] == ledger && (v["phase"] == "edit" || v["edit"].is_null()),
            "AUDIT_DRIFT",
        )?;
        let pin = sha256(&bytes);
        previous = json!(pin);
        files.insert(name, pin);
    }
    need(
        end == disconnects && !attached && edits.next().is_none(),
        "AUDIT_END",
    )?;
    exact_files(&dir, &files)?;
    pinned(
        &scope.dir.join("coordination/state.db"),
        ledger.as_str().ok_or("AUDIT_LEDGER")?,
        2 * M,
    )?;
    previous.as_str().map(str::to_owned).ok_or("AUDIT_END")
}

pub(super) fn reviewed_output(scope: &Scope, state: &Value, receipt: &Value) -> Check<()> {
    let count = snapshot(scope, state, "images-out.json", true)?;
    need(receipt["images"] == count, "AUDIT_EXIT")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_all_legacy_engines() {
        for name in [
            "Core_As.dll",
            "Core.As.dll",
            "snegopat64.dll",
            "AngelScript.dll",
        ] {
            assert!(legacy(&name.to_ascii_lowercase()));
        }
        assert!(!legacy("rustpilot.dll"));
    }
}
