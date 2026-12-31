//! Independent, fail-closed review in the transport worker. Only the fixed
//! artificial exercise is supported. A failed check ends the worker permanently.
use super::*;
use crate::editor::{ATTACH, DETACH, EDIT, READ};
use base64::{Engine, engine::general_purpose::STANDARD};

mod frames;
pub(super) use frames::Digest as FrameDigest;
pub(crate) use frames::FrameProof;
pub(crate) mod supervisor;
pub(super) const DIR: &str = "rust-dispatch";
pub(super) const STDIO: &str = "rust-stdio";

pub(super) fn transport_record(
    launch: &str,
    lease: &str,
    host: &Value,
    frames: &[FrameProof],
) -> Check<Value> {
    need(!frames.is_empty() && frames.len() <= 63, "STDIO_COUNT")?;
    let raw = serde_json::to_vec(frames).map_err(|_| "STDIO_FRAMES")?;
    Ok(
        json!({"launch":launch,"lease":lease,"host":host,"frames":sha256(&raw),
 "first":frames[0].sequence,"last":frames[frames.len()-1].sequence,"count":frames.len(),
 "requestBytes":frames.len()*(1_049_100/3*4+br#"{"action":"exchange","packet":""}"#.len()+1),
 "responseBytes":frames.len()*(1_049_100/3*4+br#"{"packet":""}"#.len()+2)}),
    )
}

impl Gate {
    pub(crate) fn verify_helper(&self, host: &Value) -> Check<(Process, Value)> {
        let pid = number(&host["pid"])?;
        let birth = field(host, "birth")?;
        let n = self.leases.len();
        need(
            self.scope.direct_stdio
                && (1..=3).contains(&n)
                && hex(birth, 16)
                && self.lease.is_some()
                && self.state["pid"] != pid
                && self.scope.config.service_pid != pid
                && std::process::id() != pid
                && host == &json!({"pid":pid,"birth":birth})
                && &parse(&bounded(
                    &self.scope.stage.join(format!("host-{pid}-{birth}.json")),
                    1024,
                )?)? == host,
            "STDIO_PROCESS",
        )?;
        self.editor.verify()?;
        self.scope.observe(false)?;
        let child = helper_process(pid, birth)?;
        let mut hello = self.state.clone();
        hello["reconnect"] = json!(n != 1);
        Ok((child, hello))
    }
}

fn helper_process(pid: u32, birth: &str) -> Check<Process> {
    let exe = PathBuf::from(std::env::var_os("SystemRoot").ok_or("STDIO_SYSTEM")?)
        .join("SysWOW64/WindowsPowerShell/v1.0/powershell.exe");
    // The environment may use C:\WINDOWS while the image query returns
    // C:\Windows. Resolve once, then retain the exact image comparison.
    let canonical = fs::canonicalize(&exe).map_err(|_| "STDIO_IMAGE")?;
    let name = canonical
        .to_str()
        .and_then(|s| s.strip_prefix(r"\\?\"))
        .ok_or("STDIO_IMAGE")?;
    need(
        Path::new(name).is_absolute()
            && name.eq_ignore_ascii_case(&exe.to_string_lossy().replace('/', r"\")),
        "STDIO_IMAGE",
    )?;
    Process::waitable(pid, birth, Path::new(name))
}

impl Gate {
    pub(crate) fn record_direct(&self, host: &Value, frames: &[FrameProof]) -> Check<()> {
        let n = self.leases.len();
        let rec = transport_record(
            &self.scope.pin,
            self.lease.as_deref().ok_or("STDIO_LEASE")?,
            host,
            frames,
        )?;
        need(
            self.scope.direct_stdio && rec["last"] == self.sequence + 1 && (1..=3).contains(&n),
            "STDIO_END",
        )?;
        let dir = self.scope.config.root.join(STDIO);
        if n == 1 {
            fs::create_dir(&dir).map_err(|_| "STDIO_USED")?;
        }
        persist(&dir.join(format!("{n}.json")), rec)?;
        Ok(())
    }
}

pub(super) fn review_stdio(scope: &Scope, record: &Value) -> Check<()> {
    let mut files = BTreeMap::new();
    let mut first = 0;
    let frames = FrameProof::list(&record["frames"])?;
    for (i, s) in record["sessions"]
        .as_array()
        .ok_or("STDIO_SESSIONS")?
        .iter()
        .enumerate()
    {
        let end = &s["end"];
        let host = json!({"pid":end["hostPid"],"birth":end["hostBirth"]});
        let last = number(&end["sequence"])? as usize;
        let rec = transport_record(
            &scope.pin,
            field(s, "lease")?,
            &host,
            frames.get(first..last).ok_or("STDIO_RANGE")?,
        )?;
        files.insert(
            format!("{}.json", i + 1),
            sha256(&serde_json::to_vec(&rec).map_err(|_| "STDIO_JSON")?),
        );
        first = last;
    }
    need(first == frames.len() && files.len() == 3, "STDIO_END")?;
    exact_files(&scope.config.root.join(STDIO), &files)
}

const END: usize = 1_048_876;
const LEN: usize = END + 224;

fn wide(bytes: &[u8], s: &str) -> bool {
    bytes
        .iter()
        .copied()
        .eq(s.encode_utf16().flat_map(u16::to_le_bytes))
}
fn number(v: &Value) -> Check<u32> {
    v.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("DISPATCH_NUMBER")
}

// Deliberately do not use the encoder or its parsed request. Check the bytes
// that are about to leave Rust against the separately opened grants.
fn inspect(
    line: &[u8],
    nonce: &str,
    op: u32,
    a: &Value,
    wire: &Value,
    phase: usize,
) -> Check<Value> {
    let encoded = line
        .strip_prefix(br#"{"action":"exchange","packet":""#)
        .and_then(|s| s.strip_suffix(b"\"}\n"))
        .filter(|s| s.len() == LEN / 3 * 4)
        .ok_or("DISPATCH_FORMAT")?;
    let raw = STANDARD.decode(encoded).map_err(|_| "DISPATCH_BASE64")?;
    need(
        raw.len() == LEN && a["frame"] == sha256(&raw),
        "DISPATCH_FRAME",
    )?;
    let uid = field(a, "uid")?;
    let seq = number(&a["sequence"])?;
    let edit = op == 2;
    let (start, stop, version) = if op == 5 {
        (0, 0, (phase + 1) as u32)
    } else if edit {
        (
            number(&a["start_utf16"])?,
            number(&a["end_utf16"])?,
            number(&a["version"])?,
        )
    } else {
        (0, 0, 0)
    };
    let count = u32::from_le_bytes(raw[32..36].try_into().map_err(|_| "DISPATCH_COUNT")?);
    let words = [
        LEN as u32, 0x31454441, 2, op, seq, 1, start, stop, count, 0, 0, 0, 0, 0, version, 15000,
    ];
    need(
        raw[..64]
            .iter()
            .copied()
            .eq(words.into_iter().flat_map(u32::to_le_bytes))
            && raw[64..96] == *nonce.as_bytes()
            && wide(&raw[96..168], uid)
            && raw[168..170] == [0; 2]
            && raw[298..300] == [0; 2]
            && count <= 524288
            && if edit {
                wide(&raw[170..298], field(a, "expected_sha256")?)
            } else {
                count == if op == 5 { 64 } else { 0 } && raw[170..298] == [0; 128]
            },
        "DISPATCH_HEADER",
    )?;
    let end = 300 + 2 * count as usize;
    need(
        raw[end..END].iter().all(|b| *b == 0) && raw[LEN - 4..] == [0; 4],
        "DISPATCH_PADDING",
    )?;
    let text = String::from_utf16(
        &raw[300..end]
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect::<Vec<_>>(),
    )
    .map_err(|_| "DISPATCH_UTF16")?;
    let hash = sha256(text.as_bytes());
    need(
        !text.contains('\0')
            && (op != 5 || text == field(a, "expected_sha256")?)
            && (!edit || a["replacementSha256"] == hash),
        "DISPATCH_TEXT",
    )?;
    let control = json!({"adapter_id":1,"class_uuid":"8657032e-7740-4e1d-a3ba-5dd6e8afb78f",
 "property_uuid":"d5963243-262e-4398-b4d7-fb16d06484f6","parent_uuid":"00000000-0000-0000-0000-000000000000"});
    let target = if matches!(op, 3 | 4) { &control } else { wire };
    need(
        raw[END..END + 4] == number(&target["adapter_id"])?.to_le_bytes(),
        "DISPATCH_ADAPTER",
    )?;
    for (offset, key) in [
        (4, "class_uuid"),
        (76, "property_uuid"),
        (148, "parent_uuid"),
    ] {
        need(
            wide(&raw[END + offset..END + offset + 72], field(target, key)?),
            "DISPATCH_TARGET",
        )?;
    }
    Ok(
        json!({"sequence":seq,"operation":op,"objectUuid":uid,"expectedSha256":a["expected_sha256"],
 "target":wire,"startUtf16":start,"endUtf16":stop,"replacementSha256":hash,
 "sourceBodyPersisted":false,"state":"dispatched"}),
    )
}

fn permit(profile: &str, lease: &str, frame: &Value, row: &Value) -> Value {
    json!({"launch":profile,"lease":lease,"id":frame["id"],"sequence":row["sequence"],
 "request":frame["request"],"frame":frame["frame"],"pending":frame["pending"],
 "operation":row["operation"],"uid":row["objectUuid"]})
}

pub(super) fn review(scope: &Scope, record: &Value) -> Check<()> {
    let mut files = BTreeMap::new();
    for f in record["frames"].as_array().ok_or("DISPATCH_FRAMES")? {
        let n = number(&f["sequence"])?;
        let session = record["sessions"]
            .as_array()
            .ok_or("DISPATCH_SESSIONS")?
            .iter()
            .find(|s| {
                s["end"]["sequence"]
                    .as_u64()
                    .is_some_and(|end| end >= u64::from(n))
            })
            .ok_or("DISPATCH_SESSION")?;
        let row = parse(&bounded(
            &scope.stage.join(format!("command-{n:06}.json")),
            M,
        )?)?;
        let v = permit(&scope.pin, field(session, "lease")?, f, &row);
        need(
            row["sequence"] == n
                && files
                    .insert(
                        format!("{n:06}.json"),
                        sha256(&serde_json::to_vec(&v).map_err(|_| "DISPATCH_JSON")?),
                    )
                    .is_none(),
            "DISPATCH_SEQUENCE",
        )?;
    }
    exact_files(&scope.config.root.join(DIR), &files)
}

pub(crate) struct Gate {
    server: u32,
    scope: Scope,
    editor: Process,
    state: Value,
    registry: PathBuf,
    nonce: String,
    leases: BTreeSet<String>,
    lease: Option<String>,
    serial: u32,
    sequence: u32,
    opens: u32,
    opened: bool,
    capture: Option<(String, Instant)>,
    operations: BTreeSet<String>,
    pending: Option<(Value, Value)>,
}

impl Active {
    pub(crate) fn gate(&self) -> Check<Option<Gate>> {
        if !self.scope.dispatch_gate {
            return Ok(None);
        }
        let mut scope = Scope::sealed(&self.scope.path, &self.scope.pin)?;
        let c = &scope.config;
        scope.service = Some(Process::open(c.service_pid, &c.service_birth, None)?);
        sources::check(&scope)?;
        let editor = Process::open(self.pid, &self.birth, Some(&scope.platform))?;
        let registry = c
            .root
            .join("artifacts/designer-bridge/existing-editor")
            .join(format!("{}-{}.json", self.pid, self.birth));
        let nonce = self.wire_nonce()?.ok_or("DISPATCH_NONCE")?;
        let path = c.root.join(DIR);
        fs::create_dir(&path).map_err(|_| "DISPATCH_USED")?;
        local(&path)?;
        Ok(Some(Gate {
            server: std::process::id(),
            scope,
            editor,
            state: json!({"pid":self.pid,"birth":self.birth}),
            registry,
            nonce,
            leases: BTreeSet::new(),
            lease: None,
            serial: 0,
            sequence: 0,
            opens: 0,
            opened: false,
            capture: None,
            operations: BTreeSet::new(),
            pending: None,
        }))
    }
}

fn witness(scope: &Scope, a: &Value, n: usize, phase: &str) -> Check<Value> {
    let key = field(a, "request_key")?;
    need(hex(key, 32), "DISPATCH_KEY")?;
    let row = parse(&bounded(
        &scope
            .dir
            .join(format!("native-observer/{n:02}-{phase}.json")),
        M,
    )?)?;
    let journal = pin_json(
        &scope.stage.join(format!("edit-{key}.json")),
        field(&row, "journal")?,
    )?;
    need(
        row["phase"] == phase
            && row["operation"] == a["operation"]
            && row["key"] == key
            && row["generation"] == n
            && row["pending"] == true
            && hex(field(&row, "ledger")?, 64)
            && row["resources"] == json!(["editor-write", format!("object:{}", field(a, "uid")?)]),
        "DISPATCH_OBSERVER",
    )?;
    if phase == "complete" {
        need(
            journal["result"]
                == json!({"status":"applied","operation_id":a["operation"],"sha256":a["candidate"],
 "sourceWrites":1,"configurationSaves":0,"databaseUpdates":0,"resultKnown":true,"native_code":0}),
            "DISPATCH_RESULT",
        )?;
    }
    Ok(row)
}

impl Gate {
    fn begin(&mut self, job: &Value) -> Check<()> {
        self.serial += 1;
        let name = field(job, "name")?;
        let attaching = name == ATTACH;
        need(
            job["id"] == self.serial
                && job.as_object().is_some_and(|m| m.len() == 3)
                && job["arguments"].is_object()
                && attaching == self.lease.is_none()
                && (name == "confirm") == self.pending.is_some(),
            "DISPATCH_ORDER",
        )?;
        self.editor.verify()?;
        self.scope
            .service
            .as_ref()
            .ok_or("DISPATCH_SERVICE")?
            .verify()?;
        pinned(&self.scope.path, &self.scope.pin, M)?;
        no_file(&self.scope.config.root.join("retained.json"))?;
        let lease = self.checked_owner(attaching)?;
        if attaching {
            need(
                self.leases.len() < 3 && self.leases.insert(lease.clone()),
                "DISPATCH_REUSE",
            )?;
            self.lease = Some(lease);
        } else {
            need(self.lease.as_ref() == Some(&lease), "DISPATCH_LEASE")?;
        }
        Ok(())
    }
    fn checked_owner(&self, attaching: bool) -> Check<String> {
        let bytes = bounded(&self.registry.with_extension("lease"), M)?;
        let owner = parse(&bytes)?;
        let lease = sha256(&bytes);
        let mut expected = self.state.clone();
        expected["phase"] = json!(if attaching { "attaching" } else { "connected" });
        expected["root"] = json!(self.scope.stage);
        expected["leaseSha256"] = json!(lease);
        need(
            owner["clientPid"] == self.server
                && hex(field(&owner, "owner")?, 32)
                && owner.as_object().is_some_and(|m| m.len() == 2)
                && parse(&bounded(&self.registry, M)?)? == expected,
            "DISPATCH_OWNER",
        )?;
        Ok(lease)
    }
    pub(crate) fn control(&mut self, job: &Value) -> Check<()> {
        self.begin(job)?;
        let a = &job["arguments"];
        if job["name"] == ATTACH {
            return need(a == &json!({}), "DISPATCH_ATTACH");
        }
        let (p, prev) = self.pending.take().ok_or("DISPATCH_PENDING")?;
        let ack = witness(&self.scope, &p, self.operations.len(), "complete")?;
        need(
            job["name"] == "confirm"
                && a == &json!({"key":p["request_key"],"operation":p["operation"],"digest":ack["journal"]})
                && ["ledger", "intent", "owner"]
                    .iter()
                    .all(|k| ack[*k] == prev[*k]),
            "DISPATCH_CONFIRM",
        )
    }
    fn next(&self) -> Check<(u32, &str, usize)> {
        let uid = self
            .scope
            .control_target
            .as_deref()
            .ok_or("DISPATCH_COMMON")?;
        if !self.opened {
            need(
                self.opens < if self.scope.compiler.is_some() { 7 } else { 10 }
                    && self.leases.len() == 1,
                "DISPATCH_OPEN",
            )?;
            if self.opens != 0 {
                let prev = parse(&bounded(
                    &self
                        .scope
                        .stage
                        .join(format!("command-{:06}.json", self.sequence)),
                    M,
                )?)?;
                need(
                    prev["state"] == "completed"
                        && prev["operation"] == 4
                        && prev["code"] == 101
                        && prev["sourceWrites"] == 0
                        && prev["objectUuid"] == uid
                        && prev["sequence"] == self.sequence,
                    "DISPATCH_PREVIOUS",
                )?;
            }
            return Ok((4, uid, 0));
        }
        let (op, id, phase) =
            roundtrip::schedule(&self.scope.config.targets, uid, self.scope.compiler)
                .get((self.sequence - self.opens) as usize)
                .copied()
                .ok_or("DISPATCH_END")?;
        Ok((op as u32, id, phase))
    }

    pub(crate) fn approve(&mut self, job: &Value, line: &[u8]) -> Check<String> {
        let permit = self.check_intent(job, Some(line), &sha256(line))?;
        persist(
            &self
                .scope
                .config
                .root
                .join(DIR)
                .join(format!("{:06}.json", self.sequence + 1)),
            permit,
        )
    }
    fn check_intent(&mut self, job: &Value, line: Option<&[u8]>, request: &str) -> Check<Value> {
        self.begin(job)?;
        let a = &job["arguments"];
        let name = field(job, "name")?;
        let uid = field(a, "uid")?;
        let (op, target, phase) = self.next()?;
        let seq = self.sequence + 1;
        need(
            matches!(
                (name, op),
                (READ, 1)
                    | (crate::editor::COMPILE, 5)
                    | (EDIT, 2)
                    | (DETACH, 3)
                    | ("open_common", 4)
            ) && uid == target
                && a["sequence"] == seq
                && a.as_object().is_some_and(|s| {
                    s.len()
                        == if op == 2 {
                            12
                        } else if op == 5 {
                            5
                        } else {
                            4
                        }
                }),
            "DISPATCH_SCHEDULE",
        )?;
        let empty = json!({});
        let wire = if matches!(op, 3 | 4) {
            &empty
        } else {
            &self
                .scope
                .config
                .targets
                .get(uid)
                .ok_or("DISPATCH_UID")?
                .wire
        };
        let row = if let Some(line) = line {
            inspect(line, &self.nonce, op, a, wire, phase)?
        } else {
            need(
                self.scope.supervisor.is_some()
                    && self.server != std::process::id()
                    && hex(request, 64)
                    && hex(field(a, "frame")?, 64),
                "SUPERVISOR_REQUEST",
            )?;
            json!({"sequence":seq,"operation":op,"objectUuid":uid,
            "expectedSha256":a["expected_sha256"],"target":wire,
            "startUtf16":a.get("start_utf16").cloned().unwrap_or(json!(0)),
            "endUtf16":a.get("end_utf16").cloned().unwrap_or(json!(0)),
            "replacementSha256":if op==5{json!(sha256(field(a,"expected_sha256")?.as_bytes()))}else{a.get("replacementSha256").cloned().unwrap_or(json!(sha256(b"")))},
            "sourceBodyPersisted":false,"state":"dispatched"})
        };
        let path = self.scope.stage.join(format!("command-{seq:06}.json"));
        need(
            pin_json(&path, field(a, "pending")?)? == row,
            "DISPATCH_INTENT",
        )?;
        if op == 5 {
            let revision = self.scope.compiler.ok_or("COMPILER_SCOPE")?;
            need(
                revision.phase() == phase
                    && self.scope.control_target.as_deref() == Some(uid)
                    && a["expected_sha256"] == revision.digest(&self.scope.config.targets[uid])?
                    && self.capture.take().is_some_and(|(key, time)| {
                        key == uid && time.elapsed() < Duration::from_secs(60)
                    }),
                "COMPILER_SCOPE",
            )?;
            sources::check(&self.scope)?;
            pinned(&self.scope.platform, PLATFORM, 16 * M)?;
            super::compiler::verify_intent(&self.scope, seq as u64)?;
        }
        if op == 2 {
            let t = &self.scope.config.targets[uid];
            let grant = t.changes.get(phase).ok_or("DISPATCH_CHANGE")?;
            let expected = if phase == 0 {
                &t.initial
            } else {
                &t.changes[0].candidate
            };
            let operation = field(a, "operation")?;
            need(
                component(operation, "existingedit")
                    && self.operations.insert(operation.to_owned())
                    && a["version"] == phase + 1
                    && a["expected_sha256"] == expected.as_str()
                    && a["candidate"] == grant.candidate
                    && a["start_utf16"] == grant.start
                    && a["end_utf16"] == grant.stop
                    && a["replacementSha256"] == grant.replacement,
                "DISPATCH_GRANT",
            )?;
            pinned(&self.scope.platform, PLATFORM, 16 * M)?;
            sources::check(&self.scope)?;
            let reserve = witness(&self.scope, a, self.operations.len(), "reserve")?;
            need(
                self.capture.take().is_some_and(|(key, time)| {
                    key == uid && time.elapsed() < Duration::from_secs(60)
                }),
                "DISPATCH_STALE",
            )?;
            self.pending = Some((a.clone(), reserve));
        }
        let proof =
            json!({"id":job["id"],"request":request,"frame":a["frame"],"pending":a["pending"]});
        let permit = permit(
            &self.scope.pin,
            self.lease.as_deref().ok_or("DISPATCH_LEASE")?,
            &proof,
            &row,
        );
        Ok(permit)
    }
    pub(crate) fn accept(&mut self, job: &Value, r: &Value) -> Check<()> {
        let (op, uid, phase) = self.next()?;
        need(
            job["arguments"]["uid"] == uid
                && r["sourceWrites"] == u32::from(op == 2)
                && (r["code"] == 0 || op == 4 && r["code"] == 101),
            "DISPATCH_ACK",
        )?;
        if op <= 2 || op == 5 {
            if op == 5 {
                let revision = self.scope.compiler.ok_or("COMPILER_SCOPE")?;
                need(
                    revision.phase() == phase
                        && revision.flags(number(&r["beforeFlags"])?, number(&r["afterFlags"])?),
                    "COMPILER_FLAGS",
                )?;
            }
            let t = &self.scope.config.targets[uid];
            let i = phase + usize::from(op == 2);
            let expected = if i == 0 {
                &t.initial
            } else {
                &t.changes.get(i - 1).ok_or("DISPATCH_PHASE")?.candidate
            };
            need(
                r["sourceSha256"] == expected.as_str() && r["captureVersion"] == phase + 1,
                "DISPATCH_CAPTURE",
            )?;
        }
        self.capture = (op == 1).then(|| (uid.to_owned(), Instant::now()));
        if op == 4 {
            self.opens += 1;
            self.opened = r["code"] == 0;
        }
        if op == 3 {
            self.lease = None;
        }
        self.sequence += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn changing_bytes_and_rehashing_cannot_redirect_a_request() {
        let nonce = "1".repeat(32);
        let uid = "a".repeat(36);
        let prior = "b".repeat(64);
        let guid = "c".repeat(36);
        let wire =
            json!({"adapter_id":8,"class_uuid":guid,"property_uuid":guid,"parent_uuid":guid});
        let mut a = json!({"sequence":8,"uid":uid,"version":1,"start_utf16":7,"end_utf16":9,
 "expected_sha256":prior,"replacementSha256":sha256("Я".as_bytes())});
        let mut raw = vec![0; LEN];
        for (i, n) in [
            LEN as u32, 0x31454441, 2, 2, 8, 1, 7, 9, 1, 0, 0, 0, 0, 0, 1, 15000,
        ]
        .into_iter()
        .enumerate()
        {
            raw[i * 4..i * 4 + 4].copy_from_slice(&n.to_le_bytes());
        }
        raw[64..96].copy_from_slice(nonce.as_bytes());
        raw[END] = 8;
        for (i, text) in [
            (96, uid.as_str()),
            (170, &prior),
            (300, "Я"),
            (END + 4, &guid),
            (END + 76, &guid),
            (END + 148, &guid),
        ] {
            for (b, x) in raw[i..]
                .iter_mut()
                .zip(text.encode_utf16().flat_map(u16::to_le_bytes))
            {
                *b = x;
            }
        }
        let mut check = |bytes: &[u8]| {
            a["frame"] = json!(sha256(bytes));
            let line = format!(
                "{{\"action\":\"exchange\",\"packet\":\"{}\"}}\n",
                STANDARD.encode(bytes)
            );
            inspect(line.as_bytes(), &nonce, 2, &a, &wire, 0)
        };
        assert!(check(&raw).is_ok());
        for i in [
            0,
            4,
            8,
            12,
            16,
            20,
            24,
            28,
            32,
            35,
            36,
            56,
            60,
            64,
            96,
            168,
            170,
            298,
            300,
            302,
            END - 1,
            END,
            END + 4,
            END + 76,
            END + 148,
            LEN - 1,
        ] {
            raw[i] ^= 1;
            assert!(check(&raw).is_err(), "offset {i}");
            raw[i] ^= 1;
        }
    }
}
