//! Live module operations for an explicitly bound artificial editor.
//! The durable owner is the only writer. The server independently checks text,
//! native receipts, exact permissions and that no Save or DB update occurred.
pub(crate) mod identity;
pub(crate) mod live;
use crate::{
    journal::{Intent, Journal},
    owner::{Channel, Settings},
    profile::hex,
    resource::{Check, need},
};
use designer_mcp::{Capture, sha256};
use rmcp::model::{Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
};

pub(crate) const ATTACH: &str = "attach_existing_designer";
pub(crate) const READ: &str = "read_existing_module";
pub(crate) const EDIT: &str = "replace_existing_module_text";
pub(crate) const DETACH: &str = "disconnect_existing_designer";
pub(crate) const COMPILE: &str = "compile_common_module";
pub const TOOLS: [&str; 4] = [ATTACH, READ, EDIT, DETACH];

pub fn tool(name: &str) -> Option<Tool> {
    if name == COMPILE {
        let schema = json!({"type":"object","properties":{
            "objectUuid":{"type":"string","format":"uuid"},"expectedSourceSha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
            "context":{"type":"string","const":"Server"},"nocache":{"type":"boolean","const":true}},
            "required":["objectUuid","expectedSourceSha256","context","nocache"],"additionalProperties":false});
        return Some(Tool::new(COMPILE,"Check the pinned server module at the revision selected by the owned fixture. One compiler attempt. Unsaved changes may remain even when the editor clears its dirty flag.",schema.as_object()?.clone()).with_annotations(ToolAnnotations::new().read_only(false).destructive(false).idempotent(false).open_world(false)));
    }
    let (name, description) = match name {
        ATTACH => (
            ATTACH,
            "Connect only to the artificial Designer process selected at startup.",
        ),
        READ => (
            READ,
            "Capture a bound live module with its exact text hash and UTF-16 line starts.",
        ),
        EDIT => (
            EDIT,
            "Apply one explicitly approved UTF-16 range to a fresh editor capture in RAM only.",
        ),
        DETACH => (
            DETACH,
            "Disconnect without closing Designer, saving or updating the database.",
        ),
        _ => return None,
    };
    let schema: Value =
        serde_json::from_str(include_str!("../../rust-editor/session_schemas.json")).ok()?;
    Some(
        Tool::new(name, description, schema.get(name)?.as_object()?.clone()).with_annotations(
            ToolAnnotations::new()
                .read_only(name == READ)
                .destructive(false)
                .idempotent(false)
                .open_world(false),
        ),
    )
}

struct Snapshot {
    uid: String,
    source: String,
    text: Capture,
    version: u32,
    sequence: u64,
    flags: u32,
}
struct Completed {
    fingerprint: String,
    body: Value,
    journal: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadArgs {
    session_id: String,
    object_uuid: String,
    module_kind: Option<String>,
    expected_class_uuid: Option<String>,
    expected_property_uuid: Option<String>,
    offset: Option<usize>,
    count: Option<usize>,
    expected_sha256: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditArgs {
    session_id: String,
    capture_id: String,
    expected_sha256: String,
    start_utf16: usize,
    end_utf16: usize,
    replacement: String,
    request_key: String,
}
struct PendingEdit {
    uid: String,
    source: String,
    candidate: String,
    replacement: String,
    start: usize,
    stop: usize,
    version: u32,
    flags: u32,
}
#[derive(Default)]
struct State {
    held: bool,
    open_commands: u64,
    compiled: bool,
    dirty: bool,
    sequence: u64,
    session: Option<String>,
    sessions: HashSet<String>,
    captures: HashMap<String, Snapshot>,
    journal: HashMap<String, Completed>,
    steps: HashMap<String, usize>,
    readback: Option<String>,
}
impl State {
    fn step(&self, uid: &str) -> usize {
        self.steps.get(uid).copied().unwrap_or(0)
    }
    fn source<'a>(&self, cfg: &'a Settings, uid: &str) -> Check<&'a str> {
        let t = cfg.targets.get(uid).ok_or("RUST_EDITOR_SCOPE")?;
        Ok(match self.step(uid) {
            0 => &t.initial,
            n => &t.changes.get(n - 1).ok_or("EDITOR_SEQUENCE")?.candidate,
        })
    }
    fn bound(&self, id: &str) -> bool {
        self.session.as_deref() == Some(id)
    }
    fn propose(&self, cfg: &Settings, a: &EditArgs) -> Check<PendingEdit> {
        need(self.bound(&a.session_id), "RUST_EDITOR_SESSION")?;
        need(self.readback.is_none(), "EDITOR_READBACK_REQUIRED")?;
        let cap = self.captures.get(&a.capture_id).ok_or("CAPTURE_EXPIRED")?;
        let uid = &cap.uid;
        need(
            cap.sequence == self.sequence && cap.text.fresh(),
            "CAPTURE_EXPIRED",
        )?;
        need(
            cap.source == self.source(cfg, uid)? && cap.source == a.expected_sha256,
            "BOUND_EDITOR_SOURCE_DRIFT",
        )?;
        let plan = cap
            .text
            .propose(
                &a.expected_sha256,
                cap.version,
                a.start_utf16,
                a.end_utf16,
                &a.replacement,
            )
            .map_err(|_| "EDITOR_RANGE_OR_TEXT")?;
        let grant = cfg.targets[uid]
            .changes
            .get(self.step(uid))
            .ok_or("EDITOR_READ_ONLY")?;
        let replacement = sha256(plan.replacement.as_bytes());
        need(
            plan.candidate_sha256 == grant.candidate
                && grant.start == a.start_utf16
                && grant.stop == a.end_utf16
                && replacement == grant.replacement,
            "LAB_ROUNDTRIP_ONLY",
        )?;
        Ok(PendingEdit {
            uid: uid.clone(),
            source: cap.source.clone(),
            candidate: plan.candidate_sha256,
            replacement,
            start: grant.start,
            stop: grant.stop,
            version: plan.expected_version,
            flags: cap.flags,
        })
    }
    fn accept_capture(
        &mut self,
        cfg: &Settings,
        a: &ReadArgs,
        mut body: Value,
        native: &Value,
        source: Option<String>,
    ) -> Check<Value> {
        let uid = &a.object_uuid;
        let t = cfg.targets.get(uid).ok_or("TARGET")?;
        let digest = self.source(cfg, uid)?.to_owned();
        let id = body["capture_id"].as_str().ok_or("CAPTURE")?.to_owned();
        need(
            body["status"] == "captured"
                && body["session_id"] == a.session_id
                && body["object_uuid"] == *uid
                && body["module_kind"] == t.kind
                && body["class_uuid"] == t.wire["class_uuid"]
                && body["property_uuid"] == t.wire["property_uuid"]
                && body["parent_uuid"] == t.wire["parent_uuid"]
                && body["form_type"] == t.form_type
                && body["source_domain"] == "editor_live"
                && body["sha256"] == digest
                && body["offset"] == 0
                && hex(&id, 32)
                && !self.captures.contains_key(&id),
            "CAPTURE",
        )?;
        let flags = u32_field(native, "beforeFlags")?;
        let version = u32_field(native, "captureVersion")?;
        need(
            native["objectUuid"] == *uid
                && native["target"] == t.wire
                && native["sourceSha256"] == digest
                && native["afterFlags"] == flags
                && body["dirty"] == (flags & 4 != 0)
                && body["writable"] == (flags & 32 != 0 && flags & 16 == 0),
            "CAPTURE_FLAGS",
        )?;
        // The private binary response preserves CR, LF and CRLF, including
        // separators outside the public page. Never reconstruct it from lines.
        let metadata_only = body.get("pageSource").is_some();
        if metadata_only {
            need(
                source.is_some()
                    && body["pageSource"] == "rust"
                    && ["lines", "line_start_utf16", "total_lines"]
                        .iter()
                        .all(|k| body.get(*k).is_none()),
                "CAPTURE_PAGE_SOURCE",
            )?;
        }
        let text = if let Some(raw) = source {
            raw
        } else {
            let lines = body["lines"].as_array().ok_or("CAPTURE_LINES")?;
            need(
                lines.len() <= 120 && body["total_lines"] == lines.len(),
                "COMPLETE_CAPTURE_REQUIRED",
            )?;
            lines
                .iter()
                .map(|s| s.as_str().ok_or("LINE"))
                .collect::<Check<Vec<_>>>()?
                .join("\n")
        };
        let text = Capture::from_verified_reply(text, &digest, version, flags)
            .map_err(|_| "CAPTURE_DIGEST")?;
        if !metadata_only {
            let page = text.page(0, 120, None).map_err(|_| "CAPTURE_BOUND")?;
            need(
                body["lines"] == json!(page.lines)
                    && body["line_start_utf16"] == json!(page.line_start_utf16)
                    && body["total_lines"] == page.total_lines,
                "CAPTURE_POSITIONS",
            )?;
        }
        let offset = a.offset.unwrap_or(0);
        let slice = text
            .page(offset, a.count.unwrap_or(100), a.expected_sha256.as_deref())
            .map_err(|_| "CAPTURE_PAGE")?;
        // Only the documented capture properties may reach MCP.
        body.as_object_mut().ok_or("CAPTURE")?.retain(|name, _| {
            matches!(
                name.as_str(),
                "status"
                    | "session_id"
                    | "object_uuid"
                    | "module_kind"
                    | "class_uuid"
                    | "property_uuid"
                    | "parent_uuid"
                    | "form_type"
                    | "source_domain"
                    | "sha256"
                    | "capture_id"
                    | "dirty"
                    | "writable"
                    | "session_may_have_unsaved_changes"
            )
        });
        body["total_lines"] = json!(slice.total_lines);
        body["lines"] = json!(slice.lines);
        body["line_start_utf16"] = json!(slice.line_start_utf16);
        body["offset"] = json!(offset);
        self.dirty |= text.dirty();
        self.captures.insert(
            id,
            Snapshot {
                uid: uid.clone(),
                source: digest,
                text,
                version,
                sequence: self.sequence,
                flags,
            },
        );
        self.readback = None;
        Ok(body)
    }
    fn hold(&mut self) -> Value {
        self.held = true;
        self.dirty = true;
        json!({"status":"unknown","code":"RUST_EDITOR_REVIEW_REQUIRED","resultKnown":false,
        "resourcesReleased":false,"automaticRetry":false,"session_may_have_unsaved_changes":true})
    }
}
fn u32_field(row: &Value, key: &str) -> Check<u32> {
    row[key]
        .as_u64()
        .and_then(|n| n.try_into().ok())
        .ok_or("NATIVE_FIELD")
}
fn verify_edit(cfg: &Settings, edit: &PendingEdit, body: &Value, native: &Value) -> Check<()> {
    need(
        body["status"] == "applied"
            && body["resultKnown"] == true
            && body["sourceWrites"] == 1
            && body["native_code"] == 0
            && body["configurationSaves"] == 0
            && body["databaseUpdates"] == 0
            && body.get("replayed").is_none_or(|v| v == false)
            && body["sha256"] == edit.candidate
            && body["operation_id"]
                .as_str()
                .and_then(|s| s.strip_prefix("existingedit"))
                .is_some_and(|s| hex(s, 32)),
        "EDIT_RESPONSE",
    )?;
    need(
        native["objectUuid"] == edit.uid
            && native["target"] == cfg.targets[&edit.uid].wire
            && native["sourceSha256"] == edit.candidate
            && native["expectedSha256"] == edit.source
            && native["replacementSha256"] == edit.replacement
            && native["captureVersion"] == edit.version
            && native["startUtf16"] == edit.start
            && native["endUtf16"] == edit.stop
            && native["beforeFlags"] == edit.flags
            && matches!(u32_field(native, "afterFlags")?, 32 | 36),
        "EDIT_ACK",
    )
}

pub struct Editor {
    live: Option<live::Bank>,
    log: Journal,
    cfg: Settings,
    owner: Channel,
    state: State,
}
impl Editor {
    pub fn open(args: &[OsString]) -> Check<(Self, Option<crate::session::bootstrap::Supervisor>)> {
        let (mut live, args) = if args.first().is_some_and(|s| s == "--live-modules") {
            let (bank, rest) = live::Bank::open(&args[1..])?;
            (Some(bank), rest)
        } else {
            (None, args)
        };
        let (owner, cfg, supervisor) = Channel::open(args)?;
        if let Some(bank) = &mut live {
            bank.direct_terminal = owner.live_terminal().is_some();
        }
        let log = owner.create_journal(&cfg)?;
        Ok((Self {
            live,
            log,
            cfg,
            owner,
            state: State::default(),
        }, supervisor))
    }
    pub fn compiler(&self) -> bool {
        self.owner.compiler().is_some()
    }
    fn compiler_read(&mut self, uid: &str, digest: &str, version: usize, flags: u32) -> Check<()> {
        let args = json!({"session_id":self.state.session,"object_uuid":uid,"module_kind":"CommonModule","count":120,"expected_sha256":digest});
        self.checked(READ, &args)?;
        let native = self.next(1)?;
        let source = self
            .owner
            .take_source(self.state.sequence)?
            .ok_or("COMPILER_READ")?;
        need(
            native["objectUuid"] == uid
                && native["sourceSha256"] == digest
                && sha256(source.as_bytes()) == digest
                && native["target"] == self.cfg.targets[uid].wire
                && native["beforeFlags"] == flags
                && native["afterFlags"] == flags
                && native["captureVersion"] == version
                && native["sourceWrites"] == 0,
            "COMPILER_SOURCE",
        )
    }
    fn compile(&mut self, a: &Value, sent: &mut bool) -> Check<Value> {
        let uid = self
            .owner
            .compiler()
            .and_then(|v| v.compiler_uid())
            .ok_or("COMPILER_DISABLED")?
            .to_owned();
        let revision = self
            .owner
            .compiler()
            .and_then(|v| v.compiler_revision())
            .ok_or("COMPILER_DISABLED")?;
        let phase = revision.phase();
        let digest = self.state.source(&self.cfg, &uid)?.to_owned();
        need(
            self.state.session.is_some()
                && self.state.sessions.len() == phase + 1
                && !self.state.compiled
                && self.state.dirty == (phase == 1)
                && self
                    .cfg
                    .targets
                    .keys()
                    .all(|id| self.state.step(id) == phase)
                && self.state.readback.is_none()
                && self.state.captures.is_empty()
                && revision.allowed_sequence(self.state.sequence + 2),
            "COMPILER_SESSION",
        )?;
        need(
            a["expectedSourceSha256"] == digest,
            "COMMON_MODULE_SOURCE_DRIFT",
        )?;
        need(
            a == &json!({"objectUuid":uid,"expectedSourceSha256":digest,"context":"Server","nocache":true}),
            "COMPILER_ARGUMENTS",
        )?;
        *sent = true;
        self.compiler_read(&uid, &digest, phase + 1, revision.before())?;
        let n = self.state.sequence + 1;
        let prefix = self
            .owner
            .compiler()
            .ok_or("COMPILER_DISABLED")?
            .start_compile(n)?;
        self.checked(
            COMPILE,
            &json!({"object_uuid":uid,"expected_sha256":digest,"version":phase+1}),
        )?;
        let native = self.next(5)?;
        let after = u32_field(&native, "afterFlags")?;
        need(
            native["objectUuid"] == uid
                && native["sourceSha256"] == digest
                && native["expectedSha256"] == digest
                && native["captureVersion"] == phase + 1
                && native["sourceWrites"] == 0
                && native["target"] == self.cfg.targets[&uid].wire
                && revision.flags(u32_field(&native, "beforeFlags")?, after),
            "COMPILER_RESULT",
        )?;
        self.compiler_read(&uid, &digest, phase + 1, after)?;
        let answer = self
            .owner
            .compiler()
            .ok_or("COMPILER_DISABLED")?
            .finish_compile(n, &prefix, after)?;
        self.state.compiled = true;
        Ok(answer)
    }
    pub fn status(&self) -> Value {
        json!({"configured":true,"attached":self.state.session.is_some(),"needs_review":self.state.held,
        "session_may_have_unsaved_changes":self.state.dirty,"save_supported":false,
        "requires_readback":self.state.readback.is_some(),"owner_required":true,
        "process_started_by_rust":self.owner.managed(),"journal":self.log.status()})
    }
    fn refuse(&self, code: &str) -> Value {
        json!({"status":"refused","code":code,"sourceWrites":0,"resultKnown":true,
        "automaticRetry":false,"session_may_have_unsaved_changes":self.state.dirty})
    }
    fn next(&mut self, operation: u32) -> Check<Value> {
        let n = self.state.sequence + 1;
        let data = self.owner.receipt(n)?;
        need(
            data["operation"] == operation
                && data["sourceWrites"] == u32::from(operation == 2)
                && (data["code"] == 0 || (operation == 4 && data["code"] == 101)),
            "NATIVE_RESULT",
        )?;
        self.state.sequence = n;
        Ok(data)
    }
    fn checked(&mut self, name: &str, a: &Value) -> Check<Value> {
        self.log.verify()?;
        self.owner.verify(&self.cfg)?;
        let result = self.owner.call(
            name,
            a,
            &self.cfg,
            self.state.sequence + 1,
            self.state.dirty,
        )?;
        self.owner.verify(&self.cfg)?;
        Ok(result)
    }
    pub fn call(&mut self, name: &str, args: Value) -> Result<Value, Value> {
        if live::TOOLS.contains(&name) {
            return self.live_call(name, args);
        }
        if self.state.held {
            return Err(self.state.hold());
        }
        // Pre-dispatch refusals are safe. Once dispatch is possible every missing
        // or contradictory acknowledgement latches this editor until diagnosis.
        let mut dispatched = false;
        let result = self.route(name, args, &mut dispatched);
        if (result.is_ok() && name == DETACH) || (result.is_err() && dispatched) {
            if let Some(bank) = &mut self.live {
                bank.retire();
            }
        }
        match result {
            Ok(mut body) => {
                if body["session_may_have_unsaved_changes"] != self.state.dirty {
                    return Err(self.state.hold());
                }
                body["automaticRetry"] = json!(false);
                Ok(body)
            }
            Err(code) if dispatched => {
                eprintln!("editor verification failed ({code})");
                Err(self.state.hold())
            }
            Err(code) => Err(self.refuse(code)),
        }
    }
    fn route(&mut self, name: &str, args: Value, sent: &mut bool) -> Check<Value> {
        let obj = args.as_object().ok_or("RUST_EDITOR_ARGUMENTS")?;
        need(obj.values().all(|v| !v.is_null()), "RUST_EDITOR_ARGUMENTS")?;
        if !self.state.compiled
            && !matches!(name, ATTACH | COMPILE)
            && self
                .owner
                .compiler()
                .and_then(|v| v.compiler_revision())
                .is_some_and(|r| self.state.sessions.len() > r.phase())
        {
            return Err("COMPILER_REQUIRED");
        }
        match name {
            COMPILE => self.compile(&args, sent),
            ATTACH => {
                need(
                    self.state.session.is_none()
                        && obj.len() == 2
                        && args["process_id"] == self.cfg.pid
                        && args["expected_birth_utc"] == self.cfg.birth,
                    "RUST_EDITOR_IDENTITY",
                )?;
                *sent = true;
                let response = self.checked(name, &args)?;
                let sid = response["session_id"].as_str().ok_or("ATTACH")?;
                need(
                    response["status"] == "connected"
                        && response["native_binding_verified"] == true
                        && response["process_id"] == self.cfg.pid
                        && response["configurationSaves"] == 0
                        && response["databaseUpdates"] == 0
                        && hex(sid, 32)
                        && self.state.sessions.insert(sid.to_string()),
                    "ATTACH",
                )?;
                if self.state.sequence == 0 {
                    for _ in 0..10 {
                        self.log.verify()?;
                        self.owner.open_common(&self.cfg, self.state.sequence + 1)?;
                        let open = self.next(4)?;
                        if open["code"] == 0 {
                            self.state.open_commands = self.state.sequence;
                            self.state.session = Some(sid.into());
                            return Ok(response);
                        }
                    }
                    return Err("NOT_OPEN");
                }
                self.state.session = Some(sid.into());
                Ok(response)
            }
            READ => {
                let a: ReadArgs =
                    serde_json::from_value(args).map_err(|_| "RUST_EDITOR_ARGUMENTS")?;
                need(self.state.bound(&a.session_id), "RUST_EDITOR_SESSION")?;
                let uid = &a.object_uuid;
                let t = self.cfg.targets.get(uid).ok_or("RUST_EDITOR_SCOPE")?;
                need(
                    a.module_kind.as_ref().is_none_or(|v| v == &t.kind)
                        && a.expected_class_uuid
                            .as_ref()
                            .is_none_or(|v| t.wire["class_uuid"] == *v)
                        && a.expected_property_uuid
                            .as_ref()
                            .is_none_or(|v| t.wire["property_uuid"] == *v)
                        && self.state.readback.as_ref().is_none_or(|v| v == uid),
                    "RUST_EDITOR_SCOPE",
                )?;
                let expected = self.state.source(&self.cfg, uid)?;
                need(
                    (1..=120).contains(&a.count.unwrap_or(100))
                        && (a.offset.unwrap_or(0) == 0 || a.expected_sha256.is_some())
                        && a.expected_sha256.as_deref().is_none_or(|h| h == expected),
                    "SOURCE_CHANGED",
                )?;
                self.state.captures.retain(|_, c| c.text.fresh());
                need(self.state.captures.len() < 32, "CAPTURE_BOUND")?;
                let request = json!({"session_id":a.session_id,"object_uuid":uid,"module_kind":t.kind,"count":120,"expected_sha256":expected});
                *sent = true;
                let body = self.checked(READ, &request)?;
                let native = self.next(1)?;
                let confirming = self.state.readback.is_some();
                let source = self.owner.take_source(self.state.sequence)?;
                let captured = self
                    .state
                    .accept_capture(&self.cfg, &a, body, &native, source)?;
                if confirming {
                    need(
                        captured["session_may_have_unsaved_changes"] == self.state.dirty,
                        "WARNING",
                    )?;
                    self.log.confirm(
                        self.state.sequence,
                        uid,
                        captured["sha256"].as_str().ok_or("CAPTURE_DIGEST")?,
                        &sha256(native.to_string().as_bytes()),
                    )?;
                }
                Ok(captured)
            }
            EDIT => {
                let a: EditArgs =
                    serde_json::from_value(args.clone()).map_err(|_| "RUST_EDITOR_ARGUMENTS")?;
                need(
                    hex(&a.request_key, 32) && self.state.bound(&a.session_id),
                    "RUST_EDITOR_ARGUMENTS",
                )?;
                let fingerprint =
                    sha256(&serde_json::to_vec(&args).map_err(|_| "RUST_EDITOR_ARGUMENTS")?);
                if let Some(done) = self.state.journal.get(&a.request_key) {
                    need(
                        done.fingerprint == fingerprint,
                        "BOUND_EDITOR_REQUEST_CONFLICT",
                    )?;
                    *sent = true;
                    self.log.verify()?;
                    self.owner.verify(&self.cfg)?;
                    need(
                        self.owner.journal(&a.request_key, &done.body)? == done.journal,
                        "REPLAY_DRIFT",
                    )?;
                    let mut copy = done.body.clone();
                    copy["replayed"] = json!(true);
                    return Ok(copy);
                }
                let edit = self.state.propose(&self.cfg, &a)?;
                *sent = true;
                let prior = self.owner.receipt(self.state.sequence)?;
                need(
                    prior["operation"] == 1
                        && prior["objectUuid"] == edit.uid
                        && prior["captureVersion"] == edit.version
                        && prior["sourceSha256"] == edit.source
                        && prior["afterFlags"] == edit.flags
                        && prior["target"] == self.cfg.targets[&edit.uid].wire,
                    "SOURCE_DRIFT",
                )?;
                let intent = Intent {
                    key: a.request_key.clone(),
                    fingerprint: fingerprint.clone(),
                    uid: edit.uid.clone(),
                    sequence: self.state.sequence + 1,
                    version: edit.version,
                    flags: edit.flags,
                    expected: edit.source.clone(),
                    candidate: edit.candidate.clone(),
                    start: edit.start,
                    stop: edit.stop,
                    replacement: edit.replacement.clone(),
                };
                self.log.reserve(intent.clone())?;
                self.owner
                    .claim(&self.cfg, &intent, a.replacement.encode_utf16().count())?;
                let body = self.checked(EDIT, &args)?;
                let native = self.next(2)?;
                verify_edit(&self.cfg, &edit, &body, &native)?;
                need(
                    !self
                        .state
                        .journal
                        .values()
                        .any(|entry| entry.body["operation_id"] == body["operation_id"]),
                    "DUPLICATE_OPERATION",
                )?;
                need(body["session_may_have_unsaved_changes"] == true, "WARNING")?;
                self.owner.finish_response(&a.request_key, &body)?;
                let journal = self.owner.journal(&a.request_key, &body)?;
                self.owner.complete(
                    &a.request_key,
                    body["operation_id"].as_str().ok_or("EDIT_ID")?,
                    &journal,
                )?;
                self.log.acknowledge(
                    &a.request_key,
                    self.state.sequence,
                    body["operation_id"].as_str().ok_or("EDIT_ID")?,
                    &journal,
                    &sha256(native.to_string().as_bytes()),
                    self.owner.audit_head()?,
                )?;
                self.state.journal.insert(
                    a.request_key,
                    Completed {
                        fingerprint,
                        body: body.clone(),
                        journal,
                    },
                );
                self.state.dirty = true;
                *self.state.steps.entry(edit.uid.clone()).or_default() += 1;
                self.state.captures.remove(&a.capture_id);
                if let Some(bank) = &mut self.live {
                    bank.mark_edited(&edit.uid);
                }
                self.state.readback = Some(edit.uid);
                Ok(body)
            }
            DETACH => {
                need(
                    obj.len() == 1
                        && args["session_id"]
                            .as_str()
                            .is_some_and(|s| self.state.bound(s)),
                    "RUST_EDITOR_SESSION",
                )?;
                need(self.state.readback.is_none(), "EDITOR_READBACK_REQUIRED")?;
                *sent = true;
                let body = self.checked(DETACH, &args)?;
                self.next(3)?;
                need(
                    body["status"] == "disconnected" && body["originalProcessClosed"] == false,
                    "DETACH",
                )?;
                self.owner.confirm_disconnect()?;
                self.state.session = None;
                self.state.captures.clear();
                Ok(body)
            }
            _ => Err("RUST_EDITOR_TOOL"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "00000000-0000-0000-0000-000000000001";
    fn setup() -> (Settings, State, ReadArgs, Value, Value) {
        let hash = sha256("source".as_bytes());
        let wire = json!({"class_uuid":ID,"property_uuid":ID,"parent_uuid":ID,"adapter_id":1});
        let cfg: Settings = serde_json::from_value(json!({
            "pid":1,"birth":"1","service_pid":2,"service_birth":"2","root":"lab","platform":"test",
            "seal":"","ready":"","owner":"","library":"","targets":{(ID):{
               "kind":"CommonModule","wire":wire,"form_type":null,"initial":hash,"changes":[{
               "start":0,"stop":0,"replacement":sha256(b"//"),"candidate":sha256(b"//source")}]}}
        }))
        .unwrap();
        let state = State {
            session: Some("s".into()),
            sequence: 2,
            ..Default::default()
        };
        let args = serde_json::from_value(json!({"session_id":"s","object_uuid":ID})).unwrap();
        let reply = json!({"status":"captured","session_id":"s","object_uuid":ID,"module_kind":"CommonModule",
            "class_uuid":ID,"property_uuid":ID,"parent_uuid":ID,"form_type":null,
            "source_domain":"editor_live","sha256":hash,"offset":0,"capture_id":"a".repeat(32),
            "dirty":false,"writable":true,"lines":["source"],"total_lines":1,"line_start_utf16":[0]});
        let receipt = json!({"objectUuid":ID,"target":wire,"beforeFlags":32,"afterFlags":32,
            "captureVersion":7,"sourceSha256":hash});
        (cfg, state, args, reply, receipt)
    }

    #[test]
    fn binary_capture_pages_and_edits_beyond_line_120() {
        let (mut cfg, mut state, mut read, mut reply, mut receipt) = setup();
        let prefix = "Я🟢\r\n".repeat(120);
        let raw = format!("{prefix}Последняя\rТест\n");
        let hash = sha256(raw.as_bytes());
        let target = cfg.targets.get_mut(ID).unwrap();
        target.initial = hash.clone();
        target.changes[0].start = 600;
        target.changes[0].stop = 600;
        target.changes[0].candidate = sha256(format!("{prefix}//Последняя\rТест\n").as_bytes());
        reply["sha256"] = json!(hash);
        receipt["sourceSha256"] = json!(hash);
        read.expected_sha256 = Some(hash.clone());
        read.offset = Some(120);
        read.count = Some(2);
        for k in ["lines", "line_start_utf16", "total_lines"] {
            reply.as_object_mut().unwrap().remove(k);
        }
        reply["pageSource"] = json!("rust");
        reply["text"] = json!(raw);
        let body = state
            .accept_capture(&cfg, &read, reply, &receipt, Some(raw))
            .unwrap();
        assert_eq!(body["total_lines"], 123);
        assert_eq!(body["lines"], json!(["Последняя", "Тест"]));
        assert_eq!(body["line_start_utf16"], json!([600, 610]));
        assert_eq!(body["offset"], 120);
        assert!(body.get("pageSource").is_none() && body.get("text").is_none());
        let edit = EditArgs {
            session_id: "s".into(),
            capture_id: "a".repeat(32),
            expected_sha256: hash,
            start_utf16: 600,
            end_utf16: 600,
            replacement: "//".into(),
            request_key: "b".repeat(32),
        };
        state.propose(&cfg, &edit).unwrap();
    }

    #[test]
    fn truncated_preview_must_match_full_source_and_positions() {
        let (mut cfg, mut state, read, mut reply, mut receipt) = setup();
        let line = "я".repeat(100);
        let raw = format!("{line}\r\n").repeat(150);
        let hash = sha256(raw.as_bytes());
        cfg.targets.get_mut(ID).unwrap().initial = hash.clone();
        reply["sha256"] = json!(hash);
        receipt["sourceSha256"] = json!(hash);
        reply["total_lines"] = json!(151);
        reply["lines"] = json!(vec![&line; 120]);
        reply["line_start_utf16"] = json!((0..120).map(|i| i * 102).collect::<Vec<_>>());
        let mut bad = reply.clone();
        bad["line_start_utf16"][119] = json!(119 * 101);
        assert_eq!(
            state.accept_capture(&cfg, &read, bad, &receipt, Some(raw.clone())),
            Err("CAPTURE_POSITIONS")
        );
        assert_eq!(
            state.accept_capture(&cfg, &read, reply.clone(), &receipt, None),
            Err("COMPLETE_CAPTURE_REQUIRED")
        );
        assert_eq!(
            state.accept_capture(
                &cfg,
                &read,
                reply.clone(),
                &receipt,
                Some(raw.replace("\r\n", "\n"))
            ),
            Err("CAPTURE_DIGEST")
        );
        assert!(state.captures.is_empty());
        let page = state
            .accept_capture(&cfg, &read, reply, &receipt, Some(raw))
            .unwrap();
        assert_eq!(page["lines"].as_array().unwrap().len(), 100);
        assert_eq!(page["total_lines"], 151);
    }

    #[test]
    fn raw_page_cannot_be_forged_by_owner_fields() {
        let (cfg, mut state, read, mut reply, receipt) = setup();
        reply["pageSource"] = json!("rust");
        assert_eq!(
            state.accept_capture(&cfg, &read, reply.clone(), &receipt, Some("source".into())),
            Err("CAPTURE_PAGE_SOURCE")
        );
        for k in ["lines", "line_start_utf16", "total_lines"] {
            reply.as_object_mut().unwrap().remove(k);
        }
        assert_eq!(
            state.accept_capture(&cfg, &read, reply, &receipt, None),
            Err("CAPTURE_PAGE_SOURCE")
        );
        assert!(state.captures.is_empty());
    }

    #[test]
    fn mismatched_capture_never_becomes_writable() {
        let (cfg, mut state, args, reply, receipt) = setup();
        for (field, bad) in [
            ("lines", json!(["other"])),
            ("line_start_utf16", json!([1])),
            ("total_lines", json!(2)),
            ("dirty", json!(true)),
            ("property_uuid", json!("foreign")),
            ("session_id", json!("foreign")),
            ("writable", json!(false)),
        ] {
            let mut row = reply.clone();
            row[field] = bad;
            assert!(
                state
                    .accept_capture(&cfg, &args, row, &receipt, None)
                    .is_err(),
                "{field}"
            );
        }
        let mut bad = receipt;
        bad["target"]["adapter_id"] = json!(2);
        assert!(
            state
                .accept_capture(&cfg, &args, reply, &bad, None)
                .is_err()
        );
        assert!(state.captures.is_empty());
    }

    #[test]
    fn only_current_capture_and_exact_grant_can_change_text() {
        let (cfg, mut state, read, reply, receipt) = setup();
        state
            .accept_capture(&cfg, &read, reply, &receipt, None)
            .unwrap();
        let mut edit = EditArgs {
            session_id: "s".into(),
            capture_id: "a".repeat(32),
            expected_sha256: sha256(b"source"),
            start_utf16: 0,
            end_utf16: 0,
            replacement: "//".into(),
            request_key: "b".repeat(32),
        };
        assert_eq!(
            state.propose(&cfg, &edit).unwrap().candidate,
            sha256(b"//source")
        );
        edit.replacement = "other".into();
        assert_eq!(state.propose(&cfg, &edit).err(), Some("LAB_ROUNDTRIP_ONLY"));
        edit.replacement = "//".into();
        edit.session_id = "another".into();
        assert_eq!(
            state.propose(&cfg, &edit).err(),
            Some("RUST_EDITOR_SESSION")
        );
        edit.session_id = "s".into();
        state.readback = Some(ID.into());
        assert_eq!(
            state.propose(&cfg, &edit).err(),
            Some("EDITOR_READBACK_REQUIRED")
        );
        state.readback = None;
        state.sequence += 1;
        assert_eq!(state.propose(&cfg, &edit).err(), Some("CAPTURE_EXPIRED"));
    }

    #[test]
    fn save_or_wrong_receipt_invalidates_success() {
        let (cfg, mut state, read, reply, receipt) = setup();
        state
            .accept_capture(&cfg, &read, reply, &receipt, None)
            .unwrap();
        let edit = state
            .propose(
                &cfg,
                &EditArgs {
                    session_id: "s".into(),
                    capture_id: "a".repeat(32),
                    expected_sha256: sha256(b"source"),
                    start_utf16: 0,
                    end_utf16: 0,
                    replacement: "//".into(),
                    request_key: "b".repeat(32),
                },
            )
            .unwrap();
        let body = json!({"status":"applied","resultKnown":true,"sourceWrites":1,"native_code":0,
            "configurationSaves":0,"databaseUpdates":0,"sha256":edit.candidate,
            "operation_id":format!("existingedit{}","b".repeat(32))});
        let native = json!({"objectUuid":ID,"target":cfg.targets[ID].wire,"sourceSha256":edit.candidate,
            "expectedSha256":edit.source,"replacementSha256":edit.replacement,"captureVersion":7,
            "startUtf16":0,"endUtf16":0,"beforeFlags":32,"afterFlags":36});
        verify_edit(&cfg, &edit, &body, &native).unwrap();
        for key in ["configurationSaves", "databaseUpdates", "native_code"] {
            let mut bad = body.clone();
            bad[key] = json!(1);
            assert!(verify_edit(&cfg, &edit, &bad, &native).is_err());
        }
        for key in [
            "objectUuid",
            "target",
            "sourceSha256",
            "replacementSha256",
            "beforeFlags",
            "captureVersion",
            "endUtf16",
        ] {
            let mut bad = native.clone();
            bad[key] = Value::Null;
            assert!(verify_edit(&cfg, &edit, &body, &bad).is_err());
        }
    }

    #[test]
    fn review_latch_preserves_uncertainty() {
        let mut state = State::default();
        let first = state.hold();
        assert!(state.held && state.dirty);
        assert_eq!(first["resultKnown"], false);
        assert_eq!(first["resourcesReleased"], false);
        assert_eq!(first["automaticRetry"], false);
        assert_eq!(state.hold(), first);
    }
}
