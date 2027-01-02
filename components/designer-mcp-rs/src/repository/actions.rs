//! Explicit, separately permitted operations on one new artificial pair.
//! A durable, exclusive claim precedes every launch. Nothing resumes an incomplete job.
use super::*;
pub(crate) mod latest;
use crate::{
    owner::Process,
    profile::{bounded, single_file},
    session::{after, exact_files, launch_in, persist, prepare::directory},
};
use designer_mcp::sha256;
use rmcp::model::{Tool, ToolAnnotations};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Write,
    os::windows::io::{AsRawHandle, IntoRawHandle},
};
use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::Threading::{GetExitCodeProcess, WaitForSingleObject},
};

mod change;
mod form;
mod receive;
mod review;
use receive::Peer;
pub(crate) const GET: &str = "get_repository_module";
use change::Change;
pub(crate) const SAVE: &str = "save_repository_module";
pub(crate) const COMMIT: &str = "commit_repository_module";
pub(crate) const LOCK: &str = "capture_repository_object";
pub(crate) const RELEASE: &str = "release_repository_object";
pub(crate) const STATUS: &str = "operation_status";
const ARG: &str = "REPOSITORY_ACTION_ARGUMENTS";
const SCOPE: &str = "REPOSITORY_ACTION_SCOPE";
pub(crate) const UNKNOWN: &str = "REPOSITORY_ACTION_UNKNOWN";
const SOURCE: &str = "REPOSITORY_SOURCE_DRIFT";
const PRIOR: &str = "REPOSITORY_PRIOR_CAPTURE";
const MODULE: &str = "0fe48980-252d-11d6-a3c7-0050bae0a776";
const DOCUMENT: &str = "061d872a-5787-460e-95ac-ed74ea3a3e84";

pub(crate) fn tool(name: &str) -> Option<Tool> {
    action_schema(name, false)
}
fn action_schema(name:&str, reviewed:bool)->Option<Tool> {
    let yes = json!({"type":"boolean","const":true});
    let id = json!({"type":"string","pattern":"^[a-f0-9]{32}$"});
    let oid = json!({"type":"string","format":"uuid"});
    let (key, mut help, mut props) = match name {
        LOCK => (
            LOCK,
            "Capture one pinned free module on the closed artificial pair. One attempt only.",
            json!({"objectUuid":oid,"operationId":id,"confirmedCapturePermission":yes}),
        ),
        RELEASE => (
            RELEASE,
            "Release only this pair's verified unchanged capture. One attempt only.",
            json!({"objectUuid":oid,"operationId":id,"captureReceipt":{"type":"string","pattern":"^[a-f0-9]{64}$"},"confirmedReleasePermission":yes}),
        ),
        SAVE => (
            SAVE,
            "Save exactly one prepared BSL module after a verified capture. No database update or commit.",
            json!({"operationId":id,"objectUuid":oid,"captureReceipt":{"type":"string","pattern":"^[a-f0-9]{64}$"},"sourceSha256":{"type":"string","pattern":"^[a-f0-9]{64}$"},"confirmedDeployPermission":yes}),
        ),
        COMMIT => (
            COMMIT,
            "Commit exactly the verified saved module to this artificial repository. Separate explicit authorization required.",
            json!({"operationId":id,"objectUuid":oid,"saveReceipt":{"type":"string","pattern":"^[a-f0-9]{64}$"},"comment":{"type":"string","minLength":1,"maxLength":120},"confirmedRepositoryCommitPermission":yes}),
        ),
        GET => (
            GET,
            "Get only the verified revision into the pinned peer. Its previous saved module must still match. No DB update.",
            json!({"operationId":id,"objectUuid":oid,"commitReceipt":{"type":"string","pattern":"^[a-f0-9]{64}$"},"version":{"type":"integer","const":2},"confirmedGetPermission":yes}),
        ),
        STATUS => (
            STATUS,
            "Verify an existing historical action receipt without launching Designer.",
            json!({"operationId":id}),
        ),
        _ => return None,
    };
    if reviewed && matches!(name, LOCK | SAVE | COMMIT | GET) {
        props["planFingerprint"]=json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
        help=match name {
            LOCK=>"Capture the reviewed form only. The report must remain free.",
            SAVE=>"Save the reviewed form layout and module after capture. No database update or commit.",
            COMMIT=>"Commit only the reviewed form with separate permission and its verified save receipt.",
            GET=>"Receive only the verified form revision in the bound peer. No database update.",
            _=>return None,
        };
    }
    let required = props.as_object()?.keys().collect::<Vec<_>>();
    let schema = json!({"type":"object","properties":props,"required":required,"additionalProperties":false});
    Some(
        Tool::new(key, help, schema.as_object()?.clone()).with_annotations(
            ToolAnnotations::new()
                .read_only(key == STATUS)
                .destructive(key != STATUS)
                .idempotent(key == STATUS)
                .open_world(false),
        ),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Plan {
    pub(super) login: String,
    #[serde(default)]
    module: String,
    #[serde(default)]
    document: String,
    pub(super) managed_report_form: Option<form::Form>,
    lock_id: String,
    #[serde(default)]
    release_id: String,
    pub(super) change: Option<Change>,
    receive: Option<Peer>,
    baseline: BTreeMap<String, String>,
}
fn identifier(v: &str) -> bool {
    let mut chars = v.chars();
    v.len() <= 100
        && chars.next().is_some_and(|c| c == '_' || c.is_alphabetic())
        && chars.all(|c| c == '_' || c.is_alphanumeric())
}
fn paths(module: &str, document: &str) -> [String; 4] {
    [
        format!("CommonModules/{module}.xml"),
        format!("CommonModules/{module}/Ext/Module.bsl"),
        format!("Documents/{document}.xml"),
        format!("Documents/{document}/Ext/ObjectModule.bsl"),
    ]
}
impl Plan {
    pub(super) fn validate(&self, p: &Settings) -> Check<()> {
        need(
            p.client == "database"
                && p.targets.iter().all(|t| t.version == 1)
                && identifier(&self.login)
                && hex(&self.lock_id, 32)
                && (self.change.is_some() || hex(&self.release_id, 32))
                && self.lock_id != self.release_id,
            SCOPE,
        )?;
        if let Some(form) = &self.managed_report_form {
            form.validate(self, p)?;
        } else {
            need(p.targets[0].class_uuid == MODULE
                && p.targets[1].class_uuid == DOCUMENT
                && identifier(&self.module)
                && identifier(&self.document)
                && self.baseline.len() == 4
                && paths(&self.module, &self.document)
                    .iter()
                    .all(|n| self.baseline.get(n).is_some_and(|v| hex(v, 64))),
                SCOPE,
            )?;
        }
        if let Some(change) = &self.change {
            change.validate(self)?;
        }
        if let Some(peer) = &self.receive {
            peer.validate(self, p)?;
        }
        path(&p.root)?;
        Ok(())
    }
    fn select(&self, write: bool) -> String {
        if let Some(form) = &self.managed_report_form {
            return form.selector(write);
        }
        if write {
            format!(
                "\u{feff}<?xml version=\"1.0\"?><Objects xmlns=\"http://v8.1c.ru/8.3/config/objects\" version=\"1.0\"><Object fullName=\"CommonModule.{}\" includeChildObjects=\"false\"/></Objects>",
                self.module
            )
        } else {
            format!(
                "\u{feff}CommonModule.{}\r\nDocument.{}\r\n",
                self.module, self.document
            )
        }
    }
    fn verify(&self, dir: &Path, p: &Settings) -> Check<()> {
        exact_files(dir, &self.baseline).map_err(|_| SOURCE)?;
        if let Some(form) = &self.managed_report_form {
            return form.verify(dir, self, p);
        }
        let names = paths(&self.module, &self.document);
        for (i, (kind, name)) in [("CommonModule", &self.module), ("Document", &self.document)]
            .into_iter()
            .enumerate()
        {
            let file = &names[i * 2];
            let data = pinned(&dir.join(file), &self.baseline[file], 1048576)?;
            identity(&data, kind, name, &p.targets[i].object_uuid)?;
        }
        Ok(())
    }
}
fn identity(data: &[u8], kind: &str, name: &str, id: &str) -> Check<()> {
    let xml = std::str::from_utf8(data).map_err(|_| SOURCE)?;
    let doc = roxmltree::Document::parse(xml).map_err(|_| SOURCE)?;
    let ns = "http://v8.1c.ru/8.3/MDClasses";
    let top = doc.root_element();
    let mut items = top.children().filter(|n| n.is_element());
    let node = items.next().ok_or(SOURCE)?;
    need(
        top.has_tag_name((ns, "MetaDataObject"))
            && items.next().is_none()
            && node.has_tag_name((ns, kind))
            && node.attribute("uuid") == Some(id),
        SOURCE,
    )?;
    let mut props = node
        .children()
        .filter(|n| n.has_tag_name((ns, "Properties")));
    let mut names = props
        .next()
        .ok_or(SOURCE)?
        .children()
        .filter(|n| n.has_tag_name((ns, "Name")));
    need(
        props.next().is_none()
            && names.next().and_then(|n| n.text()) == Some(name)
            && names.next().is_none(),
        SOURCE,
    )
}
fn path(p: &Path) -> Check<String> {
    let s = p.to_str().ok_or(SCOPE)?;
    need(!s.contains([';', '=', '"', '\r', '\n', '\0']), SCOPE)?;
    Ok(s.into())
}
fn absent(p: &Path) -> Check<bool> {
    match fs::symlink_metadata(p) {
        Ok(_) => {
            local(p)?;
            Ok(false)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        _ => Err(UNKNOWN),
    }
}
fn held(p: &Path) -> Check<File> {
    local(p)?;
    let f = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(p)
        .map_err(|_| SOURCE)?;
    single_file(&f)?;
    Ok(f)
}
fn install(p: &Path, data: &str) -> Check<File> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(p)
        .map_err(|_| UNKNOWN)?;
    single_file(&f)?;
    f.write_all(data.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|_| UNKNOWN)?;
    drop(f);
    let guard = held(p)?;
    need(bounded(p, 4096)? == data.as_bytes(), SOURCE)?;
    Ok(guard)
}
fn load(p: &Path) -> Check<Value> {
    serde_json::from_slice(&bounded(p, 65536)?).map_err(|_| UNKNOWN)
}
fn hash(v: &Value) -> Check<String> {
    Ok(sha256(&serde_json::to_vec(v).map_err(|_| UNKNOWN)?))
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Capture,
    Release,
    Save,
    Commit,
    Get,
}
impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Capture => LOCK,
            Self::Release => RELEASE,
            Self::Save => SAVE,
            Self::Commit => COMMIT,
            Self::Get => GET,
        }
    }
    fn id(self, p: &Plan) -> &str {
        match self {
            Self::Capture => &p.lock_id,
            Self::Release => &p.release_id,
            Self::Save => p.change.as_ref().map_or("", |c| c.save_id.as_str()),
            Self::Commit => p.change.as_ref().map_or("", |c| c.commit_id.as_str()),
            Self::Get => p.receive.as_ref().map_or("", |peer| peer.get_id.as_str()),
        }
    }
    fn version(self, after: bool) -> u64 {
        if self == Self::Get || self == Self::Commit && after {
            2
        } else {
            1
        }
    }
    fn state(self, after: bool) -> &'static str {
        match (self, after) {
            (Self::Get, _) | (Self::Capture, false) | (Self::Release | Self::Commit, true) => {
                "free"
            }
            _ => "owned",
        }
    }
    fn parent(self) -> Option<Self> {
        match self {
            Self::Capture => None,
            Self::Release | Self::Save => Some(Self::Capture),
            Self::Commit => Some(Self::Save),
            Self::Get => Some(Self::Commit),
        }
    }
    fn folder(self, root: &Path) -> PathBuf {
        root.join(match self {
            Self::Capture => "rust-capture",
            Self::Release => "rust-release",
            Self::Save => "rust-save",
            Self::Commit => "rust-commit",
            Self::Get => "rust-get",
        })
    }
    fn args(self, p: &Plan, oid: &str, prior: &Value) -> Value {
        let id = self.id(p);
        let mut args=match self {
            Self::Capture => {
                json!({"operationId":id,"objectUuid":oid,"confirmedCapturePermission":true})
            }
            Self::Release => {
                json!({"operationId":id,"objectUuid":oid,"confirmedReleasePermission":true,"captureReceipt":prior})
            }
            Self::Save => {
                json!({"operationId":id,"objectUuid":oid,"confirmedDeployPermission":true,"captureReceipt":prior,"sourceSha256":p.change.as_ref().map(|c|&c.next_sha256)})
            }
            Self::Commit => {
                json!({"operationId":id,"objectUuid":oid,"confirmedRepositoryCommitPermission":true,"saveReceipt":prior,"comment":p.change.as_ref().map(|c|&c.comment)})
            }
            Self::Get => {
                json!({"operationId":id,"objectUuid":oid,"confirmedGetPermission":true,"commitReceipt":prior,"version":2})
            }
        };
        if let Some(review)=p.review() {
            args["planFingerprint"]=json!(review.plan_fingerprint);
        }
        args
    }
}

fn same_record(a: &Value, b: &Value, key: &str) -> Check<()> {
    let digest = &a[key]["recordSha256"];
    need(
        digest.as_str().is_some_and(|s| hex(s, 64)) && *digest == b[key]["recordSha256"],
        "REPOSITORY_REVISION_CHANGED",
    )
}
struct Job<'a> {
    reader: &'a Reader,
    plan: &'a Plan,
    action: Action,
    dir: PathBuf,
}
impl<'a> Job<'a> {
    fn new(reader: &'a Reader, plan: &'a Plan, action: Action) -> Self {
        Self {
            reader,
            plan,
            action,
            dir: action.folder(&reader.p.root),
        }
    }
    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
    fn intent(&self, prior: &Value) -> Value {
        let p = &self.reader.p;
        json!({"op":self.action.name(),"request":self.action.args(self.plan,&p.targets[0].object_uuid,prior),"authority":self.reader.pin,"version":1,"controlUuid":p.targets[1].object_uuid,"baseline":self.plan.baseline})
    }
    fn state(&self, after: bool) -> Check<Value> {
        let [module, document] = &self.reader.p.targets;
        let target = self
            .reader
            .read_at(&module.object_uuid, Some(self.action.version(after)))?;
        let control = self.reader.read(&document.object_uuid)?;
        let expected = self.action.state(after);
        need(
            target["capture"] == expected,
            if target["capture"] == "foreign" {
                "REPOSITORY_FOREIGN"
            } else {
                "REPOSITORY_CAPTURE_CHANGED"
            },
        )?;
        need(control["capture"] == self.plan.control_state(), "REPOSITORY_CONTROL_CHANGED")?;
        let mut current = json!({"target":target,"control":control});
        if self.action == Action::Get {
            current["pair"] = self.pair(&current, after)?;
            self.check_layers(&current,after)?;
        } else {
            self.reviewed_state(&mut current,after)?;
        }
        if !after && let Some(parent) = self.action.parent() {
            let previous = load(&parent.folder(&self.reader.p.root).join("final.json"))?;
            for key in ["target", "control"] {
                same_record(&current, &previous, key)?;
            }
            if self.plan.change.is_some() || self.plan.managed_report_form.is_some() {
                for k in ["baseHistorySha256", "versionRecordSha256"] {
                    need(
                        current["target"]["history"][k] == previous["target"]["history"][k],
                        "REPOSITORY_HISTORY_CHANGED",
                    )?;
                }
            }
        }
        Ok(current)
    }
    fn selection(&self, write: bool) -> String {
        if write && self.action == Action::Save {
            format!("\u{feff}{}\r\n", self.plan.load_files()[0])
        } else {
            self.plan.select(write)
        }
    }
    fn selector(&self, write: bool) -> PathBuf {
        self.file(if write && self.action == Action::Save {
            "load.txt"
        } else if write {
            "object.xml"
        } else {
            "select.txt"
        })
    }
    fn selectors(&self) -> Check<()> {
        for write in [false, true] {
            need(
                bounded(&self.selector(write), 4096)? == self.selection(write).as_bytes(),
                SOURCE,
            )?;
        }
        Ok(())
    }
    fn command(&self, step: &str) -> Check<Vec<String>> {
        let p = &self.reader.p;
        let stamp = checked(&p.root.join("fixture.json"), &p.fixture_sha256)?;
        let secret = stamp["nonce"]
            .as_str()
            .filter(|s| hex(s, 32))
            .ok_or(SCOPE)?;
        let (client, login) = if self.action == Action::Get {
            ("peer", &self.plan.receive.as_ref().ok_or(SCOPE)?.login)
        } else {
            (p.client.as_str(), &self.plan.login)
        };
        let mut args = vec![
            "DESIGNER".into(),
            "/F".into(),
            path(&p.root.join(client))?,
            "/ConfigurationRepositoryF".into(),
            path(&p.root.join("fixture-repository"))?,
            "/ConfigurationRepositoryN".into(),
            login.clone(),
            "/ConfigurationRepositoryP".into(),
            secret[..10].to_owned(),
        ];
        match step {
            "before" | "after" => args.extend([
                "/DumpConfigToFiles".into(),
                path(&self.file(step))?,
                "-Format".into(),
                "Hierarchical".into(),
                "-ListFile".into(),
                path(&self.selector(false))?,
            ]),
            "write" if self.action == Action::Save => args.extend([
                "/LoadConfigFromFiles".into(),
                path(&self.plan.payload(&p.root)?)?,
                "-ListFile".into(),
                path(&self.selector(true))?,
            ]),
            "write" if self.action == Action::Commit => args.extend([
                "/ConfigurationRepositoryCommit".into(),
                "-Objects".into(),
                path(&self.selector(true))?,
                "-Comment".into(),
                self.plan.change()?.comment.clone(),
            ]),
            "write" if self.action == Action::Get => args.extend([
                "/ConfigurationRepositoryUpdateCfg".into(),
                "-Objects".into(),
                path(&self.selector(true))?,
                "-v".into(),
                self.action.version(true).to_string(),
            ]),
            "write" if matches!(self.action, Action::Capture | Action::Release) => args.extend([
                if self.action == Action::Capture {
                    "/ConfigurationRepositoryLock".into()
                } else {
                    "/ConfigurationRepositoryUnlock".into()
                },
                "-Objects".into(),
                path(&self.selector(true))?,
            ]),
            _ => return Err(SCOPE),
        }
        args.extend([
            "/UseHwLicenses+".into(),
            "/DisableStartupDialogs".into(),
            "/DisableStartupMessages".into(),
            "/DisableUnrecoverableErrorMessage".into(),
            "/Out".into(),
            path(&self.file(&format!("{step}.private.log")))?,
        ]);
        Ok(args)
    }

    fn run(&self, step: &str, intent: &Value) -> Check<()> {
        let p = &self.reader.p;
        let _output = if step != "write" {
            fs::create_dir(self.file(step)).map_err(|_| UNKNOWN)?;
            Some(directory(&self.file(step))?)
        } else {
            None
        };
        let command = self.command(step)?;
        let desc = json!({"phase":step,"intent":hash(intent)?,"selector":sha256(self.selection(step=="write").as_bytes())});
        let tag = self.file(&format!("{step}-intent.json"));
        let pin = persist(&tag, desc)?;
        need(absent(&self.file(&format!("{step}.private.log")))?, UNKNOWN)?;
        self.reader.check()?;
        self.selectors()?;
        self.plan.verify(&p.root.join("saved-baseline"), p)?;
        need(load(&self.file("request.json"))? == *intent, UNKNOWN)?;
        if step == "write" {
            self.check_process("before", intent)?;
            self.check_saved("before")?;
            need(self.intent(&self.prior()?) == *intent, PRIOR)?;
            if self.plan.change.is_some() {
                self.plan.payload(&p.root)?;
            }
            self.plan.guard_review(p, &mut Vec::new())?;
            let current = self.state(false)?;
            need(
                current == load(&self.file("precondition.json"))?,
                "REPOSITORY_PREFLIGHT_DRIFT",
            )?;
        }
        pinned(&tag, &pin, 65536)?;
        let (child, pid, birth) = launch_in(&p.platform_exe, &self.dir, &command, Some(&self.dir))?;
        let info = json!({"pid":pid,"birth":birth,"intent":pin});
        persist(&self.file(&format!("{step}-process.json")), info.clone())?;
        let _owned = Process::open(pid, &birth, Some(&p.platform_exe))?;
        let mut code = 0;
        // SAFETY: this is the owned handle of this exact hidden child, never a PID lookup.
        let known = unsafe {
            WaitForSingleObject(child.as_raw_handle(), 180000) == 0
                && GetExitCodeProcess(child.as_raw_handle(), &mut code) != 0
        };
        // SAFETY: transfer ownership exactly once and check closure even on timeout.
        let closed = unsafe { CloseHandle(child.into_raw_handle()) } != 0;
        need(known && closed, UNKNOWN)?;
        persist(
            &self.file(&format!("{step}-exit.json")),
            json!({"exit":code,"closed":true,"process":hash(&info)?}),
        )?;
        need(code == 0, UNKNOWN)?;
        after::gone(&info)?;
        self.reader.check()?;
        if step != "write" {
            self.check_saved(step)?;
        }
        Ok(())
    }
    fn check_process(&self, step: &str, intent: &Value) -> Check<Value> {
        let expected = json!({"phase":step,"intent":hash(intent)?,"selector":sha256(self.selection(step=="write").as_bytes())});
        let info = load(&self.file(&format!("{step}-process.json")))?;
        let exit = load(&self.file(&format!("{step}-exit.json")))?;
        need(
            load(&self.file(&format!("{step}-intent.json")))? == expected
                && info["intent"] == hash(&expected)?
                && exit == json!({"exit":0,"closed":true,"process":hash(&info)?}),
            UNKNOWN,
        )?;
        after::gone(&info)?;
        Ok(info)
    }
    fn evidence(&self, prior: &Value) -> Check<Value> {
        need(absent(&self.file("review.json"))?, UNKNOWN)?;
        let expected = self.intent(prior);
        need(load(&self.file("request.json"))? == expected, UNKNOWN)?;
        self.selectors()?;
        let mut phases = json!({});
        for phase in ["before", "write", "after"] {
            phases[phase] = self.check_process(phase, &expected)?;
            if phase != "write" {
                self.check_saved(phase)?;
            }
        }
        let mut proof = json!({});
        let before = load(&self.file("precondition.json"))?;
        let post = load(&self.file("postcondition.json"))?;
        for (stage, after) in [
            ("precondition", false),
            ("postcondition", true),
            ("final", true),
        ] {
            let record = load(&self.file(&format!("{stage}.json")))?;
            for (i, key) in ["target", "control"].iter().enumerate() {
                let v = &record[*key];
                let obj = &self.reader.p.targets[i];
                let state = if i == 0 {
                    self.action.state(after)
                } else {
                    self.plan.control_state()
                };
                need(
                    v["capture"] == state
                        && v["objectUuid"] == obj.object_uuid
                        && v["classUuid"] == obj.class_uuid
                        && v["version"]
                            == if i == 0 {
                                self.action.version(after)
                            } else {
                                obj.version
                            }
                        && v["actorVerified"] == true
                        && v["resultKnown"] == true
                        && v["resourcesReleased"] == true,
                    UNKNOWN,
                )?;
            }
            self.check_layers(&record,after)?;
            same_record(&before, &record, "control")?;
            if self.action == Action::Get {
                self.plan.verify_clients(&record["pair"], &record["target"]["history"],
                    &self.reader.p.targets[0].object_uuid, after)?;
            }
            if after {
                same_record(&post, &record, "target")?;
            }
            proof[stage] = hash(&record)?.into();
        }
        let final_state = load(&self.file("final.json"))?;
        self.validate_history(&before, &post, &final_state)?;
        let mut receipt = json!({"action":self.action.name(),"operationId":self.action.id(self.plan),"intentSha256":hash(&expected)?,
 "objectUuid":self.reader.p.targets[0].object_uuid,"capture":self.action.state(true),"version":self.action.version(true),"controlUnchanged":true,
 "sourceVerified":true,"observations":proof,"processes":phases,"status":"verified","resultKnown":true,
 "resourcesReleased":true,"automaticRetry":false,"storedChanges":u8::from(self.action==Action::Commit)});
        if let Some(review)=self.plan.review() {
            receipt["formPlan"]=review.identity();
            if self.action==Action::Save {
                need(post["formLayers"]==final_state["formLayers"],UNKNOWN)?;
            }
        }
        if let Some(next) = &self.plan.change {
            receipt["history"] = final_state["target"]["history"].clone();
            if matches!(self.action, Action::Save | Action::Commit | Action::Get) {
                receipt["sourceSha256"] = json!(next.next_sha256);
            }
        }
        if self.action == Action::Get {
            receipt["pairBefore"] = before["pair"].clone();
            receipt["pairAfter"] = final_state["pair"].clone();
            receipt["updatedDatabase"] = json!(false);
        }
        Ok(receipt)
    }
    fn verified(&self, prior: &Value) -> Check<Value> {
        let mut result = load(&self.file("receipt.json"))?;
        need(result == self.evidence(prior)?, UNKNOWN)?;
        result["receiptSha256"] = hash(&result)?.into();
        Ok(result)
    }
    fn prior(&self) -> Check<Value> {
        let Some(parent) = self.action.parent() else {
            return Ok(Value::Null);
        };
        let job = Job::new(self.reader, self.plan, parent);
        need(
            !absent(&job.dir)?,
            if parent == Action::Commit {
                "REPOSITORY_PRIOR_COMMIT"
            } else if parent == Action::Save {
                "REPOSITORY_PRIOR_SAVE"
            } else {
                PRIOR
            },
        )?;
        let prior = job.prior().map_err(|_| UNKNOWN)?;
        Ok(job.verified(&prior).map_err(|_| UNKNOWN)?["receiptSha256"].clone())
    }
    fn execute(&self, prior: &Value) -> Check<Value> {
        let _dir = directory(&self.dir)?;
        let intent = self.intent(prior);
        persist(&self.file("request.json"), intent.clone())?;
        let mut guards = Vec::new();
        for leaf in ["local", "roaming", "temp"] {
            let dir = self.file(leaf);
            fs::create_dir(&dir).map_err(|_| UNKNOWN)?;
            guards.push(directory(&dir)?);
        }
        for write in [false, true] {
            guards.push(install(&self.selector(write), &self.selection(write))?);
        }
        self.run("before", &intent)?;
        persist(&self.file("precondition.json"), self.state(false)?)?;
        self.run("write", &intent)?;
        persist(&self.file("postcondition.json"), self.state(true)?)?;
        self.run("after", &intent)?;
        persist(&self.file("final.json"), self.state(true)?)?;
        let proof = self.evidence(prior)?;
        persist(&self.file("receipt.json"), proof)?;
        self.verified(prior)
    }
    fn apply(&self, args: &Value) -> Check<Value> {
        let p = &self.reader.p;
        let claimed = !absent(&self.dir)?;
        let prior = self
            .prior()
            .map_err(|error| if claimed { UNKNOWN } else { error })?;
        need(
            *args
                == self
                    .action
                    .args(self.plan, &p.targets[0].object_uuid, &prior),
            ARG,
        )?;
        if claimed || !absent(&self.dir)? {
            self.verified(&prior).map_err(|_| UNKNOWN)?;
            return Err("REPOSITORY_ALREADY_EXECUTED");
        }
        if self.action != Action::Get && !absent(&Action::Get.folder(&p.root))? {
            return Err(UNKNOWN);
        }
        if self.action == Action::Capture {
            for later in [Action::Release, Action::Save, Action::Commit] {
                need(absent(&later.folder(&p.root))?, UNKNOWN)?;
            }
        }
        let mut guards = Vec::new();
        if self.action == Action::Get {
            guards.push(directory(&p.root.join("peer"))?);
        }
        for dir in [
            &p.root,
            &p.root.join(&p.client),
            &p.root.join("fixture-repository"),
            &p.root.join("saved-baseline"),
        ] {
            guards.push(directory(dir)?);
        }
        for file in [
            &self.reader.path,
            &p.platform_exe,
            &p.root.join("owner.json"),
            &p.root.join("fixture.json"),
            &p.root.join("lab.json"),
        ] {
            guards.push(held(file)?);
        }
        self.reader.check()?;
        self.plan.verify(&p.root.join("saved-baseline"), p)?;
        for name in self.plan.baseline.keys() {
            guards.push(held(&p.root.join("saved-baseline").join(name))?);
        }
        self.guard_source(&mut guards)?;
        self.plan.guard_review(p,&mut guards)?;
        self.state(false)?;
        crate::session::environment::check_private()?;
        // The directory, including an empty one from an interrupted reservation, is
        // a permanent one-shot claim. No path removes a claim or relaunches a job.
        fs::create_dir(&self.dir).map_err(|_| UNKNOWN)?;
        let result = self.execute(&prior);
        if let Err(code) = result {
            let _ = persist(
                &self.file("review.json"),
                json!({"reason":code,"operationId":self.action.id(self.plan)}),
            );
            return Err(if code == "APPLIED_COMMON_MODULE_CLOSE_UNKNOWN" {
                code
            } else {
                UNKNOWN
            });
        }
        result
    }
}

impl Reader {
    pub(crate) fn actions_enabled(&self) -> bool {
        self.p.actions.is_some()
    }
    pub(crate) fn action_tool(&self, name: &str) -> Option<Tool> {
        if self.change_enabled() && name == RELEASE
            || !self.change_enabled() && matches!(name, SAVE | COMMIT)
            || name == GET && self.p.actions.as_ref()?.receive.is_none()
        {
            return None;
        }
        if self.p.actions.as_ref()?.review().is_some() {action_schema(name,true)} else {tool(name)}
    }
    pub(crate) fn action_status(&self) -> Option<Value> {
        let a = self.p.actions.as_ref()?;
        if let Some(c) = &a.change {
            let mut status = json!({"configured":true,"artificialFileDB":true,"readOnly":false,"durable_status_tool":STATUS,
 "tools":[crate::CAPTURE,LOCK,SAVE,COMMIT,STATUS],"objectUuid":self.p.targets[0].object_uuid,
 "captureId":a.lock_id,"saveId":c.save_id,"commitId":c.commit_id,"sourceSha256":c.next_sha256,"comment":c.comment,"automaticRetry":false,"commitEnabled":true});
            if let Some(review)=a.review() {status["formPlan"]=review.identity();}
            if let Some(peer) = &a.receive {
                status["tools"] = json!([crate::CAPTURE, LOCK, SAVE, COMMIT, GET, STATUS]);
                status["getId"] = json!(peer.get_id);
                status["getVersion"] = json!(2);
            }
            return Some(status);
        }
        Some(
            json!({"configured":true,"artificialFileDB":true,"readOnly":false,"durable_status_tool":STATUS,
 "tools":[crate::CAPTURE,LOCK,RELEASE,STATUS],"objectUuid":self.p.targets[0].object_uuid,
 "captureId":a.lock_id,"releaseId":a.release_id,"automaticRetry":false,"commitEnabled":false}),
        )
    }
    pub(crate) fn dispatch(&self, name: &str, args: &Value) -> Check<Value> {
        let plan = self.p.actions.as_ref().ok_or(SCOPE)?;
        let action = [
            Action::Capture,
            Action::Release,
            Action::Save,
            Action::Commit,
            Action::Get,
        ]
        .into_iter()
        .find(|act| {
            !act.id(plan).is_empty()
                && args["operationId"] == act.id(plan)
                && self.action_tool(act.name()).is_some()
        })
        .ok_or(ARG)?;
        let job = Job::new(self, plan, action);
        if name == STATUS {
            need(*args == json!({"operationId":action.id(plan)}), ARG)?;
            if absent(&job.dir)? {
                return Ok(
                    json!({"operationId":action.id(plan),"status":"notStarted","automaticRetry":false}),
                );
            }
            let prior = job.prior().map_err(|_| UNKNOWN)?;
            return job.verified(&prior).map_err(|_| UNKNOWN);
        }
        need(name == action.name(), ARG)?;
        job.apply(args)
    }
}

pub(crate) fn failure(code: &str) -> Value {
    let unknown = matches!(
        code,
        UNKNOWN | "APPLIED_COMMON_MODULE_CLOSE_UNKNOWN" | "REPOSITORY_CLOSE_UNKNOWN"
    );
    json!({"code":code,"status":if unknown{"unknown"}else{"refused"},"resultKnown":!unknown,"automaticRetry":false})
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Plan {
        Plan {
            login: "TestOne".into(),
            module: "ОбщийМодуль".into(),
            document: "Контроль".into(),
            managed_report_form: None,
            lock_id: "1".repeat(32),
            release_id: "2".repeat(32),
            change: None,
            receive: None,
            baseline: BTreeMap::new(),
        }
    }
    #[test]
    fn save_and_commit_have_distinct_authority_and_only_one_changed_file() {
        let mut p = sample();
        p.release_id.clear();
        p.baseline = paths(&p.module, &p.document)
            .into_iter()
            .map(|k| (k, "1".repeat(64)))
            .collect();
        let c = Change {
            save_id: "2".repeat(32),
            commit_id: "3".repeat(32),
            next_sha256: "b".repeat(64),
            comment: "Test 2".into(),
        };
        assert!(c.validate(&p).is_ok());
        p.change = Some(c);
        let updated = p.updated().unwrap();
        let changed = updated
            .iter()
            .filter(|(k, v)| p.baseline.get(*k) != Some(*v))
            .map(|(k, _)| k.clone())
            .collect::<Vec<_>>();
        assert_eq!(changed, vec![paths(&p.module, &p.document)[1].clone()]);
        let s = Action::Save.args(&p, MODULE, &json!("c".repeat(64)));
        let c = Action::Commit.args(&p, MODULE, &json!("d".repeat(64)));
        assert!(
            s.get("confirmedRepositoryCommitPermission").is_none()
                && c.get("confirmedDeployPermission").is_none()
        );
        assert_ne!(s["operationId"], c["operationId"]);
        assert_eq!(c["confirmedRepositoryCommitPermission"], true);
        assert_eq!(c["comment"], "Test 2");
        assert_eq!(Action::Save.state(true), "owned");
        assert_eq!(Action::Commit.state(true), "free");
        assert_eq!(Action::Commit.version(false), 1);
        assert_eq!(Action::Commit.version(true), 2);
        assert!(Action::Commit.parent() == Some(Action::Save));
        assert!(Action::Save.parent() == Some(Action::Capture));
    }
    #[test]
    fn no_reused_action_ids_or_unsealed_comment() {
        let mut p = sample();
        p.release_id.clear();
        p.baseline = paths(&p.module, &p.document)
            .into_iter()
            .map(|k| (k, "1".repeat(64)))
            .collect();
        let mut c = Change {
            save_id: "2".repeat(32),
            commit_id: "3".repeat(32),
            next_sha256: "b".repeat(64),
            comment: "Test 2".into(),
        };
        for bad in ["", " ending ", "-force", "ok\n-extra", "a/b", "a\""] {
            c.comment = bad.into();
            assert!(c.validate(&p).is_err());
        }
        c.comment = "Valid".into();
        c.commit_id = c.save_id.clone();
        assert!(c.validate(&p).is_err());
        c.commit_id = "3".repeat(32);
        c.next_sha256 = "1".repeat(64);
        assert!(c.validate(&p).is_err());
    }
    #[test]
    fn single_nonrecursive_target_and_separate_permissions() {
        let plan = sample();
        let select = plan.select(true);
        assert_eq!(select.matches("<Object ").count(), 1);
        assert!(select.contains("includeChildObjects=\"false\"") && !select.contains("Document"));
        let args = Action::Capture.args(&plan, MODULE, &Value::Null);
        let release = Action::Release.args(&plan, MODULE, &json!("a".repeat(64)));
        assert_ne!(args["operationId"], release["operationId"]);
        assert!(
            args.get("confirmedReleasePermission").is_none()
                && release.get("confirmedCapturePermission").is_none()
        );
        for v in [
            "", "A,B", "-Objects", "a/b", "a.b", "a\nb", "a\"b", "..", "1name",
        ] {
            assert!(!identifier(v));
        }
        assert!(identifier(&plan.module));
        assert_eq!(Action::Capture.state(false), "free");
        assert_eq!(Action::Release.state(false), "owned");
    }
    #[test]
    fn exact_xml_identity_prevents_label_substitution() {
        let data=br#"<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses"><CommonModule uuid="id"><Properties><Name>Test</Name></Properties></CommonModule></MetaDataObject>"#;
        assert!(identity(data, "CommonModule", "Test", "id").is_ok());
        for (k, name, id) in [
            ("Document", "Test", "id"),
            ("CommonModule", "Test2", "id"),
            ("CommonModule", "Test", "other"),
        ] {
            assert_eq!(identity(data, k, name, id), Err(SOURCE));
        }
    }
    #[test]
    fn revision_time_or_missing_proof_cannot_authorize_release() {
        let a = json!({"target":{"capture":"owned","recordSha256":"a".repeat(64)}});
        let b = json!({"target":{"capture":"owned","recordSha256":"b".repeat(64)}});
        assert!(same_record(&a, &a, "target").is_ok());
        assert!(same_record(&a, &b, "target").is_err());
        assert!(same_record(&a, &b, "control").is_err());
    }
    #[test]
    fn interrupted_claim_has_no_retry_even_when_empty() {
        let root = std::env::temp_dir().join(format!(
            "capture-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let job = Action::Capture.folder(&root);
        fs::create_dir(&job).unwrap();
        let target = |class: &str| Target {
            object_uuid: class.into(),
            class_uuid: class.into(),
            version: 1,
        };
        let reader = Reader {
            path: root.join("missing.json"),
            pin: String::new(),
            p: Settings {
                root: root.clone(),
                platform_exe: root.join("missing.exe"),
                owner_sha256: String::new(),
                fixture_sha256: String::new(),
                lab_sha256: String::new(),
                client: "database".into(),
                database_id: [1, 2],
                repository_id: [1, 3],
                root_uuid: String::new(),
                actor_sha256: String::new(),
                targets: [target(MODULE), target(DOCUMENT)],
                actions: Some(sample()),
                latest: None,
            },
        };
        let p = sample();
        let request = Action::Capture.args(&p, MODULE, &Value::Null);
        for k in [
            "owner",
            "force",
            "extra",
            "recursive",
            "confirmedReleasePermission",
            "path",
            "confirmedCapturePermission",
        ] {
            let mut bad = request.clone();
            bad[k] = json!(false);
            assert_eq!(reader.dispatch(LOCK, &bad), Err(ARG));
        }
        assert_eq!(
            reader.dispatch(STATUS, &json!({"operationId":p.lock_id})),
            Err(UNKNOWN)
        );
        assert_eq!(reader.dispatch(LOCK, &request), Err(UNKNOWN));
        assert_eq!(
            reader.dispatch(
                RELEASE,
                &Action::Release.args(&p, MODULE, &json!("a".repeat(64)))
            ),
            Err(UNKNOWN)
        );
        assert_eq!(fs::read_dir(&job).unwrap().count(), 0);
        assert_eq!(failure(UNKNOWN)["resultKnown"], false);
        assert_eq!(failure(UNKNOWN)["automaticRetry"], false);
        fs::remove_dir(&job).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
