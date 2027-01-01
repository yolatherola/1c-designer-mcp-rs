//! Offline plans by default. Only a separate, pinned lab grant enables one commit.
pub(crate) mod xml;
mod version;
use crate::profile::{hex, local, pinned, review};
use crate::resource::{Check, need};
use designer_mcp::sha256;
use rmcp::model::{Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const PLAN: &str = "plan_report_placement";
pub const VERIFY: &str = "verify_report_version";
pub const PREPARE: &str = "prepare_repository_commit";
pub const COMMIT: &str = "commit_repository";
pub const GET: &str = "get_report_version";
pub const OPERATION: &str = "operation_status";
pub const LOCK: &str = "capture_repository_object";
pub const SAVE: &str = "save_prepared_sources";
const REQUIREMENTS: &str = "capture_requirements";
pub const RECONCILE: &str = "reconcile_saved_report";
pub const TOOLS: [&str; 3] = [PLAN, REQUIREMENTS, RECONCILE];
const INVALID: &str = "RECONCILE_INVALID_OUTPUT";
const MISMATCH: &str = "REPORT_SAVED_PARENT_MISMATCH";
const PROFILE: &str = "REPORT_PLACEMENT_PROFILE_REJECTED";
const SCOPE: &str = "REPOSITORY_COMMIT_REPORT_SCOPE_REJECTED";
const ROOT: &str = "REPOSITORY_COMMIT_ROOT_PERMISSION_REQUIRED";
const DRIFT: &str = "REPORT_PLACEMENT_SOURCE_DRIFT";
const STALE: &str = "REPORT_PLACEMENT_UNKNOWN_OPERATION";
const UNKNOWN: &str = "APPLIED_COMMON_MODULE_CLOSE_UNKNOWN";

pub fn tool(name: &str) -> Option<Tool> {
    if matches!(name,LOCK | SAVE) {
        return version::commit::staging::tool(name);
    }
    if matches!(name, COMMIT | OPERATION | GET) {
        return version::commit::tool(name);
    }
    let (key, message, schema) = match name {
        RECONCILE => (RECONCILE, "Recheck the saved report. With staging, also check the closed training FileDB, prior commit and capture state. No live editor or write access.",
            json!({"type":"object","additionalProperties":false,
                "required":["sourcePlanOperationId","sourceFingerprint","objectName"],"properties":{
                    "sourcePlanOperationId":{"type":"string","pattern":"^[a-f0-9]{32}$"},
                    "sourceFingerprint":{"type":"string","pattern":"^[a-f0-9]{64}$"},
                    "objectName":{"type":"string","maxLength":135}}})),
        PREPARE => (PREPARE, "Recheck the sealed report, prior version, owner and saved lab resources. Process-local preparation only. No commit permission.",
            json!({"type":"object","additionalProperties":false,
                "required":["sourcePlanOperationId","sourceFingerprint"],"properties":{
                    "sourcePlanOperationId":{"type":"string","pattern":"^[a-f0-9]{32}$"},
                    "sourceFingerprint":{"type":"string","pattern":"^[a-f0-9]{64}$"}}})),
        VERIFY => (VERIFY, "Compare exact latest lab version with selected saved Main resources and BSL hashes. No XML export equivalence or write permission.",
            json!({"type":"object","additionalProperties":false,
                "required":["operationId","fingerprint","nocache"],"properties":{
                    "operationId":{"type":"string","pattern":"^[a-f0-9]{32}$"},
                    "fingerprint":{"type":"string","pattern":"^[a-f0-9]{64}$"},
                    "nocache":{"type":"boolean","const":true}}})),
        PLAN => (PLAN, "Check two pinned saved report packages and retain a process-local plan. No capture, import or commit.",
            json!({"type":"object","additionalProperties":false,
                "required":["beforeRoot","savedRoot","selectors"],"properties":{
                    "beforeRoot":{"type":"string"},"savedRoot":{"type":"string"},
                    "confirmedRootPermission":{"type":"boolean"},
                    "selectors":{"type":"array","minItems":2,"maxItems":4,"uniqueItems":true,
                        "items":{"type":"string","maxLength":280}}}})),
        REQUIREMENTS => (REQUIREMENTS, "Recheck the current local plan and list the existing parent. Never grants capture or commit permission.",
            json!({"type":"object","additionalProperties":false,"required":["operationId"],
                "properties":{"operationId":{"type":"string","pattern":"^[a-f0-9]{32}$"}}})),
        _ => return None,
    };
    Some(Tool::new(key, message, schema.as_object()?.clone()).with_annotations(
        ToolAnnotations::new().read_only(true).destructive(false).idempotent(true).open_world(false),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Profile {
    schema_version: u32,
    history: Option<version::Binding>,
    #[serde(default, deserialize_with = "saved_parent")]
    saved_parent: Option<ParentSource>,
    before_root: String,
    saved_root: String,
    before: Vec<Entry>,
    saved: Vec<Entry>,
    #[serde(default)]
    allow_root: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ParentSource {
    root: String,
    configuration_uuid: String,
    files: Vec<Entry>,
}

// An explicit null must not downgrade an independently sourced plan.
fn saved_parent<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<ParentSource>, D::Error> {
    ParentSource::deserialize(d).map(Some)
}

struct Parent {
    configuration_uuid: String,
    package: Package,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Request {
    before_root: String,
    saved_root: String,
    selectors: Vec<String>,
    #[serde(default)]
    confirmed_root_permission: bool,
}

type Hashes = BTreeMap<String, String>;
type Files = BTreeMap<String, Vec<u8>>;

struct Package {
    dir: PathBuf,
    pins: Hashes,
    directories: BTreeMap<String, BTreeSet<String>>,
}

fn component(s: &str) -> bool {
    let stem = s.split('.').next().unwrap_or_default().to_ascii_uppercase();
    !stem.is_empty() && !s.ends_with(['.', ' ']) && s.len() <= 512
        && s.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ' '))
        && !matches!(stem.trim_end(), "CON" | "NUL" | "AUX" | "PRN")
        && !stem.strip_prefix("COM").is_some_and(device)
        && !stem.strip_prefix("LPT").is_some_and(device)
}

fn device(s: &str) -> bool {
    let s = s.trim_end();
    s.chars().count() == 1 && s.chars().all(char::is_numeric)
}

fn directory(root: &Path, label: &str) -> Check<PathBuf> {
    let suffix = label.strip_prefix("artifacts/").ok_or(PROFILE)?;
    need(suffix.len() <= 512 && suffix.split('/').count() <= 8 && suffix.split('/').all(component), PROFILE)?;
    Ok(root.join(suffix))
}

impl Package {
    fn new(dir: PathBuf, files: Vec<Entry>) -> Check<Self> {
        need((1..=11).contains(&files.len()), PROFILE)?;
        let mut pins = Hashes::new();
        let mut unique = BTreeSet::new();
        let mut directories = BTreeMap::<String, BTreeSet<String>>::new();
        for entry in files {
            let path = entry.path;
            need(hex(&entry.sha256, 64) && path.len() <= 1024 && path.split('/').count() <= 8
                && path.split('/').all(component) && unique.insert(path.to_lowercase()), PROFILE)?;
            let mut prefix = String::new();
            for part in path.split('/') {
                directories.entry(prefix.clone()).or_default().insert(part.into());
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
            }
            pins.insert(path, entry.sha256);
        }
        Ok(Self { dir, pins, directories })
    }

    fn inventory(&self) -> Check<()> {
        for (prefix, expected) in &self.directories {
            let dir = self.dir.join(prefix);
            local(&dir)?;
            let mut found = BTreeSet::new();
            for entry in std::fs::read_dir(dir).map_err(|_| DRIFT)? {
                let item = entry.map_err(|_| DRIFT)?;
                let name = item.file_name().into_string().map_err(|_| DRIFT)?;
                need(expected.contains(&name) && found.insert(name), DRIFT)?;
                local(&item.path())?;
            }
            need(found == *expected, DRIFT)?;
        }
        Ok(())
    }

    fn load(&self) -> Check<Files> {
        self.inventory()?;
        let mut files = Files::new();
        for (key, pin) in &self.pins {
            let bytes = pinned(&self.dir.join(key), pin, 16 * 1024 * 1024).map_err(|_| DRIFT)?;
            files.insert(key.clone(), bytes);
        }
        Ok(files)
    }
}

struct Plan {
    checked: bool,
    preparation: Option<Value>,
    request: Request,
    id: String,
    fingerprint: String,
    parent: String,
}

#[derive(Default)]
struct State {
    plan: Option<Plan>,
    close_unknown: bool,
}

pub struct Reader {
    path: PathBuf,
    pin: String,
    saved_parent: Option<Parent>,
    before: Package,
    saved: Package,
    labels: (String, String),
    allow_root: bool,
    state: Mutex<State>,
    history: Option<version::Binding>,
}

impl Reader {
    pub fn open(args: &[OsString]) -> Check<Self> {
        need(args.len() == 4 && args[0] == "--report-placement" && args[2] == "--sha256", PROFILE)?;
        let path = PathBuf::from(&args[1]);
        let pin = args[3].to_str().filter(|s| hex(s, 64)).ok_or(PROFILE)?.to_owned();
        local(&path)?;
        let root = path.parent().ok_or(PROFILE)?;
        need(root.file_name().is_some_and(|s| s == "artifacts"), PROFILE)?;
        let raw = pinned(&path, &pin, 65536)?;
        let p: Profile = serde_json::from_slice(&raw).map_err(|_| PROFILE)?;
        let first = directory(root, &p.before_root)?;
        let second = directory(root, &p.saved_root)?;
        let a = PathBuf::from(p.before_root.to_lowercase());
        let b = PathBuf::from(p.saved_root.to_lowercase());
        need(p.schema_version == 1 && !a.starts_with(&b) && !b.starts_with(&a), PROFILE)?;
        if let Some(history) = &p.history {
            history.validate()?;
        }
        let saved_parent = if let Some(parent) = p.saved_parent {
            let path = PathBuf::from(parent.root.to_lowercase());
            need(!p.allow_root && crate::profile::uuid(&parent.configuration_uuid)
                && [&a,&b].iter().all(|other| !path.starts_with(other) && !other.starts_with(&path))
                && p.history.as_ref().is_none_or(|h| h.matches_parent(&parent.configuration_uuid)),
                PROFILE)?;
            let package = Package::new(directory(root,&parent.root)?,parent.files)?;
            need(package.pins.len() == 3 && package.pins.contains_key("Configuration.xml"),PROFILE)?;
            Some(Parent { configuration_uuid:parent.configuration_uuid, package })
        } else { None };
        Ok(Self {
            saved_parent,
            history: p.history,
            path, pin, before: Package::new(first, p.before)?, saved: Package::new(second, p.saved)?,
            labels: (p.before_root, p.saved_root), allow_root: p.allow_root, state: Mutex::default(),
        })
    }

    fn inspect(&self, req: &Request) -> Check<(Value, String, String)> {
        let root = req.selectors.iter().any(|s| s == "Configuration");
        need(!root || self.allow_root && req.confirmed_root_permission, ROOT)?;
        need(req.before_root == self.labels.0 && req.saved_root == self.labels.1
            && req.selectors.len() == if root { 4 } else { 2 }, SCOPE)?;
        review::scoped(self.path.parent().ok_or(PROFILE)?, || {
            pinned(&self.path, &self.pin, 65536).map_err(|_| DRIFT)?;
            let before = self.before.load()?;
            let saved = self.saved.load()?;
            let (parent, members) = xml::inspect(&before, &saved, &req.selectors, root)?;
            if self.can_stage() {
                xml::content::preflight(&saved)?;
            }
            let mut plan = json!({
                "kind":"report-placement-plan","placementOnly":true,"durable":false,
                "repositoryObjects":[parent],"members":members,"rootPermission":root,
                "beforeRoot":req.before_root,"savedRoot":req.saved_root,
                "beforeHashes":self.before.pins,"savedHashes":self.saved.pins,
                "changedFiles":self.saved.pins.keys().collect::<Vec<_>>(),
                "captureAuthorized":false,"commitAuthorized":false
            });
            if let Some(source) = &self.saved_parent {
                need(!root && !req.confirmed_root_permission,SCOPE)?;
                let current = source.package.load()?;
                let report_uuid = members.get(&parent).ok_or(SCOPE)?;
                need(!members.values().any(|id| id == &source.configuration_uuid),MISMATCH)?;
                xml::reconcile(&current,&before,&saved,&parent,report_uuid,&source.configuration_uuid)?;
                plan["savedParent"] = json!({
                    "objectName":parent,"objectUuid":report_uuid,"configurationUuid":source.configuration_uuid,
                    "sourceHashes":source.package.pins,"registered":true,"newFormDeclared":false,
                    "snapshotOnly":true,"liveVerified":false
                });
                source.package.inventory()?;
            }
            let fingerprint = sha256(&serde_json::to_vec(&plan).map_err(|_| SCOPE)?);
            self.before.inventory()?;
            self.saved.inventory()?;
            Ok((plan, fingerprint, parent))
        })
    }

    fn execute(&self, slot: &mut Option<Plan>, name: &str, args: Value) -> Check<Value> {
        match name {
            PLAN => {
                let request = serde_json::from_value(args).map_err(|_| SCOPE)?;
                let (plan, fingerprint, parent) = self.inspect(&request)?;
                if slot.is_none() {
                    let id = format!("{:032x}", windows::core::GUID::new().map_err(|_| PROFILE)?.to_u128());
                    *slot = Some(Plan { request, id, fingerprint: fingerprint.clone(), parent, preparation: None, checked:false });
                }
                let stored = slot.as_ref().ok_or(STALE)?;
                need(stored.fingerprint == fingerprint, DRIFT)?;
                Ok(json!({"state":"Succeeded","operationId":stored.id,"fingerprint":fingerprint,
                    "plan":plan,"diagnosticCode":null,"message":null}))
            }
            RECONCILE if self.has_saved_parent() => {
                let stored = slot.as_ref().ok_or(STALE)?;
                need(args == json!({"sourcePlanOperationId":stored.id,
                    "sourceFingerprint":stored.fingerprint,"objectName":stored.parent}),STALE)?;
                let (plan,fingerprint,parent) = self.inspect(&stored.request)?;
                need(fingerprint == stored.fingerprint && parent == stored.parent,DRIFT)?;
                let mut reply=json!({"state":"Succeeded","sourcePlanOperationId":stored.id,
                    "sourceFingerprint":fingerprint,"savedParent":plan["savedParent"],
                    "localOnly":true,"captureAuthorized":false,"commitAuthorized":false,
                    "writeAuthorized":false,"diagnosticCode":null});
                if let Some(b)=self.history.as_ref().filter(|b| b.can_stage()) {
                    reply["repositoryCheck"]=b.parent_check(self,stored,&plan)?;
                }
                Ok(reply)
            }
            REQUIREMENTS => {
                let stored = slot.as_mut().ok_or(STALE)?;
                need(args == json!({"operationId":stored.id}), STALE)?;
                let (plan, fingerprint, parent) = self.inspect(&stored.request)?;
                need(fingerprint == stored.fingerprint && parent == stored.parent, DRIFT)?;
                stored.checked = false;
                let mut reply=json!({"operationId":stored.id,"ready":true,"diagnosticCode":null,
                    "planName":"report-placement-plan","fingerprint":fingerprint,
                    "repositoryObjects":[parent],"initialStatus":"unverified",
                    "objectStates":[{"repositoryObject":parent,"status":"unverified",
                        "acknowledgedUtc":null,"evidence":null}],
                    "acceptedEvidence":[],"requiredPermission":"capture","nextAction":"verify_repository_owner",
                    "deployBlockedWhileUnknown":true,"localOnly":true,"captureAuthorized":false,
                    "commitAuthorized":false});
                if let Some(b)=self.history.as_ref().filter(|b| self.has_saved_parent() && b.can_stage()) {
                    let proof=b.parent_check(self,stored,&plan)?;
                    reply["initialStatus"]=proof["capture"].clone();
                    reply["objectStates"][0]["status"]=proof["capture"].clone();
                    reply["repositoryCheck"]=proof;
                    if reply["initialStatus"]=="owned" {
                        reply["nextAction"]=json!("confirm_save_permission");
                        reply["requiredPermission"]=json!("save");
                    } else {
                        reply["nextAction"]=json!("confirm_capture_permission");
                    }
                }
                stored.checked = true;
                Ok(reply)
            }
            OPERATION | GET if self.can_receive() => {
                self.history.as_ref().ok_or(SCOPE)?.receive_action(self,slot.as_ref(),name,args)
            }
            OPERATION | LOCK | SAVE if self.can_stage() => {
                self.history.as_ref().ok_or(SCOPE)?.stage_action(self,slot.as_ref(),name,args)
            }
            OPERATION | COMMIT => {
                let history = self.history.as_ref().ok_or(SCOPE)?;
                history.action(self,slot.as_ref(),name,args)
            }
            VERIFY | PREPARE => {
                let history = self.history.as_ref().ok_or(SCOPE)?;
                let stored = slot.as_ref().ok_or(STALE)?;
                let prepare = name == PREPARE;
                let expected = if prepare {
                    need(history.can_prepare(), SCOPE)?;
                    json!({"sourcePlanOperationId":stored.id,"sourceFingerprint":stored.fingerprint})
                } else {
                    json!({"operationId":stored.id,"fingerprint":stored.fingerprint,"nocache":true})
                };
                need(args == expected, STALE)?;
                let check = || {
                    let (plan, pin, parent) = self.inspect(&stored.request)?;
                    need(pin == stored.fingerprint && parent == stored.parent, DRIFT)?;
                    Ok(plan)
                };
                let plan = check()?;
                let mut out = history.verify(&plan, &stored.fingerprint, prepare, || {
                    need(check()? == plan, DRIFT)
                })?;
                if prepare {
                    let mut answer = prepared(stored,&plan,out,&self.pin)?;
                    if self.can_commit() {
                        answer["operationId"] = history.action_id()?;
                        slot.as_mut().ok_or(STALE)?.preparation = Some(answer["plan"].clone());
                    }
                    return Ok(answer);
                }
                out["operationId"] = json!(stored.id);
                out["fingerprint"] = json!(stored.fingerprint);
                Ok(out)
            }
            _ => Err(SCOPE),
        }
    }

    pub fn has_saved_parent(&self) -> bool {
        self.saved_parent.is_some()
    }

    pub fn has_history(&self) -> bool {
        self.history.is_some() && !self.can_stage() && !self.can_receive()
    }

    pub fn can_receive(&self) -> bool {
        self.history.as_ref().is_some_and(|b| b.can_receive())
    }

    pub fn can_stage(&self) -> bool {
        self.history.as_ref().is_some_and(version::Binding::can_stage)
    }

    pub fn can_prepare(&self) -> bool {
        self.history.as_ref().is_some_and(version::Binding::can_prepare)
    }

    pub fn can_commit(&self) -> bool {
        self.history.as_ref().is_some_and(version::Binding::can_commit)
    }

    pub fn status(&self) -> Value {
        let held = self.state.try_lock().map(|s| s.close_unknown).unwrap_or(true);
        let mut tools = TOOLS.to_vec();
        if !self.has_saved_parent() {
            tools.retain(|name| *name != RECONCILE);
        }
        if self.has_history() {
            tools.push(VERIFY);
        }
        if self.can_prepare() {
            tools.push(PREPARE);
        }
        if self.can_commit() {
            tools.extend([COMMIT,OPERATION]);
        }
        if self.can_stage() {
            tools.extend([LOCK,SAVE,OPERATION]);
        }
        if self.can_receive() {
            tools.extend([GET,OPERATION]);
        }
        json!({"tools":tools,"localOnly":true,"durable":false,"repository":self.history.is_some(),
            "durableStagingJournal":self.can_stage(),
            "durableCommitJournal":self.can_commit(),
            "closeUnknown":held,"automaticRetry":false})
    }

    fn checked(&self, name: &str, args: Value) -> Check<Value> {
        let mut state = self.state.try_lock().map_err(|_| "REPORT_PLACEMENT_BUSY")?;
        need(!state.close_unknown || name == OPERATION, UNKNOWN)?;
        let result = self.execute(&mut state.plan, name, args);
        if let Err(code) = result {
            if !matches!(code, STALE | ROOT | SCOPE) {
                state.plan = None;
            }
            if code == UNKNOWN {
                state.close_unknown = true;
            }
        }
        result
    }

    pub fn call(&self, name: &str, args: Value) -> Result<Value, Value> {
        self.checked(name, args).map_err(|code| json!({
            "writeAuthorized":false,
            "state":if matches!(code, UNKNOWN | version::commit::UNCERTAIN | "REPORT_STAGE_UNKNOWN" | "REPORT_GET_UNKNOWN") { "NeedsReview" } else { "Failed" },"code":code,
            "diagnosticCode":code,"ready":false,"fingerprint":null,"plan":null,"automaticRetry":false,
            "captureAuthorized":false,"commitAuthorized":false}))
    }
}

fn prepared(source: &Plan, plan: &Value, proof: Value, profile: &str) -> Check<Value> {
    let files = plan["savedHashes"].as_object().ok_or(SCOPE)?.iter()
        .map(|(path,h)| json!({"path":path,"sha256":h})).collect::<Vec<_>>();
    let mut selectors = source.request.selectors.clone();
    selectors.sort();
    let mut item = json!({
        "executorVersion":"rust-report-preparation-v1",
        "sourcePlanOperationId":source.id,"sourceFingerprint":source.fingerprint,
        "files":files,"selectors":selectors,"repositoryObjects":plan["repositoryObjects"],
        "rootPermission":plan["rootPermission"],"reportMembers":plan["members"],
        "reviewedSourceBound":false,"profileSha256":profile,"proof":proof
    });
    let digest = sha256(&serde_json::to_vec(&item).map_err(|_|SCOPE)?);
    item["planId"] = json!(&digest[..32]);
    item["fingerprint"] = json!(digest);
    Ok(json!({"ready":true,"diagnosticCode":null,"plan":item,"durable":false,
        "captureAuthorized":false,"commitAuthorized":false,"writeAuthorized":false,
        "automaticRetry":false}))
}
