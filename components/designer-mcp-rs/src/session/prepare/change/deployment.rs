//! Prepare selected existing module bodies together. Only explicit
//! application modes can write. The v3 preflight always remains read-only.
//! The installation selects the exact members. Only the selected Main files
//! are read through Designer. Application requires a separate opt-in mode.
//! Neither mode supports a repository.
mod apply;
mod applied;
mod preflight;
mod form_batch;
pub(crate) mod recovery;
pub(crate) use applied::Applied;
pub(crate) use apply::{APPLY, application_tool};
use super::{held, metadata, hash, write_once};
use super::super::*;
use crate::template::modules::Reader as Modules;
use metadata::{Route, Selection};
use rmcp::model::{Tool, ToolAnnotations};
use serde::Serialize;

pub(crate) const PREPARE: &str = "prepare_existing_module_deployment";
const STATUS: &str = "mixed_package_status";
pub(crate) const TOOLS: [&str; 2] = [PREPARE, STATUS];
const MODE: &str = "rust-module-deployment-v1";
const WRITE_MODE: &str = "rust-module-deployment-v2";
const EXTENDED_WRITE: &str = "rust-module-deployment-v4";
const PROFILE: &str = "MIXED_MODULE_PROFILE";
const ARGS: &str = "MIXED_MODULE_ARGUMENTS";
const INPUT: &str = "MIXED_MODULE_BUNDLE_DRIFT";
const CONFLICT: &str = "MIXED_MODULE_REQUEST_CONFLICT";
const DRIFT: &str = "MIXED_MODULE_BASELINE_OR_SOURCE_DRIFT";
const UNKNOWN: &str = "MIXED_PACKAGE_OUTCOME_UNKNOWN";
const UNAVAILABLE: &str = "MIXED_MODULE_STATUS_UNAVAILABLE";

pub(crate) fn tool(name: &str) -> Option<Tool> {
    let key = json!({"type":"string","pattern":"^[a-f0-9]{32}$"});
    let mut schema = json!({"type":"object","properties":{"requestKey":key},
        "required":["requestKey"],"additionalProperties":false});
    let description = match name {
        PREPARE => {
            schema["properties"]["modules"] = json!({"type":"array","minItems":1,
                "maxItems":32,"uniqueItems":true,"items":{"type":"object","additionalProperties":false,
                "required":["changeId","fingerprint"],"properties":{"changeId":key,
                "fingerprint":{"type":"string","pattern":"^[a-f0-9]{64}$"}}}});
            schema["required"] = json!(["requestKey","modules"]);
            "Check sealed module packages against a scoped Main read on an owned FileDB. Prepare only changed bodies. No capture, application or automatic retry."
        }
        STATUS => "Check a recorded preparation or application by requestKey. No launch, repair or retry.",
        _ => return None,
    };
    Some(Tool::new(name.to_owned(), description, schema.as_object()?.clone()).with_annotations(
        ToolAnnotations::new().read_only(name == STATUS).destructive(false)
            .idempotent(true).open_world(false)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
struct Profile {
    mode: String,
    members: Vec<Member>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
struct Member {
    object_name: String,
    uuid: String,
    change_id: String,
    fingerprint: String,
    bundle_sha256: String,
    profile_sha256: String,
    candidate_sha256: String,
    #[serde(skip)]
    form: Option<form_batch::Form>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
struct Reference {
    change_id: String,
    fingerprint: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
struct Request {
    request_key: String,
    modules: Vec<Reference>,
}

fn valid_key(key: &str) -> bool {
    hex(key, 32) && key != "0".repeat(32)
}

fn exact_children(dir: &Path, names: &[&str]) -> Check<()> {
    let mut allowed: BTreeSet<_> = names.iter().copied().collect();
    for entry in fs::read_dir(dir).map_err(|_| INPUT)? {
        let path = entry.map_err(|_| INPUT)?.path();
        need(allowed.remove(path.file_name().and_then(|s|s.to_str()).ok_or(INPUT)?), INPUT)?;
    }
    need(allowed.is_empty(), INPUT)
}

pub(super) fn enabled(value: &Value) -> bool {
    (value["mode"] == WRITE_MODE || value["mode"] == EXTENDED_WRITE || value["mode"] == form_batch::MODE)
        && value["allowSave"] == true && value["allowUpdate"] == true
}

fn parse_profile(value: &Value) -> Check<Vec<Member>> {
    if value["mode"] == form_batch::MODE { return form_batch::parse(value); }
    let mut profile = value.clone();
    if profile["mode"] == WRITE_MODE || profile["mode"] == EXTENDED_WRITE {
        let fields = profile.as_object_mut().ok_or(PROFILE)?;
        for key in ["allowSave", "allowUpdate"] {
            need(fields.remove(key).is_some_and(|v| v.is_boolean()), PROFILE)?;
        }
    }
    let p: Profile = serde_json::from_value(profile).map_err(|_| PROFILE)?;
    let extended = matches!(p.mode.as_str(),preflight::MODE | EXTENDED_WRITE);
    need((extended || matches!(p.mode.as_str(), MODE | WRITE_MODE))
        && (1..=32).contains(&p.members.len()), PROFILE)?;
    let (mut names, mut ids, mut changes) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for m in &p.members {
        let (kind, name) = m.object_name.split_once('.').ok_or(PROFILE)?;
        need(preflight::valid_name(kind, name, extended)
            && names.insert(m.object_name.to_lowercase())
            && crate::profile::uuid(&m.uuid) && ids.insert(m.uuid.to_lowercase())
            && valid_key(&m.change_id) && changes.insert(m.change_id.clone())
            && [&m.profile_sha256, &m.bundle_sha256, &m.fingerprint, &m.candidate_sha256]
                .iter().all(|h| hex(h, 64)), PROFILE)?;
    }
    let mut members = p.members;
    members.sort_by(|a,b| a.object_name.cmp(&b.object_name));
    Ok(members)
}

pub(super) fn validate(value: &Value) -> Check<()> {
    parse_profile(value).map(drop)
}

fn references(members: &[Member]) -> Vec<Reference> {
    let mut refs: Vec<_> = members.iter().map(|m| Reference {
        change_id:m.change_id.clone(), fingerprint:m.fingerprint.clone(),
    }).collect();
    refs.sort();
    refs.dedup();
    refs
}

fn request_key(name: &str, a: &Value, members: &[Member]) -> Check<String> {
    let key = match name {
        STATUS if a.as_object().is_some_and(|o| o.len() == 1) =>
            a["requestKey"].as_str().ok_or(ARGS)?.to_owned(),
        PREPARE => {
            need(a["modules"].as_array().is_some_and(|v| v.len() == references(members).len()), ARGS)?;
            let mut request: Request = serde_json::from_value(a.clone()).map_err(|_| ARGS)?;
            request.modules.sort();
            need(request.modules == references(members), ARGS)?;
            request.request_key
        }
        _ => return Err(ARGS),
    };
    need(valid_key(&key) && members.iter().all(|m| m.change_id != key && m.form.as_ref().is_none_or(|f| f.operation!=key)), ARGS)?;
    Ok(key)
}

struct Paths {
    xml: String,
    body: String,
    component: &'static str,
    tool: &'static str,
}

impl Member {
    fn paths(&self) -> Check<Paths> {
        let (kind, name) = self.object_name.split_once('.').ok_or(PROFILE)?;
        let (component, stem, tool) = match kind {
            "CommonModule" => ("CommonModule", "Module", "prepare_change"),
            "Document" | "DataProcessor" | "Report" => ("ObjectModule", "ObjectModule", "prepare_object_module_change"),
            _ => return Err(PROFILE),
        };
        let base = format!("{kind}s/{name}");
        Ok(Paths { xml:format!("{base}.xml"), body:format!("{base}/Ext/{stem}.bsl"), component, tool })
    }

    fn verify(&self, root: &Path, baseline: &Pins, guards: &mut Vec<File>) -> Check<Vec<u8>> {
        let p = self.paths()?;
        let descriptor = baseline.get(&p.xml).ok_or(PROFILE)?;
        let old = baseline.get(&p.body).ok_or(PROFILE)?;
        need(old != &self.candidate_sha256, INPUT)?;
        let dir = root.join(&self.change_id);
        let profile = dir.join("profile.json");
        let saved = dir.join("saved");
        let source = dir.join("source");
        let output = dir.join("out");
        let folder = output.join(&self.change_id);
        let manifest = folder.join("bundle.json");
        let sealed = folder.join("source");
        for path in [&dir, &output, &folder] {
            guards.push(directory(path)?);
        }
        guards.push(held(&profile)?);
        guards.push(held(&manifest)?);
        exact_children(&dir, &["source","saved","out","profile.json"])?;
        exact_children(&output, &[&self.change_id])?;
        let mut pair = Pins::from([(p.xml.clone(), descriptor.clone()),(p.body.clone(),old.clone())]);
        for base in [&saved, &source, &sealed] {
            for ancestor in base.join(&p.body).ancestors().skip(1).take_while(|a| *a != dir) {
                guards.push(directory(ancestor)?);
            }
            guards.push(held(&base.join(&p.xml))?);
            guards.push(held(&base.join(&p.body))?);
            if base != &saved {
                pair.insert(p.body.clone(),self.candidate_sha256.clone());
            }
            exact_files(base, &pair)?;
        }
        let expected = json!({"schemaVersion":1,"component":p.component,"mode":"single",
            "sourceRoot":source,"savedRoot":saved,"output":{"directory":output,"changeId":self.change_id},
            "members":[{"objectName":self.object_name,"uuid":self.uuid,
                "descriptorSha256":descriptor,"savedSha256":old,"candidateSha256":self.candidate_sha256}]});
        need(pin_json(&profile,&self.profile_sha256)? == expected, INPUT)?;
        let reader = Modules::open(&["--review-bsl-modules".into(), profile.into_os_string(),
            "--sha256".into(), self.profile_sha256.clone().into()])?;
        let review = reader.call(p.tool,json!({"objectName":self.object_name,"expectedUuid":self.uuid,
            "sourceRoot":source,"expectedGoldModuleSha256":old}))?;
        need(review["reviewOnly"] == true && review["writeAuthorized"] == false
            && review["status"] == "verified" && review["bundlePath"] == json!(manifest)
            && review["fingerprint"] == self.fingerprint && review["changeId"] == self.change_id
            && review["bundleSha256"] == self.bundle_sha256, INPUT)?;
        let bytes = pinned(&sealed.join(&p.body), &self.candidate_sha256, M)?;
        need(!std::str::from_utf8(&bytes).map_err(|_|INPUT)?
            .trim_start_matches('\u{feff}').trim().is_empty(), INPUT)?;
        Ok(bytes)
    }
}

struct Plan {
    extended: Option<Vec<preflight::Scope>>,
    members: Vec<Member>,
    selection: Selection,
    request: Value,
    expected: Pins,
    verified_resources: Pins,
}

struct Inputs {
    bodies: BTreeMap<String, Vec<u8>>,
    _files: Vec<File>,
}

impl Plan {
    fn body(&self,index:usize) -> Check<String> {
        match &self.extended {
            Some(scopes) => Ok(scopes.get(index).ok_or(PROFILE)?.body.clone()),
            None => Ok(self.members.get(index).ok_or(PROFILE)?.paths()?.body),
        }
    }

    fn new(route: &Route, members: Vec<Member>, key: &str) -> Check<Self> {
        let targets = members.iter().map(|m|json!({"objectName":m.object_name,"uuid":m.uuid}))
            .collect::<Vec<_>>();
        let mut args = json!({"request_key":key,"source_domain":"MainConfiguration","targets":targets});
        let selection = metadata::select_modules(&args,&route.reader.fixture.seed.targets,&route.files)
            .map_err(|_|PROFILE)?;
        let seed = &route.reader.fixture.seed;
        let mode = &seed.install["moduleDeployment"]["mode"];
        let extended = if mode == preflight::MODE || mode == EXTENDED_WRITE || mode == form_batch::MODE {
            Some(preflight::scopes(&members,&selection.files,&route.files,&seed.files)?)
        } else {None};
        let mut expected = Pins::new();
        for (i,m) in members.iter().enumerate() {
            let body = if let Some(s) = &extended {
                s[i].body.clone()
            } else {
                let paths = m.paths()?;
                need(selection.files.contains_key(&paths.xml), PROFILE)?;
                paths.body
            };
            if let Some(form) = &m.form {
                form.changes(m,&body,&selection.files,&mut expected)?;
            } else {
                need(selection.files.get(&body).is_some_and(|h| h != &m.candidate_sha256)
                    && expected.insert(body,m.candidate_sha256.clone()).is_none(), PROFILE)?;
            }
        }
        if extended.is_none() {need(selection.files.len() == members.len()*2, PROFILE)?;}
        args["modules"] = json!(references(&members));
        args["mode"] = route.reader.fixture.seed.install["moduleDeployment"]["mode"].clone();
        Ok(Self { members, selection, extended, request:route.request(&args), expected, verified_resources:Pins::new() })
    }

    fn inputs(&self, fixture: &Fixture) -> Check<Inputs> {
        let root = fixture.root.join("module-packages");
        let mut guards = vec![directory(&fixture.root)?,directory(&root)?];
        if self.members[0].form.is_some() {
            return form_batch::inputs(self,&root,guards);
        }
        let mut bodies = BTreeMap::new();
        for (i,member) in self.members.iter().enumerate() {
            let (path,body) = if let Some(s) = &self.extended {
                (s[i].body.clone(),s[i].verify(member,&root,&mut guards)?)
            } else {
                (member.paths()?.body,member.verify(&root,&self.selection.files,&mut guards)?)
            };
            need(self.expected.get(&path)==Some(&sha256(&body))
                && bodies.insert(path,body).is_none(),INPUT)?;
        }
        let names = self.members.iter().map(|m|m.change_id.as_str()).collect::<Vec<_>>();
        exact_children(&root, &names)?;
        need(bodies.len() == self.members.len(),INPUT)?;
        Ok(Inputs { bodies, _files:guards })
    }

    fn inspect(&self, route: &Route, job: &Path) -> Check<(Value,Pins)> {
        let process = route.verify_export(job,&self.request,&self.selection)?;
        let base = job.join("files");
        exact_names(&base,&self.selection.files)?;
        let mut actual = Pins::new();
        for path in self.selection.files.keys() {
            actual.insert(path.clone(),sha256(&bounded(&base.join(path),8*M)?));
        }
        Ok((process,actual))
    }

    fn receipt(&self, route: &Route, job: &Path) -> Check<Value> {
        let (process,actual) = self.inspect(route,job)?;
        let key = &self.request["arguments"]["request_key"];
        let package = job.join("payload");
        let mut result = json!({"requestKey":key,"process":process,"automaticRetry":false,
            "databaseApplied":false,"writeAuthorized":false,"configurationWrites":0,
            "resourcesClosed":true,"platformStopped":true,"sourceDomain":"MainConfiguration",
            "requestSha256":hash(&self.request)?,"snapshotSha256":hash(&json!(actual))?,
            "fullExports":0,"localOnly":true});
        if actual != self.selection.files {
            no_file(&package)?;
            result["status"] = json!("refused");
            result["code"] = json!(DRIFT);
            result["sourceVerified"] = json!(false);
            return Ok(result);
        }
        exact_files(&package,&self.expected)?;
        let mut bytes = 0usize;
        for (file,pin) in &self.expected {
            bytes += pinned(&package.join(file),pin,M)?.len();
        }
        let components = self.members.iter().map(|m|json!({
            "target":m.object_name,"uuid":m.uuid,"mode":"update","changeId":m.change_id
        })).collect::<Vec<_>>();
        let names = self.members.iter().map(|m|m.object_name.as_str()).collect::<Vec<_>>();
        result["status"] = json!("prepared");
        result["candidateId"] = key.clone();
        result["sourceVerified"] = json!(true);
        result["inputFiles"] = json!(self.expected.len());
        result["inputBytes"] = json!(bytes);
        result["components"] = json!(components);
        result["captureObjects"] = json!(names);
        result["payload"] = json!(self.expected);
        if let Some(scopes) = &self.extended {
            result["verifiedMainFiles"] = json!(self.selection.files);
            result["fixtureReferences"] = json!(scopes.iter().flat_map(|s|s.references.clone())
                .collect::<Pins>());
            result["preparationOnly"] = json!(!route.reader.deployment_apply());
        }
        if let Some(form) = &self.members[0].form {
            result["formPlan"] = json!({"operationId":form.operation,"fingerprint":form.fingerprint,
                "bundleSha256":self.members[0].bundle_sha256});
        }
        result["fingerprint"] = json!(hash(&result)?);
        Ok(result)
    }

    fn execute(&self, route: &mut Route, inputs: Inputs) -> Check<Value> {
        let export = route.export(&self.request,&self.selection)?;
        let job = &export.job;
        let (_, actual) = self.inspect(route,job)?;
        let mut locks = Vec::new();
        if actual == self.selection.files {
            // Validate every member again after the native read. A partial
            // payload has no published receipt and can never be reused.
            let checked = self.inputs(&route.reader.fixture)?;
            need(inputs.bodies == checked.bodies,INPUT)?;
            let payload = job.join("payload");
            fs::create_dir(&payload).map_err(|_|UNKNOWN)?;
            locks.push(directory(&payload)?);
            for (name,pin) in &self.expected {
                let data = inputs.bodies.get(name).ok_or(INPUT)?;
                need(sha256(data)==*pin,INPUT)?;
                let file = payload.join(name);
                fs::create_dir_all(file.parent().ok_or(UNKNOWN)?).map_err(|_|UNKNOWN)?;
                for dir in file.ancestors().skip(1).take_while(|d| *d != payload) {
                    locks.push(directory(dir)?);
                }
                write_once(&file,data)?;
                locks.push(held(&file)?);
            }
        }
        let result = self.receipt(route,job)?;
        route.check()?;
        let terminal = publish_signal(&job.join("receipt.json"),result.clone())?;
        metadata::append(&mut route.index,&terminal)?;
        Ok(result)
    }
}

fn run(route: &mut Route, name: &str, a: &Value) -> Check<Value> {
    if matches!(name, recovery::INSPECT | recovery::FINISH) {
        return recovery::run(route,name,a);
    }
    let profile = &route.reader.fixture.seed.install["moduleDeployment"];
    let members = parse_profile(profile)?;
    let allowed = enabled(profile);
    let key = if name == APPLY {
        need(allowed, apply::DENIED)?;
        apply::key(a, &members)?
    } else {
        request_key(name,a,&members)?
    };
    let rows = metadata::read_index(&mut route.index,&route.base).map_err(|_|UNKNOWN)?;
    need(rows.len() <= if allowed {2} else {1}
        && rows.iter().all(|row| row.result.is_some()),UNKNOWN)?;
    if let Some(row) = rows.first() {
        let terminal = row.result.as_deref().ok_or(UNKNOWN)?;
        let plan = Plan::new(route,members,&row.key)?;
        let job = route.base.join(&row.key);
        let _dir = directory(&job).map_err(|_|UNKNOWN)?;
        need(hash(&plan.request)? == row.request,UNKNOWN)?;
        let mut stored = pin_json(&job.join("receipt.json"),terminal).map_err(|_|UNKNOWN)?;
        need(plan.receipt(route,&job).map_err(|_|UNKNOWN)? == stored,UNKNOWN)?;
        if let Some(application) = rows.get(1) {
            let (args,mut response) = apply::recorded(route,&plan,&stored,application)
                .map_err(|_|UNKNOWN)?;
            if key == application.key {
                need(name == STATUS || (name == APPLY && a == &args),CONFLICT)?;
                response["replayed"] = json!(true);
                return Ok(response);
            }
            need(name != APPLY,CONFLICT)?;
        }
        if name == APPLY {
            return apply::start(route,&plan,&stored,&job,a);
        }
        need(row.key == key, if name == STATUS { UNAVAILABLE } else { CONFLICT })?;
        if name == PREPARE {
            plan.inputs(&route.reader.fixture).map_err(|_|INPUT)?;
        }
        stored["replayed"] = json!(true);
        return Ok(stored);
    }
    need(name == PREPARE,UNAVAILABLE)?;
    let plan = Plan::new(route,members,&key)?;
    let inputs = plan.inputs(&route.reader.fixture).map_err(|_|INPUT)?;
    route.check()?;
    environment::check_inherited()?;
    plan.execute(route,inputs).map_err(|_|UNKNOWN)
}

pub(super) fn dispatch(reader: &Reader, name: &str, a: &Value) -> Result<Value,Value> {
    let result = Route::open(reader).and_then(|mut route| {
        let answer = run(&mut route,name,a);
        crate::profile::with_held(route.index, |_|answer)
    });
    let reply = result.map_err(|code| {
        let status = match code {
            "METADATA_ROUTE_BUSY" => "pending",
            c if environment::refused(c) => "refused",
            UNAVAILABLE => "unavailable",
            recovery::FIRST|recovery::STOP|recovery::KEYS|
            ARGS|PROFILE|CONFLICT|INPUT|apply::DENIED|apply::DB|"SESSION_DATABASE_ACCESS" => "refused",
            _ => "needs-review",
        };
        let mut response = json!({"status":status,"code":code,"requestKey":a["requestKey"],"automaticRetry":false,
            "writeAuthorized":false,"databaseApplied":false});
        if status != "refused" || matches!(name, recovery::INSPECT | recovery::FINISH) {
            // A failed observation is not evidence that the database is unchanged.
            response["databaseApplied"] = Value::Null;
            response["resultKnown"] = json!(false);
        }
        response
    })?;
    if matches!(name, PREPARE | APPLY) && reply["status"] == "refused" { Err(reply) } else { Ok(reply) }
}

#[cfg(test)]
mod tests;
