//! Freeze only the three files of each existing managed form.
//! Owners are pinned identity evidence and never become payloads.
use super::{SIZE, batch::MAX, capabilities, hex, local, locked, output, pinned, uuid, valid_name, xml};
use crate::{resource::{Check, need}, session::prepare::directory};
use designer_mcp::sha256;
use rmcp::model::{Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value,json};
use std::{collections::{BTreeMap,BTreeSet},ffi::OsString,fs::File,path::PathBuf,sync::Mutex};

const PLAN: &str = "plan_change";
const FREEZE: &str = "prepare_forms_from_plan";
const PLAN_INVALID: &str = "FORM_PLAN_NOT_READY";
const PLAN_UNKNOWN: &str = "FORM_PLAN_OUTCOME_UNKNOWN";
pub const TOOLS: [&str;4] = ["prepare_form_change","prepare_form_batch_change",PLAN,FREEZE];
pub(super) const VERSIONS: [&str;2] = ["2.11","2.20"];
const PROFILE: &str = "FORM_PACKAGE_PROFILE";
const ARGS: &str = "FORM_PACKAGE_ARGUMENTS";
const DRIFT: &str = "FORM_PACKAGE_DRIFT";
const LIMIT: u64 = 65536;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
struct Profile {
    schema_version: u32,
    mode: String,
    #[serde(default)]
    plan_name: String,
    source_root: PathBuf,
    saved_root: PathBuf,
    validation_base_commit: String,
    members: Vec<Member>,
    output: output::Grant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
struct Member {
    object_name: String,
    uuid: String,
    parent_uuid: String,
    parent_sha256: String,
    descriptor_sha256: String,
    saved_module_sha256: String,
    candidate_module_sha256: String,
    saved_form_sha256: String,
    candidate_form_sha256: String,
}

struct Target {
    kind: &'static str,
    owner: Option<String>,
    leaf: String,
    parent: String,
    base: String,
}

impl Member {
    fn target(&self) -> Check<Target> {
        need(uuid(&self.uuid) && uuid(&self.parent_uuid)
            && (self.saved_form_sha256 != self.candidate_form_sha256
                || self.saved_module_sha256 != self.candidate_module_sha256)
            && [&self.parent_sha256,&self.descriptor_sha256,&self.saved_module_sha256,
                &self.candidate_module_sha256,&self.saved_form_sha256,&self.candidate_form_sha256]
                .iter().all(|v| hex(v,64)), PROFILE)?;
        let parts = self.object_name.split('.').collect::<Vec<_>>();
        match parts.as_slice() {
            ["CommonForm",leaf] if valid_name(leaf) => Ok(Target {
                kind:"Configuration", owner:None, leaf:leaf.to_string(),
                parent:"Configuration.xml".into(), base:format!("CommonForms/{leaf}"),
            }),
            [owner,name,"Form",leaf] if valid_name(name) && valid_name(leaf) => {
                let (kind,dir) = capabilities::owner(owner,capabilities::FORMS).ok_or(PROFILE)?;
                Ok(Target { kind, owner:Some(name.to_string()), leaf:leaf.to_string(),
                    parent:format!("{dir}/{name}.xml"), base:format!("{dir}/{name}/Forms/{leaf}") })
            }
            _ => Err(PROFILE),
        }
    }

    fn row(&self) -> Value {
        json!({"objectName":self.object_name,"uuid":self.uuid,"parentUuid":self.parent_uuid,
            "expectedGoldModuleSha256":self.saved_module_sha256,"expectedGoldFormSha256":self.saved_form_sha256})
    }
}

#[derive(Default)]
struct Progress {
    plan_attempted: bool,
    plan_ready: bool,
    bundle_ready: bool,
}

pub struct Reader {
    plan_name: String,
    path: PathBuf,
    pin: String,
    source: PathBuf,
    saved: PathBuf,
    commit: String,
    batch: bool,
    items: Vec<(Member,Target)>,
    out: output::Destination,
    ready: Mutex<Progress>,
}

impl Reader {
    pub fn open(args:&[OsString]) -> Check<Self> {
        need(args.len()==4 && args[2]=="--sha256", PROFILE)?;
        let review = args[0]=="--review-managed-forms";
        need(review || args[0]=="--managed-forms", PROFILE)?;
        let path = PathBuf::from(&args[1]);
        let pin = args[3].to_str().ok_or(PROFILE)?.to_string();
        need(hex(&pin,64), PROFILE)?;
        let mut p:Profile = serde_json::from_slice(&pinned(&path,&pin,LIMIT)?).map_err(|_|PROFILE)?;
        let planned = p.mode=="plan";
        if planned {
            need((1..=64).contains(&p.plan_name.len())
                && p.plan_name.as_bytes()[0].is_ascii_alphabetic()
                && p.plan_name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c,b'-'|b'_')), PROFILE)?;
        } else { need(p.plan_name.is_empty(),PROFILE)?; }
        let batch = planned || p.mode=="batch";
        need(p.schema_version==1 && (1..=MAX).contains(&p.members.len())
            && (batch || (p.mode=="single" && p.members.len()==1))
            && hex(&p.validation_base_commit,40) && p.validation_base_commit!="0".repeat(40), PROFILE)?;
        let mut names = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut parents = BTreeMap::new();
        let mut paths = BTreeMap::new();
        let mut items = Vec::new();
        p.members.sort_unstable_by(|a,b| a.object_name.cmp(&b.object_name));
        for m in p.members {
            let t = m.target()?;
            need(names.insert(m.object_name.to_lowercase()) && ids.insert(m.uuid.clone()), PROFILE)?;
            let info = (m.parent_uuid.clone(),m.parent_sha256.clone());
            need(paths.insert(t.parent.to_lowercase(),info.clone()).is_none_or(|v| v==info)
                && parents.insert(m.parent_uuid.clone(),t.parent.clone()).is_none_or(|v| v==t.parent), PROFILE)?;
            items.push((m,t));
        }
        need(ids.iter().all(|id| !parents.contains_key(id)), PROFILE)?;
        let source = p.source_root;
        let saved = p.saved_root;
        local(&source)?;
        local(&saved)?;
        let a = source.canonicalize().map_err(|_|PROFILE)?;
        let b = saved.canonicalize().map_err(|_|PROFILE)?;
        let a = PathBuf::from(a.to_str().ok_or(PROFILE)?.to_uppercase());
        let b = PathBuf::from(b.to_str().ok_or(PROFILE)?.to_uppercase());
        need(!a.starts_with(&b) && !b.starts_with(&a),PROFILE)?;
        let out = output::Destination::for_roots(p.output,&source,&saved,review)?;
        Ok(Self {path,pin,source,saved,commit:p.validation_base_commit,batch,items,out,plan_name:p.plan_name,ready:Mutex::default()})
    }

    pub fn primary(&self) -> &'static str { if self.plan_name.is_empty() { TOOLS[usize::from(self.batch)] } else { PLAN } }

    pub fn status(&self) -> Value {
        json!({"offline":true,"formPlan":!self.plan_name.is_empty(),"members":self.items.len(),"reviewOnly":self.out.review,
            "localBundleCreation":!self.out.review,"writeAuthorized":false})
    }

    pub fn tool(&self,name:&str) -> Option<Tool> {
        if !self.plan_name.is_empty() { return self.plan_tool(name); }
        if name!=self.primary() {return None;}
        let text = json!({"type":"string","minLength":1});
        let digest = json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
        let mut props = json!({"objectName":text,"expectedGoldModuleSha256":digest,"expectedGoldFormSha256":digest});
        if self.batch {
            props["uuid"] = text.clone();
            props["parentUuid"] = text.clone();
            let keys = props.as_object()?.keys().collect::<Vec<_>>();
            props = json!({"members":{"type":"array","minItems":1,"maxItems":MAX,"items":{
                "type":"object","properties":props,"required":keys,"additionalProperties":false}}});
        } else {
            props["expectedUuid"] = text.clone();
            props["expectedParentUuid"] = text.clone();
        }
        props["sourceRoot"] = text;
        let required = props.as_object()?.keys().collect::<Vec<_>>();
        let schema = json!({"type":"object","properties":props,"required":required,"additionalProperties":false});
        let help = if self.out.review { "Verify a sealed managed form bundle without repair or 1C access." }
            else { "Freeze existing managed forms locally. No parent payload, capture or 1C access." };
        Some(Tool::new(self.primary(),help,schema.as_object()?.clone()).with_annotations(
            ToolAnnotations::new().read_only(self.out.review).destructive(false)
                .idempotent(self.out.review).open_world(false)))
    }

    fn plan_tool(&self, name:&str) -> Option<Tool> {
        let (props,help) = match name {
            PLAN => (json!({
                "name":{"type":"string","const":self.plan_name},
                "changedPaths":{"type":"array","minItems":1,"maxItems":2*MAX,
                    "uniqueItems":true,"items":{"type":"string","minLength":1}},
                "gitBase":{"type":"string","const":self.commit}
            }),"Plan all and only changed layouts and modules of the pinned existing forms. Local snapshots only."),
            FREEZE => (json!({
                "planOperationId":{"type":"string","pattern":"^[a-f0-9]{32}$"},
                "fingerprint":{"type":"string","pattern":"^[a-f0-9]{64}$"},
                "baselineRoot":{"type":"string","minLength":1}
            }),"Recheck a successful local form plan and prepare its exact batch. No capture, application or 1C access."),
            _ => return None,
        };
        let keys = props.as_object()?.keys().collect::<Vec<_>>();
        let schema = json!({"type":"object","properties":props,"required":keys,"additionalProperties":false});
        let help = if self.out.review { "Verify the existing local form plan or package. Never create or repair files." } else { help };
        let key = if name==PLAN { PLAN } else { FREEZE };
        Some(Tool::new(key,help,schema.as_object()?.clone()).with_annotations(
            ToolAnnotations::new().read_only(self.out.review).destructive(false)
                .idempotent(self.out.review).open_world(false)))
    }

    fn changed_paths(&self) -> Vec<String> {
        let mut paths = Vec::new();
        for (m,t) in &self.items {
            if m.saved_module_sha256 != m.candidate_module_sha256 {
                paths.push(format!("{}/Ext/Form/Module.bsl",t.base));
            }
            if m.saved_form_sha256 != m.candidate_form_sha256 {
                paths.push(format!("{}/Ext/Form.xml",t.base));
            }
        }
        paths.sort_unstable();
        paths
    }

    fn plan_arguments(&self, mut args:Value) -> Check<()> {
        let paths = args.get_mut("changedPaths").and_then(Value::as_array_mut).ok_or(ARGS)?;
        need((1..=2*MAX).contains(&paths.len()), ARGS)?;
        paths.sort_unstable_by(|a,b| a.as_str().cmp(&b.as_str()));
        need(args==json!({"name":self.plan_name,"gitBase":self.commit,"changedPaths":self.changed_paths()}),
             "FORM_PLAN_SCOPE")
    }

    fn plan_record(&self, manifest:&Value, batch:&Value) -> Check<Value> {
        // The profile digest also binds parent and descriptor hashes, baseline
        // bytes, the destination and the selected local validation revision.
        let projection = json!({"format":"managed-form-plan-v1","name":self.plan_name,
            "profileSha256":self.pin,"gitBase":self.commit,"changedPaths":self.changed_paths(),
            "batchFingerprint":manifest["fingerprint"],"payload":manifest["payload"],
            "captureObjects":batch["captureObjects"],"changedObjects":batch["changedObjects"],
            "formCount":self.items.len(),"baselineVerified":false,"gitBaseVerified":false,
            "configurationWrites":0,"writeAuthorized":false});
        let fingerprint = sha256(&serde_json::to_vec(&projection).map_err(|_|PROFILE)?);
        let id = sha256(format!("managed-form-plan-v1\n{fingerprint}").as_bytes());
        Ok(json!({"operationId":&id[..32],"fingerprint":fingerprint,"state":"Succeeded",
            "plan":projection,"diagnosticCode":null,"message":null}))
    }

    fn check_plan(&self, record:&Value, create:bool, state:&mut Progress, held:&mut Vec<File>) -> Check<()> {
        let bytes = serde_json::to_vec(record).map_err(|_| PROFILE)?;
        let path = self.out.form_plan_path();
        let write = create && !self.out.review && !state.plan_ready;
        if write {
            need(!state.plan_attempted, PLAN_UNKNOWN)?;
            need(!path.try_exists().map_err(|_|PLAN_INVALID)?, "FORM_PLAN_ALREADY_EXISTS")?;
            state.plan_attempted = true;
            self.out.create_form_plan(&bytes).map_err(|_|PLAN_UNKNOWN)?;
        }
        let err = if write { PLAN_UNKNOWN } else { PLAN_INVALID };
        need(locked(&path,&sha256(&bytes),SIZE,held).map_err(|_|err)? == bytes,err)?;
        if write { state.plan_ready = true; }
        Ok(())
    }

    fn arguments(&self,name:&str,mut args:Value) -> Check<()> {
        need(name==self.primary(),ARGS)?;
        let m = &self.items[0].0;
        let expected = if self.batch {
            let rows = args.get_mut("members").and_then(Value::as_array_mut).ok_or(ARGS)?;
            need(rows.len()==self.items.len(),ARGS)?;
            rows.sort_unstable_by(|a,b| a["objectName"].as_str().cmp(&b["objectName"].as_str()));
            json!({"sourceRoot":self.source,"members":self.items.iter().map(|(m,_)|m.row()).collect::<Vec<_>>()})
        } else {
            json!({"sourceRoot":self.source,"objectName":m.object_name,"expectedUuid":m.uuid,
                "expectedParentUuid":m.parent_uuid,"expectedGoldModuleSha256":m.saved_module_sha256,
                "expectedGoldFormSha256":m.saved_form_sha256})
        };
        need(args==expected,ARGS)
    }

    fn files(&self,held:&mut Vec<File>) -> Check<Vec<(Value,Vec<u8>)>> {
        let mut dirs = BTreeSet::new();
        output::protect(&mut dirs,self.path.parent().ok_or(DRIFT)?)?;
        for (_,t) in &self.items {
            for root in [&self.source,&self.saved] {
                output::protect(&mut dirs,&root.join(&t.base).join("Ext/Form"))?;
            }
        }
        for dir in dirs { held.push(directory(&dir)?); }
        locked(&self.path,&self.pin,LIMIT,held)?;
        let mut result = Vec::new();
        let mut version = None;
        for (m,t) in &self.items {
            let descriptor = format!("{}.xml",t.base);
            let module = format!("{}/Ext/Form/Module.bsl",t.base);
            let form = format!("{}/Ext/Form.xml",t.base);
            let mut same = |path:&str,pin:&str| -> Check<Vec<u8>> {
                let current = locked(&self.source.join(path),pin,SIZE,held)?;
                need(current==locked(&self.saved.join(path),pin,SIZE,held)?,DRIFT)?;
                Ok(current)
            };
            let parent = same(&t.parent,&m.parent_sha256)?;
            let desc = same(&descriptor,&m.descriptor_sha256)?;
            let v = xml::managed(&parent,&desc,(t.kind,t.owner.as_deref(),&m.parent_uuid),(&t.leaf,&m.uuid))?;
            need(version.get_or_insert_with(||v.clone())==&v, DRIFT)?;
            let old = locked(&self.saved.join(&module),&m.saved_module_sha256,SIZE,held)?;
            let before = locked(&self.saved.join(&form),&m.saved_form_sha256,SIZE,held)?;
            xml::layout(&before,&old,&v)?;
            let bsl = locked(&self.source.join(&module),&m.candidate_module_sha256,SIZE,held)?;
            let layout = locked(&self.source.join(&form),&m.candidate_form_sha256,SIZE,held)?;
            xml::layout(&layout,&bsl,&v)?;
            for (path,role,bytes) in [(descriptor,"addressing-descriptor",desc),
                (module,"changed-module",bsl),(form,"changed-form",layout)] {
                result.push((json!({"path":path,"role":role,"sha256":sha256(&bytes)}),bytes));
            }
        }
        Ok(result)
    }

    fn manifest(&self,payload:&[&Value]) -> Check<(Value,Value)> {
        let (first,t) = &self.items[0];
        let (version,kind,header) = if self.batch {
            (1,"managed-form-batch","managed-form-batch-v1")
        } else if t.owner.is_none() {
            (5,"common-managed-form","common-managed-form-bundle-v5")
        } else {
            (2,"managed-form","managed-form-bundle-v2")
        };
        let mut fields = vec![header];
        if self.batch { fields.push(&self.commit); }
        for (m,_) in &self.items {
            fields.extend([m.object_name.as_str(),&m.uuid,&m.parent_uuid,&m.saved_module_sha256,&m.saved_form_sha256]);
        }
        if !self.batch { fields.push(&self.commit); }
        for row in payload {
            for key in ["path","sha256","role"] { fields.push(row[key].as_str().ok_or(PROFILE)?); }
        }
        let fingerprint = sha256(fields.join("\n").as_bytes());
        let names = self.items.iter().map(|(m,_)|&m.object_name).collect::<Vec<_>>();
        let mut manifest = json!({"schemaVersion":version,"sourceRoot":self.source,
            "changeId":self.out.change,"validationBaseCommit":self.commit,"fingerprint":fingerprint,"payload":payload});
        let object = if self.batch {
            manifest["members"] = json!(self.items.iter().map(|(m,_)|m.row()).collect::<Vec<_>>());
            format!("ManagedFormBatch.{}",self.out.change)
        } else {
            manifest.as_object_mut().ok_or(PROFILE)?.extend(first.row().as_object().ok_or(PROFILE)?.clone());
            manifest["changedObjects"] = json!(names);
            manifest["captureObjects"] = json!(names);
            first.object_name.clone()
        };
        let mut reply = json!({"status":"prepared","kind":kind,"schemaVersion":version,
            "objectName":object,"sourceRoot":self.source,"changeId":self.out.change,
            "bundlePath":self.out.manifest_path(),"fingerprint":fingerprint,
            "payload":payload,"changedObjects":names,"captureObjects":names,
            "validationBaseVerified":false,"baselineVerified":false,"sourceDomain":"localSnapshots",
            "writeAuthorized":false,"configurationWrites":0});
        if !self.batch {reply["parentUuid"] = json!(first.parent_uuid);}
        Ok((manifest,reply))
    }

    pub fn call(&self,name:&str,args:Value) -> Check<Value> {
        let planned = !self.plan_name.is_empty();
        match (planned,name) {
            (false,_) => self.arguments(name,args.clone())?,
            (true,PLAN) => self.plan_arguments(args.clone())?,
            (true,FREEZE) => {},
            _ => return Err(ARGS),
        }
        let mut ready = self.ready.try_lock().map_err(|_|"FORM_PACKAGE_BUSY")?;
        let mut held = Vec::new();
        let files = self.files(&mut held).map_err(|_|DRIFT)?;
        let payload = files.iter().map(|(entry,_)|entry).collect::<Vec<_>>();
        let (manifest,mut reply) = self.manifest(&payload)?;
        let mut plan = None;
        if planned {
            need(!ready.plan_attempted || ready.plan_ready, PLAN_UNKNOWN)?;
            let record = self.plan_record(&manifest,&reply)?;
            if name==PLAN {
                self.check_plan(&record,true,&mut ready,&mut held)?;
                return Ok(record);
            }
            need(args==json!({"planOperationId":record["operationId"],"fingerprint":record["fingerprint"],
                "baselineRoot":self.saved}), PLAN_INVALID)?;
            self.check_plan(&record,false,&mut ready,&mut held)?;
            plan = Some(record);
        }
        let bytes = files.iter().map(|(entry,data)|(entry,data.as_slice())).collect::<Vec<_>>();
        self.out.finish_files(&mut reply,&bytes,ready.bundle_ready,&manifest).map_err(|code| match code {
            "TEMPLATE_DESTINATION_UNAVAILABLE" => "FORM_PACKAGE_DESTINATION_UNAVAILABLE",
            "TEMPLATE_BUNDLE_MISMATCH" => "FORM_PACKAGE_MISMATCH",
            _ => "FORM_PACKAGE_OUTCOME_UNKNOWN",
        })?;
        ready.bundle_ready = true;
        if let Some(record) = plan {
            return Ok(json!({"prepared":true,"diagnosticCode":null,"planOperationId":record["operationId"],
                "fingerprint":record["fingerprint"],"change":reply,"formCount":self.items.len(),
                "baselineKind":"local-expectation","baselineVerified":false,"requiredUpdateMode":"ordinary",
                "applyTool":null,"nativeAdmission":null,"writeAuthorized":false,"configurationWrites":0}));
        }
        Ok(reply)
    }
}
