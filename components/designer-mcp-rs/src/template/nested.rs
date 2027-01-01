//! Local, one-shot preparation of a new default managed catalog form.
use super::{SIZE, hex, local, locked, output, pinned, uuid, valid_name, xml};
use crate::{placement::xml::nested::Target, resource::{Check,need}, session::prepare::directory};
use designer_mcp::sha256;
use rmcp::model::{Tool,ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value,json};
use std::{collections::{BTreeMap,BTreeSet},ffi::OsString,fs::File,path::PathBuf,sync::Mutex};

pub const PLAN:&str="plan_change";
const PREPARE:&str="prepare_nested_form_creation";
const STATUS:&str="nested_form_creation_status";
// PLAN already belongs to the shared plan_change slot in the tool catalogue.
mod apply;
mod native;
pub const TOOLS:[&str;4]=[PREPARE,STATUS,apply::APPLY,apply::FINISH];
const PROFILE:&str="NESTED_PROFILE";
const ARGS:&str="NESTED_ARGUMENTS";
const DRIFT:&str="NESTED_SOURCE_DRIFT";
const UNKNOWN:&str="NESTED_PREPARATION_UNKNOWN";
const LIMIT:u64=65536;

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Profile {
    schema_version:u8,
    input:Input,
    output:output::Grant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Input {
    plan_name:String,
    validation_base_commit:String,
    source_root:PathBuf,
    saved_root:PathBuf,
    catalog:String,
    parent_uuid:String,
    form:String,
    form_uuid:String,
    before_parent_sha256:String,
    planned_parent_sha256:String,
    saved_parent_sha256:String,
    descriptor_sha256:String,
    layout_sha256:String,
    module_sha256:String,
    siblings:Vec<Sibling>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Sibling {
    name:String,
    uuid:String,
    descriptor_sha256:String,
}

pub struct Reader {
    path:PathBuf,
    pin:String,
    input:Input,
    out:output::Destination,
    busy:Mutex<()>,
    application:Option<apply::Authority>,
}

struct Candidate {
    files:BTreeMap<String,Vec<u8>>,
    manifest:Value,
    plan:Value,
    _held:Vec<File>,
}

fn fingerprint(value:&Value)->Check<String> {
    Ok(sha256(&serde_json::to_vec(value).map_err(|_|PROFILE)?))
}

fn exists(path:&std::path::Path)->Check<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_)=>Ok(true),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
        Err(_)=>Err(UNKNOWN),
    }
}

impl Input {
    fn validate(&self)->Check<()> {
        need(valid_name(&self.catalog) && valid_name(&self.form) && self.siblings.len()<=128
            && (1..=64).contains(&self.plan_name.len()) && self.plan_name.bytes().all(|b|
                b.is_ascii_alphanumeric() || matches!(b,b'_'|b'-'))
            && hex(&self.validation_base_commit,40) && self.validation_base_commit!="0".repeat(40)
            && [&self.before_parent_sha256,&self.planned_parent_sha256,&self.saved_parent_sha256,
                &self.descriptor_sha256,&self.layout_sha256,&self.module_sha256].iter().all(|s|hex(s,64)),PROFILE)?;
        let mut ids=BTreeSet::new();
        let mut names=BTreeSet::from([self.form.to_lowercase()]);
        for id in [&self.parent_uuid,&self.form_uuid].into_iter().chain(self.siblings.iter().map(|s|&s.uuid)) {
            need(uuid(id) && id.bytes().any(|b|b!=b'0' && b!=b'-') && ids.insert(id.to_ascii_lowercase()),
                "NESTED_UUID_CONFLICT")?;
        }
        for sibling in &self.siblings {
            need(valid_name(&sibling.name) && names.insert(sibling.name.to_lowercase())
                && hex(&sibling.descriptor_sha256,64),PROFILE)?;
        }
        let canonical=|p:&PathBuf|->Check<PathBuf>{
            local(p)?;
            let absolute=p.canonicalize().map_err(|_|PROFILE)?;
            Ok(PathBuf::from(absolute.to_str().ok_or(PROFILE)?.to_uppercase()))
        };
        let a=canonical(&self.source_root)?;
        let b=canonical(&self.saved_root)?;
        need(!a.starts_with(&b) && !b.starts_with(&a),PROFILE)
    }

    fn paths(&self)->[String;4] {
        let base=format!("Catalogs/{}/Forms/{}",self.catalog,self.form);
        [format!("Catalogs/{}.xml",self.catalog), format!("{base}.xml"),
            format!("{base}/Ext/Form.xml"),format!("{base}/Ext/Form/Module.bsl")]
    }
}

impl Reader {
    pub fn open(args:&[OsString])->Check<Self> {
        need(args.len()==4 && args[2]=="--sha256",PROFILE)?;
        let review=args[0]=="--review-nested-form-creation";
        need(review || args[0]=="--nested-form-creation",PROFILE)?;
        let path=PathBuf::from(&args[1]);
        let pin=args[3].to_str().filter(|s|hex(s,64)).ok_or(PROFILE)?.to_owned();
        let p:Profile=serde_json::from_slice(&pinned(&path,&pin,LIMIT)?).map_err(|_|PROFILE)?;
        need(p.schema_version==1,PROFILE)?;
        p.input.validate()?;
        let out=output::Destination::for_roots(p.output,&p.input.source_root,&p.input.saved_root,review)?;
        Ok(Self{path,pin,input:p.input,out,busy:Mutex::new(()),application:None})
    }

    pub fn status(&self)->Value {
        if let Some(grant)=&self.application {return grant.status();}
        json!({"offline":true,"reviewOnly":self.out.review,"configurationWrites":0,
            "writeAuthorized":false,"captureAuthorized":false,"automaticRetry":false})
    }

    pub fn tool(&self,name:&str)->Option<Tool>{
        if let Some(grant)=&self.application {return grant.tool(name);}
        let id=json!({"type":"string","pattern":"^[a-f0-9]{32}$"});
        let hash=json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
        let (key,help,props)=match name {
            PLAN=>(PLAN,"Check the four exact local paths for a new managed catalog form. No 1C access.",
                json!({"name":{"type":"string"},"gitBase":{"type":"string","pattern":"^[a-f0-9]{40}$"},
                    "changedPaths":{"type":"array","minItems":4,"maxItems":4,"uniqueItems":true,
                        "items":{"type":"string"}}})),
            PREPARE=>(PREPARE,"Seal or verify a four-file candidate from a pinned saved parent. No capture, import or update.",
                json!({"requestKey":id,"planOperationId":id,"fingerprint":hash})),
            STATUS=>(STATUS,"Recheck the local plan and candidate without writing or resuming anything.",
                json!({"requestKey":id})),
            _=>return None,
        };
        let keys=props.as_object()?.keys().collect::<Vec<_>>();
        let schema=json!({"type":"object","properties":props,"required":keys,"additionalProperties":false});
        let read=self.out.review || name==STATUS;
        Some(Tool::new(key,help,schema.as_object()?.clone()).with_annotations(
            ToolAnnotations::new().read_only(read).idempotent(read).destructive(false).open_world(false)))
    }

    fn candidate(&self)->Check<Candidate> {
        let p=&self.input;
        let [parent,desc,layout,module]=p.paths();
        let paths=[(&p.source_root,"parent-before.xml",&p.before_parent_sha256),
            (&p.source_root,&parent,&p.planned_parent_sha256),(&p.saved_root,&parent,&p.saved_parent_sha256),
            (&p.source_root,&desc,&p.descriptor_sha256),(&p.source_root,&layout,&p.layout_sha256),
            (&p.source_root,&module,&p.module_sha256)];
        let mut dirs=BTreeSet::new();
        let neighbors=p.siblings.iter().map(|s| (s,p.saved_root.join(
            format!("Catalogs/{}/Forms/{}.xml",p.catalog,s.name)))).collect::<Vec<_>>();
        for path in paths.iter().map(|(root,path,_)|root.join(path))
            .chain(neighbors.iter().map(|(_,path)|path.clone())).chain([self.path.clone()]) {
            output::protect(&mut dirs,path.parent().ok_or(PROFILE)?)?;
        }
        let mut held=dirs.iter().map(|d|directory(d)).collect::<Check<Vec<_>>>()?;
        locked(&self.path,&self.pin,LIMIT,&mut held)?;
        let read=|path:&std::path::Path,pin:&str,held:&mut Vec<File>|{
            locked(path,pin,SIZE,held).map_err(|_|DRIFT)
        };
        let [before,planned,saved,descriptor,form,body]:[Vec<u8>;6]=paths.iter()
            .map(|(root,name,pin)|read(&root.join(name),pin,&mut held))
            .collect::<Check<Vec<_>>>()?.try_into().map_err(|_|PROFILE)?;
        let absent=||need(!exists(&p.saved_root.join(&desc))? &&
            !exists(&p.saved_root.join(desc.trim_end_matches(".xml")))?,"NESTED_FORM_CONFLICT");
        absent()?;
        let mut siblings=BTreeMap::new();
        for (s,path) in neighbors {
            let bytes=read(&path,&s.descriptor_sha256,&mut held)?;
            xml::sibling(&saved,&bytes,&p.catalog,&p.parent_uuid,&s.name,&s.uuid)?;
            siblings.insert(s.name.clone(),s.uuid.clone());
        }
        let target=Target {catalog:&p.catalog,parent_id:&p.parent_uuid,form:&p.form,
            child_id:&p.form_uuid,siblings:&siblings};
        let patched=target.build(&before,&planned,&saved)?;
        let version=xml::managed(&patched,&descriptor,("Catalog",Some(&p.catalog),&p.parent_uuid),
                                 (&p.form,&p.form_uuid))?;
        xml::layout(&form,&body,&version)?;
        absent()?;
        let files=BTreeMap::from([(parent,patched),(desc,descriptor),(layout,form),(module,body)]);
        let payload=files.iter().map(|(path,b)|json!({"path":path,"sha256":sha256(b),"size":b.len()}))
            .collect::<Vec<_>>();
        let owner=format!("Catalog.{}",p.catalog);
        let full=format!("{owner}.Form.{}",p.form);
        let projection=json!({"format":"nested-catalog-form-v1","name":p.plan_name,
            "gitBase":p.validation_base_commit,"gitBaseVerified":false,"profileSha256":self.pin,
            "changedPaths":files.keys().collect::<Vec<_>>(),"payload":payload,"xmlVersion":version,
            "parentUuid":p.parent_uuid,"formUuid":p.form_uuid,"changedObjects":[owner,full],
            "captureObjects":[owner],"existingForms":siblings,"savedParentSha256":p.saved_parent_sha256,
            "sourceDomain":"localSnapshots","configurationWrites":0,"writeAuthorized":false,
            "baselineVerified":false,"captureAuthorized":false,"automaticRetry":false});
        let fp=fingerprint(&projection)?;
        let plan=json!({"operationId":&fp[..32],"fingerprint":fp,"state":"Succeeded","plan":projection});
        let manifest=json!({"schemaVersion":"nested-catalog-form-v1","changeId":self.out.change,
            "plan":plan,"payload":payload,"configurationWrites":0,"writeAuthorized":false});
        Ok(Candidate{files,manifest,plan,_held:held})
    }

    fn execute(&self,name:&str,mut args:Value)->Check<Value> {
        let _one=self.busy.try_lock().map_err(|_|"NESTED_BUSY")?;
        let p=&self.input;
        let plan_path=self.out.form_plan_path();
        let bundle=self.out.manifest_path();
        let has_plan=exists(&plan_path)?;
        let claimed=exists(bundle.parent().ok_or(PROFILE)?)?;
        let intent=self.out.form_intent_path();
        need(exists(&intent)?==claimed,UNKNOWN)?;
        if name==STATUS {
            need(args==json!({"requestKey":self.out.change}),ARGS)?;
            if !has_plan && !claimed {
                return Ok(json!({"state":"NotStarted","requestKey":self.out.change,
                    "configurationWrites":0,"writeAuthorized":false,"automaticRetry":false}));
            }
        } else if name==PLAN {
            let paths=args.get_mut("changedPaths").and_then(Value::as_array_mut).ok_or(ARGS)?;
            need(paths.len()==4,ARGS)?;
            paths.sort_unstable_by(|a,b|a.as_str().cmp(&b.as_str()));
            let mut expected=p.paths();
            expected.sort();
            need(args==json!({"name":p.plan_name,"gitBase":p.validation_base_commit,"changedPaths":expected}),ARGS)?;
        } else {
            need(name==PREPARE && args["requestKey"]==self.out.change,ARGS)?;
        }
        need(has_plan || !claimed,UNKNOWN)?;
        let mut c=self.candidate()?;
        let bytes=serde_json::to_vec(&c.plan).map_err(|_|PROFILE)?;
        if !has_plan {
            need(name==PLAN && !self.out.review,"NESTED_PLAN_REQUIRED")?;
            self.out.create_form_plan(&bytes).map_err(|_|UNKNOWN)?;
        }
        let frozen=locked(&plan_path,&sha256(&bytes),LIMIT,&mut c._held).map_err(|_|UNKNOWN)?;
        need(frozen==bytes,UNKNOWN)?;
        if name==PREPARE {
            need(args==json!({"requestKey":self.out.change,"planOperationId":c.plan["operationId"],
                "fingerprint":c.plan["fingerprint"]}),ARGS)?;
        }
        if name==PLAN && !claimed { return Ok(c.plan); }
        if name==STATUS && !claimed {
            return Ok(json!({"state":"Planned","requestKey":self.out.change,"plan":c.plan,
                "writeAuthorized":false,"configurationWrites":0,"automaticRetry":false}));
        }
        need(claimed || !self.out.review,"NESTED_NOT_PREPARED")?;
        // An interrupted reservation or a missing output must not become a fresh
        // preparation when the server restarts. Never infer success from intent.
        let digest=fingerprint(&c.manifest)?;
        if !claimed {
            self.out.reserve_form(digest.as_bytes()).map_err(|_|UNKNOWN)?;
        }
        locked(&intent,&sha256(digest.as_bytes()),64,&mut c._held).map_err(|_|UNKNOWN)?;
        let files=c.manifest["payload"].as_array().ok_or(PROFILE)?.iter().zip(c.files.values())
            .map(|(entry,data)|(entry,data.as_slice())).collect::<Vec<_>>();
        let mut reply=json!({"state":"Succeeded","status":"prepared","requestKey":self.out.change,
            "candidateId":self.out.change,"fingerprint":digest,
            "payload":c.manifest["payload"],"captureObjects":c.plan["plan"]["captureObjects"],
            "changedObjects":c.plan["plan"]["changedObjects"],"configurationWrites":0,
            "captureAuthorized":false,"writeAuthorized":false,"automaticRetry":false});
        self.out.finish_files(&mut reply,&files,claimed,&c.manifest).map_err(|_|UNKNOWN)?;
        if name==PLAN {return Ok(c.plan);}
        Ok(reply)
    }

    pub fn call(&self,name:&str,args:Value)->Result<Value,Value>{
        if let Some(grant)=&self.application {return grant.call(self,name,args);}
        self.execute(name,args).map_err(|code|json!({"code":code,
            "state":if code==UNKNOWN {"NeedsReview"} else {"Failed"},"automaticRetry":false,
            "writeAuthorized":false,"captureAuthorized":false,"configurationWrites":0}))
    }
}
