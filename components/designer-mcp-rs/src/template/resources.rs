//! Build a body-only package from a pinned 2.11 selection and one BSL
//! replacement per UUID. No caller-supplied output filenames or commands.
mod ordinary;
use super::{SIZE,batch::MAX,capabilities,hex,local,locked,output,pinned,uuid,valid_name,xml};
use crate::{resource::{Check,need,utf8},session::prepare::directory};
use designer_mcp::sha256;
use rmcp::model::{Tool,ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value,json};
use std::{collections::{BTreeMap,BTreeSet},ffi::OsString,fs::File,path::PathBuf,sync::Mutex};

pub const TOOLS: [&str;2] = ["prepare_resource_module_change","prepare_resource_module_batch"];
pub(super) const VERSION: &str = "2.11";
const PROFILE: &str = "RESOURCE_PACKAGE_PROFILE";
const ARGS: &str = "RESOURCE_PACKAGE_ARGUMENTS";
const DRIFT: &str = "RESOURCE_PACKAGE_DRIFT";
const LIMIT: u64 = 65536;
const MODULE: u64 = 256*1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Profile {
    schema_version:u32,
    mode:String,
    configuration_uuid:String,
    configuration_sha256:String,
    source_root:PathBuf,
    saved_root:PathBuf,
    members:Vec<Member>,
    output:output::Grant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Member {
    object_name:String,
    uuid:String,
    parent_uuid:String,
    parent_sha256:String,
    descriptor_sha256:String,
    saved_file_sha256:String,
    saved_module_sha256:String,
    candidate_module_sha256:String,
}

struct Target {
    kind:&'static str, owner:Option<String>, leaf:String, parent:String,
    descriptor:String, body:String, service:bool,
}

impl Member {
    fn target(&self)->Check<Target>{
        need(uuid(&self.uuid) && uuid(&self.parent_uuid)
            && self.saved_module_sha256!=self.candidate_module_sha256
            && [&self.parent_sha256,&self.descriptor_sha256,&self.saved_file_sha256,
                &self.saved_module_sha256,&self.candidate_module_sha256].iter().all(|v|hex(v,64)),PROFILE)?;
        let parts=self.object_name.split('.').collect::<Vec<_>>();
        let (kind,owner,leaf,parent,base,service)=match parts.as_slice() {
            [top @ ("CommonForm"|"WebService"),name] if valid_name(name)=>{
                let service=*top=="WebService";
                need(!service || self.saved_file_sha256==self.saved_module_sha256,PROFILE)?;
                ("Configuration",None,*name,"Configuration.xml".to_owned(),format!("{top}s/{name}"),service)
            }
            [top,name,"Form",leaf] if valid_name(name) && valid_name(leaf)=>{
                let (kind,dir)=capabilities::owner(top,capabilities::ORDINARY).ok_or(PROFILE)?;
                (kind,Some(name.to_string()),*leaf,format!("{dir}/{name}.xml"),
                    format!("{dir}/{name}/Forms/{leaf}"),false)
            }
            _=>return Err(PROFILE),
        };
        let file=if service {"Module.bsl"} else {"Form.bin"};
        Ok(Target{kind,owner,leaf:leaf.into(),parent,descriptor:format!("{base}.xml"),
            body:format!("{base}/Ext/{file}"),service})
    }

    fn row(&self)->Value {
        json!({"objectName":self.object_name,"uuid":self.uuid,"parentUuid":self.parent_uuid,
            "savedFileSha256":self.saved_file_sha256,"savedModuleSha256":self.saved_module_sha256,
            "candidateModuleSha256":self.candidate_module_sha256})
    }
}

fn validate_change(old:&[u8],expected:&str,candidate:&[u8])->Check<()> {
    need(sha256(old)==expected && old.starts_with(b"\xef\xbb\xbf")==candidate.starts_with(b"\xef\xbb\xbf"),DRIFT)?;
    let normalize=|bytes:&[u8]|->Check<String>{
        need(bytes.len() as u64<=MODULE,DRIFT)?;
        let text=utf8(bytes)?.replace("\r\n","\n");
        need(!text.trim().is_empty() && !text.contains(['\r','\0','\u{feff}']),DRIFT)?;
        Ok(text)
    };
    need(normalize(old)?!=normalize(candidate)?,DRIFT)
}

pub struct Reader {
    path:PathBuf, pin:String, config:String, config_pin:String,
    saved:PathBuf, source:PathBuf, batch:bool, items:Vec<(Member,Target)>,
    out:output::Destination, ready:Mutex<bool>,
}

impl Reader {
    pub fn open(args:&[OsString])->Check<Self>{
        need(args.len()==4 && args[2]=="--sha256",PROFILE)?;
        let review=args[0]=="--review-resource-modules";
        need(review || args[0]=="--resource-modules",PROFILE)?;
        let path=PathBuf::from(&args[1]);
        let pin=args[3].to_str().ok_or(PROFILE)?.to_string();
        need(hex(&pin,64),PROFILE)?;
        let mut p:Profile=serde_json::from_slice(&pinned(&path,&pin,LIMIT)?).map_err(|_|PROFILE)?;
        let batch=p.mode=="batch";
        need(p.schema_version==1 && uuid(&p.configuration_uuid) && hex(&p.configuration_sha256,64)
            && (1..=MAX).contains(&p.members.len()) && (batch || (p.mode=="single" && p.members.len()==1)),PROFILE)?;
        let mut names=BTreeSet::new();
        let mut ids=BTreeSet::new();
        let root="Configuration.xml".to_owned();
        let mut parents=BTreeMap::from([(p.configuration_uuid.clone(),root.clone())]);
        let mut paths=BTreeMap::from([(root.to_lowercase(),(p.configuration_uuid.clone(),p.configuration_sha256.clone()))]);
        let mut items=Vec::new();
        p.members.sort_unstable_by(|a,b|a.object_name.cmp(&b.object_name));
        for m in p.members {
            let t=m.target()?;
            need(names.insert(m.object_name.to_lowercase()) && ids.insert(m.uuid.clone()),PROFILE)?;
            let info=(m.parent_uuid.clone(),m.parent_sha256.clone());
            need(paths.insert(t.parent.to_lowercase(),info.clone()).is_none_or(|v|v==info)
                && parents.insert(m.parent_uuid.clone(),t.parent.clone()).is_none_or(|v|v==t.parent),PROFILE)?;
            items.push((m,t));
        }
        need(ids.iter().all(|id|!parents.contains_key(id)),PROFILE)?;
        let source=p.source_root;
        let saved=p.saved_root;
        let canonical=|dir:&PathBuf|->Check<PathBuf>{
            local(dir)?;
            let full=dir.canonicalize().map_err(|_|PROFILE)?;
            Ok(PathBuf::from(full.to_str().ok_or(PROFILE)?.to_uppercase()))
        };
        let a=canonical(&source)?;
        let b=canonical(&saved)?;
        need(!a.starts_with(&b) && !b.starts_with(&a),PROFILE)?;
        let out=output::Destination::for_roots(p.output,&source,&saved,review)?;
        Ok(Self{path,pin,config:p.configuration_uuid,config_pin:p.configuration_sha256,
            source,saved,batch,items,out,ready:Mutex::new(false)})
    }

    pub fn primary(&self)->&'static str {TOOLS[usize::from(self.batch)]}

    pub fn status(&self)->Value {
        json!({"offline":true,"members":self.items.len(),"reviewOnly":self.out.review,
            "localBundleCreation":!self.out.review,"writeAuthorized":false})
    }

    pub fn tool(&self,name:&str)->Option<Tool>{
        if name!=self.primary(){return None;}
        let text=json!({"type":"string","minLength":1});
        let digest=json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
        let mut props=json!({"objectName":text,"uuid":text,"parentUuid":text,"savedFileSha256":digest,
            "savedModuleSha256":digest,"candidateModuleSha256":digest});
        if self.batch {
            let keys=props.as_object()?.keys().collect::<Vec<_>>();
            props=json!({"members":{"type":"array","minItems":1,"maxItems":MAX,"items":{
                "type":"object","properties":props,"required":keys,"additionalProperties":false}}});
        }
        props["sourceRoot"]=text.clone();
        props["configurationUuid"]=text;
        let keys=props.as_object()?.keys().collect::<Vec<_>>();
        let schema=json!({"type":"object","properties":props,"required":keys,"additionalProperties":false});
        let help=if self.out.review {"Verify a sealed ordinary form or web service module package without repair."}
            else {"Build one pinned local body-only package. No platform, network or repository access."};
        Some(Tool::new(self.primary(),help,schema.as_object()?.clone()).with_annotations(
            ToolAnnotations::new().read_only(self.out.review).destructive(false)
                .idempotent(self.out.review).open_world(false)))
    }

    fn arguments(&self,name:&str,mut args:Value)->Check<()>{
        need(name==self.primary(),ARGS)?;
        let mut expected=if self.batch {
            let rows=args.get_mut("members").and_then(Value::as_array_mut).ok_or(ARGS)?;
            need(rows.len()==self.items.len(),ARGS)?;
            rows.sort_unstable_by(|a,b|a["objectName"].as_str().cmp(&b["objectName"].as_str()));
            json!({"members":self.items.iter().map(|(m,_)|m.row()).collect::<Vec<_>>()})
        }else{self.items[0].0.row()};
        expected["sourceRoot"]=json!(self.source);
        expected["configurationUuid"]=json!(self.config);
        need(args==expected,ARGS)
    }

    fn inventory(&self)->Check<()>{
        let mut files=self.items.iter().map(|(m,_)|format!("{}.bsl",m.uuid)).collect::<BTreeSet<_>>();
        for entry in std::fs::read_dir(&self.source).map_err(|_|DRIFT)? {
            let item=entry.map_err(|_|DRIFT)?;
            need(files.remove(item.file_name().to_str().ok_or(DRIFT)?),DRIFT)?;
        }
        need(files.is_empty(),DRIFT)
    }

    fn packages(&self,held:&mut Vec<File>)->Check<Vec<(Value,Vec<u8>)>>{
        let mut dirs=BTreeSet::new();
        output::protect(&mut dirs,self.path.parent().ok_or(DRIFT)?)?;
        output::protect(&mut dirs,&self.source)?;
        for (_,t) in &self.items {
            output::protect(&mut dirs,self.saved.join(&t.body).parent().ok_or(DRIFT)?)?;
        }
        for dir in dirs {held.push(directory(&dir)?);}
        locked(&self.path,&self.pin,LIMIT,held)?;
        self.inventory()?;
        let root=locked(&self.saved.join("Configuration.xml"),&self.config_pin,SIZE,held)?;
        let mut files=Vec::new();
        for (m,t) in &self.items {
            let owner;
            let parent=if let Some(name)=&t.owner {
                xml::registered_owner(&root,&self.config,t.kind,name)?;
                owner=locked(&self.saved.join(&t.parent),&m.parent_sha256,SIZE,held)?;
                &owner
            } else { &root };
            let desc=locked(&self.saved.join(&t.descriptor),&m.descriptor_sha256,SIZE,held)?;
            xml::resource(parent,&desc,(t.kind,t.owner.as_deref(),&m.parent_uuid),(&t.leaf,&m.uuid),t.service)?;
            let previous=locked(&self.saved.join(&t.body),&m.saved_file_sha256,SIZE,held)?;
            let path=self.source.join(format!("{}.bsl",m.uuid));
            let replacement=locked(&path,&m.candidate_module_sha256,MODULE,held)?;
            let data=if t.service {
                validate_change(&previous,&m.saved_module_sha256,&replacement)?;
                replacement
            } else {
                ordinary::replace(&previous,&m.saved_module_sha256,&replacement)?
            };
            let role=if t.service {"web-service-module"} else {"ordinary-form-module"};
            files.push((json!({"path":t.body,"sha256":sha256(&data),"role":role}),data));
        }
        self.inventory()?;
        Ok(files)
    }

    pub fn call(&self,name:&str,args:Value)->Check<Value>{
        self.arguments(name,args)?;
        let mut ready=self.ready.try_lock().map_err(|_|"RESOURCE_PACKAGE_BUSY")?;
        let mut held=Vec::new();
        let files=self.packages(&mut held).map_err(|_|DRIFT)?;
        let payload=files.iter().map(|(entry,_)|entry).collect::<Vec<_>>();
        let names=self.items.iter().map(|(m,_)|&m.object_name).collect::<Vec<_>>();
        let members=self.items.iter().map(|(m,_)|{
            let mut row=m.row();
            row["parentSha256"]=json!(m.parent_sha256);
            row["descriptorSha256"]=json!(m.descriptor_sha256);
            row
        }).collect::<Vec<_>>();
        let mut manifest=json!({"schemaVersion":1,"kind":"resource-module-bundle","tool":self.primary(),
            "configurationUuid":self.config,"configurationSha256":self.config_pin,"members":members,
            "payload":payload,"changedObjects":names,"captureObjects":names});
        let fingerprint=sha256(manifest.to_string().as_bytes());
        manifest["fingerprint"]=json!(fingerprint);
        manifest["sourceRoot"]=json!(self.source);
        manifest["changeId"]=json!(self.out.change);
        let mut reply=json!({"status":"prepared","schemaVersion":1,"kind":"resource-module-bundle",
            "changeId":self.out.change,"fingerprint":fingerprint,"bundlePath":self.out.manifest_path(),
            "changedObjects":names,"captureObjects":names,"payload":payload,
            "sourceDomain":"localSnapshots","baselineVerified":false,
            "configurationWrites":0,"writeAuthorized":false,"automaticRetry":false});
        let entries=files.iter().map(|(entry,data)|(entry,data.as_slice())).collect::<Vec<_>>();
        self.out.finish_files(&mut reply,&entries,*ready,&manifest).map_err(|e|match e{
            "TEMPLATE_DESTINATION_UNAVAILABLE"=>"RESOURCE_PACKAGE_DESTINATION_UNAVAILABLE",
            "TEMPLATE_BUNDLE_MISMATCH"=>"RESOURCE_PACKAGE_MISMATCH",
            _=>"RESOURCE_PACKAGE_OUTCOME_UNKNOWN",
        })?;
        *ready=true;
        Ok(reply)
    }
}
