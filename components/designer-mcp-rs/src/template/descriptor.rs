//! Sealed local preparation and separate capabilities for capture or application.
use super::{SIZE,hex,valid_name,uuid,pinned,locked,output,local};
use crate::{resource::{Check,need},session::prepare::directory,placement::xml::descriptor as xml};
use designer_mcp::sha256;
use rmcp::model::{Tool,ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value,json};
use std::{collections::{BTreeMap,BTreeSet},ffi::OsString,fs::{self,File},path::{Path,PathBuf},sync::Mutex};

mod native;
pub(crate) mod boolean;
mod apply;
mod job;
mod capture;
mod constant;
pub(crate) const APPLY_BOOLEAN:&str="apply_boolean_constant_from_plan";
pub(crate) use apply::FINISH;
pub(crate) use constant::Unavailable;
type Hashes=BTreeMap<String,String>;
type Files=BTreeMap<String,Vec<u8>>;
pub const TOOLS:[&str;4]=["prepare_catalog_default_reset","prepare_document_auxiliary_object_form",
    "prepare_materials_section_navigation","prepare_document_tabular_section"];
pub(crate) const APPLY_SECTION:&str="apply_document_tabular_section";
const STATUS:&str="mixed_package_status";
const PROFILE:&str="DESCRIPTOR_PROFILE";
const ARGS:&str="DESCRIPTOR_ARGUMENTS";
const DRIFT:&str="DESCRIPTOR_SOURCE_DRIFT";
const UNKNOWN:&str="DESCRIPTOR_PREPARATION_UNKNOWN";
const LIMIT:u64=128*1024;

#[derive(Clone,Copy,PartialEq,Deserialize)]
pub(crate) enum Kind { CatalogDefaultReset, DocumentAuxiliaryObjectForm, SectionNavigation, DocumentTabularSection, #[serde(skip)] Boolean }

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Profile {
    schema_version:u8,
    input:Input,
    output:output::Grant,
    #[serde(default,deserialize_with="required_value")]
    native:Option<native::Grant>,
}

fn required_value<'de,T:Deserialize<'de>,D:serde::Deserializer<'de>>(d:D)->Result<Option<T>,D::Error>{
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Input {
    kind:Kind,
    version:String,
    targets:Vec<String>,
    ids:Hashes,
    #[serde(default,deserialize_with="required_value")]
    form:Option<String>,
    #[serde(default,deserialize_with="required_value")]
    tabular:Option<xml::tabular::Section>,
    source_root:PathBuf,
    saved_root:PathBuf,
    selected:Hashes,
    saved:Hashes,
}

pub struct Reader {
    path:PathBuf,
    pin:String,
    input:Input,
    out:output::Destination,
    native:Option<native::Grant>,
    busy:Mutex<()>,
    application:Option<apply::Authority>,
}

fn exists(path:&Path)->Check<bool>{
    match fs::symlink_metadata(path){
        Ok(_)=>Ok(true),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
        Err(_)=>Err(UNKNOWN),
    }
}

fn inventory(root:&Path,pins:&Hashes,held:&mut Vec<File>)->Check<()> {
    let mut dirs=BTreeSet::from([root.to_owned()]);
    let mut expected=BTreeSet::new();
    for rel in pins.keys(){
        let path=root.join(rel);
        for dir in path.ancestors().skip(1).take_while(|d|*d!=root) {
            dirs.insert(dir.to_owned());
            expected.insert(dir.to_owned());
        }
        expected.insert(path);
    }
    for dir in dirs {
        held.push(directory(&dir)?);
        for entry in fs::read_dir(&dir).map_err(|_|DRIFT)? {
            need(expected.remove(&entry.map_err(|_|DRIFT)?.path()),DRIFT)?;
        }
    }
    need(expected.is_empty(),DRIFT)
}

fn load_exact(root:&Path,pins:&Hashes,held:&mut Vec<File>)->Check<Files> {
    inventory(root,pins,held)?;
    let mut left=32*1024*1024;
    let mut files=Files::new();
    for (rel,pin) in pins {
        let data=locked(&root.join(rel),pin,SIZE.min(left),held).map_err(|_|DRIFT)?;
        left-=data.len() as u64;
        files.insert(rel.clone(),data);
    }
    Ok(files)
}

impl Input {
    fn validate(&self)->Check<()> {
        let kinds:&[&str]=match self.kind {
            Kind::Boolean=>return Err(PROFILE),
            Kind::CatalogDefaultReset=>&["Catalog"],
            Kind::DocumentAuxiliaryObjectForm|Kind::DocumentTabularSection=>&["Document"],
            Kind::SectionNavigation=>&["Catalog","Document","Document","Document","Report","Subsystem"],
        };
        need(self.tabular.is_some()==(self.kind==Kind::DocumentTabularSection),PROFILE)?;
        let generating=self.tabular.is_some();
        if let Some(t)=&self.tabular {
            need(self.saved.len()==2 && self.ids.len()==2 && t.catalog.starts_with("Catalog.")
                && self.saved.contains_key(&xml::path(&t.catalog)?) && self.ids.contains_key(&t.catalog)
                && valid_name(&t.section_name) && valid_name(&t.field_name)
                && !matches!(t.field_name.to_lowercase().as_str(),"ссылка"|"ref"|"номерстроки"|"linenumber")
                && !matches!(t.section_name.to_lowercase().as_str(),"ссылка"|"ref"|"дата"|"date"|
                    "номер"|"number"|"проведен"|"posted"|"пометкаудаления"|"deletionmark"),PROFILE)?;
        }
        need(matches!(self.version.as_str(),"2.11"|"2.20") && self.targets.len()==kinds.len()
            && self.selected.len()==if generating {0}else{kinds.len()} && self.saved.len()<=256 && self.ids.len()<=128,PROFILE)?;
        let mut names=BTreeSet::new();
        let mut ids=BTreeSet::new();
        for (key,id) in &self.ids {
            need(uuid(id) && id.bytes().any(|b|b!=b'0' && b!=b'-')
                && ids.insert(id.to_ascii_lowercase()) && names.insert(key.to_lowercase()),PROFILE)?;
        }
        let mut distinct=BTreeSet::new();
        for (target,kind) in self.targets.iter().zip(kinds) {
            let path=xml::path(target)?;
            need(target.split('.').next()==Some(*kind) && distinct.insert(target)
                && self.ids.contains_key(target) && (generating || self.selected.contains_key(&path))
                && self.saved.contains_key(&path),PROFILE)?;
        }
        match (&self.form,self.kind) {
            (Some(leaf),Kind::DocumentAuxiliaryObjectForm)=>need(valid_name(leaf)
                && self.ids.contains_key(&format!("{}.Form.{leaf}",self.targets[0])),PROFILE)?,
            (Some(_),_)|(None,Kind::DocumentAuxiliaryObjectForm)=>return Err(PROFILE),
            _=>(),
        }
        for pins in [&self.selected,&self.saved] {
            let mut paths=BTreeSet::new();
            for (file,pin) in pins {
                need(xml::safe_path(file) && paths.insert(file.to_uppercase()) && hex(pin,64),PROFILE)?;
            }
        }
        let canonical=|path:&Path|->Check<PathBuf>{
            local(path)?;
            let absolute=path.canonicalize().map_err(|_|PROFILE)?;
            Ok(PathBuf::from(absolute.to_str().ok_or(PROFILE)?.to_uppercase()))
        };
        let a=canonical(&self.source_root)?;
        let b=canonical(&self.saved_root)?;
        need(!a.starts_with(&b) && !b.starts_with(&a),PROFILE)
    }

    fn package(&self,key:&str,saved:&Files,source:&Files)->Check<xml::Package>{
        let req=xml::Request{kind:self.kind,targets:&self.targets,ids:&self.ids,form:self.form.as_deref(),
            version:&self.version};
        match &self.tabular {
            Some(t)=>t.build(key,&req,saved,source),
            None=>req.build(saved,source),
        }
    }

    fn query(&self,key:&str)->Check<Value>{
        if let Some(t)=&self.tabular {
            return Ok(json!({"requestKey":key,"objectUuid":self.ids[&self.targets[0]],"catalogUuid":self.ids[&t.catalog],
                "sectionName":t.section_name,"fieldName":t.field_name}));
        }
        let mut pins=Hashes::new();
        for target in &self.targets {
            pins.insert(target.clone(),self.saved.get(&xml::path(target)?).ok_or(PROFILE)?.clone());
        }
        if self.kind==Kind::SectionNavigation {
            return Ok(json!({"requestKey":key,"savedPins":pins}));
        }
        let t=&self.targets[0];
        let mut data=json!({"requestKey":key,"objectName":t,"expectedDescriptorSha256":pins[t]});
        if let Some(form)=&self.form {
            data["formName"]=json!(form);
            data["formUuid"]=json!(self.ids[&format!("{t}.Form.{form}")]);
        }
        Ok(data)
    }
}

impl Reader {
    pub fn open(args:&[OsString])->Check<Self>{
        need(args.len()==4 && args[2]=="--sha256",PROFILE)?;
        let review=args[0]=="--review-descriptor-change";
        need(review || args[0]=="--descriptor-change",PROFILE)?;
        let path=PathBuf::from(&args[1]);
        let pin=args[3].to_str().filter(|s|hex(s,64)).ok_or(PROFILE)?.to_owned();
        let p:Profile=serde_json::from_slice(&pinned(&path,&pin,LIMIT)?).map_err(|_|PROFILE)?;
        need(p.schema_version==1,PROFILE)?;
        p.input.validate()?;
        let out=output::Destination::for_roots(p.output,&p.input.source_root,&p.input.saved_root,review)?;
        let reader=Self{path,pin,input:p.input,out,native:p.native,busy:Mutex::new(()),application:None};
        if let Some(g)=&reader.native {g.validate(&reader)?;}
        Ok(reader)
    }

    pub fn primary(&self)->&'static str {
        if let Some(a)=&self.application{return if a.review {STATUS} else if a.capture {capture::LOCK} else {a.apply_name()};}
        self.preparation()
    }

    fn preparation(&self)->&'static str {
        match self.input.kind {
            Kind::CatalogDefaultReset=>TOOLS[0],
            Kind::DocumentAuxiliaryObjectForm=>TOOLS[1],
            Kind::SectionNavigation=>TOOLS[2],
            Kind::DocumentTabularSection=>TOOLS[3],
            Kind::Boolean=>boolean::PREPARE,
        }
    }

    pub fn status(&self)->Value {
        if let Some(a)=&self.application{return a.status();}
        json!({"offline":self.native.is_none() || self.out.review,"reviewOnly":self.out.review,
            "configurationWrites":0,"captureAuthorized":false,"writeAuthorized":false,"automaticRetry":false})
    }

    pub fn tool(&self,name:&str)->Option<Tool>{
        if let Some(a)=&self.application{return a.tool(name);}
        let read=self.out.review || name==STATUS;
        let (key,help,expected)=if name==STATUS {
            (STATUS,"Check the original candidate without starting or resuming preparation.",
                json!({"requestKey":self.out.change}))
        } else if name==self.primary(){
            (self.primary(),"Verify pinned inputs and prepare one parent-only candidate. No capture, import or update.",
                self.input.query(&self.out.change).ok()?)
        } else {return None;};
        let props=expected.as_object()?.iter().map(|(k,v)|
            (k,json!({"type":if v.is_string() {"string"} else {"object"},"const":v}))).collect::<BTreeMap<_,_>>();
        let required=props.keys().collect::<Vec<_>>();
        let schema=json!({"type":"object","properties":props,"required":required,"additionalProperties":false});
        Some(Tool::new(key,help,schema.as_object()?.clone()).with_annotations(
            ToolAnnotations::new().read_only(read).idempotent(read).destructive(false).open_world(false)))
    }

    fn execute(&self,name:&str,args:Value)->Check<Value>{
        let _one=self.busy.try_lock().map_err(|_|"DESCRIPTOR_BUSY")?;
        let p=&self.input;
        let mut dirs=BTreeSet::new();
        for path in [&p.saved_root,&p.source_root,self.path.parent().ok_or(PROFILE)?] {
            output::protect(&mut dirs,path)?;
        }
        let mut held=dirs.iter().map(|dir|directory(dir)).collect::<Check<Vec<_>>>()?;
        locked(&self.path,&self.pin,LIMIT,&mut held)?;
        let intent=self.out.form_intent_path();
        let claimed=exists(self.out.manifest_path().parent().ok_or(PROFILE)?)?;
        need(exists(&intent)?==claimed,UNKNOWN)?;
        if let Some(g)=&self.native {
            need(exists(&g.slot(self))?==claimed,UNKNOWN)?;
        }
        need(args["requestKey"]==self.out.change,ARGS)?;
        if name==STATUS {
            need(args==json!({"requestKey":self.out.change}),ARGS)?;
            if !claimed {
                return Ok(json!({"state":"NotStarted","requestKey":self.out.change,
                    "configurationWrites":0,"writeAuthorized":false,"automaticRetry":false}));
            }
        } else {
            need(name==self.primary(),ARGS)?;
            let expected=p.query(&self.out.change)?;
            if args!=expected {
                need(!claimed,"REQUEST_KEY_CONFLICT")?;
                need(args.as_object().is_some_and(|obj|obj.keys().all(|k|expected.get(k).is_some())
                    && obj.len()==expected.as_object().map_or(0,|m|m.len())),ARGS)?;
                return Err(match p.kind {
                    Kind::SectionNavigation=>"NAVIGATION_BASELINE_DRIFT",
                    Kind::DocumentAuxiliaryObjectForm if args["formName"]!=expected["formName"]
                        || args["formUuid"]!=expected["formUuid"]=>"OBJECT_FORM_IDENTITY_REJECTED",
                    _=>"BASELINE_DRIFT",
                });
            }
        }
        need(claimed || !self.out.review,"DESCRIPTOR_NOT_PREPARED")?;
        let saved=load_exact(&p.saved_root,&p.saved,&mut held)?;
        let source=load_exact(&p.source_root,&p.selected,&mut held)?;
        let package=p.package(&self.out.change,&saved,&source)?;
        let payload=package.files.iter().map(|(path,b)|json!({"path":path,"size":b.len(),"sha256":sha256(b)}))
            .collect::<Vec<_>>();
        let paths=p.targets.iter().map(|t|xml::path(t)).collect::<Check<Vec<_>>>()?;
        let mut manifest=json!({"schemaVersion":"descriptor-change-v1","changeId":self.out.change,
            "tool":self.preparation(),"xmlVersion":p.version,"profileSha256":self.pin,"selectors":package.selectors,
            "objects":p.ids,"captureObjects":p.targets,"sourceFiles":paths,"selected":p.selected,"saved":p.saved,
            "payload":payload,"configurationWrites":0,"captureAuthorized":false,"writeAuthorized":false});
        if let Some(t)=&p.tabular {
            manifest["added"]=t.details(&self.out.change,&p.ids[&p.targets[0]]);
            manifest["referencePaths"]=json!([xml::path(&t.catalog)?]);
        }
        let digest=sha256(&serde_json::to_vec(&manifest).map_err(|_|PROFILE)?);
        if !claimed {
            self.out.reserve_form(digest.as_bytes()).map_err(|_|UNKNOWN)?;
        }
        locked(&intent,&sha256(digest.as_bytes()),64,&mut held).map_err(|_|UNKNOWN)?;
        if let Some(g)=&self.native {
            manifest["nativeEvidence"]=g.verify(self,&package.selectors,&digest,claimed,&mut held)
                .map_err(|_|UNKNOWN)?;
        }
        inventory(&p.source_root,&p.selected,&mut held).map_err(|_|UNKNOWN)?;
        inventory(&p.saved_root,&p.saved,&mut held).map_err(|_|UNKNOWN)?;
        let entries=payload.iter().zip(package.files.values()).map(|(meta,b)|(meta,b.as_slice())).collect::<Vec<_>>();
        let mut reply=json!({"state":"Succeeded","status":"prepared","requestKey":self.out.change,
            "candidateId":self.out.change,"sourceFiles":paths,"inputFiles":payload.len(),"payload":payload,
            "captureObjects":p.targets,"fullExports":0,"baselineVerified":self.native.is_some(),
            "databaseApplied":false,"configurationWrites":0,"captureAuthorized":false,
            "writeAuthorized":false,"automaticRetry":false});
        if p.tabular.is_some() {
            reply["planId"]=json!(self.out.change);
            reply["added"]=manifest["added"].clone();
            reply["referencePaths"]=manifest["referencePaths"].clone();
        }
        self.out.finish_files(&mut reply,&entries,claimed,&manifest).map_err(|_|UNKNOWN)?;
        reply["fingerprint"]=reply["bundleSha256"].clone();
        Ok(reply)
    }

    pub fn call(&self,name:&str,args:Value)->Result<Value,Value>{
        if let Some(a)=&self.application{return a.call(self,name,args);}
        self.execute(name,args).map_err(|code|json!({"code":code,
            "state":if code==UNKNOWN {"NeedsReview"} else {"Failed"},"automaticRetry":false,
            "writeAuthorized":false,"captureAuthorized":false,"configurationWrites":0}))
    }
}

pub(crate) mod role;
