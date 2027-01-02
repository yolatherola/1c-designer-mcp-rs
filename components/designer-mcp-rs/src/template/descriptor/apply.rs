//! Capability for one prepared package on a closed two-client training pair.
use super::*;
use super::job::Job;
use crate::{profile::bounded,session::{persist,persist_bytes}};
use std::path::Path;

pub(super) const APPLY:&str="apply_mixed_package";
pub(crate) const FINISH:&str="finish_loaded_descriptor_change";
const OP:&str="operation_status";
pub(super) const UNSURE:&str="DESCRIPTOR_APPLY_UNKNOWN";
pub(super) const DENIED:&str="DESCRIPTOR_PERMISSION";
const INVALID:&str="DESCRIPTOR_AUTHORITY";

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(super) struct Grant {
    pub root:PathBuf,
    pub owner_sha256:String,
    pub owner_birth:String,
    pub platform_exe:PathBuf,
    pub profile_sha256:String,
    pub bundle_sha256:String,
    pub operation_id:String,
    pub root_uuid:String,
    pub configuration:String,
    pub neighbor:String,
    pub neighbor_uuid:String,
    pub stage:String,
    pub files:[[u64;2];3],
    pub actors:[String;2],
    pub captures:Hashes,
    pub baseline:Hashes,
    #[serde(default)]
    pub allow_capture:bool,
    pub capture_receipt:Option<String>,
    pub allow_load:bool,
    pub allow_update:bool,
    pub load_only:bool,
    #[serde(default,deserialize_with="required_value")]
    pub boolean:Option<constant::Permit>,
}

pub(super) struct Authority {
    pub g:Grant,
    pub pin:String,
    pub modules:Hashes,
    pub selectors:Vec<String>,
    pub capture:bool,
    pub review:bool,
    pub constant:Option<constant::Plan>,
    gate:Mutex<()>,
}

fn fingerprint(value:&Value)->Check<String>{
    Ok(sha256(&serde_json::to_vec(value).map_err(|_|INVALID)?))
}

impl Reader {
    pub fn application(args:&[OsString])->Check<Self>{
        need(args.len()==4 && args[2]=="--sha256",INVALID)?;
        let capture=args[0]=="--capture-descriptor-change" || args[0]=="--review-descriptor-capture";
        let review=args[0]=="--review-descriptor-application" || args[0]=="--review-descriptor-capture";
        need(review || capture || args[0]=="--apply-descriptor-change",INVALID)?;
        let path=PathBuf::from(&args[1]);
        let pin=args[3].to_str().filter(|s|hex(s,64)).ok_or(INVALID)?.to_owned();
        let g:Grant=serde_json::from_slice(&pinned(&path,&pin,LIMIT)?).map_err(|_|INVALID)?;
        let root=&g.root;
        let permit=if capture {"capture.json"}else{"grant.json"};
        need(g.allow_capture==capture && g.allow_load!=capture && g.allow_update!=capture
            && (!capture || (!g.load_only && g.capture_receipt.is_none()))
            && g.capture_receipt.as_deref().is_none_or(|v|hex(v,64)),INVALID)?;
        need(path==root.join(permit) && root.parent().and_then(Path::file_name)
            .is_some_and(|s|s=="descriptor-application")
            && root.file_name().and_then(|s|s.to_str()).is_some_and(|s|hex(s,32))
            && hex(&g.operation_id,32) && g.operation_id!="0".repeat(32)
            && hex(&g.owner_birth,16) && valid_name(&g.configuration)
            && g.actors[0]!=g.actors[1]
            && g.files.iter().all(|id|!id.contains(&0)) && g.files.iter().collect::<BTreeSet<_>>().len()==3
            && matches!(g.stage.as_str(),"catalog"|"document"|"materials"|"tabular"|"boolean")
            && (g.stage=="boolean")==g.boolean.is_some()
            && [&g.owner_sha256,&g.profile_sha256,&g.bundle_sha256].into_iter()
                .chain(g.actors.iter()).chain(g.captures.values()).chain(g.baseline.values())
                .all(|s|hex(s,64)),INVALID)?;
        if g.boolean.is_some() {
            need(uuid(&g.root_uuid) && uuid(&g.neighbor_uuid) && g.root_uuid!=g.neighbor_uuid
                && g.neighbor.starts_with("Document.") && xml::path(&g.neighbor).is_ok()
                && g.captures.contains_key(&g.neighbor)
                && (capture || g.capture_receipt.is_some() && g.load_only),INVALID)?;
            let (mut reader,plan,selectors)=boolean::adapter(&g)?;
            reader.application=Some(Authority{g,pin,modules:Hashes::new(),selectors,capture,
                review,constant:Some(plan),gate:Mutex::new(())});
            return Ok(reader)
        }
        let base=root.join("mcp");
        let mut reader=Reader::open(&["--review-descriptor-change".into(),
            base.join(format!("{}-profile.json",g.stage)).into_os_string(),"--sha256".into(),
            g.profile_sha256.clone().into()])?;
        let p=&reader.input;
        let stage=match p.kind {
            Kind::Boolean=>return Err(INVALID),
            Kind::CatalogDefaultReset=>"catalog",
            Kind::DocumentAuxiliaryObjectForm=>"document",
            Kind::SectionNavigation=>"materials",
            Kind::DocumentTabularSection=>"tabular",
        };
        need(reader.native.is_none() && stage==g.stage && p.version=="2.11"
            && p.saved_root==base.join(stage) && p.source_root==base.join(format!("{stage}-selected"))
            && reader.out.manifest_path()==base.join(format!("{stage}-out")).join(&reader.out.change).join("bundle.json")
            && reader.out.change!=g.operation_id && uuid(&g.root_uuid) && uuid(&g.neighbor_uuid)
            && g.root_uuid!=g.neighbor_uuid && g.neighbor.starts_with("Document.")
            && xml::path(&g.neighbor).is_ok() && g.captures.contains_key(&g.neighbor)
            && g.captures.len()==p.ids.len()+1,INVALID)?;
        let mut modules=Hashes::new();
        let mut selectors=p.targets.clone();
        let mut expected=BTreeSet::new();
        for (name,id) in &p.ids {
            need(g.captures.contains_key(name) && !name.to_lowercase().eq(&g.neighbor.to_lowercase())
                && id!=&g.root_uuid && id!=&g.neighbor_uuid,INVALID)?;
            expected.insert(id.clone());
            if p.tabular.as_ref().is_some_and(|t|t.catalog==*name) {
                selectors.push(name.clone());
                continue;
            }
            if !p.targets.contains(name) {
                let (parent,leaf)=name.split_once(".Form.").ok_or(INVALID)?;
                need(p.targets.contains(&parent.to_owned()) && valid_name(leaf),INVALID)?;
                selectors.push(name.clone());
                expected.insert(format!("{id}.0"));
                continue;
            }
            let rel=xml::path(name)?;
            let prefix=format!("{}/Ext/",rel.strip_suffix(".xml").ok_or(INVALID)?);
            for (file,pin) in p.saved.iter().filter(|(k,_)|k.starts_with(&prefix)) {
                need(file==&format!("{prefix}ObjectModule.bsl") && !name.starts_with("Subsystem."),INVALID)?;
                modules.insert(id.clone(),pin.clone());
                expected.insert(format!("{id}.0"));
            }
        }
        need(expected.iter().eq(g.baseline.keys()),INVALID)?;
        reader.application=Some(Authority{g,pin,modules,selectors,capture,review,constant:None,gate:Mutex::new(())});
        Ok(reader)
    }
}

impl Authority {
    pub(super) fn apply_name(&self)->&'static str {
        if self.constant.is_some() {APPLY_BOOLEAN}else if self.g.stage=="tabular" {APPLY_SECTION}else{APPLY}
    }

    pub(super) fn status(&self)->Value {
        if self.capture {return json!({"artificialFileDB":true,"captureOnly":true,"reviewOnly":self.review,
            "automaticRetry":false,"configurationWrites":0,"repositoryCommit":false,"operationStatus":OP});}
        json!({"artificialFileDB":true,"captureRequired":true,"automaticRetry":false,
            "reviewOnly":self.review,"loadOnly":self.g.load_only,"repositoryCommit":false,"operationStatus":OP})
    }

    pub(super) fn tool(&self,name:&str)->Option<Tool>{
        let id=json!({"type":"string","pattern":"^[a-f0-9]{32}$"});
        let hash=json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
        let (key,help,props,read)=match name {
            capture::REQUIRE if self.capture && !self.review=>(capture::REQUIRE,
                "Verify the free parents, source, owner and neighbor in a closed training pair.",
                json!({"candidateId":id,"fingerprint":hash}),true),
            capture::LOCK if self.capture && !self.review=>(capture::LOCK,
                "Capture only the verified free parents once. No children, load, update or commit.",
                json!({"candidateId":id,"fingerprint":hash,"requestKey":id,
                    "objects":{"type":"array","uniqueItems":true,"items":{"type":"string"},"minItems":1,"maxItems":6},
                    "confirmedCapturePermission":{"type":"boolean","const":true}}),false),
            APPLY_BOOLEAN if !self.capture && !self.review && self.constant.is_some()=>(APPLY_BOOLEAN,
                "Load one sealed Boolean registration and its reviewed rights. A separate verified update is required.",
                json!({"requestKey":id,"preparedPlanId":id,"fingerprint":hash}),false),
            APPLY_SECTION if !self.capture && !self.review && name==self.apply_name()=>(APPLY_SECTION,
                "Add one reviewed document section and a single catalog reference field on an owned training pair.",
                json!({"requestKey":id,"planId":id,"fingerprint":hash,"confirmedOrdinaryMaintenanceWindow":{"const":true,"type":"boolean"},
                    "confirmedDeployPermission":{"const":true,"type":"boolean"},
                    "confirmedUpdatePermission":{"const":!self.g.load_only,"type":"boolean"}}),false),
            APPLY if !self.capture && !self.review && name==self.apply_name()=>(APPLY,"Load a sealed property change once in a closed training pair. Requires a verified capture.",
                json!({"requestKey":id,"candidateId":id,"fingerprint":hash,"confirmedOrdinaryMaintenanceWindow":{"const":true,"type":"boolean"},
                    "confirmedDeployPermission":{"const":true,"type":"boolean"},
                    "confirmedUpdatePermission":{"const":!self.g.load_only,"type":"boolean"}}),false),
            FINISH if !self.review && self.g.load_only=>(FINISH,"Update only after an explicitly stopped, verified load. Never reload.",
                json!({"requestKey":id,"loadedReceipt":hash,"confirmedUpdatePermission":{"const":true,"type":"boolean"}}),false),
            OP=>(OP,"Read the retained one-shot result without launching 1C.",json!({"operationId":id}),true),
            STATUS=>(STATUS,"Read the local application journal without resuming anything.",json!({"requestKey":id}),true),
            _=>return None,
        };
        let keys=props.as_object()?.keys().collect::<Vec<_>>();
        let schema=json!({"type":"object","properties":props,"required":keys,"additionalProperties":false});
        Some(Tool::new(key,help,schema.as_object()?.clone()).with_annotations(
            ToolAnnotations::new().read_only(read).idempotent(read).destructive(!read).open_world(false)))
    }

    pub(super) fn slot(&self)->PathBuf {self.g.root.join(if self.capture {"descriptor-capture"}else{"descriptor-load"})}

    fn marker(&self,finish:bool)->Value {
        json!({"operationId":self.g.operation_id,"authoritySha256":self.pin,
            "candidateFingerprint":self.g.bundle_sha256,"finish":finish,"automaticRetry":false})
    }

    fn started(&self,dir:&Path,finish:bool)->Check<bool> {
        let intent=dir.with_extension("intent");
        let found=exists(dir)?;
        need(exists(&intent)?==found,UNSURE)?;
        if found {pinned(&intent,&fingerprint(&self.marker(finish))?,LIMIT)?;}
        Ok(found)
    }

    fn authorize(&self,reader:&Reader,name:&str,a:&Value)->Check<()> {
        let g=&self.g;
        let key=&g.operation_id;
        let expected=match name {
            STATUS=>json!({"requestKey":key}),
            OP=>json!({"operationId":key}),
            capture::REQUIRE if self.capture && !self.review=>json!({"candidateId":reader.out.change,"fingerprint":g.bundle_sha256}),
            capture::LOCK if self.capture && !self.review=>json!({"requestKey":key,"candidateId":reader.out.change,
                "fingerprint":g.bundle_sha256,"objects":reader.input.targets,"confirmedCapturePermission":true}),
            APPLY_BOOLEAN if !self.capture && !self.review && self.constant.is_some()=>json!({
                "requestKey":key,"preparedPlanId":reader.out.change,"fingerprint":g.bundle_sha256}),
            APPLY_SECTION if !self.capture && !self.review && name==self.apply_name()=>json!({"requestKey":key,"planId":reader.out.change,
                "fingerprint":g.bundle_sha256,"confirmedOrdinaryMaintenanceWindow":true,
                "confirmedDeployPermission":true,"confirmedUpdatePermission":!g.load_only}),
            APPLY if !self.capture && !self.review && name==self.apply_name()=>json!({"requestKey":key,"candidateId":reader.out.change,
                "fingerprint":g.bundle_sha256,"confirmedOrdinaryMaintenanceWindow":true,
                "confirmedDeployPermission":true,"confirmedUpdatePermission":!g.load_only}),
            FINISH if !self.review && g.load_only && a["loadedReceipt"].as_str().is_some_and(|v|hex(v,64))=>
                json!({"requestKey":key,"loadedReceipt":a["loadedReceipt"],"confirmedUpdatePermission":true}),
            _=>return Err(DENIED)
        };
        need(a==&expected,DENIED)
    }

    pub(super) fn check_journal(&self,dir:&Path,pins:&serde_json::Map<String,Value>,mut expected:BTreeSet<String>,steps:Vec<&str>)->Check<()> {
        for step in steps {
            for suffix in ["intent","process","exit"] {expected.insert(format!("{step}-{suffix}.json"));}
            let read=|suffix:&str|->Check<Value>{
                let name=format!("{step}-{suffix}.json");
                let bytes=pinned(&dir.join(&name),pins.get(&name).and_then(Value::as_str).ok_or(UNSURE)?,LIMIT)?;
                serde_json::from_slice(&bytes).map_err(|_|UNSURE)
            };
            need(read("exit")?==json!({"code":0,"closed":true,"phase":step})
                && read("intent")?==json!({"phase":step,"operationId":self.g.operation_id,
                    "authoritySha256":self.pin,"automaticRetry":false}),UNSURE)?;
            let process=read("process")?;
            need(process["phase"]==step && process["pid"].as_u64().is_some_and(|v|v>0)
                && process["birth"].as_str().is_some_and(|v|hex(v,16)),UNSURE)?;
        }
        need(pins.len()==expected.len() && pins.keys().all(|k|expected.contains(k)),UNSURE)?;
        for (file,pin) in pins {
            need(file.bytes().all(|b|b.is_ascii_alphanumeric() || matches!(b,b'.'|b'-'))
                && !file.starts_with('.') && !file.ends_with('.'),UNSURE)?;
            pinned(&dir.join(file),pin.as_str().ok_or(UNSURE)?,LIMIT)?;
        }
        Ok(())
    }

    fn result(&self,reader:&Reader,dir:&Path,state:&str)->Check<Value> {
        let data=bounded(&dir.join("verified.json"),LIMIT)?;
        need(!exists(&dir.join("interrupted.json"))? &&
            bounded(&dir.with_extension("receipt"),64)?==sha256(&data).as_bytes(),UNSURE)?;
        let mut row:Value=serde_json::from_slice(&data).map_err(|_|UNSURE)?;
        need(row["operationId"]==self.g.operation_id && row["authoritySha256"]==self.pin
            && row["candidateFingerprint"]==self.g.bundle_sha256 && row["state"]==state
            && row["automaticRetry"]==false && row["databaseApplied"]==(state=="Succeeded"),UNSURE)?;
        let pins=row["journal"].as_object().ok_or(UNSURE)?;
        let finish=state=="Succeeded" && self.g.load_only;
        need(row["loadedThisRequest"]==!finish && row["repositoryCommit"]==false
            && row["writeAuthorized"]==false && row["captureReleased"]==false
            && row["captureObjects"]==json!(reader.input.targets) && row["fullExports"]==0
            && row["observation"]["resources"].as_object().is_some_and(|parts|
                parts.len()==reader.input.targets.len()+self.modules.len()+usize::from(self.constant.is_some())),UNSURE)?;
        // Check a retained result against the original sealed bundle, even after
        // the fixture owner exits. A journal cannot choose its own file hashes.
        let bundle:Value=serde_json::from_slice(&pinned(&reader.out.manifest_path(),
            &self.g.bundle_sha256,LIMIT)?).map_err(|_|UNSURE)?;
        let p=&reader.input;
        need(bundle["profileSha256"]==reader.pin && bundle["saved"]==json!(p.saved)
            && bundle["selectors"]==json!(self.selectors) && row["childrenUnchanged"]==(p.tabular.is_none() && self.constant.is_none()),UNSURE)?;
        if let Some(t)=&p.tabular {
            let doc=&p.targets[0];
            let added=t.details(&reader.out.change,&p.ids[doc]);
            need(bundle["added"]==added && row["added"]==added && row["existingChildrenUnchanged"]==true
                && row["observation"]["resources"].get(&p.ids[doc]).is_some()
                && bundle["referencePaths"]==json!([xml::path(&t.catalog)?]),UNSURE)?;
        }
        let before=self.before(p);
        let expected_files=if let Some(c)=&self.constant {
            let resources=c.resources(p)?;
            let parts=row["observation"]["resources"].as_object().ok_or(UNSURE)?;
            need(parts.len()==resources.len() && resources.iter().all(|id|parts.get(id)
                .and_then(Value::as_str).is_some_and(|s|hex(s,64)))
                && bundle["policySha256"]==c.policy_pin && bundle["planSha256"]==c.plan_pin
                && bundle["captureObjects"]==json!(p.targets)
                && row["constantUuid"]==bundle["constantUuid"],UNSURE)?;
            c.saved.clone()
        } else {
        let mut expected_files=p.saved.clone();
        let mut seen=BTreeSet::new();
        for item in bundle["payload"].as_array().ok_or(UNSURE)? {
            let path=item["path"].as_str().ok_or(UNSURE)?;
            let digest=item["sha256"].as_str().ok_or(UNSURE)?;
            need(hex(digest,64) && seen.insert(path) && p.saved.contains_key(path),UNSURE)?;
            expected_files.insert(path.to_owned(),digest.to_owned());
        }
        if p.tabular.is_some() {
            need(seen.len()==1 && seen.contains(xml::path(&p.targets[0])?.as_str()),UNSURE)?;
        }
        need(row["verifiedFiles"]==json!(expected_files) && p.targets.iter().all(|t|
            xml::path(t).is_ok_and(|rel|expected_files.get(&rel)!=p.saved.get(&rel))),UNSURE)?;
        expected_files
        };
        need(row["verifiedFiles"]==json!(expected_files),UNSURE)?;
        let mut held=Vec::new();
        if !finish {load_exact(&dir.join("baseline"),&before,&mut held)?;}
        load_exact(&dir.join("saved"),&expected_files,&mut held)?;
        if state=="Succeeded" {load_exact(&dir.join("final"),&expected_files,&mut held)?;}
        let mut expected=BTreeSet::from(["after.txt".to_owned(),"pending.txt".into(),"saved-files.json".into()]);
        let mut steps=vec!["saved","pending"];
        if !finish {
            steps.extend(["baseline","initial","load"]);
            expected.extend(["before.txt","initial.txt","metadata.txt","baseline-files.json"].map(str::to_owned));
        }
        if state=="Succeeded" {
            steps.extend(["update","final","equal"]);
            expected.extend(["final-files.json".to_owned(),"equal.txt".into()]);
        }
        self.check_journal(dir,pins,expected,steps)?;
        let selected=self.list(true);
        let check=|name:&str,data:&[u8]|need(pins.get(name)==Some(&json!(sha256(data))),UNSURE);
        check("after.txt",selected.as_bytes())?;
        check("saved-files.json",&serde_json::to_vec(&expected_files).map_err(|_|UNSURE)?)?;
        if !finish {
            check("before.txt",self.list(false).as_bytes())?;
            check("metadata.txt",self.metadata(p)?.as_bytes())?;
            check("baseline-files.json",&serde_json::to_vec(&before).map_err(|_|UNSURE)?)?;
        }
        if state=="Succeeded" {
            check("final-files.json",&serde_json::to_vec(&expected_files).map_err(|_|UNSURE)?)?;
        }
        if state=="Loaded" {
            for name in ["update-intent.json","update-process.json","update-exit.json","update.private.log"] {
                need(!exists(&dir.join(name))?,UNSURE)?;
            }
        }
        row["receiptSha256"]=json!(sha256(&data));
        Ok(row)
    }

    pub(super) fn observed(&self,reader:&Reader)->Check<Value> {
        let slot=self.slot();
        if !self.started(&slot,false)? {
            need(!exists(&slot.with_extension("receipt"))?,UNSURE)?;
            return Ok(json!({"state":"NotStarted","operationId":self.g.operation_id,"automaticRetry":false}));
        }
        if self.constant.is_some() { self.verify_package(reader).map_err(|_|UNSURE)?; }
        if self.capture {return self.captured(reader,&slot);}
        if self.g.load_only {
            let first=self.result(reader,&slot,"Loaded")?;
            let next=slot.join("finish");
            if !self.started(&next,true)? {
                need(!exists(&next.with_extension("receipt"))?,UNSURE)?;
                return Ok(first);
            }
            let last=self.result(reader,&next,"Succeeded")?;
            need(last["loadedReceipt"]==first["receiptSha256"] && last["observation"]==first["observation"]
                && last["verifiedFiles"]==first["verifiedFiles"],UNSURE)?;
            Ok(last)
        } else {self.result(reader,&slot,"Succeeded")}
    }

    fn execute(&self,reader:&Reader,name:&str,a:Value)->Check<Value>{
        let _one=self.gate.try_lock().map_err(|_|"DESCRIPTOR_BUSY")?;
        self.authorize(reader,name,&a)?;
        pinned(&self.path(),&self.pin,LIMIT)?;
        let current=self.observed(reader).map_err(|_|UNSURE)?;
        if matches!(name,STATUS|OP) {return Ok(current);}
        if name==capture::REQUIRE {
            need(current["state"]=="NotStarted",DENIED)?;
            let _verified=Job::open(reader,self,false,&current)?;
            return Ok(json!({"state":"Ready","captureObjects":reader.input.targets,"recursive":false,
                "candidateId":reader.out.change,"fingerprint":self.g.bundle_sha256,"captureAuthorized":false,
                "configurationWrites":0,"automaticRetry":false}));
        }
        let finish=name==FINISH;
        if finish {
            if current["state"]=="Succeeded" {
                need(current["loadedReceipt"]==a["loadedReceipt"],DENIED)?;
                return Ok(current)
            }
            need(current["state"]=="Loaded" && current["receiptSha256"]==a["loadedReceipt"],DENIED)?;
        } else if current["state"]!="NotStarted" {return Ok(current);}
        let mut job=Job::open(reader,self,finish,&current)?;
        let dir=if finish {self.slot().join("finish")}else{self.slot()};
        persist(&dir.with_extension("intent"),self.marker(finish)).map_err(|_|UNSURE)?;
        std::fs::create_dir(&dir).map_err(|_|UNSURE)?;
        // Once the slot exists, an interrupted command is never dispatched again.
        let result=job.run(&current).and_then(|mut row|{
            row["operationId"]=json!(self.g.operation_id);
            row["authoritySha256"]=json!(self.pin);
            row["candidateFingerprint"]=json!(self.g.bundle_sha256);
            row["automaticRetry"]=json!(false);
            row["repositoryCommit"]=json!(false);
            row["writeAuthorized"]=json!(false);
            let digest=persist(&dir.join("verified.json"),row)?;
            persist_bytes(&dir.with_extension("receipt"),digest.as_bytes())?;
            self.observed(reader)
        });
        if let Err(code)=result {
            let _=persist(&dir.join("interrupted.json"),json!({"code":code,"automaticRetry":false}));
            return Err(UNSURE);
        }
        result
    }

    pub(super) fn call(&self,reader:&Reader,name:&str,args:Value)->Result<Value,Value>{
        self.execute(reader,name,args).map_err(|code|json!({"code":code,"operationId":self.g.operation_id,
            "state":if code==UNSURE {"Unknown"} else {"Refused"},"writeAuthorized":false,
            "automaticRetry":false,"resourcesReleased":false}))
    }
}
