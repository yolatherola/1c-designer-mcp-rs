//! Capability for one prepared package on a closed two-client training pair.
use super::*;
use super::native::Job;
use crate::{profile::bounded,session::{persist,persist_bytes}};
use std::path::Path;

pub(super) const APPLY:&str="apply_nested_form_creation";
pub(super) const FINISH:&str="finish_loaded_nested_form_creation";
const OP:&str="operation_status";
pub(super) const UNSURE:&str="CATALOG_APPLY_UNKNOWN";
pub(super) const DENIED:&str="CATALOG_PERMISSION";
const INVALID:&str="CATALOG_AUTHORITY";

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
    pub document_uuid:String,
    pub files:[[u64;2];3],
    pub actors:[String;2],
    pub captures:[String;3],
    pub baseline:[String;3],
    pub sibling_files:[String;2],
    pub allow_load:bool,
    pub allow_update:bool,
    pub load_only:bool,
}

pub(super) struct Authority {
    pub g:Grant,
    pub pin:String,
    gate:Mutex<()>,
}

impl Reader {
    pub fn application(args:&[OsString])->Check<Self>{
        need(args.len()==4 && args[0]=="--apply-nested-form-creation" && args[2]=="--sha256",INVALID)?;
        let path=PathBuf::from(&args[1]);
        let pin=args[3].to_str().filter(|s|hex(s,64)).ok_or(INVALID)?.to_owned();
        let g:Grant=serde_json::from_slice(&pinned(&path,&pin,LIMIT)?).map_err(|_|INVALID)?;
        let root=&g.root;
        need(path==root.join("grant.json") && root.parent().and_then(Path::file_name)
            .is_some_and(|s|s=="catalog-acceptance")
            && root.file_name().and_then(|s|s.to_str()).is_some_and(|s|hex(s,32))
            && hex(&g.operation_id,32) && g.operation_id!="0".repeat(32)
            && hex(&g.owner_birth,16) && valid_name(&g.configuration)
            && g.allow_load && g.allow_update && g.actors[0]!=g.actors[1]
            && g.files.iter().all(|id|id[1]!=0) && g.files.iter().collect::<BTreeSet<_>>().len()==3
            && [&g.owner_sha256,&g.profile_sha256,&g.bundle_sha256].into_iter()
                .chain(g.actors.iter()).chain(g.captures.iter()).chain(g.baseline.iter())
                .chain(g.sibling_files.iter()).all(|s|hex(s,64)),INVALID)?;
        let base=root.join("mcp");
        let mut reader=Reader::open(&["--review-nested-form-creation".into(),
            base.join("profile.json").into_os_string(),"--sha256".into(),g.profile_sha256.clone().into()])?;
        let p=&reader.input;
        need(p.siblings.len()==1 && p.saved_root==base.join("saved") && p.source_root==base.join("source")
            && reader.out.manifest_path()==base.join("out").join(&reader.out.change).join("bundle.json")
            && reader.out.change!=g.operation_id,INVALID)?;
        let ids=[&p.parent_uuid,&p.form_uuid,&p.siblings[0].uuid,&g.root_uuid,&g.document_uuid];
        need(ids.iter().all(|s|uuid(s)) && ids.into_iter().collect::<BTreeSet<_>>().len()==5,INVALID)?;
        reader.application=Some(Authority{g,pin,gate:Mutex::new(())});
        Ok(reader)
    }
}

impl Authority {
    pub(super) fn status(&self)->Value {
        json!({"artificialFileDB":true,"captureRequired":true,"automaticRetry":false,
            "loadOnly":self.g.load_only,"repositoryCommit":false,"operationStatus":OP})
    }

    pub(super) fn tool(&self,name:&str)->Option<Tool>{
        let id=json!({"type":"string","pattern":"^[a-f0-9]{32}$"});
        let hash=json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
        let (key,help,props,read)=match name {
            APPLY=>(APPLY,"Load a sealed new catalog form once in a closed training pair. Requires a verified capture.",
                json!({"requestKey":id,"candidateFingerprint":hash,"confirmedLoadPermission":{"const":true,"type":"boolean"},
                    "confirmedUpdatePermission":{"const":!self.g.load_only,"type":"boolean"}}),false),
            FINISH if self.g.load_only=>(FINISH,"Update only after an explicitly stopped, verified load. Never reload.",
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

    pub(super) fn slot(&self)->PathBuf {self.g.root.join("catalog-creation")}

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

    fn authorize(&self,name:&str,a:&Value)->Check<()> {
        let g=&self.g;
        let key=&g.operation_id;
        let expected=match name {
            STATUS=>json!({"requestKey":key}),
            OP=>json!({"operationId":key}),
            APPLY=>json!({"requestKey":key,"candidateFingerprint":g.bundle_sha256,
                "confirmedLoadPermission":true,"confirmedUpdatePermission":!g.load_only}),
            FINISH if g.load_only && a["loadedReceipt"].as_str().is_some_and(|v|hex(v,64))=>
                json!({"requestKey":key,"loadedReceipt":a["loadedReceipt"],"confirmedUpdatePermission":true}),
            _=>return Err(DENIED)
        };
        need(a==&expected,DENIED)
    }

    fn result(&self,dir:&Path,state:&str)->Check<Value> {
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
            && row["verifiedFiles"].as_object().is_some_and(|files|files.len()==7)
            && row["observation"]["resources"].as_array().is_some_and(|parts|parts.len()==3),UNSURE)?;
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
        if state=="Loaded" {
            for name in ["update-intent.json","update-process.json","update-exit.json","update.private.log"] {
                need(!exists(&dir.join(name))?,UNSURE)?;
            }
        }
        for (file,pin) in pins {
            need(file.bytes().all(|b|b.is_ascii_alphanumeric() || matches!(b,b'.'|b'-'))
                && !file.starts_with('.') && !file.ends_with('.'),UNSURE)?;
            pinned(&dir.join(file),pin.as_str().ok_or(UNSURE)?,LIMIT)?;
        }
        row["receiptSha256"]=json!(sha256(&data));
        Ok(row)
    }

    fn observed(&self)->Check<Value> {
        let slot=self.slot();
        if !self.started(&slot,false)? {
            need(!exists(&slot.with_extension("receipt"))?,UNSURE)?;
            return Ok(json!({"state":"NotStarted","operationId":self.g.operation_id,"automaticRetry":false}));
        }
        if self.g.load_only {
            let first=self.result(&slot,"Loaded")?;
            let next=slot.join("finish");
            if !self.started(&next,true)? {
                need(!exists(&next.with_extension("receipt"))?,UNSURE)?;
                return Ok(first);
            }
            let last=self.result(&next,"Succeeded")?;
            need(last["loadedReceipt"]==first["receiptSha256"],UNSURE)?;
            Ok(last)
        } else {self.result(&slot,"Succeeded")}
    }

    fn execute(&self,reader:&Reader,name:&str,a:Value)->Check<Value>{
        let _one=self.gate.try_lock().map_err(|_|"CATALOG_BUSY")?;
        self.authorize(name,&a)?;
        pinned(&self.g.root.join("grant.json"),&self.pin,LIMIT)?;
        let current=self.observed().map_err(|_|UNSURE)?;
        if matches!(name,STATUS|OP) {return Ok(current);}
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
            self.observed()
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
