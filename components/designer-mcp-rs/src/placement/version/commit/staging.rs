//! Two separate one-shot actions on an owned, closed report exercise.
//! A profile for these actions cannot also grant a repository commit.
use super::*;
use native::Phase;
use report::Step;

const REFUSED: &str = "REPORT_STAGE_PERMISSION";
const PRIOR: &str = "REPORT_STAGE_PREDECESSOR";
const CLAIMED: &str = "REPORT_STAGE_ALREADY_VERIFIED";
const UNSET: &str = "REPORT_STAGE_UNKNOWN";

pub(in crate::placement) fn tool(name:&str) -> Option<Tool> {
    let (key,description,permission) = match name {
        LOCK => (LOCK,"Capture only the existing parent of a checked artificial report plan.","confirmedCapturePermission"),
        SAVE => (SAVE,"Save selected report descriptors in the owned lab and verify the canonical package. No commit.","confirmedSavePermission"),
        _ => return None,
    };
    let mut schema = json!({"type":"object","additionalProperties":false,
        "required":["operationId","sourcePlanOperationId","sourceFingerprint","confirmedRootPermission",permission],
        "properties":{
            "operationId":{"type":"string","pattern":"^[a-f0-9]{32}$"},
            "sourcePlanOperationId":{"type":"string","pattern":"^[a-f0-9]{32}$"},
            "sourceFingerprint":{"type":"string","pattern":"^[a-f0-9]{64}$"},
            "confirmedRootPermission":{"type":"boolean"},
            (permission):{"type":"boolean","const":true}
        }});
    if name==SAVE {
        schema["required"].as_array_mut()?.push(json!("captureEvidenceSha256"));
        schema["properties"]["captureEvidenceSha256"] = json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
    }
    Some(Tool::new(key,description,schema.as_object()?.clone()).with_annotations(
        ToolAnnotations::new().read_only(false).destructive(true).idempotent(false).open_world(false)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(in crate::placement::version) struct Grant {
    capture_id: String,
    save_id: String,
    owner_birth: String,
    platform_exe: PathBuf,
    allow_root: bool,
    allow_capture: bool,
    allow_save: bool,
    pub(super) previous_evidence_sha256: Option<String>,
    pub(in crate::placement::version) baseline: Preparation,
}

impl Grant {
    pub(in crate::placement::version) fn validate(&self,b:&Binding) -> Check<()> {
        need(hex(&self.capture_id,32) && hex(&self.save_id,32) && self.capture_id!=self.save_id
            && hex(&self.owner_birth,16) && self.allow_root==(b.version==2)
            && b.root.parent().and_then(Path::file_name).is_some_and(|s|s=="report-acceptance")
            && b.comment_sha256==sha256(COMMENT.as_bytes())
            && match &self.previous_evidence_sha256 {
                Some(pin)=> b.version==3 && hex(pin,64),
                None=> b.version==2,
            },REFUSED)
    }

    fn grant(&self,save:bool) -> Authority {
        Authority { operation_id:if save {self.save_id.clone()} else {self.capture_id.clone()},
            previous_evidence_sha256:self.previous_evidence_sha256.clone(),
            owner_birth:self.owner_birth.clone(),platform_exe:self.platform_exe.clone(),
            allow_root:self.allow_root,allow_commit:false,saved_evidence_sha256:None }
    }
}

fn metadata(plan:&Plan,top:bool) -> Check<String> {
    let mut files=Vec::new();
    for target in &plan.request.selectors {
        let path=match target.split('.').collect::<Vec<_>>().as_slice() {
            ["Configuration"] if top=>"Configuration.xml".to_owned(),
            ["Report",name]=>format!("Reports/{name}.xml"),
            ["Report",name,"Template",item] if top=>format!("Reports/{name}/Templates/{item}.xml"),
            ["Report",name,"Form",item] if !top=>format!("Reports/{name}/Forms/{item}.xml"),
            _=>return Err(SCOPE),
        };
        files.push(path);
    }
    files.sort();
    need(files.len()==if top {4} else {2},SCOPE)?;
    Ok(format!("\u{feff}{}",files.join("\n")))
}

fn claim(b:&Binding,save:bool)->PathBuf {
    let action=if save {"save"} else {"capture"};
    b.root.join(format!("report-{action}-v{}",b.version))
}

fn receipt(b:&Binding,save:bool) -> Check<(Value,String)> {
    let folder=claim(b,save);
    let _guard=guard_dir(&folder)?;
    need(absent(&folder.join("review.json")),UNSET)?;
    let commit=read(&folder.join("verified.json"))?;
    let pin=commit["evidenceSha256"].as_str().filter(|p|hex(p,64)).ok_or(UNSET)?;
    let raw=pinned(&folder.join("evidence.json"),pin,65536)?;
    let data:Value=serde_json::from_slice(&raw).map_err(|_|UNSET)?;
    need(data["ownerSha256"]==b.owner_sha256 && data["databaseId"]==json!(b.database_id)
        && data["peerDatabaseId"]==json!(b.peer_database_id)
        && data["repositoryId"]==json!(b.repository_id) && data["version"]==b.version
        && data["action"]==if save {SAVE} else {LOCK}
        && data["capture"]=="owned" && data["automaticRetry"]==false
        && data["commitAuthorized"]==false && data["rootPermission"]==(b.version==2),UNSET)?;
    let phases:&[&str]=if save { &["original","load","snapshot"] } else { &["original","capture"] };
    let mut files=vec!["request.json","parent.txt","parent.xml"];
    if save {files.extend(["metadata.txt","selectors.txt"]);}
    let pins=data["journal"].as_object().ok_or(UNSET)?;
    let check=|file:&str|pinned(&folder.join(file),pins.get(file).and_then(Value::as_str).ok_or(UNSET)?,65536);
    need(pins.len()==files.len()+phases.len()*3,UNSET)?;
    for file in files {check(file)?;}
    for phase in phases {
        for kind in ["intent","process","exit"] {
            let buffer=check(&format!("{phase}-{kind}.json"))?;
            let entry:Value=serde_json::from_slice(&buffer).map_err(|_|UNSET)?;
            need(entry["phase"]==*phase,UNSET)?;
            if kind=="intent" {
                need(entry["operationId"]==data["operationId"] && entry["automaticRetry"]==false,UNSET)?;
            } else if kind=="exit" {
                need(entry["code"]==0 && entry["closed"]==true,UNSET)?;
            }
        }
    }
    Ok((data,pin.to_owned()))
}

impl Binding {
    // Same owner, ticket, previous commit and pinned resources as the writer.
    // Do not create a slot, launch Designer or acknowledge an uncertain write.
    pub(in crate::placement) fn parent_check(&self,reader:&Reader,source:&Plan,plan:&Value)->Check<Value> {
        let grant=self.staging.as_ref().ok_or(REFUSED)?;
        need(self.version==3 && reader.has_saved_parent(),REFUSED)?;
        let held=!absent(&claim(self,false));
        let auth=grant.grant(held);
        let check_slots=|| {
            if !absent(&claim(self,true)) {
                let saved=self.stage_status(reader,true,&grant.save_id)?;
                let captured=self.stage_status(reader,false,&grant.capture_id)?;
                need(saved["resultKnown"]==true && captured["resultKnown"]==true
                    && saved["result"]["captureEvidenceSha256"]==captured["evidenceSha256"]
                    && saved["result"]["sourceFingerprint"]==source.fingerprint
                    && captured["result"]["sourceFingerprint"]==source.fingerprint,UNSET)?;
                return Err(CLAIMED);
            }
            need(absent(&self.slot(3)) && held!=absent(&claim(self,false)),UNSET)
        };
        check_slots()?;
        let mut context=json!({"proof":{"versionRecordSha256":grant.baseline.previous_version_sha256},
            "reportMembers":plan["members"]});
        if held {
            let current=self.stage_status(reader,false,&grant.capture_id)?;
            context["captureEvidenceSha256"]=current["evidenceSha256"].clone();
        }
        let job=self.job(reader,source,&context,&auth,claim(self,held))?;
        job.prior()?;
        let proof=if held {
            let pin=job.captured()?;
            let checked=job.observe_step(Step::Held(&pin))?;
            need(job.captured()?==pin,UNSET)?;
            checked
        } else {
            job.observe_step(Step::Free)?
        };
        check_slots()?;
        job.prior()?;
        need(proof["registrationVerified"]==true && proof["existingParent"]==source.parent
            && proof["newMembersAbsent"]==1 && proof["repositoryVersion"]==2,PRIOR)?;
        Ok(proof)
    }

    fn stage_status(&self,reader:&Reader,save:bool,id:&str)->Check<Value> {
        if absent(&claim(self,save)) {
            return Ok(json!({"state":"NotStarted","operationId":id,"automaticRetry":false,"writeAuthorized":false}));
        }
        let (data,pin)=receipt(self,save).map_err(|_|UNSET)?;
        need(data["profileSha256"]==reader.pin && data["operationId"]==id,UNSET)?;
        Ok(json!({"state":"Succeeded","operationId":id,"resultKnown":true,
            "automaticRetry":false,"durable":true,"writeAuthorized":false,
            "evidenceSha256":pin,"result":data}))
    }

    pub(in crate::placement) fn stage_action(&self,reader:&Reader,plan:Option<&Plan>,name:&str,args:Value)->Check<Value> {
        self.validate()?;
        pinned(&reader.path,&reader.pin,65536)?;
        let grant=self.staging.as_ref().ok_or(REFUSED)?;
        let save=args["operationId"]==grant.save_id;
        let auth=grant.grant(save);
        need(args["operationId"]==auth.operation_id,REFUSED)?;
        if name==OPERATION {
            need(args==json!({"operationId":auth.operation_id}),REFUSED)?;
            return self.stage_status(reader,save,&auth.operation_id);
        }
        need(if save {name==SAVE && grant.allow_save} else {name==LOCK && grant.allow_capture}, REFUSED)?;
        let dir=claim(self,save);
        if !absent(&dir) {
            self.stage_status(reader,save,&auth.operation_id)?;
            return Err(CLAIMED);
        }
        let source=plan.filter(|plan|plan.checked).ok_or(STALE)?;
        let mut expected=json!({"operationId":auth.operation_id,"sourcePlanOperationId":source.id,
            "sourceFingerprint":source.fingerprint,"confirmedRootPermission":grant.allow_root});
        if save {
            let pin=args["captureEvidenceSha256"].as_str().filter(|p|hex(p,64)).ok_or(REFUSED)?;
            expected["confirmedSavePermission"]=json!(true);
            expected["captureEvidenceSha256"]=json!(pin);
        } else {
            expected["confirmedCapturePermission"]=json!(true);
        }
        need(args==expected,REFUSED)?;
        let (draft,hash,parent)=reader.inspect(&source.request)?;
        need(hash==source.fingerprint && parent==source.parent,DRIFT)?;
        let context=json!({"proof":{"versionRecordSha256":grant.baseline.previous_version_sha256},
            "reportMembers":draft["members"],"captureEvidenceSha256":args["captureEvidenceSha256"]});
        let mut job=self.job(reader,source,&context,&auth,dir)?;
        job.prior()?;
        job.stage_preflight(Phase::Original)?;
        crate::session::environment::check_private()?;
        fs::create_dir(&job.dir).map_err(|_|UNSET)?;
        if let Err(code)=job.stage_run(save,&args) {
            let _=persist(&job.dir.join("review.json"),json!({"reason":code,"operationId":auth.operation_id,
                "automaticRetry":false}));
            return Err(UNSET);
        }
        self.stage_status(reader,save,&auth.operation_id)
    }
}

impl Job<'_> {
    // When staging slots exist, the commit cannot fall back to an unbound
    // external package, even if a different startup profile is supplied.
    pub(super) fn staging_receipt(&self)->Check<()> {
        let lock=claim(self.b,false);
        let save=claim(self.b,true);
        if absent(&lock) && absent(&save) {
            return need(self.grant.saved_evidence_sha256.is_none() && !self.reader.has_saved_parent(),PRIOR);
        }
        let (captured,first)=receipt(self.b,false).map_err(|_|UNSET)?;
        let (saved,pin)=receipt(self.b,true).map_err(|_|UNSET)?;
        let expected=self.reader.saved_parent.as_ref().map(|p|json!(p.package.pins)).unwrap_or(Value::Null);
        need(captured["registeredParentHashes"]==expected && saved["registeredParentHashes"]==expected,PRIOR)?;
        need(self.grant.saved_evidence_sha256.as_deref()==Some(&pin)
            && saved["captureEvidenceSha256"]==first && saved["profileSha256"]==captured["profileSha256"]
            && saved["operationId"]!=self.grant.operation_id && captured["operationId"]!=self.grant.operation_id
            && saved["members"]==self.prepared["reportMembers"]
            && saved["contentVerified"]==true
            && saved["originalHashes"]==json!(self.reader.before.pins)
            && saved["savedHashes"]==json!(self.reader.saved.pins)
            && saved["savedResourceHashes"]==self.prepared["proof"]["savedResourceHashes"]
            && saved["captureSha256"]==captured["captureSha256"]
            && saved["captureSha256"]==self.prepared["proof"]["captureSha256"],PRIOR)
    }

    fn observe_step(&self,step:Step<'_>)->Check<Value> {
        let plan=self.inspect()?;
        self.b.observe(&plan,&self.source.fingerprint,Some(step),None,None,false,
            ||need(plan==self.inspect()?,DRIFT))
    }

    fn captured(&self)->Check<String> {
        let (prior,pin)=receipt(self.b,false).map_err(|_|UNSET)?;
        let g=self.b.staging.as_ref().ok_or(REFUSED)?;
        need(prior["profileSha256"]==self.reader.pin && prior["operationId"]==g.capture_id
            && prior["sourceFingerprint"]==self.source.fingerprint
            && prior["members"]==self.prepared["reportMembers"]
            && self.prepared["captureEvidenceSha256"]==pin,PRIOR)?;
        prior["captureSha256"].as_str().filter(|s|hex(s,64)).map(str::to_owned).ok_or(PRIOR)
    }

    fn original(&self)->Package {
        Package {dir:self.dir.join("original"),pins:self.reader.before.pins.clone(),
            directories:self.reader.before.directories.clone()}
    }

    pub(super) fn stage_preflight(&self,phase:Phase)->Check<()> {
        let g=self.b.staging.as_ref().ok_or(REFUSED)?;
        need(absent(&self.b.slot(self.b.version)),UNSET)?;
        if self.grant.operation_id==g.capture_id {
            need(absent(&claim(self.b,true)),UNSET)?;
            need(matches!(phase,Phase::Original|Phase::Capture),SCOPE)?;
            self.observe_step(Step::Free)?;
        } else {
            if absent(&claim(self.b,false)) {return Err(PRIOR);}
            let pin=self.captured()?;
            match phase {
                Phase::Original|Phase::Load=>{self.observe_step(Step::Held(&pin))?;}
                Phase::Snapshot=>{self.observe_step(Step::Loaded(&pin))?;}
                _=>return Err(SCOPE),
            }
        }
        if matches!(phase,Phase::Load|Phase::Capture) {
            self.original().load()?;
        }
        Ok(())
    }

    fn canonical(&mut self)->Check<Hashes> {
        let mut package=self.snapshot();
        // Seal only after checking independently read files against the draft.
        package.inventory()?;
        for (name,pin) in &mut package.pins {
            let path=package.dir.join(name);
            self.guards.push(hold(&path)?);
            let digest=sha256(&bounded(&path,16*1024*1024)?);
            if !name.ends_with(".xml") {need(*pin==digest,DRIFT)?;}
            *pin=digest;
        }
        freeze(&package,&mut self.guards)?;
        let actual=package.load()?;
        xml::content::verify(&self.reader.saved.load()?,&actual)?;
        let (parent,members)=xml::inspect(&self.reader.before.load()?,&actual,
            &self.source.request.selectors,self.grant.allow_root)?;
        need(parent==self.source.parent && json!(members)==self.prepared["reportMembers"],DRIFT)?;
        Ok(package.pins)
    }

    pub(super) fn stage_run(&mut self,save:bool,args:&Value)->Check<()> {
        self.initialize()?;
        let original=self.original();
        fs::create_dir(&original.dir).map_err(|_|UNSET)?;
        self.guards.push(guard_dir(&original.dir)?);
        self.note("request.json",args.clone())?;
        let (xml,list)=native::scope(std::slice::from_ref(&self.source.parent));
        self.record("parent.xml",xml.as_bytes())?;
        self.record("parent.txt",list.as_bytes())?;
        if save {
            let mut keys=self.source.request.selectors.clone();
            keys.sort();
            self.record("selectors.txt",native::scope(&keys).1.as_bytes())?;
            self.record("metadata.txt",metadata(self.source,self.grant.allow_root)?.as_bytes())?;
        }
        self.run(Phase::Original)?;
        freeze(&original,&mut self.guards)?;
        let (proof,hashes)=if save {
            self.run(Phase::Load)?;
            let capture=self.captured()?;
            let first=self.observe_step(Step::Loaded(&capture))?;
            self.run(Phase::Snapshot)?;
            let files=self.canonical()?;
            let proof=self.observe_step(Step::Loaded(&capture))?;
            need(first["savedResourceHashes"]==proof["savedResourceHashes"],DRIFT)?;
            (proof,json!(files))
        } else {
            self.run(Phase::Capture)?;
            (self.observe_step(Step::Acquired)?,Value::Null)
        };
        self.prior()?;
        self.live.verify()?;
        let mut evidence=json!({"operationId":self.grant.operation_id,"action":if save {SAVE}else{LOCK},
            "sourceFingerprint":self.source.fingerprint,"profileSha256":self.reader.pin,
            "ownerSha256":self.b.owner_sha256,"databaseId":self.b.database_id,"repositoryId":self.b.repository_id,
            "version":self.b.version,"parent":self.source.parent,"members":self.prepared["reportMembers"],
            "captureEvidenceSha256":args["captureEvidenceSha256"],"capture":proof["capture"],
            "captureSha256":proof["captureSha256"],"rootPermission":self.grant.allow_root,
            "contentVerified":save,"proposedHashes":self.reader.saved.pins,
            "originalHashes":original.pins,"savedHashes":hashes,"savedResourceHashes":proof["savedResourceHashes"],
            "journal":self.journal,"automaticRetry":false,"commitAuthorized":false});
        if let Some(source)=&self.reader.saved_parent {
            need(proof["registrationVerified"]==true,PRIOR)?;
            evidence["registeredParentHashes"]=json!(source.package.pins);
        }
        if let Some(id) = self.b.peer_database_id {
            need(proof["peerBaselineVerified"] == true && proof["peerDatabaseId"] == json!(id), PRIOR)?;
            evidence["peerDatabaseId"] = json!(id);
        }
        let digest=persist(&self.dir.join("evidence.json"),evidence)?;
        persist(&self.dir.join("verified.json"),json!({"evidenceSha256":digest}))?;
        Ok(())
    }
}
