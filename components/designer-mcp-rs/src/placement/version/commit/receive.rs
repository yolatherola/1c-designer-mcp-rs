//! Receive exactly the two version-3 members on a second, bound training client.
use super::*;

const REFUSED: &str = "REPORT_GET_PERMISSION";
const PRIOR: &str = "REPORT_GET_PREDECESSOR";
const UNKNOWN_GET: &str = "REPORT_GET_UNKNOWN";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
pub(in crate::placement::version) struct Grant {
    operation_id: String,
    owner_birth: String,
    platform_exe: PathBuf,
    allow_get: bool,
    pub(super) previous_evidence_sha256: String,
    saved_evidence_sha256: String,
    commit_evidence_sha256: String,
    peer_ticket_sha256: String,
}

impl Grant {
    pub(in crate::placement::version) fn validate(&self,b:&Binding) -> Check<()> {
        need(b.version==3 && b.peer_database_id.is_some() && self.allow_get
            && b.staging.is_none() && b.commit.is_none() && b.preparation.is_none()
            && b.root.parent().and_then(Path::file_name).is_some_and(|s|s=="report-acceptance")
            && b.comment_sha256==sha256(COMMENT.as_bytes())
            && b.resource_hashes.as_ref().is_some_and(|h|h.len()==4)
            && hex(&self.operation_id,32) && hex(&self.owner_birth,16)
            && [&self.previous_evidence_sha256,&self.saved_evidence_sha256,
                &self.commit_evidence_sha256,&self.peer_ticket_sha256].iter().all(|v|hex(v,64)),REFUSED)
    }

    fn authority(&self)->Authority {
        Authority { operation_id:self.operation_id.clone(), owner_birth:self.owner_birth.clone(),
            platform_exe:self.platform_exe.clone(), allow_root:false, allow_commit:false,
            previous_evidence_sha256:Some(self.previous_evidence_sha256.clone()),
            saved_evidence_sha256:Some(self.saved_evidence_sha256.clone()) }
    }
}

fn permitted(args:&Value, op:&str, plan:&str, fingerprint:&str, receipt:&str) -> Check<()> {
    need(args==&json!({"operationId":op,"sourcePlanOperationId":plan,"sourceFingerprint":fingerprint,
        "confirmedGetPermission":true,"version":3,"commitReceipt":receipt}), REFUSED)
}

#[cfg(test)]
#[test]
fn get_requires_distinct_files_and_a_dedicated_grant() {
    let uid = |n| format!("00000000-1111-2222-3333-{n:012}");
    let mut profile = json!({
        "root":Path::new("report-acceptance").join("e".repeat(32)),
        "ownerSha256":"a".repeat(64),"databaseId":[1,2],"repositoryId":[1,3],
        "peerDatabaseId":[1,4],"rootUuid":uid(1),"version":3,
        "actorSha256":"a".repeat(64),"peerSha256":"b".repeat(64),
        "commentSha256":sha256(COMMENT.as_bytes()),"planFingerprint":"d".repeat(64),
        "resourceHashes":{(uid(2)):"a".repeat(64),(format!("{}.0",uid(2))):"b".repeat(64),
            (uid(3)):"c".repeat(64),(format!("{}.0",uid(3))):"d".repeat(64)},
        "receive":{"operationId":"7".repeat(32),"allowGet":true,"platformExe":"unavailable","ownerBirth":"e".repeat(16),
            "previousEvidenceSha256":"1".repeat(64),"savedEvidenceSha256":"2".repeat(64),
            "commitEvidenceSha256":"3".repeat(64),"peerTicketSha256":"4".repeat(64)}
    });
    let check=|value:Value|->Check<()> {
        let binding:Binding=serde_json::from_value(value).map_err(|_|REFUSED)?;
        binding.validate_peer()?;
        binding.receive.as_ref().ok_or(REFUSED)?.validate(&binding)
    };
    check(profile.clone()).unwrap();
    for (field,bad) in [("peerDatabaseId",json!([1,2])),("peerDatabaseId",json!([1,3])),
        ("peerDatabaseId",json!([1,0])),("peerDatabaseId",Value::Null),("version",json!(2))] {
        let mut copy=profile.clone();
        copy[field]=bad;
        assert!(check(copy).is_err());
    }
    let mut missing=profile.clone();
    missing.as_object_mut().unwrap().remove("peerDatabaseId");
    assert!(check(missing).is_err());
    profile["receive"]["allowGet"]=json!(false);
    assert!(check(profile).is_err());
}

#[cfg(test)]
#[test]
fn get_only_accepts_the_exact_plan_and_separate_permission() {
    let args=json!({"operationId":"op","sourcePlanOperationId":"plan","sourceFingerprint":"pin",
        "confirmedGetPermission":true,"version":3,"commitReceipt":"receipt"});
    let check=|v:&Value|permitted(v,"op","plan","pin","receipt");
    check(&args).unwrap();
    for (name,value) in [("operationId",json!("other")),("sourcePlanOperationId",json!("other")),
        ("sourceFingerprint",json!("other")),("confirmedGetPermission",json!(false)),
        ("version",json!(2)),("commitReceipt",json!("other")),("recursive",json!(false)),
        ("selectors",json!(["Configuration"])),("force",json!(true))] {
        let mut bad=args.clone();
        bad[name]=value;
        assert_eq!(check(&bad),Err(REFUSED));
    }
}

impl Binding {
    fn committed(&self,reader:&Reader)->Check<(Value,Value)> {
        let grant = self.receive.as_ref().ok_or(REFUSED)?;
        let folder = self.slot(3);
        let receipt = read(&folder.join("verified.json"))?;
        let pin = &grant.commit_evidence_sha256;
        need(receipt["evidenceSha256"]==*pin,PRIOR)?;
        let raw=pinned(&folder.join("evidence.json"),pin,65536)?;
        let data:Value=serde_json::from_slice(&raw).map_err(|_|PRIOR)?;
        journal(&folder,&data,false)?;
        let item=|file:&str|->Check<Value>{
            let raw=pinned(&folder.join(file),data["journal"][file].as_str().ok_or(PRIOR)?,65536)?;
            serde_json::from_slice(&raw).map_err(|_|PRIOR)
        };
        let source=item("source.json")?;
        let intent=item("intent.json")?;
        let check=&data["verification"];
        need(data["operationId"]!=grant.operation_id && data["ownerSha256"]==self.owner_sha256
            && data["commitCount"]==1 && data["automaticRetry"]==false && data["rootPermission"]==false
            && data["exportedXmlCompared"]==true && check["version"]==3 && check["capturesFree"]==true
            && check["peerBaselineVerified"]==true && check["peerDatabaseId"]==json!(self.peer_database_id)
            && check["resourcePinsVerified"]==true && check["savedResourcesCompared"]==true
            && check["savedResourceHashes"]==json!(self.resource_hashes)
            && source["files"]==json!(reader.saved.pins) && reader.saved.pins.len()==5
            && reader.has_saved_parent(),PRIOR)?;
        Ok((intent["preparation"].clone(),check.clone()))
    }

    fn received(&self,reader:&Reader,dir:&Path,g:&Grant)->Check<Value> {
        if absent(dir) {
            return Ok(json!({"operationId":g.operation_id,"state":"NotStarted",
                "automaticRetry":false,"writeAuthorized":false}));
        }
        let _dir=guard_dir(dir)?;
        let receipt=read(&dir.join("verified.json"))?;
        let pin=receipt["evidenceSha256"].as_str().filter(|s|hex(s,64)).ok_or(UNKNOWN_GET)?;
        let raw=pinned(&dir.join("evidence.json"),pin,65536)?;
        let data:Value=serde_json::from_slice(&raw).map_err(|_|UNKNOWN_GET)?;
        let proof=&data["verification"];
        need(absent(&dir.join("review.json")) && data["operationId"]==g.operation_id
            && data["profileSha256"]==reader.pin && data["ownerSha256"]==self.owner_sha256
            && data["commitReceipt"]==g.commit_evidence_sha256 && data["getCount"]==1
            && data["automaticRetry"]==false && data["exportedXmlCompared"]==true
            && proof["peerReceivedVerified"]==true && proof["capturesFree"]==true
            && proof["peerDatabaseId"]==json!(self.peer_database_id) && proof["version"]==3
            && proof["savedResourceHashes"]==json!(self.resource_hashes),UNKNOWN_GET)?;
        let pins=data["journal"].as_object().ok_or(UNKNOWN_GET)?;
        need(pins.len()==9,UNKNOWN_GET)?;
        let item=|name:&str|pinned(&dir.join(name),pins.get(name).and_then(Value::as_str).ok_or(UNKNOWN_GET)?,65536);
        let parse=|name:&str|->Check<Value>{
            serde_json::from_slice(&item(name)?).map_err(|_|UNKNOWN_GET)
        };
        let intent=parse("intent.json")?;
        need(intent["operationId"]==g.operation_id && intent["commitReceipt"]==g.commit_evidence_sha256
            && intent["confirmedGetPermission"]==true && intent["version"]==3,UNKNOWN_GET)?;
        let names=proof["members"].as_object().ok_or(UNKNOWN_GET)?.keys().cloned().collect::<Vec<_>>();
        let (xml,list)=native::scope(&names);
        need(names.len()==2 && item("objects.xml")?==xml.as_bytes()
            && item("selectors.txt")?==list.as_bytes(),UNKNOWN_GET)?;
        for phase in ["get","snapshot"] {
            let spec=parse(&format!("{phase}-intent.json"))?;
            need(spec["operationId"]==g.operation_id && spec["automaticRetry"]==false && spec["phase"]==phase
                && parse(&format!("{phase}-process.json"))?["phase"]==phase
                && parse(&format!("{phase}-exit.json"))?==json!({"phase":phase,"code":0,"closed":true}),UNKNOWN_GET)?;
        }
        Package {dir:dir.join("snapshot"),pins:reader.saved.pins.clone(),
            directories:reader.saved.directories.clone()}.load()?;
        Ok(json!({"state":"Succeeded","operationId":g.operation_id,"durable":true,
            "resultKnown":true,"automaticRetry":false,"writeAuthorized":false,
            "evidenceSha256":pin,"result":data}))
    }

    pub(in crate::placement) fn receive_action(&self,reader:&Reader,plan:Option<&Plan>,name:&str,args:Value)->Check<Value>{
        self.validate()?;
        pinned(&reader.path,&reader.pin,65536)?;
        let g=self.receive.as_ref().ok_or(REFUSED)?;
        let dir=self.root.join("report-get-v3");
        need(args["operationId"]==g.operation_id,REFUSED)?;
        if name==OPERATION {
            need(args==json!({"operationId":g.operation_id}),REFUSED)?;
            return self.received(reader,&dir,g).map_err(|_|UNKNOWN_GET);
        }
        need(name==GET,REFUSED)?;
        if !absent(&dir) {
            self.received(reader,&dir,g).map_err(|_|UNKNOWN_GET)?;
            return Err("REPORT_GET_ALREADY_VERIFIED");
        }
        let source=plan.ok_or(STALE)?;
        permitted(&args,&g.operation_id,&source.id,&source.fingerprint,&g.commit_evidence_sha256)?;
        let grant=g.authority();
        let (prepared,_)=self.committed(reader)?;
        let mut job=self.job(reader,source,&prepared,&grant,dir)?;
        job.ticket=std::env::var("DESIGNER_REPORT_PEER_TICKET").map_err(|_|OWNER)?;
        need(hex(&job.ticket,12) && sha256(job.ticket.as_bytes())==g.peer_ticket_sha256,OWNER)?;
        job.peer_proof(false)?;
        crate::session::environment::check_private()?;
        fs::create_dir(&job.dir).map_err(|_|UNKNOWN_GET)?;
        if let Err(code)=job.receive_run(&args) {
            let _=persist(&job.dir.join("review.json"),json!({"reason":code,
                "operationId":g.operation_id,"automaticRetry":false}));
            return Err(UNKNOWN_GET);
        }
        self.received(reader,&job.dir,g).map_err(|_|UNKNOWN_GET)
    }
}

impl Job<'_> {
    pub(super) fn peer_proof(&self,received:bool)->Check<Value>{
        self.prior()?;
        let (prepared,committed)=self.b.committed(self.reader)?;
        let plan=self.inspect()?;
        need(prepared==*self.prepared && plan["members"]==committed["members"],PRIOR)?;
        let proof=self.b.observe(&plan,&self.source.fingerprint,None,None,None,received,
            ||need(plan==self.inspect()?,DRIFT))?;
        need(proof["versionRecordSha256"]==committed["versionRecordSha256"]
            && proof["peerBaselineVerified"]==!received && proof["capturesFree"]==true
            && proof["moduleHashes"]==committed["moduleHashes"],DRIFT)?;
        Ok(proof)
    }

    fn receive_run(&mut self,args:&Value)->Check<()> {
        self.initialize()?;
        self.note("intent.json",args.clone())?;
        let mut selectors=self.source.request.selectors.clone();
        selectors.sort();
        let (objects,list)=native::scope(&selectors);
        self.record("objects.xml",objects.as_bytes())?;
        self.record("selectors.txt",list.as_bytes())?;
        self.run(native::Phase::Get)?;
        let after=self.peer_proof(true)?;
        self.run(native::Phase::Snapshot)?;
        let snapshot=self.snapshot();
        freeze(&snapshot,&mut self.guards)?;
        let verified=self.peer_proof(true)?;
        need(verified["peerRoot"]==after["peerRoot"] && verified["peerReceivedVerified"]==true,DRIFT)?;
        snapshot.load()?;
        self.live.verify()?;
        let data=json!({"operationId":self.grant.operation_id,"profileSha256":self.reader.pin,
            "ownerSha256":self.b.owner_sha256,"getCount":1,"automaticRetry":false,
            "commitReceipt":args["commitReceipt"],"journal":self.journal,
            "exportedXmlCompared":true,"verification":verified});
        let pin=persist(&self.dir.join("evidence.json"),data)?;
        persist(&self.dir.join("verified.json"),json!({"evidenceSha256":pin}))?;
        Ok(())
    }
}
