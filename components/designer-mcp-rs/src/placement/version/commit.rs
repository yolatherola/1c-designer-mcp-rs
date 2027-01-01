//! A single irreversible slot per fixture version, including across restarts.
//! No caller-selected commands, paths, credentials, or fallback platform.
use super::*;
use crate::{
    owner::Process,
    profile::{bounded, single_file},
    session::{after, launch_in, persist, persist_bytes, prepare::directory as guard_dir},
};
use std::fs::{self, File};
mod native;
pub(super) mod receive;
pub(in crate::placement) mod staging;

pub(in crate::placement) const UNCERTAIN: &str = "REPORT_COMMIT_UNKNOWN";
const DENIED: &str = "REPORT_COMMIT_PERMISSION";
const OWNER: &str = "REPORT_COMMIT_OWNER";
const USED: &str = "REPORT_COMMIT_ALREADY_VERIFIED";
const COMMENT: &str = "Synthetic placement";

pub(in crate::placement) fn tool(name: &str) -> Option<Tool> {
    let (key, message, schema) = match name {
        GET => (GET, "Receive a committed report and new form in the second training FileDB once. No root or recursive update. Check operation_status on interruption.",
            json!({"type":"object","additionalProperties":false,
                "required":["operationId","sourcePlanOperationId","sourceFingerprint","version","commitReceipt","confirmedGetPermission"],
                "properties":{
                    "operationId":{"type":"string","pattern":"^[a-f0-9]{32}$"},
                    "sourcePlanOperationId":{"type":"string","pattern":"^[a-f0-9]{32}$"},
                    "sourceFingerprint":{"type":"string","pattern":"^[a-f0-9]{64}$"},
                    "version":{"type":"integer","const":3},
                    "commitReceipt":{"type":"string","pattern":"^[a-f0-9]{64}$"},
                    "confirmedGetPermission":{"type":"boolean","const":true}
                }})),
        COMMIT => (COMMIT, "Commit a prepared synthetic report once. Separate root and commit permissions. Inspect operation_status on any interruption.",
            json!({"type":"object","additionalProperties":false,
                "required":["operationId","planId","fingerprint","confirmedRootPermission","confirmedRepositoryCommitPermission"],
                "properties":{
                    "operationId":{"type":"string","pattern":"^[a-f0-9]{32}$"},
                    "planId":{"type":"string","pattern":"^[a-f0-9]{32}$"},
                    "fingerprint":{"type":"string","pattern":"^[a-f0-9]{64}$"},
                    "confirmedRootPermission":{"type":"boolean"},
                    "confirmedRepositoryCommitPermission":{"type":"boolean","const":true}
                }})),
        OPERATION => (OPERATION, "Read the local report operation journal without launching 1C or resuming anything.",
            json!({"type":"object","additionalProperties":false,"required":["operationId"],
                "properties":{"operationId":{"type":"string","pattern":"^[a-f0-9]{32}$"}}})),
        _ => return None,
    };
    Some(Tool::new(key,message,schema.as_object()?.clone()).with_annotations(
        ToolAnnotations::new().read_only(key == OPERATION).destructive(key != OPERATION)
            .idempotent(key == OPERATION).open_world(false)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Authority {
    saved_evidence_sha256: Option<String>,
    operation_id: String,
    previous_evidence_sha256: Option<String>,
    owner_birth: String,
    platform_exe: PathBuf,
    allow_root: bool,
    allow_commit: bool,
}

impl Authority {
    pub(super) fn validate(&self, b: &Binding) -> Check<()> {
        need(hex(&self.operation_id,32) && hex(&self.owner_birth,16)
            && match &self.previous_evidence_sha256 {
                Some(pin) => b.version == 3 && hex(pin,64),
                None => b.version == 2,
            }
            && b.preparation.is_some() && self.allow_commit && self.allow_root == (b.version == 2)
            && b.root.parent().and_then(Path::file_name).is_some_and(|s| s == "report-acceptance")
            && b.comment_sha256 == sha256(COMMENT.as_bytes()), DENIED)
    }

    fn authorize(&self, plan: &Value, args: &Value) -> Check<()> {
        need(plan["rootPermission"] == self.allow_root && self.allow_commit
            && args == &json!({"operationId":self.operation_id, "planId":plan["planId"],
                "fingerprint":plan["fingerprint"], "confirmedRootPermission":self.allow_root,
                "confirmedRepositoryCommitPermission":true}), DENIED)
    }
}

fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
}

fn hold(path: &Path) -> Check<File> {
    local(path)?;
    let f = OpenOptions::new().read(true).share_mode(1)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path).map_err(|_| DRIFT)?;
    single_file(&f)?;
    Ok(f)
}

fn read(path: &Path) -> Check<Value> {
    serde_json::from_slice(&bounded(path,65536)?).map_err(|_| UNCERTAIN)
}

fn freeze(package: &Package, guards: &mut Vec<File>) -> Check<()> {
    for name in package.directories.keys() {
        guards.push(guard_dir(&package.dir.join(name))?);
    }
    for name in package.pins.keys() {
        guards.push(hold(&package.dir.join(name))?);
    }
    package.load()?;
    Ok(())
}

fn journal(dir: &Path, data: &Value, top: bool) -> Check<()> {
    let pins = data["journal"].as_object().ok_or(UNCERTAIN)?;
    let mut files = ["intent.json","objects.xml","selectors.txt","source.json",
        "compare.txt","comparison-version.json"].map(str::to_owned).to_vec();
    if top {
        files.extend(["registration.txt".to_owned(),"registration-version.json".to_owned()]);
    }
    let mut stages = vec!["snapshot","put","compare"];
    if top {
        stages.insert(0,"registration");
    }
    for phase in &stages {
        for kind in ["intent","process","exit"] {
            files.push(format!("{phase}-{kind}.json"));
        }
    }
    need(absent(&dir.join("review.json")) && pins.len() == files.len(),UNCERTAIN)?;
    let mut checked = BTreeMap::new();
    for file in files {
        let pin = pins.get(&file).and_then(Value::as_str).ok_or(UNCERTAIN)?;
        let raw = pinned(&dir.join(&file),pin,65536)?;
        if file.ends_with(".json") {
            checked.insert(file,serde_json::from_slice::<Value>(&raw).map_err(|_| UNCERTAIN)?);
        }
    }
    let item = |name:&str| checked.get(name).ok_or(UNCERTAIN);
    let request = item("intent.json")?;
    let plan = &request["preparation"];
    need(request["operationId"] == data["operationId"] && request["profileSha256"] == data["profileSha256"]
        && request["repositoryCommitPermission"] == true && request["rootPermission"] == top
        && plan["fingerprint"] == data["fingerprint"] && plan["planId"] == data["planId"]
        && plan["reportMembers"] == data["verification"]["members"]
        && item("source.json")?["members"] == plan["reportMembers"]
        && item("comparison-version.json")?["current"] == data["verification"]["versionRecordSha256"],
        UNCERTAIN)?;
    for step in stages {
        let intent = item(&format!("{step}-intent.json"))?;
        need(intent["operationId"] == data["operationId"] && intent["phase"] == step
            && intent["automaticRetry"] == false
            && item(&format!("{step}-process.json"))?["phase"] == step
            && item(&format!("{step}-exit.json"))? == &json!({"closed":true,"code":0,"phase":step}),
            UNCERTAIN)?;
    }
    Ok(())
}

impl Binding {
    pub(super) fn peer_baseline(&self) -> Check<Value> {
        let pin = self.staging.as_ref().and_then(|g| g.previous_evidence_sha256.as_deref())
            .or_else(|| self.commit.as_ref().and_then(|g| g.previous_evidence_sha256.as_deref()))
            .or_else(|| self.receive.as_ref().map(|g| g.previous_evidence_sha256.as_str()))
            .ok_or("REPORT_PEER_BASELINE")?;
        let previous = self.previous_commit(pin)?;
        let verified = &previous["verification"];
        need(verified["members"]["Configuration"] == self.root_uuid
            && verified["resourcePinsVerified"] == true && verified["savedResourcesCompared"] == true
            && verified["authorAndCommentVerified"] == true, "REPORT_PEER_BASELINE")?;
        Ok(verified.clone())
    }

    fn previous_commit(&self,pin:&str)->Check<Value> {
        let folder=self.slot(2);
        let receipt=read(&folder.join("verified.json")).map_err(|_|UNCERTAIN)?;
        let raw=pinned(&folder.join("evidence.json"),pin,65536).map_err(|_|UNCERTAIN)?;
        let previous:Value=serde_json::from_slice(&raw).map_err(|_|UNCERTAIN)?;
        journal(&folder,&previous,true).map_err(|_|UNCERTAIN)?;
        need(receipt["evidenceSha256"]==pin && previous["ownerSha256"]==self.owner_sha256
            && previous["commitCount"]==1 && previous["verification"]["version"]==2
            && previous["verification"]["capturesFree"]==true
            && absent(&folder.join("review.json")),UNCERTAIN)?;
        Ok(previous)
    }

    // The exported XML hashes and the internal CONFIGSAVE hashes belong to
    // different representations. Tie both to the same committed version.
    pub(super) fn registration(&self,plan:&Value,prior:&Preparation)->Check<Option<String>> {
        let Some(snapshot)=plan.get("savedParent") else {return Ok(None)};
        let Some(pin)=self.staging.as_ref().and_then(|g|g.previous_evidence_sha256.as_deref())
            .or_else(||self.commit.as_ref().and_then(|g|g.previous_evidence_sha256.as_deref()))
            else {return Ok(None)};
        let previous=self.previous_commit(pin)?;
        let digest=previous["journal"]["source.json"].as_str().ok_or(UNCERTAIN)?;
        let raw=pinned(&self.slot(2).join("source.json"),digest,65536).map_err(|_|UNCERTAIN)?;
        let export:Value=serde_json::from_slice(&raw).map_err(|_|UNCERTAIN)?;
        let verified=&previous["verification"];
        need(previous["exportedXmlCompared"]==true && previous["rootPermission"]==true
            && verified["clientBound"]==true && verified["authorAndCommentVerified"]==true
            && verified["resourcePinsVerified"]==true && verified["savedResourcesCompared"]==true
            && verified["versionRecordSha256"]==prior.previous_version_sha256
            && verified["members"]==export["members"],MISMATCH)?;
        registration_hash(snapshot,&self.root_uuid,&export,&verified["savedResourceHashes"],
            &prior.previous_resource_hashes).map(Some)
    }

    pub(in crate::placement) fn action_id(&self) -> Check<Value> {
        Ok(json!(self.commit.as_ref().ok_or(DENIED)?.operation_id))
    }

    fn slot(&self, version: u64) -> PathBuf {
        self.root.join(format!("report-commit-v{version}"))
    }

    fn outcome(&self, reader: &Reader, dir: &Path) -> Check<Value> {
        if absent(dir) {
            return Ok(json!({"state":"NotStarted","operationId":self.action_id()?,
                "automaticRetry":false,"writeAuthorized":false}));
        }
        let _dir = guard_dir(dir)?;
        let receipt = read(&dir.join("verified.json"))?;
        let pin = receipt["evidenceSha256"].as_str().ok_or(UNCERTAIN)?;
        let bytes = pinned(&dir.join("evidence.json"),pin,65536)?;
        let data: Value = serde_json::from_slice(&bytes).map_err(|_| UNCERTAIN)?;
        let check = &data["verification"];
        need(data["operationId"] == self.action_id()? && data["ownerSha256"] == self.owner_sha256
            && data["profileSha256"] == reader.pin && check["version"] == self.version
            && check["capturesFree"] == true && check["savedResourcesCompared"] == true
            && check["authorAndCommentVerified"] == true && check["resourcePinsVerified"] == true
            && data["exportedXmlCompared"] == true && data["commitCount"] == 1, UNCERTAIN)?;
        journal(dir,&data,self.version==2)?;
        Ok(json!({"state":"Succeeded","operationId":self.action_id()?,"durable":true,
            "resultKnown":true,"automaticRetry":false,"writeAuthorized":false,
            "evidenceSha256":pin,"result":data}))
    }

    pub(in crate::placement) fn action(&self, reader: &Reader, plan: Option<&Plan>, name: &str, args: Value) -> Check<Value> {
        self.validate()?;
        pinned(&reader.path,&reader.pin,65536)?;
        let grant = self.commit.as_ref().ok_or(DENIED)?;
        need(args["operationId"] == grant.operation_id, DENIED)?;
        let dir = self.slot(self.version);
        if name == OPERATION {
            need(args == json!({"operationId":grant.operation_id}), DENIED)?;
            return self.outcome(reader,&dir).map_err(|_| UNCERTAIN);
        }
        if !absent(&dir) {
            self.outcome(reader,&dir).map_err(|_| UNCERTAIN)?;
            return Err(USED);
        }
        let source = plan.ok_or(STALE)?;
        let prepared = source.preparation.as_ref().ok_or(STALE)?;
        grant.authorize(prepared,&args)?;
        let mut job = self.job(reader,source,prepared,grant,dir)?;
        job.prior()?;
        job.before(true)?;
        crate::session::environment::check_private()?;
        fs::create_dir(&job.dir).map_err(|_| UNCERTAIN)?;
        let result = job.execute();
        if let Err(code) = result {
            let _ = persist(&job.dir.join("review.json"),json!({"reason":code,
                "operationId":grant.operation_id,"automaticRetry":false}));
            return Err(UNCERTAIN);
        }
        self.outcome(reader,&job.dir).map_err(|_| UNCERTAIN)
    }

    fn job<'a>(&'a self,reader:&'a Reader,source:&'a Plan,prepared:&'a Value,
        grant:&'a Authority,dir:PathBuf) -> Check<Job<'a>> {
        let mut guards = Vec::new();
        for path in [&self.root, &self.root.join("database"), &self.root.join("repository"),
                     reader.path.parent().ok_or(PROFILE)?] {
            guards.push(guard_dir(path)?);
        }
        for path in [&reader.path, &self.root.join("owner.json"), &grant.platform_exe] {
            guards.push(hold(path)?);
        }
        if self.peer_database_id.is_some() {
            guards.push(guard_dir(&self.root.join("peer"))?);
        }
        freeze(&reader.before,&mut guards)?;
        freeze(&reader.saved,&mut guards)?;
        if let Some(source) = &reader.saved_parent {
            freeze(&source.package,&mut guards)?;
        }
        crate::platform::pilot_image(&grant.platform_exe)?;
        let owner = read(&self.root.join("owner.json"))?;
        let pid = owner["pid"].as_u64().and_then(|v| u32::try_from(v).ok()).ok_or(OWNER)?;
        let live = Process::open(pid,&grant.owner_birth,None).map_err(|_| OWNER)?;
        let ticket = std::env::var("DESIGNER_REPORT_FIXTURE_TICKET").map_err(|_| OWNER)?;
        need(hex(&ticket,15) && owner["nonce"] == sha256(ticket.as_bytes()), OWNER)?;
        self.validate()?;
        Ok(Job { b:self, reader, source, prepared, live, ticket, grant, dir,
            guards, journal:Hashes::new(), head:None })
    }
}

struct Job<'a> {
    b: &'a Binding,
    reader: &'a Reader,
    source: &'a Plan,
    prepared: &'a Value,
    live: Process,
    ticket: String,
    grant: &'a Authority,
    dir: PathBuf,
    guards: Vec<File>,
    journal: Hashes,
    head: Option<String>,
}

impl Job<'_> {
    fn prior(&self) -> Check<()> {
        self.live.verify()?;
        if self.grant.allow_commit || self.b.can_receive() {
            self.staging_receipt()?;
        }
        if let Some(pin) = &self.grant.previous_evidence_sha256 {
            let previous=self.b.previous_commit(pin)?;
            let verified = &previous["verification"];
            need(previous["operationId"]!=self.grant.operation_id
                && verified["versionRecordSha256"]==self.prepared["proof"]["versionRecordSha256"]
                && verified["members"][&self.source.parent]==self.prepared["reportMembers"][&self.source.parent],
                UNCERTAIN)?;
        } else {
            need(absent(&self.b.slot(3)), UNCERTAIN)?;
        }
        Ok(())
    }

    fn inspect(&self) -> Check<Value> {
        self.live.verify()?;
        let (plan,pin,parent) = self.reader.inspect(&self.source.request)?;
        need(pin == self.source.fingerprint && parent == self.source.parent, DRIFT)?;
        Ok(plan)
    }

    fn proof(&self, before: bool) -> Check<Value> {
        self.recheck(before,None)
    }

    fn recheck(&self, before: bool, compared: Option<&str>) -> Check<Value> {
        let plan = self.inspect()?;
        self.b.verify_pinned(&plan,&self.source.fingerprint,before,self.head.as_deref(),compared,
            || need(plan == self.inspect()?,DRIFT))
    }

    fn before(&self, exact: bool) -> Check<()> {
        let proof = self.proof(true)?;
        if exact {
            let answer = prepared(self.source,&self.inspect()?,proof,&self.reader.pin)?;
            return need(answer["plan"] == *self.prepared, DRIFT);
        }
        // A scoped Designer read can change physical page locations. Preserve
        // every semantic pin, including the complete capture and version rows.
        let semantic = |mut p: Value| -> Check<Value> {
            let fields = p.as_object_mut().ok_or(DRIFT)?;
            fields.remove("databaseRead");
            fields.remove("repositoryRead");
            Ok(p)
        };
        let mut expected = self.prepared["proof"].clone();
        if let Some(head) = &self.head {
            expected["versionRecordSha256"] = json!(head);
        }
        need(semantic(proof)? == semantic(expected)?, DRIFT)
    }

    fn record(&mut self, file: &str, data: &[u8]) -> Check<()> {
        let path = self.dir.join(file);
        let pin = persist_bytes(&path,data)?;
        self.guards.push(hold(&path)?);
        need(pinned(&path,&pin,65536)? == data,DRIFT)?;
        self.journal.insert(file.to_owned(),pin);
        Ok(())
    }

    fn note(&mut self, file: &str, data: Value) -> Check<()> {
        self.record(file,&serde_json::to_vec(&data).map_err(|_| UNCERTAIN)?)
    }

    fn snapshot(&self) -> Package {
        Package { dir:self.dir.join("snapshot"), pins:self.reader.saved.pins.clone(),
            directories:self.reader.saved.directories.clone() }
    }

    fn initialize(&mut self) -> Check<()> {
        self.guards.push(guard_dir(&self.dir)?);
        for name in ["temp","local","roaming","snapshot"] {
            let dir = self.dir.join(name);
            fs::create_dir(&dir).map_err(|_| UNCERTAIN)?;
            self.guards.push(guard_dir(&dir)?);
        }
        Ok(())
    }

    fn execute(&mut self) -> Check<()> {
        self.initialize()?;
        self.note("intent.json",json!({"operationId":self.grant.operation_id,"automaticRetry":false,
            "profileSha256":self.reader.pin,"preparation":self.prepared,
            "rootPermission":self.grant.allow_root,"repositoryCommitPermission":true}))?;
        let mut selectors = self.source.request.selectors.clone();
        selectors.sort();
        let (objects,list) = native::scope(&selectors);
        self.record("objects.xml",objects.as_bytes())?;
        self.record("selectors.txt",list.as_bytes())?;
        if self.grant.allow_root {
            let label = xml::configuration(&self.reader.saved.load()?)?;
            self.run(native::Phase::Registration)?;
            self.compare(Some((&label,&selectors)))?;
            let old = self.prepared["proof"]["versionRecordSha256"].as_str().ok_or(DRIFT)?;
            let current = self.recheck(true,Some(old))?;
            self.head = Some(current["versionRecordSha256"].as_str().ok_or(DRIFT)?.to_owned());
            self.note("registration-version.json",json!({"prior":old,"current":self.head}))?;
        }
        self.run(native::Phase::Snapshot)?;
        let snapshot = self.snapshot();
        freeze(&snapshot, &mut self.guards)?;
        self.note("source.json",json!({"files":snapshot.pins,"members":self.prepared["reportMembers"]}))?;
        self.run(native::Phase::Put)?;
        let post = self.proof(false)?;
        self.run(native::Phase::Compare)?;
        self.compare(None)?;
        let verified = self.recheck(false,Some(post["versionRecordSha256"].as_str().ok_or(DRIFT)?))?;
        self.note("comparison-version.json",json!({"prior":post["versionRecordSha256"],
            "current":verified["versionRecordSha256"]}))?;
        snapshot.load()?;
        self.live.verify()?;
        let data = json!({"operationId":self.grant.operation_id,"ownerSha256":self.b.owner_sha256,
            "profileSha256":self.reader.pin,"planId":self.prepared["planId"],
            "fingerprint":self.prepared["fingerprint"],"verification":verified,
            "commitCount":1,"exportedXmlCompared":true,"journal":self.journal,
            "automaticRetry":false,"rootPermission":self.grant.allow_root});
        let pin = persist(&self.dir.join("evidence.json"),data)?;
        persist(&self.dir.join("verified.json"),json!({"evidenceSha256":pin}))?;
        Ok(())
    }
}

fn registration_hash(snapshot:&Value, root:&str, export:&Value, resources:&Value, prior:&Hashes)
    -> Check<String> {
    let name=snapshot["objectName"].as_str().ok_or(SCOPE)?;
    let uuid=snapshot["objectUuid"].as_str().ok_or(SCOPE)?;
    let files=snapshot["sourceHashes"].as_object().ok_or(SCOPE)?;
    let module=format!("{uuid}.0");
    need(snapshot["configurationUuid"]==root && export["members"]["Configuration"]==root
        && export["members"][name]==uuid && files.len()==3 && files.contains_key("Configuration.xml")
        && files.iter().all(|(path,h)| h.as_str().is_some_and(|s|hex(s,64)) && export["files"][path]==*h)
        && prior.len()==2 && prior.contains_key(uuid) && prior.contains_key(&module)
        && prior.iter().all(|(key,h)|resources[key]==*h),MISMATCH)?;
    resources[root].as_str().filter(|h|hex(h,64)).map(str::to_owned).ok_or(MISMATCH)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parent_snapshot_and_internal_resources_must_both_match_the_prior_commit() {
        let paths=["Configuration.xml","Reports/Example.xml","Reports/Example/Ext/ObjectModule.bsl"];
        let files=Hashes::from_iter(paths.iter().enumerate().map(|(i,k)|
            (k.to_string(),sha256(&[i as u8]))));
        let prior=Hashes::from([("report".into(),"a".repeat(64)),("report.0".into(),"b".repeat(64))]);
        let snapshot=json!({"configurationUuid":"root","objectUuid":"report",
            "objectName":"Report.Example","sourceHashes":files});
        let export=json!({"members":{"Configuration":"root","Report.Example":"report"},"files":files});
        let resources=json!({"root":"c".repeat(64),"report":"a".repeat(64),"report.0":"b".repeat(64)});
        let check=|data:&Value,stored:&Value| registration_hash(&snapshot,"root",data,stored,&prior);
        assert_eq!(check(&export,&resources).unwrap(),"c".repeat(64));
        for key in paths {
            let mut other=export.clone();
            other["files"][key]=json!("f".repeat(64));
            assert_eq!(check(&other,&resources),Err(MISMATCH));
        }
        for key in ["Configuration","Report.Example"] {
            let mut other=export.clone();
            other["members"][key]=json!("other");
            assert_eq!(check(&other,&resources),Err(MISMATCH));
        }
        for key in ["root","report","report.0"] {
            let mut other=resources.clone();
            other[key]=Value::Null;
            assert_eq!(check(&export,&other),Err(MISMATCH));
        }
    }
    #[test]
    fn report_commit_binds_both_permissions_and_preparation() {
        let grant = Authority { saved_evidence_sha256:None,operation_id:"a".repeat(32),owner_birth:"b".repeat(16),
            allow_commit:true, allow_root:true, previous_evidence_sha256:None,platform_exe:PathBuf::new() };
        let plan = json!({"planId":"c".repeat(32),"fingerprint":"c".repeat(64),"rootPermission":true});
        let args = json!({"planId":plan["planId"],"fingerprint":plan["fingerprint"],
            "operationId":grant.operation_id,"confirmedRootPermission":true,
            "confirmedRepositoryCommitPermission":true});
        grant.authorize(&plan,&args).unwrap();
        for name in ["operationId","planId","fingerprint","confirmedRootPermission",
            "confirmedRepositoryCommitPermission","recursive","force"] {
            let mut changed = args.clone();
            changed[name] = json!(false);
            assert_eq!(grant.authorize(&plan,&changed),Err(DENIED));
        }
    }
}
