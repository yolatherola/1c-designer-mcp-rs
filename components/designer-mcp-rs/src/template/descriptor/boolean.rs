//! Pinned draft and independently pinned host policy. The MCP client supplies
//! no paths, XML, rights, role exemptions or configuration permissions.
use super::*;
use serde::de::IgnoredAny;

pub(crate) const PREPARE:&str="prepare_boolean_constant_from_plan";
const OP:&str="operation_status";
const INVALID:&str="BOOLEAN_PROFILE";
const PLAN:&str="BOOLEAN_PLAN_REJECTED";
const POLICY:&str="BOOLEAN_ROLE_POLICY";
const CHANGED:&str="BOOLEAN_SOURCE_DRIFT";
const UNCERTAIN:&str="BOOLEAN_PREPARATION_UNKNOWN";
const ROOT:&str="Configuration.xml";

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Profile {
    schema_version:u8,
    version:String,
    constant_name:String,
    constant_uuid:String,
    plan_operation_id:String,
    plan_sha256:String,
    fingerprint:String,
    saved_root:PathBuf,
    source_root:PathBuf,
    saved:Hashes,
    selected:Hashes,
    output:output::Grant,
    #[serde(default,deserialize_with="required_value")]
    native:Option<native::Grant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Draft {
    complete:bool,
    input_changes:Vec<Change>,
    manifests:[Manifest;1],
    lock_candidates:[String;1],
    authorizations_granted:[IgnoredAny;0],
    manifest_declarations_are_not_authorizations:bool,
    unsupported_changes:[IgnoredAny;0],
    deleted_changes:[IgnoredAny;0],
    renamed_changes:[IgnoredAny;0],
    // Informational output of the planner never grants a capability.
    #[serde(rename="capturePreflight")] _capture:Option<IgnoredAny>,
    #[serde(rename="modelRecommendation")] _model:Option<IgnoredAny>,
    #[serde(rename="verificationStrategy")] _strategy:Option<IgnoredAny>,
    #[serde(rename="requiredPermissions")] _permissions:Option<IgnoredAny>,
    #[serde(rename="requiredExecutionFlagsAfterAuthorization")] _flags:Option<IgnoredAny>,
    #[serde(rename="manualChecks")] _checks:Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Change {path:String,status:String}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Manifest {
    repository_objects:[String;1],
    changed_files:[String;2],
    source_files:[String;2],
    target_patterns:[String;2],
    update_mode:String,
    new_top_level_objects:[String;1],
    new_top_level_dump_objects:[String;1],
    requires_repository_connection:bool,
    allow_root_configuration_changes:bool,
    #[serde(rename="gitBase")] _base:Option<IgnoredAny>,
    #[serde(rename="name")] _name:Option<String>,
    #[serde(rename="rootConfigurationReason")] _reason:Option<String>,
    #[serde(rename="rootBaselineConfiguration")] _baseline:Option<String>,
}

fn draft(bytes:&[u8],source:&Files,p:&Profile)->Check<()> {
    let d:Draft=serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)).map_err(|_|PLAN)?;
    let m=&d.manifests[0];
    let rel=format!("Constants/{}.xml",p.constant_name);
    let target=format!("Constant.{}",p.constant_name);
    let root=|s:&str|matches!(s,"Configuration"|"Конфигурация");
    let constant=|s:&str|s==target || s==format!("Константа.{}",p.constant_name);
    need(!d.complete && d.manifest_declarations_are_not_authorizations
        && d.authorizations_granted.is_empty() && d.unsupported_changes.is_empty()
        && d.deleted_changes.is_empty() && d.renamed_changes.is_empty()
        && root(&d.lock_candidates[0]) && root(&m.repository_objects[0])
        && m.requires_repository_connection && m.allow_root_configuration_changes && m.update_mode=="ordinary"
        && constant(&m.new_top_level_objects[0]) && m.new_top_level_dump_objects[0]==target
        && m.target_patterns.iter().any(|s|root(s)) && m.target_patterns.iter().any(|s|constant(s)),PLAN)?;
    let paths=BTreeSet::from([ROOT.to_owned(),rel.clone()]);
    for list in [&m.changed_files,&m.source_files] {
        need(list.iter().map(|s|s.replace('\\',"/")).collect::<BTreeSet<_>>()==paths,PLAN)?;
    }
    let mut changes=BTreeSet::new();
    for item in d.input_changes {
        let path=item.path.replace('\\',"/");
        need((path==ROOT && item.status=="M" || path==rel && matches!(item.status.as_str(),"A"|"??"))
            && changes.insert(path),PLAN)?;
    }
    need(changes==paths,PLAN)?;
    let mut data=bytes.to_vec();
    for path in paths {
        data.push(0);
        data.extend_from_slice(path.as_bytes());
        data.push(0);
        data.extend_from_slice(source.get(&path).ok_or(CHANGED)?);
    }
    need(sha256(&data)==p.fingerprint,CHANGED)
}

pub(crate) struct Reader {
    path:PathBuf,
    pin:String,
    policy_pin:String,
    profile:Profile,
    out:output::Destination,
    busy:Mutex<()>,
}

impl Reader {
    pub(crate) fn open(args:&[OsString])->Check<Self>{
        need(args.len()==6 && args[2]=="--sha256" && args[4]=="--policy-sha256",INVALID)?;
        let review=args[0]=="--review-boolean-constant";
        need(review || args[0]=="--boolean-constant-plan",INVALID)?;
        let path=PathBuf::from(&args[1]);
        let hash=|i:usize|args[i].to_str().filter(|s|hex(s,64)).map(str::to_owned).ok_or(INVALID);
        let pin=hash(3)?;
        let policy_pin=hash(5)?;
        let p:Profile=serde_json::from_slice(&pinned(&path,&pin,LIMIT)?).map_err(|_|INVALID)?;
        need(p.schema_version==1 && matches!(p.version.as_str(),"2.11"|"2.20")
            && valid_name(&p.constant_name) && uuid(&p.constant_uuid)
            && hex(&p.plan_operation_id,32) && p.plan_operation_id!="0".repeat(32)
            && hex(&p.plan_sha256,64) && hex(&p.fingerprint,64),INVALID)?;
        for files in [&p.saved,&p.selected] {
            need(files.len()<=42 && files.iter().all(|(k,v)|xml::safe_path(k) && hex(v,64)),INVALID)?;
        }
        let canonical=|path:&Path|->Check<PathBuf>{
            local(path)?;
            let absolute=path.canonicalize().map_err(|_|INVALID)?;
            Ok(PathBuf::from(absolute.to_str().ok_or(INVALID)?.to_uppercase()))
        };
        let src=canonical(&p.source_root)?;
        let base=canonical(&p.saved_root)?;
        need(!src.starts_with(&base) && !base.starts_with(&src),INVALID)?;
        let out=output::Destination::for_roots(p.output.clone(),&p.source_root,&p.saved_root,review)?;
        need(out.change!=p.plan_operation_id,INVALID)?;
        if let Some(g)=&p.native {g.paths("boolean",&path,&p.saved_root,&p.source_root,&p.version,&out)?;}
        Ok(Self{path,pin,policy_pin,profile:p,out,busy:Mutex::new(())})
    }

    pub(crate) fn primary(&self)->&'static str {if self.out.review {OP}else{PREPARE}}

    pub(crate) fn status(&self)->Value {
        json!({"reviewOnly":self.out.review,"offline":self.profile.native.is_none() || self.out.review,
            "configurationWrites":0,"captureAuthorized":false,"writeAuthorized":false,"automaticRetry":false})
    }

    fn expected(&self,name:&str)->Option<Value>{
        match name {
            OP=>Some(json!({"operationId":self.out.change})),
            PREPARE if !self.out.review=>Some(json!({"planOperationId":self.profile.plan_operation_id,
                "fingerprint":self.profile.fingerprint,"requestKey":self.out.change})),
            _=>None,
        }
    }

    pub(crate) fn tool(&self,name:&str)->Option<Tool>{
        let fields=self.expected(name)?;
        let props=fields.as_object()?.iter().map(|(k,v)|(k,json!({"type":"string","const":v}))).collect::<BTreeMap<_,_>>();
        let schema=json!({"type":"object","properties":props,"required":props.keys().collect::<Vec<_>>(),
            "additionalProperties":false});
        let (key,help)=if name==OP {(OP,"Verify the original Boolean package without starting preparation.")}
            else {(PREPARE,"Seal one Boolean constant, its registration and the role changes fixed by the host policy.")};
        Some(Tool::new(key,help,schema.as_object()?.clone()).with_annotations(
            ToolAnnotations::new().read_only(name==OP).idempotent(true).destructive(false).open_world(false)))
    }

    fn execute(&self,name:&str,args:Value)->Check<Value>{
        need(self.expected(name).is_some_and(|v|v==args),"BOOLEAN_ARGUMENTS")?;
        let _one=self.busy.try_lock().map_err(|_|"BOOLEAN_BUSY")?;
        let p=&self.profile;
        // A claimed key can only be verified, even if an input disappears.
        let intent=self.out.form_intent_path();
        let claimed=exists(self.out.manifest_path().parent().ok_or(INVALID)?).map_err(|_|UNCERTAIN)?;
        need(exists(&intent).map_err(|_|UNCERTAIN)?==claimed,UNCERTAIN)?;
        let verify=||->Check<Value>{
            let home=self.path.parent().ok_or(INVALID)?;
            let mut dirs=BTreeSet::new();
            for path in [&p.source_root,&p.saved_root,home] {output::protect(&mut dirs,path)?;}
            let mut held=dirs.iter().map(|d|directory(d)).collect::<Check<Vec<_>>>()?;
            locked(&self.path,&self.pin,LIMIT,&mut held).map_err(|_|CHANGED)?;
            if let Some(g)=&p.native {need(exists(&g.read_slot(&self.out)).map_err(|_|UNCERTAIN)?==claimed,UNCERTAIN)?;}
            if name==OP && !claimed {
                return Ok(json!({"state":"NotStarted","operationId":self.out.change,"automaticRetry":false,
                    "configurationWrites":0,"captureAuthorized":false,"writeAuthorized":false}));
            }
            let raw=locked(&home.join("boolean-policy.json"),&self.policy_pin,LIMIT,&mut held).map_err(|_|POLICY)?;
            let policy:xml::boolean::Policy=serde_json::from_slice(&raw).map_err(|_|POLICY)?;
            let (base,local)=policy.paths(&p.constant_name,&p.constant_uuid)?;
            need(p.saved.keys().cloned().collect::<BTreeSet<_>>()==base
                && p.selected.keys().cloned().collect::<BTreeSet<_>>()==local,CHANGED)?;
            let bytes=locked(&home.join("plan.json"),&p.plan_sha256,4*1024*1024,&mut held).map_err(|_|CHANGED)?;
            let saved=load_exact(&p.saved_root,&p.saved,&mut held).map_err(|_|CHANGED)?;
            let source=load_exact(&p.source_root,&p.selected,&mut held).map_err(|_|CHANGED)?;
            draft(&bytes,&source,p)?;
            let package=policy.build(&saved,&source,&p.constant_name,&p.constant_uuid,&p.version)?;
            let payload=package.files.iter().map(|(path,b)|json!({"path":path,"size":b.len(),"sha256":sha256(b)}))
                .collect::<Vec<_>>();
            let mut manifest=json!({"schemaVersion":"boolean-constant-plan-v1","changeId":self.out.change,
                "planOperationId":p.plan_operation_id,"planSha256":p.plan_sha256,"draftFingerprint":p.fingerprint,
                "profileSha256":self.pin,"policySha256":self.policy_pin,"xmlVersion":p.version,
                "objects":package.objects,"selectors":package.selectors,"constantUuid":p.constant_uuid,
                "generatedTypeIds":&package.generated[1..],"captureObjects":package.capture,
                "saved":p.saved,"selected":p.selected,"payload":payload,"configurationWrites":0,
                "captureAuthorized":false,"writeAuthorized":false});
            let digest=sha256(&serde_json::to_vec(&manifest).map_err(|_|INVALID)?);
            if !claimed {self.out.reserve_form(digest.as_bytes()).map_err(|_|UNCERTAIN)?;}
            locked(&intent,&sha256(digest.as_bytes()),64,&mut held).map_err(|_|UNCERTAIN)?;
            if let Some(g)=&p.native {
                manifest["nativeEvidence"]=g.read_selected(&self.out,&p.saved,&package.selectors,&digest,claimed,&mut held)
                    .map_err(|_|UNCERTAIN)?;
            }
            inventory(&p.source_root,&p.selected,&mut held).map_err(|_|UNCERTAIN)?;
            inventory(&p.saved_root,&p.saved,&mut held).map_err(|_|UNCERTAIN)?;
            let files=payload.iter().zip(package.files.values()).map(|(v,b)|(v,b.as_slice())).collect::<Vec<_>>();
            let mut reply=json!({"state":"Succeeded","status":"prepared","operationId":self.out.change,
                "preparedPlanId":self.out.change,"planOperationId":p.plan_operation_id,
                "constantUuid":p.constant_uuid,"captureObjects":package.capture,"payload":payload,
                "policySha256":self.policy_pin,"baselineVerified":p.native.is_some(),
                "fullExports":0,"databaseApplied":false,"configurationWrites":0,"automaticRetry":false,
                "captureAuthorized":false,"writeAuthorized":false});
            self.out.finish_files(&mut reply,&files,claimed,&manifest).map_err(|_|UNCERTAIN)?;
            reply["fingerprint"]=reply["bundleSha256"].clone();
            Ok(reply)
        };
        if claimed {verify().map_err(|_|UNCERTAIN)} else {verify()}
    }

    pub(crate) fn call(&self,name:&str,args:Value)->Result<Value,Value>{
        self.execute(name,args).map_err(|code|json!({"code":code,
            "state":if code==UNCERTAIN {"NeedsReview"} else {"Failed"},"automaticRetry":false,
            "writeAuthorized":false,"captureAuthorized":false,"configurationWrites":0}))
    }
}

fn review(g:&apply::Grant)->Check<Reader>{
    let c=g.boolean.as_ref().ok_or(INVALID)?;
    let dir=g.root.join("mcp");
    let r=Reader::open(&["--review-boolean-constant".into(),dir.join("boolean-profile.json").into_os_string(),
        "--sha256".into(),g.profile_sha256.clone().into(),"--policy-sha256".into(),c.policy_sha256.clone().into()])?;
    let p=&r.profile;
    need(p.native.is_none() && p.version=="2.11" && p.saved_root==dir.join("boolean")
        && p.source_root==dir.join("boolean-selected") && p.plan_operation_id!=g.operation_id
        && r.out.change!=g.operation_id
        && r.out.manifest_path()==dir.join("boolean-out").join(&r.out.change).join("bundle.json"),INVALID)?;
    Ok(r)
}

pub(super) fn verify_for_application(g:&apply::Grant)->Check<()> {
    let r=review(g)?;
    let status=r.execute(OP,json!({"operationId":r.out.change}))?;
    need(status["state"]=="Succeeded" && status["fingerprint"]==g.bundle_sha256
        && status["bundleSha256"]==g.bundle_sha256,CHANGED)
}

pub(super) fn adapter(g:&apply::Grant)->Check<(super::Reader,constant::Plan,Vec<String>)> {
    let r=review(g)?;
    let p=r.profile;
    let policy:xml::boolean::Policy=serde_json::from_slice(&pinned(&g.root.join("mcp/boolean-policy.json"),
        &r.policy_pin,LIMIT)?).map_err(|_|POLICY)?;
    let mut held=Vec::new();
    let base=load_exact(&p.saved_root,&p.saved,&mut held)?;
    let local=load_exact(&p.source_root,&p.selected,&mut held)?;
    let (a,b)=policy.paths(&p.constant_name,&p.constant_uuid)?;
    need(a.iter().eq(base.keys()) && b.iter().eq(local.keys()),CHANGED)?;
    let package=policy.build(&base,&local,&p.constant_name,&p.constant_uuid,&p.version)?;
    let selectors=package.selectors.clone();
    let mut input=Input{kind:Kind::Boolean,version:p.version,targets:package.capture.clone(),ids:Hashes::new(),
        form:None,tabular:None,source_root:p.source_root,saved_root:p.saved_root,selected:p.selected,saved:p.saved};
    let plan=constant::Plan::build(g,&mut input,&policy,package,&base,&p.constant_name,&p.plan_sha256)?;
    Ok((super::Reader{path:r.path,pin:r.pin,input,out:r.out,native:None,busy:Mutex::new(()),application:None},plan,selectors))
}
