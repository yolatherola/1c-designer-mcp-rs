//! Additional binding for a single prepared Boolean registration in a training pair.
use super::*;
use super::apply::{DENIED,Grant};

#[derive(Deserialize,PartialEq)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(super) struct Permit {
    pub policy_sha256:String,
    pub allow_root:bool,
    pub reference_name:String,
    pub reference_uuid:String,
    pub reference_sha256:String,
    pub module_name:String,
    pub module_uuid:String,
}

pub(super) struct Plan {
    pub leaf:String,
    pub source:Hashes,
    pub saved:Hashes,
    pub selectors:Vec<String>,
    pub plan_pin:String,
    pub policy_pin:String,
}

fn pins(files:&Files)->Hashes {
    files.iter().map(|(k,v)|(k.clone(),sha256(v))).collect()
}

impl Plan {
    pub(super) fn build(g:&Grant,input:&mut Input,policy:&xml::boolean::Policy,
        package:xml::boolean::Candidate,base:&Files,leaf:&str,plan_pin:&str)->Check<Self>{
        let c=g.boolean.as_ref().ok_or(DENIED)?;
        need(c.allow_root && valid_name(&c.module_name) && valid_name(&c.reference_name)
            && uuid(&c.module_uuid) && uuid(&c.reference_uuid) && hex(&c.reference_sha256,64)
            && package.capture.len()<=6 && package.objects.get("Configuration")==Some(&g.root_uuid)
            && input.targets==package.capture,DENIED)?;
        let mut ids=package.objects.clone();
        let old=format!("Constant.{}",c.reference_name);
        let module=format!("CommonModule.{}",c.module_name);
        need(ids.insert(old.clone(),c.reference_uuid.clone()).is_none()
            && ids.insert(module,c.module_uuid.clone()).is_none()
            && ids.values().collect::<BTreeSet<_>>().len()==ids.len()
            && !ids.values().any(|id|id==&g.neighbor_uuid)
            && !package.generated.iter().skip(1).any(|id|id==&g.neighbor_uuid || ids.values().any(|v|v==id)),DENIED)?;
        let mut expected=BTreeSet::from([g.neighbor_uuid.clone(),format!("{}.0",g.neighbor_uuid)]);
        for (name,id) in &ids {
            if name==&format!("Constant.{leaf}") {
                need(!g.captures.contains_key(name),DENIED)?;
                continue;
            }
            need(g.captures.contains_key(name),DENIED)?;
            expected.insert(id.clone());
            if name.starts_with("Role.") || name.starts_with("CommonModule.") {
                expected.insert(format!("{id}.0"));
            }
        }
        need(expected.iter().eq(g.baseline.keys()) && g.captures.len()==ids.len(),DENIED)?;
        let files=policy.saved_files(base,&package,&g.configuration,leaf,&c.reference_name,&c.module_name)?;
        let mut selectors=package.selectors;
        selectors.insert(1,old);
        let mut saved=pins(&files);
        saved.insert(format!("Constants/{}.xml",c.reference_name),c.reference_sha256.clone());
        input.ids=ids;
        Ok(Self{leaf:leaf.into(),source:pins(&package.files),saved,selectors,
            plan_pin:plan_pin.into(),policy_pin:c.policy_sha256.clone()})
    }

    pub(super) fn lock(&self,path:&Path,held:&mut Vec<File>)->Check<()> {
        let home=path.parent().ok_or(DENIED)?;
        locked(&home.join("plan.json"),&self.plan_pin,4*1024*1024,held)?;
        locked(&home.join("boolean-policy.json"),&self.policy_pin,LIMIT,held)?;
        Ok(())
    }

    pub(super) fn resources(&self,p:&Input)->Check<BTreeSet<String>> {
        let mut expected=BTreeSet::from([p.ids.get(&format!("Constant.{}",self.leaf)).ok_or(DENIED)?.clone()]);
        for n in &p.targets {
            let id=p.ids.get(n).ok_or(DENIED)?;
            expected.insert(if n=="Configuration" {id.clone()}else{format!("{id}.0")});
        }
        Ok(expected)
    }
}

impl apply::Authority {
    pub(super) fn before(&self,p:&Input)->Hashes {
        let mut pins=p.saved.clone();
        if let Some(c)=&self.g.boolean {
            pins.insert(format!("Constants/{}.xml",c.reference_name),c.reference_sha256.clone());
        }
        pins
    }

    pub(super) fn list(&self,after:bool)->String {
        let mut names=self.selectors.clone();
        if let Some(plan)=&self.constant {
            names=plan.selectors.clone();
            if after {names.push(format!("Constant.{}",plan.leaf));}
        }
        format!("\u{feff}{}\n",names.join("\n"))
    }

    pub(super) fn metadata(&self,p:&Input)->Check<String>{
        let names=if let Some(c)=&self.constant {
            c.source.keys().map(|name|name.replace('/',"\\")).collect::<Vec<_>>()
        }else{p.targets.iter().map(|n|xml::path(n)).collect::<Check<Vec<_>>>()?};
        Ok(format!("\u{feff}{}\n",names.join("\n")))
    }

    pub(super) fn verify_package(&self,r:&Reader)->Check<()> {
        if self.constant.is_some() {
            boolean::verify_for_application(&self.g)
        } else {
            let status=r.execute(STATUS,json!({"requestKey":r.out.change}))
                .map_err(|_|"DESCRIPTOR_CANDIDATE_DRIFT")?;
            need(status["status"]=="verified" && status["fingerprint"]==self.g.bundle_sha256
                && status["bundleSha256"]==self.g.bundle_sha256,DENIED)
        }
    }
}

// Keep operation_status reachable after a claimed operation loses an input.
// This branch has no command path and never interprets a missing input as success.
pub(crate) struct Unavailable(String);

impl Unavailable {
    pub(crate) fn review(args:&[OsString])->Option<Self>{
        if args.len()!=4 || args[2]!="--sha256" {return None;}
        let (permit,slot)=match args[0].to_str()? {
            "--review-descriptor-capture"=>("capture.json","descriptor-capture"),
            "--review-descriptor-application"=>("grant.json","descriptor-load"),
            _=>return None,
        };
        let path=PathBuf::from(&args[1]);
        let hash=args[3].to_str().filter(|v|hex(v,64))?;
        let grant:Grant=serde_json::from_slice(&pinned(&path,hash,LIMIT).ok()?).ok()?;
        if grant.stage!="boolean" || grant.boolean.is_none() || !hex(&grant.operation_id,32)
            || path!=grant.root.join(permit) || !grant.root.parent()?.ends_with("descriptor-application")
            || !hex(grant.root.file_name()?.to_str()?,32) {return None;}
        let dir=grant.root.join(slot);
        if !exists(&dir).ok()? && !exists(&dir.with_extension("intent")).ok()?
            && !exists(&dir.with_extension("receipt")).ok()? {return None;}
        Some(Self(grant.operation_id))
    }

    pub(crate) fn tool(&self,name:&str)->Option<Tool>{
        if name!="operation_status" {return None;}
        let schema=json!({"type":"object","properties":{"operationId":{"type":"string","const":self.0}},
            "required":["operationId"],"additionalProperties":false});
        Some(Tool::new("operation_status","Report missing evidence for this operation. No retry or release.",
            schema.as_object()?.clone()).with_annotations(
                ToolAnnotations::new().read_only(true).idempotent(true).destructive(false).open_world(false)))
    }

    pub(crate) fn call(&self,name:&str,args:Value)->Result<Value,Value>{
        let valid=name=="operation_status" && args==json!({"operationId":self.0});
        Err(json!({"code":if valid {apply::UNSURE}else{DENIED},"state":if valid {"Unknown"}else{"Refused"},
            "operationId":self.0,"writeAuthorized":false,"automaticRetry":false,"resourcesReleased":false}))
    }
}
