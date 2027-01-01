//! Read-only saved views of a terminal, verified group application.
//! The caller pins a specific success. The initial grants are immutable.
use super::*;
use super::super::normalized;
use std::io::Seek;

const ARG: &str = "SAVED_APPLICATION_ARGUMENTS";
const SCOPE: &str = "SAVED_APPLICATION_SCOPE";
const UNCERTAIN: &str = "SAVED_APPLICATION_UNKNOWN";
const CHANGED: &str = "SAVED_APPLICATION_DRIFT";

pub(crate) struct Applied {
    reader: Reader,
    key: String,
    pin: String,
}

fn arguments(args: &[OsString]) -> Check<(Vec<OsString>,String,String)> {
    let [mode,install,sha,seal,prepared,ready,application,key,receipt,pin] = args else {
        return Err(ARG);
    };
    let key = key.to_str().ok_or(ARG)?;
    let pin = pin.to_str().ok_or(ARG)?;
    need(mode == "--applied-modules" && sha == "--sha256" && prepared == "--prepared"
        && application == "--application" && receipt == "--receipt"
        && valid_key(key) && hex(pin,64) && pin != "0".repeat(64),ARG)?;
    Ok((vec!["--prepared-change".into(),install.clone(),sha.clone(),seal.clone(),
        prepared.clone(),ready.clone()],key.into(),pin.into()))
}

fn success(rows:&[metadata::Entry],key:&str,pin:&str) -> Check<()> {
    need(rows.iter().all(|row| row.result.is_some()),UNCERTAIN)?;
    let [first,last] = rows else { return Err(SCOPE); };
    need(valid_key(&first.key) && first.key != last.key && last.key == key
        && last.result.as_deref() == Some(pin),SCOPE)
}

pub(super) fn terminal(result:&Value) -> Check<()> {
    need(result["status"]=="applied" && result["configurationSaved"]==true
        && result["databaseApplied"]==true && result["resourcesClosed"]==true
        && result["platformStopped"]==true && result["sourceVerified"]==true
        && result["writeAuthorized"]==false && result["automaticRetry"]==false,SCOPE)
}

// The saved view and recovery must verify identical sources. Run the final
// action only while both the database and its route index are still exclusive.
pub(super) fn with_sources(route:&mut Route, request:Option<&str>, main:bool,
    observed:&[(&str,&str)], history:impl Fn(&mut Route)->Check<Plan>,
    finish:impl FnOnce(&mut Route,Value)->Check<Value>) -> Check<Value> {
    let reader = route.reader;
    let f = &reader.fixture;
    let seed = &f.seed;
    let ready = pin_json(&f.root.join(PREPARED),&reader.pin)?;
    let assets = reader.saved_inputs(&ready)?;
    let _folder = directory(&seed.dir.join("database"))?;
    let plan = history(route)?;
    let inputs = plan.inputs(f).map_err(|_|CHANGED)?;
    let mut changes = BTreeMap::new();
    for (index,m) in plan.members.iter().enumerate() {
        let path = plan.body(index)?;
        let body = inputs.bodies.get(&path).ok_or(SCOPE)?;
        let target = seed.module_target(&m.uuid)?;
        let top = target.kind.split('.').next().ok_or(SCOPE)?;
        need(format!("{top}.{}",target.full) == m.object_name
            && sha256(body) == m.candidate_sha256,SCOPE)?;
        let stored = preflight::stored_bytes(&path,body)?;
        need(changes.insert(m.uuid.as_str(),(normalized(&stored)?,stored)).is_none(),SCOPE)?;
    }
    let mut ids = changes.keys().copied().collect::<BTreeSet<_>>();
    ids.extend(request);
    ids.extend(observed.iter().map(|(id,_)| *id));
    need(!ids.is_empty() && ids.len() <= 32,SCOPE)?;
    assets.check(&f.root)?;
    let file = database(&seed.dir.join("database/1Cv8.1CD"),route.db,true)?;
    crate::profile::with_held(file,|file| {
        let mut answer = Value::Null;
        for id in ids {
            let current = changes.get(id);
            // Recheck both sides of the applied group. Unchanged modules
            // retain the initial digest and are read only when requested.
            for domain in [main,!main] {
                if domain != main && current.is_none() { continue; }
                let mut target = seed.module_target(id)?;
                if let Some((digest,_)) = current {
                    target.expected = digest;
                }
                let v = crate::storage::selected_source(file,id,PLATFORM,Some(target),Some(domain))?;
                let raw = v["text"].as_str().ok_or(CHANGED)?.as_bytes();
                need(v["main"] == domain,CHANGED)?;
                if let Some((_,body)) = current {
                    need(raw == body.as_slice(),CHANGED)?;
                    if let Some(pin)=plan.verified_resources.get(id) {
                        need(v["formResourceSha256"]==*pin,CHANGED)?;
                    }
                }
                if domain == main {
                    if let Some((_,prior)) = observed.iter().find(|(uid,_)| *uid==id) {
                        need(sha256(raw) == *prior,CHANGED)?;
                    }
                    if request == Some(id) { answer = v; }
                }
            }
        }
        need(request.is_none() || !answer.is_null(),SCOPE)?;
        // Keep the database exclusive until the last verification of the
        // installation, package and journal. No locks survive a request.
        assets.check(&f.root)?;
        need(f.validate(&reader.pin)? == route.db,CHANGED)?;
        let checked = history(route)?;
        need(checked.inputs(f).map_err(|_|CHANGED)?.bodies == inputs.bodies,CHANGED)?;
        need(database_id(file)? == route.db,CHANGED)?;
        finish(route,answer)
    })
}

impl Applied {
    pub(crate) fn open(args:&[OsString]) -> Check<Self> {
        let (profile,key,pin) = arguments(args)?;
        let reader = Reader::open(&profile)?;
        need(reader.deployment_apply(),SCOPE)?;
        Ok(Self { reader,key,pin })
    }

    fn history(&self, route:&mut Route) -> Check<Plan> {
        route.index.rewind().map_err(|_|UNCERTAIN)?;
        let rows = metadata::read_index(&mut route.index,&route.base).map_err(|_|UNCERTAIN)?;
        success(&rows,&self.key,&self.pin)?;
        let members = parse_profile(&self.reader.fixture.seed.install["moduleDeployment"])?;
        let mut plan = Plan::new(route,members,&rows[0].key)?;
        let root = route.base.join(&rows[0].key);
        let _dir = directory(&root)?;
        need(hash(&plan.request)? == rows[0].request,UNCERTAIN)?;
        let preparation = pin_json(&root.join("receipt.json"),
            rows[0].result.as_deref().ok_or(UNCERTAIN)?).map_err(|_|UNCERTAIN)?;
        need(plan.receipt(route,&root).map_err(|_|UNCERTAIN)? == preparation,UNCERTAIN)?;
        // This verifies the actual two lists, native commands, completed
        // processes, exact reports and both saved and applied receipts.
        let (_,result) = apply::recorded(route,&plan,&preparation,&rows[1])
            .map_err(|_|UNCERTAIN)?;
        terminal(&result)?;
        if plan.members[0].form.is_some() {
            plan.verified_resources=serde_json::from_value(result["update"]["formResources"].clone())
                .map_err(|_|UNCERTAIN)?;
        }
        Ok(plan)
    }

    fn verified(&self, request:Option<&str>, main:bool, observed:&[(&str,&str)]) -> Check<Value> {
        let mut route = Route::open(&self.reader)?;
        let result = with_sources(&mut route,request,main,observed,
            |r| self.history(r),|_,answer|Ok(answer));
        crate::profile::with_held(route.index, |_|result)
    }

    pub(crate) fn identity(&self) -> Check<(String,Value)> {
        self.verified(None,false,&[])?;
        self.reader.fixture.seed.saved_identity()
    }
    pub(crate) fn read(&self,id:&str,main:bool) -> Check<Value> {
        self.verified(Some(id),main,&[])
    }
    pub(crate) fn recheck(&self, observed:&[(&str,&str)], main:bool) -> Check<()> {
        self.verified(None,main,observed).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_requires_distinct_application_and_receipt_arguments() {
        let key = "a".repeat(32);
        let pin = "f".repeat(64);
        let args = ["--applied-modules","install.json","--sha256",&pin,"--prepared",&pin,
            "--application",&key,"--receipt",&pin].map(OsString::from);
        let (old,k,p) = arguments(&args).unwrap();
        assert_eq!(old[0],"--prepared-change");
        assert_eq!(&old[1..],&args[1..6]);
        assert_eq!((k,p),(key,pin));
        for n in 0..args.len() { assert!(arguments(&args[..n]).is_err()); }
        for i in [0,2,4,6,7,8,9] {
            let mut other = args.clone();
            other[i] = "unexpected".into();
            assert!(arguments(&other).is_err());
        }
        let mut extra = args.to_vec();
        extra.push("--apply".into());
        assert!(arguments(&extra).is_err());
    }

    #[test]
    fn incomplete_or_different_journal_cannot_supply_a_saved_view() {
        let key = "a".repeat(32);
        let pin = "b".repeat(64);
        let mut rows = vec![metadata::Entry { key:"1".repeat(32),request:"2".repeat(64),
            result:Some("3".repeat(64)) }];
        assert_eq!(success(&rows,&key,&pin),Err(SCOPE));
        rows.push(metadata::Entry { key:key.clone(),request:"4".repeat(64),result:None });
        assert_eq!(success(&rows,&key,&pin),Err(UNCERTAIN));
        rows[1].result = Some(pin.clone());
        assert_eq!(success(&rows,&key,&pin),Ok(()));
        assert_eq!(success(&rows,&rows[0].key,&pin),Err(SCOPE));
        assert_eq!(success(&rows,&key,&"c".repeat(64)),Err(SCOPE));
        rows[0].result = None;
        assert_eq!(success(&rows,&key,&pin),Err(UNCERTAIN));
    }

    #[test]
    fn refusal_and_partial_success_are_not_read_grants() {
        let applied = json!({"status":"applied","configurationSaved":true,"databaseApplied":true,
            "resourcesClosed":true,"platformStopped":true,"sourceVerified":true,
            "writeAuthorized":false,"automaticRetry":false});
        assert!(terminal(&applied).is_ok());
        for (field,v) in applied.as_object().unwrap() {
            let mut bad = applied.clone();
            bad[field] = match v.as_bool() { Some(b) => json!(!b),None => json!("refused") };
            assert!(terminal(&bad).is_err());
            bad.as_object_mut().unwrap().remove(field);
            assert!(terminal(&bad).is_err());
        }
    }
}
