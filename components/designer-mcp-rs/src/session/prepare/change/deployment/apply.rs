//! One application per owned, repository-free test database. Both write
//! permissions must be pinned before creating the stand. A partial application
//! is never resumed, rolled back or turned into a successful receipt on replay.
use super::*;
use super::super::{Native, PHASES, HEADING, normalized, report_text, refusal_files};

pub(crate) const APPLY: &str = "apply_mixed_package";
pub(super) const DENIED: &str = "MIXED_MODULE_PERMISSION";
pub(super) const DB: &str = "MIXED_MODULE_DATABASE_DRIFT";
const FOREIGN: &str = "MIXED_MODULE_PENDING_SCOPE";

pub(crate) fn application_tool() -> Tool {
    let key = json!({"type":"string","pattern":"^[a-f0-9]{32}$"});
    let yes = json!({"type":"boolean","const":true});
    let schema = json!({"type":"object","additionalProperties":false,
        "properties":{"requestKey":key,"candidateId":key,
            "fingerprint":{"type":"string","pattern":"^[a-f0-9]{64}$"},
            "confirmedDeployPermission":yes,"confirmedOrdinaryMaintenanceWindow":yes},
        "required":["requestKey","candidateId","fingerprint","confirmedDeployPermission",
            "confirmedOrdinaryMaintenanceWindow"]});
    Tool::new(APPLY, "Apply a prepared body group on an isolated FileDB. One selected save and one ordinary database update. No repository. Inspect mixed_package_status on a lost response.",
        schema.as_object().unwrap().clone()).with_annotations(
        ToolAnnotations::new().read_only(false).destructive(true).idempotent(true).open_world(false))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
struct Application {
    request_key: String,
    candidate_id: String,
    fingerprint: String,
    confirmed_deploy_permission: bool,
    confirmed_ordinary_maintenance_window: bool,
}

pub(super) fn key(a: &Value, members: &[Member]) -> Check<String> {
    let req: Application = serde_json::from_value(a.clone()).map_err(|_|ARGS)?;
    need(req.confirmed_deploy_permission && req.confirmed_ordinary_maintenance_window,DENIED)?;
    need(valid_key(&req.request_key) && valid_key(&req.candidate_id)
        && req.request_key != req.candidate_id && hex(&req.fingerprint,64)
        && members.iter().all(|m| m.change_id != req.request_key
            && m.form.as_ref().is_none_or(|f| f.operation!=req.request_key)),ARGS)?;
    Ok(req.request_key)
}

fn bind(a: &Value, prepared: &Value) -> Check<()> {
    need(prepared["status"] == "prepared" && prepared["sourceVerified"] == true
        && prepared["candidateId"] == a["candidateId"]
        && prepared["fingerprint"] == a["fingerprint"],CONFLICT)
}

fn compare(raw: &[u8], pending: &[Member]) -> Check<()> {
    let text = report_text(raw).map_err(|_|UNKNOWN)?;
    need(text.starts_with(HEADING), UNKNOWN)?;
    let mut expected = String::from(HEADING);
    if !pending.is_empty() {
        expected.push_str("\t- ***Конфигурация.EditorFixture\n");
    }
    // The Russian 8.3.18 Brief report groups nested forms under the owner,
    // even when the owner module itself was not selected. No wildcard lines.
    let mut groups = BTreeMap::<(u8,&str), (bool,BTreeSet<&str>)>::new();
    let labels = ["ОбщийМодуль","WebСервис","ОбщаяФорма","Документ","Отчет","Обработка"];
    for m in pending {
        let (kind,short) = m.object_name.split_once('.').ok_or(PROFILE)?;
        let rank = match kind {
            "CommonModule"=>0, "WebService"=>1, "CommonForm"=>2,
            "Document"=>3, "Report"=>4, "DataProcessor"=>5, _=>return Err(PROFILE),
        };
        let (name,form) = match short.split_once(".Form.") {
            Some((parent,leaf)) if rank>=3 => (parent,Some(leaf)),
            None => (short,None),
            _ => return Err(PROFILE),
        };
        let (body,children) = groups.entry((rank,name)).or_default();
        if let Some(leaf) = form {
            need(children.insert(leaf),PROFILE)?;
        } else {
            need(!*body,PROFILE)?;
            *body = true;
        }
    }
    for ((rank,name),(body,children)) in groups {
        let label = labels[rank as usize];
        expected.push_str(&format!("\t\t- ***{label}.{name}\n"));
        if body {
            let item = match rank {0|1=>"Модуль",2=>"Форма",_=>"Модуль объекта"};
            expected.push_str(&format!("\t\t\t- {item} - Изменено\n"));
        }
        for leaf in children {
            expected.push_str(&format!("\t\t\t- ***{label}.{name}.Форма.{leaf}\n\t\t\t\t- Форма - Изменено\n"));
        }
    }
    need(text == expected,FOREIGN)
}

fn list<'a>(names: impl Iterator<Item=&'a str>) -> Vec<u8> {
    let mut text = String::from("\u{feff}");
    for name in names {
        text.push_str(name);
        text.push_str("\r\n");
    }
    text.into_bytes()
}

struct Batch<'a> {
    plan: &'a Plan,
    root: PathBuf,
    request: String,
    proposed: Pins,
    select: Vec<u8>,
    load: Vec<u8>,
    import: Pins,
    initial: Option<Value>,
}

impl<'a> Batch<'a> {
    fn new(plan: &'a Plan, root: PathBuf, request: String) -> Check<Self> {
        let mut proposed = plan.selection.files.clone();
        proposed.extend(plan.expected.clone());
        let import = if plan.members[0].form.is_some() {
            form_batch::import(plan.extended.as_ref().ok_or(PROFILE)?,&plan.expected)?
        } else { preflight::import(&plan.expected,&plan.selection.files)? };
        Ok(Self { plan, root, request, proposed, initial:None,
            select:list(plan.members.iter().map(|m|m.object_name.as_str())),
            load:list(import.selectors.iter().map(String::as_str)), import:import.files })
    }

    fn config(&self, route: &Route, updated: bool, both: bool) -> Check<Value> {
        use crate::storage::{Module,selected_source};
        route.check()?;
        let dir = &route.reader.fixture.seed.dir;
        let source = if updated { self.root.join("update/after") } else { dir.join("baseline") };
        let pins = if updated { &self.proposed } else { &self.plan.selection.files };
        let file = database(&dir.join("database/1Cv8.1CD"),route.db,true)?;
        crate::profile::with_held(file, |f| {
            let mut observed = Pins::new();
            let mut resources = Pins::new();
            for (index,member) in self.plan.members.iter().enumerate() {
                let target = route.reader.fixture.seed.module_target(&member.uuid)?;
                let top = target.kind.split('.').next().ok_or(PROFILE)?;
                need(format!("{top}.{}",target.full)==member.object_name,PROFILE)?;
                let body = self.plan.body(index)?;
                let raw = pinned(&source.join(&body),pins.get(&body).ok_or(PROFILE)?,M)?;
                let stored = preflight::stored_bytes(&body,&raw)?;
                let expected = normalized(&stored)?;
                if !updated {need(target.expected==expected,DB)?;}
                for main in [false,true] {
                    if main && !both {continue;}
                    let module = Module { kind:target.kind,model:target.model,full:target.full,expected:&expected };
                    let result = selected_source(f,&member.uuid,PLATFORM,Some(module),Some(main))
                        .map_err(|_|DB)?;
                    if member.form.is_some() {
                        let pin=result["formResourceSha256"].as_str().ok_or(DB)?;
                        need(hex(pin,64) && resources.insert(member.uuid.clone(),pin.to_owned())
                            .is_none_or(|other| other==pin),DB)?;
                    }
                    need(result["main"] == main && result["text"].as_str().ok_or(DB)?.as_bytes() == stored
                        && database_id(f)? == route.db,DB)?;
                }
                observed.insert(body,sha256(&raw));
            }
            Ok(json!({"modules":observed,"resources":resources}))
        })
    }

    fn inputs(&self, job: &Native) -> Check<()> {
        pin_json(&self.root.join("request.json"),&self.request)?;
        need(bounded(&job.file("select.txt"),65536)? == self.select,INPUT)?;
        if job.update {
            no_file(&job.file("load.txt"))?;
            no_file(&job.file("payload"))?;
        } else {
            need(bounded(&job.file("load.txt"),65536)? == self.load,INPUT)?;
            exact_files(&job.file("payload"),&self.import)?;
        }
        Ok(())
    }

    fn stage(&self, f:&Fixture, job: &Native, inputs: &Inputs) -> Check<Vec<File>> {
        fs::create_dir(job.root).map_err(|_|UNKNOWN)?;
        let mut holds = vec![directory(job.root)?];
        write_once(&job.file("select.txt"),&self.select)?;
        holds.push(held(&job.file("select.txt"))?);
        if !job.update {
            write_once(&job.file("load.txt"),&self.load)?;
            holds.push(held(&job.file("load.txt"))?);
            for (file,pin) in &self.import {
                let support;
                let body = if self.plan.expected.contains_key(file) {
                    let data = inputs.bodies.get(file).ok_or(INPUT)?;
                    need(self.plan.expected.get(file)==Some(pin) && sha256(data)==*pin,INPUT)?;
                    data
                } else {
                    need(self.plan.extended.is_some() && !self.plan.expected.contains_key(file)
                        && self.plan.selection.files.get(file)==Some(pin),INPUT)?;
                    support = pinned(&f.seed.dir.join("baseline").join(file),pin,2*M)?;
                    &support
                };
                let target = job.file("payload").join(file);
                fs::create_dir_all(target.parent().ok_or(INPUT)?).map_err(|_|UNKNOWN)?;
                for dir in target.ancestors().skip(1).take_while(|d| *d!=job.root) {
                    holds.push(directory(dir)?);
                }
                write_once(&target,body)?;
                holds.push(held(&target)?);
            }
        }
        self.inputs(job)?;
        Ok(holds)
    }

    // Only the two reads before the first write can prove a known refusal.
    // Once Save has started any disagreement retains the application claim.
    fn inspect(&self, f: &Fixture, job: &Native, phase: &str) -> Check<(Value,Option<&'static str>)> {
        let mut step = job.command(f,phase)?;
        let mut mismatch = None;
        match phase {
            "before" | "after" => {
                let root = job.file(phase);
                let pins = if job.update || phase == "after" { &self.proposed }
                    else { &self.plan.selection.files };
                exact_names(&root,pins)?;
                let mut actual = Pins::new();
                for name in pins.keys() {
                    actual.insert(name.clone(),sha256(&bounded(&root.join(name),8*M)?));
                }
                if &actual != pins { mismatch = Some(DRIFT); }
                step["files"] = json!(actual);
            }
            "pending" | "final" => {
                let raw = bounded(&job.file(&format!("{phase}.txt")),65536)?;
                let members = if (phase=="pending") == job.update { &self.plan.members[..] }
                    else { &[] };
                match compare(&raw,members) {
                    Ok(()) => (),
                    Err(FOREIGN) => mismatch = Some(FOREIGN),
                    Err(code) => return Err(code),
                }
                step["reportSha256"] = json!(sha256(&raw));
            }
            "write" => (),
            _ => return Err(UNKNOWN),
        }
        if mismatch.is_some() {
            need(!job.update && matches!(phase,"before"|"pending"),UNKNOWN)?;
        }
        Ok((step,mismatch))
    }

    fn proof(&self, f:&Fixture, a:&Value, update:bool, live:Option<(&Route,&Inputs)>) -> Check<Value> {
        let path = self.root.join(if update { "update" } else { "save" });
        let job = Native { root:&path, request:&self.request, update };
        let _holds = match live {
            Some((_,inputs)) => self.stage(f,&job,inputs)?,
            None => vec![directory(&path)?],
        };
        self.inputs(&job)?;
        let mut steps = Vec::new();
        let mut failure = None;
        for phase in PHASES {
            if let Some((route,inputs)) = live {
                self.inputs(&job)?;
                if phase == "write" {
                    let prepared = route.base.join(a["candidateId"].as_str().ok_or(UNKNOWN)?);
                    let original = self.plan.inputs(f)?;
                    need(original.bodies == inputs.bodies,INPUT)?;
                    let checked = self.plan.receipt(route,&prepared)?;
                    bind(a,&checked)?;
                    pin_json(&prepared.join("receipt.json"),&hash(&checked)?)?;
                    if update {
                        // Validate the completed save again after both fresh
                        // preflight commands. This branch only reads evidence.
                        let previous = self.proof(f,a,false,None)?;
                        need(previous["saved"] == true,UNKNOWN)?;
                        pin_json(&self.root.join("saved.json"),&hash(&previous)?)?;
                    }
                    let current=self.config(route,false,!update && self.plan.extended.is_some())?;
                    if self.plan.members[0].form.is_some() {
                        need(self.initial.as_ref()==Some(&current["resources"]),UNKNOWN)?;
                    }
                    for (n,read) in ["before","pending"].iter().enumerate() {
                        let (step,error) = self.inspect(f,&job,read)?;
                        need(error.is_none() && steps.get(n)==Some(&step),UNKNOWN)?;
                    }
                }
                job.launch(route,phase)?;
            }
            let (step,error) = self.inspect(f,&job,phase)?;
            steps.push(step);
            if error.is_some() {
                refusal_files(job.root,phase,false)?;
                no_file(&self.root.join("update"))?;
                failure = error;
                break;
            }
        }
        let updated = update && failure.is_none();
        let pins = if updated { &self.proposed } else { &self.plan.selection.files };
        let mut config=Pins::new();
        for index in 0..self.plan.members.len() {
            let name=self.plan.body(index)?;
            config.insert(name.clone(),pins.get(&name).ok_or(UNKNOWN)?.clone());
        }
        let mut proof=json!({"commands":steps,"configurationDB":config,"failure":failure,
            "saved":failure.is_none(),"databaseUpdated":updated});
        let forms=self.plan.members[0].form.is_some() && failure.is_none();
        let resource_file=job.file("form-resources.json");
        let mut observed=None;
        if let Some((route,_)) = live {
            let current=self.config(route,updated,updated && self.plan.extended.is_some())?;
            need(current["modules"]==json!(config),UNKNOWN)?;
            if forms {
                let initial=self.initial.as_ref().ok_or(UNKNOWN)?;
                let now=&current["resources"];
                if !updated { need(now==initial,UNKNOWN)?; }
                persist(&resource_file,now.clone())?;
                observed=Some(now.clone());
            }
        }
        if forms {
            let raw=bounded(&resource_file,M)?;
            let resources:Pins=serde_json::from_slice(&raw).map_err(|_|UNKNOWN)?;
            need(resources.len()==self.plan.members.len() && self.plan.members.iter().all(|m|
                resources.get(&m.uuid).is_some_and(|v|hex(v,64))),UNKNOWN)?;
            need(pin_json(&resource_file,&hash(&json!(resources))?)?==json!(resources),UNKNOWN)?;
            need(observed.is_none_or(|v|v==json!(resources)),UNKNOWN)?;
            proof["formResources"]=json!(resources);
        }
        self.inputs(&job)?;
        Ok(proof)
    }

    fn result(&self, f:&Fixture, a:&Value, live:Option<(&Route,&Inputs)>) -> Check<Value> {
        let save = self.proof(f,a,false,live)?;
        let applied = save["failure"].is_null();
        let update = if applied {
            // The first acknowledgement is durable before invoking the next
            // stage. No entry point ever resumes from this intermediate file.
            let evidence = self.root.join("saved.json");
            if live.is_some() {
                persist(&evidence,save.clone())?;
            }
            need(pin_json(&evidence,&hash(&save)?)? == save,UNKNOWN)?;
            let _saved = held(&evidence)?;
            self.proof(f,a,true,live)?
        } else {
            no_file(&self.root.join("saved.json"))?;
            Value::Null
        };
        if applied && self.plan.members[0].form.is_some() {
            for member in &self.plan.members {
                need(save["formResources"][&member.uuid]!=update["formResources"][&member.uuid],UNKNOWN)?;
            }
        }
        let mut identities = BTreeSet::new();
        for proof in [&save,&update] {
            if proof.is_null() { continue; }
            for step in proof["commands"].as_array().ok_or(UNKNOWN)? {
                need(identities.insert(step["process"].to_string()),UNKNOWN)?;
            }
        }
        Ok(json!({"requestKey":a["requestKey"],"candidateId":a["candidateId"],
            "fingerprint":a["fingerprint"],"requestSha256":self.request,
            "status":if applied {"applied"} else {"refused"},"code":save["failure"],
            "save":save,"update":update,"databaseApplied":applied,"configurationSaved":applied,
            "sourceVerified":applied,"automaticRetry":false,"writeAuthorized":false,
            "platformStopped":true,"resourcesClosed":true,"fullExports":0,"localOnly":true}))
    }
}

pub(super) fn recorded(route:&Route,plan:&Plan,prepared:&Value,row:&metadata::Entry)
    -> Check<(Value,Value)> {
    verify_receipt(route,plan,prepared,row,row.result.as_deref().ok_or(UNKNOWN)?)
}

// A completed but unindexed receipt is only a candidate. Reconstruct the
// exact result from native evidence before the separate live source check.
pub(super) fn verify_receipt(route:&Route,plan:&Plan,prepared:&Value,row:&metadata::Entry,pin:&str)
    -> Check<(Value,Value)> {
    let root = route.base.join(&row.key);
    let _hold = directory(&root)?;
    let req = pin_json(&root.join("request.json"),&row.request)?;
    let a = &req["arguments"];
    need(key(a,&plan.members)? == row.key && req == route.request(a),UNKNOWN)?;
    bind(a,prepared)?;
    let result = pin_json(&root.join("receipt.json"),pin)?;
    let batch = Batch::new(plan,root,row.request.clone())?;
    need(batch.result(&route.reader.fixture,a,None)? == result,UNKNOWN)?;
    Ok((a.clone(),result))
}

pub(super) fn start(route:&mut Route,plan:&Plan,prepared:&Value,job:&Path,a:&Value) -> Check<Value> {
    bind(a,prepared)?;
    let id = key(a,&plan.members)?;
    let req = route.request(a);
    let mut batch = Batch::new(plan,route.base.join(&id),hash(&req)?)?;
    let f = &route.reader.fixture;
    let inputs = plan.inputs(f).map_err(|_|INPUT)?;
    let mut holds = vec![directory(&f.seed.dir)?,directory(&f.seed.dir.join("database"))?,
        held(&f.image)?,held(&f.root.join("install.json"))?,held(&f.root.join(PREPARED))?,
        held(&job.join("receipt.json"))?];
    for file in plan.expected.keys() {
        let old = pinned(&job.join("files").join(file),&plan.selection.files[file],M)?;
        let proposed = preflight::stored_bytes(file,inputs.bodies.get(file).ok_or(INPUT)?)?;
        if file.ends_with("/Ext/Form.xml") {
            need(plan.members[0].form.is_some() && old!=proposed,INPUT)?;
        } else {
            need(normalized(&preflight::stored_bytes(file,&old)?).map_err(|_|INPUT)? !=
                normalized(&proposed).map_err(|_|INPUT)?,INPUT)?;
        }
        let path = job.join("payload").join(file);
        for dir in path.ancestors().skip(1).take_while(|d| *d!=job) {
            holds.push(directory(dir)?);
        }
        holds.push(held(&path)?);
    }
    need(plan.receipt(route,job)? == *prepared,UNKNOWN)?;
    no_file(&batch.root)?;
    let forms=plan.members[0].form.is_some();
    let before=batch.config(route,false,forms)?;
    if forms {batch.initial=Some(before["resources"].clone());}
    environment::check_inherited()?;
    // From this point any error is uncertain. Only a terminal receipt can
    // release the claim. A new key or process never re-enters this branch.
    metadata::append(&mut route.index,&format!("{id} {}",batch.request)).map_err(|_|UNKNOWN)?;
    let execute = || -> Check<Value> {
        fs::create_dir(&batch.root).map_err(|_|UNKNOWN)?;
        let _root = directory(&batch.root)?;
        need(persist(&batch.root.join("request.json"),req)? == batch.request,UNKNOWN)?;
        let _request = held(&batch.root.join("request.json"))?;
        let result = batch.result(f,a,Some((route,&inputs)))?;
        need(batch.result(f,a,None)? == result,UNKNOWN)?;
        route.check()?;
        let terminal = publish_signal(&batch.root.join("receipt.json"),result.clone())?;
        metadata::append(&mut route.index,&terminal)?;
        Ok(result)
    };
    execute().map_err(|_|UNKNOWN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_brief_report_only_accepts_the_requested_body_changes() {
        let members = parse_profile(&super::super::tests::sample()).unwrap();
        let body = "\t- ***Конфигурация.EditorFixture\n\t\t- ***ОбщийМодуль.Demo1\n\t\t\t- Модуль - Изменено\n\t\t- ***Документ.Demo2\n\t\t\t- Модуль объекта - Изменено\n";
        let txt = format!("{HEADING}{body}");
        assert_eq!(compare(txt.as_bytes(),&members),Ok(()));
        assert_eq!(compare(HEADING.as_bytes(),&[]),Ok(()));
        assert_eq!(compare(txt.as_bytes(),&[]),Err(FOREIGN));
        assert_eq!(compare(txt.as_bytes(),&members[..1]),Err(FOREIGN));
        assert_eq!(compare(b"", &[]),Err(UNKNOWN));
        assert_eq!(compare(txt.replace("Порядок объекта","Порядок менеджера").as_bytes(),
            &members),Err(UNKNOWN));
        for other in [format!("{txt}{body}"),format!("{txt} "),
            txt.replace("Demo2","Extra"),txt.replace("Модуль объекта","Модуль менеджера"),
            txt.replace("EditorFixture","Other"),txt.replace("Изменено","Добавлено"),
            txt.split("\t\t- ***Документ").next().unwrap().to_owned(), HEADING.to_owned()] {
            assert_eq!(compare(other.as_bytes(),&members),Err(FOREIGN));
        }
    }

    #[test]
    fn exact_report_groups_forms_without_granting_a_parent_module_change() {
        let mut profile = super::super::tests::sample();
        profile["mode"] = json!(preflight::MODE);
        let mut rows = vec![];
        for (i,name) in ["Report.R.Form.View","CommonForm.Common","Document.D",
            "Document.D.Form.Edit","WebService.Api","DataProcessor.P"].iter().enumerate() {
            let mut item = profile["members"][0].clone();
            item["objectName"] = json!(name);
            item["uuid"] = json!(format!("00000000-1111-2222-3333-{:012}",i+1));
            item["changeId"] = json!(format!("{:032x}",i+1));
            rows.push(item);
        }
        profile["members"] = json!(rows);
        let members = parse_profile(&profile).unwrap();
        let body = concat!(
            "\t- ***Конфигурация.EditorFixture\n",
            "\t\t- ***WebСервис.Api\n\t\t\t- Модуль - Изменено\n",
            "\t\t- ***ОбщаяФорма.Common\n\t\t\t- Форма - Изменено\n",
            "\t\t- ***Документ.D\n\t\t\t- Модуль объекта - Изменено\n",
            "\t\t\t- ***Документ.D.Форма.Edit\n\t\t\t\t- Форма - Изменено\n",
            "\t\t- ***Отчет.R\n",
            "\t\t\t- ***Отчет.R.Форма.View\n\t\t\t\t- Форма - Изменено\n",
            "\t\t- ***Обработка.P\n\t\t\t- Модуль объекта - Изменено\n");
        let expected = format!("{HEADING}{body}");
        assert_eq!(compare(expected.as_bytes(),&members),Ok(()));
        assert_eq!(compare(expected.replace('\n',"\r\n").as_bytes(),&members),Ok(()));
        for other in [expected.replace("Отчет.R\n","Отчет.R\n\t\t\t- Модуль объекта - Изменено\n"),
            expected.replace("Edit","Foreign"),expected.replace("View","View2"),
            expected.replace("WebСервис","Документ"),expected.replace("Изменено","Добавлено"),
            expected.replace("\t\t\t- Форма - Изменено\n",""),format!("{expected}{body}")] {
            assert_eq!(compare(other.as_bytes(),&members),Err(FOREIGN));
        }
    }

    #[test]
    fn exact_preparation_is_required() {
        let a = json!({"candidateId":"a".repeat(32),"fingerprint":"f".repeat(64)});
        let mut prepared = a.clone();
        prepared["status"] = json!("prepared");
        prepared["sourceVerified"] = json!(true);
        assert!(bind(&a,&prepared).is_ok());
        for k in ["candidateId","fingerprint","status","sourceVerified"] {
            let mut bad = prepared.clone();
            bad[k] = json!(false);
            assert_eq!(bind(&a,&bad),Err(CONFLICT));
        }
    }
}
