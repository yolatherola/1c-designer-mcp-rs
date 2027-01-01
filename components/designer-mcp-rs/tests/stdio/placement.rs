//! Offline placement fixtures. These tests never launch 1C or open a repository.
use super::{Client, command, env, fs, hash, json, PathBuf, Value};
use std::collections::BTreeMap;

const PLAN: &str = "plan_report_placement";
const REQUIRE: &str = "capture_requirements";
const ROOT: &str = "REPOSITORY_COMMIT_ROOT_PERMISSION_REQUIRED";
const SCOPE: &str = "REPOSITORY_COMMIT_REPORT_SCOPE_REJECTED";
const DRIFT: &str = "REPORT_PLACEMENT_SOURCE_DRIFT";
const STALE: &str = "REPORT_PLACEMENT_UNKNOWN_OPERATION";
const OWNER: &str = "Reports/Пример.xml";
const MODULE: &str = "Reports/Пример/Ext/ObjectModule.bsl";
const DESC: &str = "Reports/Пример/Forms/Основная.xml";
const FORM: &str = "Report.Пример.Form.Основная";
const CONF: &str = "Configuration.xml";
type Files = BTreeMap<String, String>;

fn xml(kind: &str, name: &str, id: u8, extra: &str, list: &str) -> String {
    format!(r#"<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses"><{kind} uuid="11000000-0000-0000-0000-{id:012}"><Properties><Name>{name}</Name>{extra}</Properties><ChildObjects>{list}</ChildObjects></{kind}></MetaDataObject>"#)
}

struct Case {
    dir: PathBuf,
    before: Files,
    saved: Files,
    request: Value,
    top: bool,
}

impl Case {
    fn new(top: bool) -> Self {
        let dir = env::temp_dir().join(format!("placement-{:032x}", windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir(&dir).unwrap();
        let mut before = Files::new();
        let mut saved = Files::new();
        let mut selectors = vec!["Report.Пример".to_string()];
        let list = "<Template>Первый</Template><Template>Второй</Template>";
        saved.insert(MODULE.into(), "// saved".into());
        if top {
            selectors.push("Configuration".into());
            let prior = xml("Configuration", "Учебная", 1, "", "<Language>Русский</Language>");
            saved.insert(CONF.into(), prior.replace("</ChildObjects>", "\n<Report>Пример</Report>\n</ChildObjects>"));
            before.insert(CONF.into(), prior);
            saved.insert(OWNER.into(), xml("Report", "Пример", 2, "", list));
            for (name, id, kind, file) in [("Первый", 3, "DataCompositionSchema", "xml"),
                                         ("Второй", 4, "TextDocument", "txt")] {
                selectors.push(format!("Report.Пример.Template.{name}"));
                let path = format!("Reports/Пример/Templates/{name}");
                saved.insert(format!("{path}.xml"), xml("Template", name, id,
                    &format!("<TemplateType>{kind}</TemplateType>"), ""));
                saved.insert(format!("{path}/Ext/Template.{file}"), "<Schema/>".into());
            }
        } else {
            selectors.insert(0, FORM.into());
            before.insert(OWNER.into(), xml("Report", "Пример", 2, "<DefaultForm/>", list));
            before.insert(MODULE.into(), "// before".into());
            saved.insert(OWNER.into(), xml("Report", "Пример", 2,
                &format!("<DefaultForm>{FORM}</DefaultForm>"), &format!("<Form>Основная</Form>{list}")));
            saved.insert(DESC.into(), xml("Form", "Основная", 3, "<FormType>Managed</FormType>", ""));
            saved.insert("Reports/Пример/Forms/Основная/Ext/Form.xml".into(), "<Form/>".into());
            saved.insert("Reports/Пример/Forms/Основная/Ext/Form/Module.bsl".into(), "// new".into());
        }
        let request = json!({"beforeRoot":"artifacts/before","savedRoot":"artifacts/saved",
            "selectors":selectors,"confirmedRootPermission":top});
        Self {dir, before, saved, request, top}
    }

    fn package(&self, dir: &str, files: &Files) -> Vec<Value> {
        files.iter().map(|(key, text)| {
            let path = self.dir.join("artifacts").join(dir).join(key);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            json!({"path":key,"sha256":hash(text.as_bytes())})
        }).collect()
    }

    fn prepare(&self) -> Value {
        json!({"schemaVersion":1,"allowRoot":self.top,
            "beforeRoot":"artifacts/before","savedRoot":"artifacts/saved",
            "before":self.package("before",&self.before),"saved":self.package("saved",&self.saved)})
    }

    fn launcher(&self, profile: Value) -> std::process::Command {
        let raw = serde_json::to_vec(&profile).unwrap();
        let path = self.dir.join("artifacts/placement.json");
        fs::write(&path, &raw).unwrap();
        let mut cmd = command();
        cmd.env("DOTNET_ADD_GLOBAL_TOOLS_TO_PATH","false")
            .arg("--report-placement").arg(path).args(["--sha256",&hash(&raw)]);
        cmd
    }

    fn launch(&self) -> Client {
        Client::start(&mut self.launcher(self.prepare()))
    }

    fn refused(&self) {
        let mut client = self.launch();
        let reply = client.call(PLAN, self.request.clone(), true);
        assert_eq!(reply["code"], SCOPE);
        assert_eq!(reply["commitAuthorized"], false);
        client.finish();
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

#[test]
fn report_stage_incomplete_capture_and_save_survive_restart() {
    let c = Case::new(false);
    let id = "2".repeat(32);
    let dir = c.dir.join("report-acceptance").join(&id);
    fs::create_dir_all(&dir).unwrap();
    let owner = json!({"kind":"artificial-filedb","id":id,"pid":1,"nonce":"1".repeat(64)});
    let bytes = serde_json::to_vec(&owner).unwrap();
    fs::write(dir.join("owner.json"),&bytes).unwrap();
    let mut profile = c.prepare();
    let report = "11000000-0000-0000-0000-000000000002";
    let op = "8".repeat(32);
    profile["history"] = json!({
        "root":dir,"ownerSha256":hash(&bytes),"databaseId":[1,2],"repositoryId":[1,3],
        "rootUuid":"11000000-0000-0000-0000-000000000001","version":3,
        "actorSha256":"a".repeat(64),"peerSha256":"b".repeat(64),
        "commentSha256":hash(b"Synthetic placement"),"planFingerprint":"d".repeat(64),
        "staging":{"baseline":{"previousVersionSha256":"1".repeat(64),"previousCommentSha256":"2".repeat(64),
            "captureSha256":"3".repeat(64),"previousResourceHashes":{
                (report):"4".repeat(64),(format!("{report}.0")):"5".repeat(64)}},
        "captureId":op,"saveId":"9".repeat(32),"allowRoot":false,"allowCapture":true,"allowSave":true,
            "platformExe":"unavailable","ownerBirth":"e".repeat(16),"previousEvidenceSha256":"9".repeat(64)}
    });
    let mut m = Client::start(&mut c.launcher(profile.clone()));
    let ops = [
        ("capture_repository_object", "report-capture-v3", op),
        ("save_prepared_sources", "report-save-v3", "9".repeat(32)),
    ];
    for (_, folder, id) in &ops {
        let q = json!({"operationId":id});
        assert_eq!(m.call("operation_status",q,false)["state"],"NotStarted");
        fs::create_dir(dir.join(folder)).unwrap();
    }
    m.finish();
    for marker in [false,true] {
        let mut next = Client::start(&mut c.launcher(profile.clone()));
        for (tool, folder, id) in &ops {
            let slot = dir.join(folder);
            if marker {
                fs::write(slot.join("review.json"),"{}").unwrap();
            }
            for name in ["operation_status",*tool] {
                let rejected = next.call(name,json!({"operationId":id}),true);
                assert_eq!(rejected["code"],"REPORT_STAGE_UNKNOWN");
                assert_eq!(rejected["state"],"NeedsReview");
                assert_eq!(rejected["automaticRetry"],false);
            }
            assert_eq!(fs::read_dir(slot).unwrap().count(),usize::from(marker));
        }
        next.finish();
    }
}

#[test]
fn report_commit_incomplete_claim_is_never_relaunched() {
    let c = Case::new(false);
    let id = "2".repeat(32);
    let dir = c.dir.join("report-acceptance").join(&id);
    fs::create_dir_all(&dir).unwrap();
    let owner = json!({"kind":"artificial-filedb","id":id,"pid":1,"nonce":"1".repeat(64)});
    let bytes = serde_json::to_vec(&owner).unwrap();
    fs::write(dir.join("owner.json"),&bytes).unwrap();
    let mut profile = c.prepare();
    let report = "11000000-0000-0000-0000-000000000002";
    let form = "11000000-0000-0000-0000-000000000003";
    let op = "8".repeat(32);
    profile["history"] = json!({
        "root":dir,"ownerSha256":hash(&bytes),"databaseId":[1,2],"repositoryId":[1,3],
        "rootUuid":"11000000-0000-0000-0000-000000000001","version":3,
        "actorSha256":"a".repeat(64),"peerSha256":"b".repeat(64),
        "commentSha256":hash(b"Synthetic placement"),"planFingerprint":"d".repeat(64),
        "resourceHashes":{(report):"a".repeat(64),(format!("{report}.0")):"b".repeat(64),
            (form):"c".repeat(64),(format!("{form}.0")):"d".repeat(64)},
        "preparation":{"previousVersionSha256":"1".repeat(64),"previousCommentSha256":"2".repeat(64),
            "captureSha256":"3".repeat(64),"previousResourceHashes":{
                (report):"4".repeat(64),(format!("{report}.0")):"5".repeat(64)}},
        "commit":{"operationId":op,"allowRoot":false,"allowCommit":true,
            "platformExe":"unavailable","ownerBirth":"e".repeat(16),"previousEvidenceSha256":"9".repeat(64)}
    });
    let args = json!({"operationId":op});
    let mut m = Client::start(&mut c.launcher(profile.clone()));
    assert_eq!(m.call("operation_status",args.clone(),false)["state"],"NotStarted");
    let slot = dir.join("report-commit-v3");
    fs::create_dir(&slot).unwrap();
    let submit = json!({"operationId":op,"planId":"f".repeat(32),"fingerprint":"f".repeat(64),
        "confirmedRootPermission":false,"confirmedRepositoryCommitPermission":true});
    for name in ["operation_status","commit_repository"] {
        let q = if name=="operation_status" { args.clone() } else { submit.clone() };
        let denied = m.call(name,q,true);
        assert_eq!(denied["state"],"NeedsReview");
        assert_eq!(denied["code"],"REPORT_COMMIT_UNKNOWN");
        assert_eq!(denied["automaticRetry"],false);
    }
    m.finish();
    assert_eq!(fs::read_dir(&slot).unwrap().count(),0);
    fs::write(slot.join("put-intent.json"),"{}").unwrap();
    let mut second = Client::start(&mut c.launcher(profile));
    assert_eq!(second.call("operation_status",args,true)["state"],"NeedsReview");
    assert_eq!(second.call("commit_repository",submit,true)["state"],"NeedsReview");
    second.finish();
    assert_eq!(fs::read_dir(slot).unwrap().count(),1);
}

#[test]
fn placement_prepare_requires_explicit_pins_and_process_local_source() {
    let c = Case::new(false);
    let id = "2".repeat(32);
    let dir = c.dir.join(&id);
    fs::create_dir(&dir).unwrap();
    let owner = json!({"kind":"artificial-filedb","id":id,"pid":1,"nonce":"1".repeat(64)});
    let bytes = serde_json::to_vec(&owner).unwrap();
    fs::write(dir.join("owner.json"),&bytes).unwrap();
    let mut profile = c.prepare();
    let report = "11000000-0000-0000-0000-000000000002";
    let form = "11000000-0000-0000-0000-000000000003";
    let mut history = json!({
        "root":dir,"ownerSha256":hash(&bytes),"databaseId":[1,2],"repositoryId":[1,3],
        "rootUuid":"11000000-0000-0000-0000-000000000001","version":3,
        "actorSha256":"a".repeat(64),"peerSha256":"b".repeat(64),
        "commentSha256":"c".repeat(64),"planFingerprint":"d".repeat(64)});
    let prepare = "prepare_repository_commit";
    profile["history"] = history.clone();
    let mut observer = Client::start(&mut c.launcher(profile.clone()));
    assert_eq!(observer.rpc("tools/list",json!({}))["result"]["tools"].as_array().unwrap().len(),4);
    observer.finish();
    history["resourceHashes"] = json!({
        (report):"a".repeat(64),(format!("{report}.0")):"b".repeat(64),
        (form):"c".repeat(64),(format!("{form}.0")):"d".repeat(64)});
    history["preparation"] = json!({
        "previousVersionSha256":"1".repeat(64),"previousCommentSha256":"2".repeat(64),
        "captureSha256":"3".repeat(64),"previousResourceHashes":{
            (report):"4".repeat(64),(format!("{report}.0")):"5".repeat(64)}});
    profile["history"] = history;
    let mut m = Client::start(&mut c.launcher(profile));
    let listed = m.rpc("tools/list",json!({}));
    let names = listed["result"]["tools"].as_array().unwrap().iter()
        .map(|t| t["name"].as_str().unwrap()).collect::<Vec<_>>();
    assert_eq!(names,["designer_status",PLAN,REQUIRE,"verify_report_version",prepare]);
    let r = m.call(PLAN,c.request.clone(),false);
    let req = json!({"sourcePlanOperationId":r["operationId"],"sourceFingerprint":r["fingerprint"]});
    for (field,v) in [("sourcePlanOperationId",json!("1".repeat(32))),
        ("sourceFingerprint",json!("2".repeat(64))),("force",json!(true)),
        ("confirmedRepositoryCommitPermission",json!(true)),("selectors",json!([]))] {
        let mut bad = req.clone();
        bad[field] = v;
        assert_eq!(m.call(prepare,bad,true)["code"],STALE);
    }
    let failed = m.call(prepare,req.clone(),true);
    assert_eq!(failed["code"],"REPORT_HISTORY_PLAN");
    for key in ["captureAuthorized","commitAuthorized","writeAuthorized","automaticRetry","ready"] {
        assert_eq!(failed[key],false);
    }
    assert_eq!(m.call(prepare,req,true)["code"],STALE);
    m.finish();
}

#[test]
fn placement_report_history_rejects_retargeting_stale_plans_and_drift() {
    let c = Case::new(false);
    let id = "1".repeat(32);
    let dir = c.dir.join(&id);
    fs::create_dir(&dir).unwrap();
    let owner = json!({"kind":"artificial-filedb","id":id,"pid":1,"nonce":"a".repeat(64)});
    let bytes = serde_json::to_vec(&owner).unwrap();
    fs::write(dir.join("owner.json"),&bytes).unwrap();
    let mut profile = c.prepare();
    profile["history"] = json!({
        "root":dir,"ownerSha256":hash(&bytes),"databaseId":[1,2],"repositoryId":[1,3],
        "rootUuid":"11000000-0000-0000-0000-000000000001","version":3,
        "actorSha256":"a".repeat(64),"peerSha256":"b".repeat(64),
        "commentSha256":"c".repeat(64),"planFingerprint":"d".repeat(64)});
    let mut m = Client::start(&mut c.launcher(profile));
    let verify = "verify_report_version";
    let listed = m.rpc("tools/list",json!({}));
    assert_eq!(listed["result"]["tools"][3]["name"],verify);
    let row = m.call(PLAN,c.request.clone(),false);
    let req = json!({"operationId":row["operationId"],"fingerprint":row["fingerprint"],"nocache":true});
    for (field, value) in [("nocache",json!(false)),("force",json!(true)),("root",json!("elsewhere")),
        ("operationId",json!("e".repeat(32))),("fingerprint",json!("a".repeat(64)))] {
        let mut bad = req.clone();
        bad[field] = value;
        let error = m.call(verify,bad,true);
        assert_eq!(error["code"],STALE);
        assert_eq!(error["commitAuthorized"],false);
        assert_eq!(error["automaticRetry"],false);
    }
    assert_eq!(m.call(verify,req.clone(),true)["code"],"REPORT_HISTORY_PLAN");
    assert_eq!(m.call(verify,req,true)["code"],STALE);
    let row = m.call(PLAN,c.request.clone(),false);
    fs::write(c.dir.join("artifacts/saved").join(MODULE),"// drift").unwrap();
    let req = json!({"operationId":row["operationId"],"fingerprint":row["fingerprint"],"nocache":true});
    assert_eq!(m.call(verify,req,true)["code"],DRIFT);
    m.finish();
}

#[test]
fn placement_managed_form_only_captures_report_and_rechecks_bytes() {
    let c = Case::new(false);
    let mut m = c.launch();
    let listed = m.rpc("tools/list",json!({}));
    let names = listed["result"]["tools"].as_array().unwrap().iter()
        .map(|t| t["name"].as_str().unwrap()).collect::<Vec<_>>();
    assert_eq!(names, ["designer_status", PLAN, REQUIRE]);
    let row = m.call(PLAN,c.request.clone(),false);
    assert_eq!(row["plan"]["changedFiles"].as_array().unwrap().len(),5);
    assert_eq!(row["plan"]["members"],json!({
        "Report.Пример":"11000000-0000-0000-0000-000000000002",
        "Report.Пример.Form.Основная":"11000000-0000-0000-0000-000000000003"}));
    assert_eq!(row["plan"]["repositoryObjects"],json!(["Report.Пример"]));
    assert_eq!(row["plan"]["commitAuthorized"],false);
    let mut reversed = c.request.clone();
    reversed["selectors"].as_array_mut().unwrap().reverse();
    assert_eq!(m.call(PLAN,reversed,false),row);
    let request = json!({"operationId":row["operationId"]});
    let requirements = m.call(REQUIRE,request.clone(),false);
    assert_eq!(requirements["repositoryObjects"],row["plan"]["repositoryObjects"]);
    assert_eq!(requirements["fingerprint"],row["fingerprint"]);
    assert_eq!(requirements["captureAuthorized"],false);
    let mut second = c.launch();
    assert_eq!(second.call(REQUIRE,request.clone(),true)["code"],STALE);
    let other = second.call(PLAN,c.request.clone(),false);
    assert_ne!(other["operationId"],row["operationId"]);
    assert_eq!(other["fingerprint"],row["fingerprint"]);
    second.finish();
    fs::write(c.dir.join("artifacts/saved").join(MODULE),"// drift").unwrap();
    assert_eq!(m.call(REQUIRE,request,true)["code"],DRIFT);
    assert_eq!(m.call(PLAN,c.request.clone(),true)["code"],DRIFT);
    m.finish();
}

#[test]
fn placement_root_needs_both_permissions_and_never_grants_put() {
    let mut c = Case::new(true);
    let extra = "Ext/SessionModule.bsl".to_string();
    c.before.insert(extra.clone(),"// same".into());
    c.saved.insert(extra,"// same".into());
    let mut disabled = c.prepare();
    disabled["allowRoot"] = json!(false);
    let mut m = Client::start(&mut c.launcher(disabled));
    assert_eq!(m.call(PLAN,c.request.clone(),true)["code"],ROOT);
    m.finish();
    let mut m = c.launch();
    let mut denied = c.request.clone();
    denied.as_object_mut().unwrap().remove("confirmedRootPermission");
    assert_eq!(m.call(PLAN,denied,true)["code"],ROOT);
    let reply = m.call(PLAN,c.request.clone(),false);
    assert_eq!(reply["plan"]["members"].as_object().unwrap().len(),4);
    assert_eq!(reply["plan"]["changedFiles"].as_array().unwrap().len(),8);
    let req = m.call(REQUIRE,json!({"operationId":reply["operationId"]}),false);
    assert_eq!(req["repositoryObjects"],json!(["Configuration"]));
    assert_eq!(req["commitAuthorized"],false);
    m.finish();
}

#[test]
fn placement_rejects_parent_drift_wrong_type_and_duplicate_ids() {
    for (path, old, new) in [
        (OWNER, "Второй", "Иной"),
        (OWNER, "000000000002", "000000000008"),
        (OWNER, "<Name>Пример", "<Name>Чужой"),
        (OWNER, "</Properties>", "<Extra>1</Extra></Properties>"),
        (OWNER, FORM, "Report.Пример.Form.Другая"),
        (DESC, "Managed", "Ordinary"),
        (DESC, "000000000003", "000000000002"),
        (DESC, "<Name>Основная", "<Name>Подмена"),
        (DESC, "<MetaDataObject", "<!DOCTYPE x><MetaDataObject"),
    ] {
        let mut c = Case::new(false);
        let prior = &c.saved[path];
        let changed = prior.replace(old,new);
        assert_ne!(&changed,prior);
        c.saved.insert(path.into(),changed);
        c.refused();
    }
}

#[test]
fn placement_rejects_unrelated_or_preexisting_registration() {
    let mut c = Case::new(true);
    c.saved.insert("Ext/SessionModule.bsl".into(),"// unrelated".into());
    c.refused();
    c.before.insert("Ext/SessionModule.bsl".into(),"// original".into());
    c.refused();
    let mut c = Case::new(true);
    c.saved.insert(CONF.into(),c.saved[CONF].replace("Русский","Другой"));
    c.refused();
    let mut c = Case::new(true);
    c.before.insert(CONF.into(),c.saved[CONF].clone());
    c.refused();
    let mut c = Case::new(false);
    c.saved.insert("Reports/Пример/Templates/Первый.xml".into(),"<Extra/>".into());
    c.refused();
}

#[test]
fn placement_rejects_changed_directories_scope_and_profile() {
    let c = Case::new(false);
    let mut m = c.launch();
    for (field, value) in [
        ("savedRoot",json!("artifacts/other")),
        ("selectors",json!([FORM,FORM])),
        ("selectors",json!(["Report.Пример",FORM,"Report.Чужой"])),
        ("force",json!(true)),
    ] {
        let mut args = c.request.clone();
        args[field]=value;
        assert_eq!(m.call(PLAN,args,true)["code"],SCOPE);
    }
    let plan=m.call(PLAN,c.request.clone(),false);
    let request=json!({"operationId":plan["operationId"]});
    let extra=c.dir.join("artifacts/before/other");
    fs::create_dir(&extra).unwrap();
    assert_eq!(m.call(REQUIRE,request.clone(),true)["code"],DRIFT);
    fs::remove_dir(&extra).unwrap();
    assert_eq!(m.call(REQUIRE,request.clone(),true)["code"],STALE);
    let updated=m.call(PLAN,c.request.clone(),false);
    assert_ne!(updated["operationId"],plan["operationId"]);
    let request=json!({"operationId":updated["operationId"]});
    fs::write(c.dir.join("artifacts/placement.json"),b"{}").unwrap();
    assert_eq!(m.call(REQUIRE,request,true)["code"],DRIFT);
    m.finish();
}

#[test]
fn placement_refuses_traversal_overlap_duplicate_pin_and_hard_link() {
    let c=Case::new(false);
    for value in ["artifacts/../other", "artifacts/before/sub", "artifacts/BEFORE", "artifacts/NUl"] {
        let mut p=c.prepare();
        p["savedRoot"]=json!(value);
        assert!(!c.launcher(p).output().unwrap().status.success());
    }
    let mut p=c.prepare();
    let first=p["saved"][0].clone();
    p["saved"].as_array_mut().unwrap().push(first);
    assert!(!c.launcher(p).output().unwrap().status.success());
    let mut m=c.launch();
    fs::hard_link(c.dir.join("artifacts/saved").join(MODULE),c.dir.join("alias")).unwrap();
    assert_eq!(m.call(PLAN,c.request.clone(),true)["code"],DRIFT);
    m.finish();
}

const RECHECK: &str = "reconcile_saved_report";
const MISMATCH: &str = "REPORT_SAVED_PARENT_MISMATCH";

fn snapshot(c: &Case) -> Files {
    let mut files = c.before.clone();
    files.insert(CONF.into(),xml("Configuration","Учебная",1,"","<Report>Пример</Report>"));
    files
}

fn sample_uuid(id: u8) -> String {
    let text = xml("Configuration","Учебная",id,"","");
    let doc = roxmltree::Document::parse(&text).unwrap();
    doc.root_element().first_element_child().unwrap().attribute("uuid").unwrap().into()
}

fn independent(c: &Case, files: &Files) -> Value {
    let mut p = c.prepare();
    p["savedParent"] = json!({"root":"artifacts/current",
        "configurationUuid":sample_uuid(1),
        "files":c.package("current",files)});
    p
}

#[test]
fn get_report_is_separate_and_an_incomplete_get_survives_restart() {
    let c = Case::new(false);
    let id = "3".repeat(32);
    let dir = c.dir.join("report-acceptance").join(&id);
    fs::create_dir_all(&dir).unwrap();
    let owner = json!({"kind":"artificial-filedb","id":id,"pid":1,"nonce":"1".repeat(64)});
    let bytes = serde_json::to_vec(&owner).unwrap();
    fs::write(dir.join("owner.json"),&bytes).unwrap();
    let mut profile = independent(&c,&snapshot(&c));
    let op = "7".repeat(32);
    let report = sample_uuid(2);
    let form = sample_uuid(3);
    profile["history"] = json!({
        "root":dir,"ownerSha256":hash(&bytes),"databaseId":[1,2],"repositoryId":[1,3],
        "peerDatabaseId":[1,4],"rootUuid":sample_uuid(1),"version":3,
        "actorSha256":"a".repeat(64),"peerSha256":"b".repeat(64),
        "commentSha256":hash(b"Synthetic placement"),"planFingerprint":"d".repeat(64),
        "resourceHashes":{(report.clone()):"a".repeat(64),(format!("{report}.0")):"b".repeat(64),
            (form.clone()):"c".repeat(64),(format!("{form}.0")):"d".repeat(64)},
        "receive":{"operationId":op,"allowGet":true,"platformExe":"unavailable","ownerBirth":"e".repeat(16),
            "previousEvidenceSha256":"1".repeat(64),"savedEvidenceSha256":"2".repeat(64),
            "commitEvidenceSha256":"3".repeat(64),"peerTicketSha256":"4".repeat(64)}
    });
    let q = json!({"operationId":op});
    let mut m = Client::start(&mut c.launcher(profile.clone()));
    let list = m.rpc("tools/list",json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"]=="get_report_version" && t["annotations"]["destructiveHint"]==true));
    for denied in ["commit_repository","capture_repository_object","save_prepared_sources"] {
        assert!(tools.iter().all(|t| t["name"]!=denied));
    }
    assert_eq!(m.call("operation_status",q.clone(),false)["state"],"NotStarted");
    m.finish();
    let slot = dir.join("report-get-v3");
    fs::create_dir(&slot).unwrap();
    for marker in [false,true] {
        if marker {
            fs::write(slot.join("review.json"),"{}").unwrap();
        }
        let mut next = Client::start(&mut c.launcher(profile.clone()));
        for name in ["operation_status","get_report_version"] {
            let rejected = next.call(name,q.clone(),true);
            assert_eq!(rejected["code"],"REPORT_GET_UNKNOWN");
            assert_eq!(rejected["state"],"NeedsReview");
            assert_eq!(rejected["automaticRetry"],false);
        }
        next.finish();
        assert_eq!(fs::read_dir(&slot).unwrap().count(),usize::from(marker));
    }
}

#[test]
fn registered_parent_survives_stale_dump_index_and_excludes_root_and_templates() {
    let c = Case::new(false);
    let p = independent(&c,&snapshot(&c));
    fs::write(c.dir.join("artifacts/ConfigDumpInfo.xml"),"<ConfigDumpInfo/>").unwrap();
    let mut m = Client::start(&mut c.launcher(p));
    let list = m.rpc("tools/list",json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(),4);
    let tool = tools.iter().find(|t| t["name"] == RECHECK).unwrap();
    assert_eq!(tool["annotations"]["readOnlyHint"],true);
    let row = m.call(PLAN,c.request.clone(),false);
    let plan = &row["plan"];
    assert_eq!(plan["repositoryObjects"],json!(["Report.Пример"]));
    assert_eq!(plan["rootPermission"],false);
    assert_eq!(plan["changedFiles"],json!(c.saved.keys().collect::<Vec<_>>()));
    assert_eq!(plan["members"].as_object().unwrap().len(),2);
    let args = json!({"objectName":"Report.Пример","sourcePlanOperationId":row["operationId"],
        "sourceFingerprint":row["fingerprint"]});
    let proof = m.call(RECHECK,args.clone(),false);
    assert_eq!(proof["savedParent"],plan["savedParent"]);
    assert_eq!(proof["savedParent"]["objectUuid"],plan["members"]["Report.Пример"]);
    assert_eq!(proof["savedParent"]["registered"],true);
    assert_eq!(proof["savedParent"]["newFormDeclared"],false);
    assert_eq!(proof["savedParent"]["liveVerified"],false);
    for flag in ["captureAuthorized","commitAuthorized","writeAuthorized"] {
        assert_eq!(proof[flag],false);
    }
    for (field,bad) in [("objectName",FORM.to_string()),("sourcePlanOperationId","a".repeat(32)),
        ("sourceFingerprint","a".repeat(64)),("another","x".into())] {
        let mut wrong = args.clone();
        wrong[field] = json!(bad);
        assert_eq!(m.call(RECHECK,wrong,true)["code"],STALE);
    }
    let id = json!({"operationId":row["operationId"]});
    assert_eq!(m.call(REQUIRE,id.clone(),false)["repositoryObjects"],plan["repositoryObjects"]);
    let path = c.dir.join("artifacts/current").join(MODULE);
    fs::write(&path,"// late change").unwrap();
    assert_eq!(m.call(RECHECK,args.clone(),true)["code"],DRIFT);
    fs::write(&path,&c.before[MODULE]).unwrap();
    assert_eq!(m.call(REQUIRE,id,true)["code"],STALE);
    assert_eq!(m.call(RECHECK,args,true)["code"],STALE);
    m.finish();
}

#[test]
fn independently_pinned_parent_must_be_registered_and_unchanged() {
    let c = Case::new(false);
    let current = snapshot(&c);
    let config = &current[CONF];
    let row = "<Report>Пример</Report>";
    for (key,value,reason) in [
        (CONF,config.replace(row,""),MISMATCH),
        (CONF,config.replace(row,&format!("{row}{row}")),MISMATCH),
        (CONF,config.replace(row,"<Report>пример</Report>"),MISMATCH),
        (CONF,xml("Configuration","Учебная",7,"",row),MISMATCH),
        (OWNER,current[OWNER].replace("Пример","Другой"),MISMATCH),
        (OWNER,xml("Report","Пример",9,"",""),MISMATCH),
        (OWNER,c.saved[OWNER].clone(),MISMATCH),
        (MODULE,"// other owner".into(),MISMATCH),
        (OWNER,"<broken".into(),"RECONCILE_INVALID_OUTPUT"),
        (CONF,"<not-metadata/>".into(),"RECONCILE_INVALID_OUTPUT"),
    ] {
        let mut changed = current.clone();
        changed.insert(key.to_owned(),value);
        let mut m = Client::start(&mut c.launcher(independent(&c,&changed)));
        let failure = m.call(PLAN,c.request.clone(),true);
        assert_eq!(failure["code"],reason);
        assert_eq!(failure["captureAuthorized"],false);
        assert_eq!(failure["commitAuthorized"],false);
        assert!(failure["plan"].is_null());
        m.finish();
    }
}

#[test]
fn parent_evidence_rejects_reused_identity_unchanged_module_and_dangling_default() {
    for duplicate in [2,3] {
        let c = Case::new(false);
        let mut current = snapshot(&c);
        current.insert(CONF.into(),xml("Configuration","Учебная",duplicate,"","<Report>Пример</Report>"));
        let mut p = independent(&c,&current);
        p["savedParent"]["configurationUuid"] = json!(sample_uuid(duplicate));
        let mut m = Client::start(&mut c.launcher(p));
        assert_eq!(m.call(PLAN,c.request.clone(),true)["code"],MISMATCH);
        m.finish();
    }
    let mut c = Case::new(false);
    c.saved.insert(MODULE.into(),c.before[MODULE].clone());
    let mut m = Client::start(&mut c.launcher(independent(&c,&snapshot(&c))));
    assert_eq!(m.call(PLAN,c.request.clone(),true)["code"],MISMATCH);
    m.finish();
    let mut c = Case::new(false);
    let dangling = c.before[OWNER].replace("<DefaultForm/>",&format!("<DefaultForm>{FORM}</DefaultForm>"));
    c.before.insert(OWNER.into(),dangling);
    let mut m = Client::start(&mut c.launcher(independent(&c,&snapshot(&c))));
    assert_eq!(m.call(PLAN,c.request.clone(),true)["code"],MISMATCH);
    m.finish();
}

#[test]
fn saved_parent_cannot_be_downgraded_or_changed_before_capture_requirements() {
    let c = Case::new(false);
    let p = independent(&c,&snapshot(&c));
    for (key,value) in [("allowRoot",json!(true)),("savedParent",Value::Null)] {
        let mut bad = p.clone();
        bad[key] = value;
        assert!(!c.launcher(bad).output().unwrap().status.success());
    }
    for path in ["artifacts/BEFORE","artifacts/saved/child","artifacts/../alias"] {
        let mut bad = p.clone();
        bad["savedParent"]["root"] = json!(path);
        assert!(!c.launcher(bad).output().unwrap().status.success());
    }
    let mut m = Client::start(&mut c.launcher(p));
    let row = m.call(PLAN,c.request.clone(),false);
    fs::write(c.dir.join("artifacts/current/extra.xml"),"<Extra/>").unwrap();
    let id = json!({"operationId":row["operationId"]});
    assert_eq!(m.call(REQUIRE,id,true)["code"],DRIFT);
    m.finish();
}

#[test]
fn placement_empty_child_list_and_no_previous_default_are_supported() {
    let mut c = Case::new(false);
    c.before.insert(OWNER.into(),xml("Report","Пример",2,"",""));
    c.saved.insert(OWNER.into(),xml("Report","Пример",2,
        &format!("<DefaultForm>{FORM}</DefaultForm>"),"<Form>Основная</Form>"));
    let mut m=c.launch();
    let status=m.call("designer_status",json!({}),false);
    assert_eq!(status["reportPlacement"]["repository"],false);
    assert_eq!(status["reportPlacement"]["closeUnknown"],false);
    let result=m.call(PLAN,c.request.clone(),false);
    assert_eq!(result["plan"]["changedFiles"].as_array().unwrap().len(),5);
    m.finish();
}
