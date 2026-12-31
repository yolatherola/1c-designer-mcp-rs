use super::*;

const PREPARE: &str = "prepare_template_change";
const PLAN: &str = "prepare_report_template_deployment";
const OWNER: &str = "12340000-0000-0000-0000-000000000001";
const ID: &str = "12340000-0000-0000-0000-000000000002";
const OBJECT: &str = "Report.Пример.Template.Макет";
const PARENT: &str = "Reports/Пример.xml";
const DESC: &str = "Reports/Пример/Templates/Макет.xml";
const BODY: &str = "Reports/Пример/Templates/Макет/Ext/Template.xml";
const NS: &str = "http://v8.1c.ru/8.3/MDClasses";
const SHEET: &str = "SpreadsheetDocument";
const DCS: &str = "DataCompositionSchema";

fn xml(kind: &str, value: &str) -> String {
    if kind == SHEET {
        format!(r#"<document xmlns="http://v8.1c.ru/8.2/data/spreadsheet">
<columns><size>1</size><columnsItem><index>0</index><column/></columnsItem></columns>
<rowsItem><index>0</index><row><c><c><f>1</f><parameter>{value}</parameter></c></c></row></rowsItem>
<format><fillType>Parameter</fillType></format></document>"#)
    } else {
        format!(r#"<DataCompositionSchema xmlns="http://v8.1c.ru/8.1/data-composition-system/schema">
<dataSource><name>Src</name></dataSource><dataSet><name>Set</name><dataSource>Src</dataSource></dataSet>
<parameter><name>{value}</name></parameter></DataCompositionSchema>"#)
    }
}

struct Case {
    dir: PathBuf,
    owner: String,
    descriptor: String,
    saved: String,
    changed: String,
    args: Value,
}

impl Case {
    fn new(kind: &str) -> Self {
        let dir = env::temp_dir().join(format!("template-{:032x}", windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir(&dir).unwrap();
        let owner = format!(r#"<MetaDataObject xmlns="{NS}"><Report uuid="{OWNER}"><Properties><Name>Пример</Name></Properties><ChildObjects><Template>Макет</Template><Template>Сосед</Template></ChildObjects></Report></MetaDataObject>"#);
        let descriptor = format!(r#"<MetaDataObject xmlns="{NS}"><Template uuid="{ID}"><Properties><Name>Макет</Name><TemplateType>{kind}</TemplateType></Properties></Template></MetaDataObject>"#);
        let saved = xml(kind, "Начало");
        let changed = xml(kind, "Конец");
        let args = json!({"sourceRoot":dir.join("candidate"),"objectName":OBJECT,"expectedUuid":ID,
            "expectedParentUuid":OWNER,"expectedTemplateType":kind,"expectedGoldTemplateSha256":hash(saved.as_bytes())});
        Self {dir, owner, descriptor, saved, changed, args}
    }

    fn launch(&self) -> Client {
        for (root, content) in [("candidate", &self.changed), ("saved", &self.saved)] {
            let path = self.dir.join(root);
            fs::create_dir_all(path.join(BODY).parent().unwrap()).unwrap();
            fs::write(path.join(PARENT), &self.owner).unwrap();
            fs::write(path.join(DESC), &self.descriptor).unwrap();
            fs::write(path.join(BODY), content).unwrap();
        }
        let profile = self.dir.join("profile.json");
        let data = serde_json::to_vec(&json!({"schemaVersion":1,"sourceRoot":self.dir.join("candidate"),
            "savedRoot":self.dir.join("saved"),"objectName":OBJECT,"uuid":ID,"parentUuid":OWNER,
            "templateType":self.args["expectedTemplateType"],"parentSha256":hash(self.owner.as_bytes()),
            "descriptorSha256":hash(self.descriptor.as_bytes()),"savedSha256":hash(self.saved.as_bytes()),
            "candidateSha256":hash(self.changed.as_bytes())})).unwrap();
        fs::write(&profile, &data).unwrap();
        Client::start(command().arg("--report-template").arg(profile).args(["--sha256", &hash(&data)]))
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

fn plan(change: &Value) -> Value {
    json!({"requestKey":"1".repeat(32),"changeId":change["changeId"],"fingerprint":change["fingerprint"]})
}

#[test]
fn plans_only_the_template_body_in_both_formats() {
    for kind in [SHEET, DCS] {
        let case = Case::new(kind);
        let mut c = case.launch();
        let tools = c.rpc("tools/list", json!({}));
        let list = tools["result"]["tools"].as_array().unwrap();
        assert_eq!(list.len(), 3);
        assert!(list.iter().all(|t| t["annotations"]["readOnlyHint"] == true));
        assert_eq!(c.call("designer_status", json!({}), false)["report_template"]["offline"], true);
        assert_eq!(c.call(PLAN, plan(&Value::Null), true)["code"], "TEMPLATE_NOT_PREPARED");
        let ready = c.call(PREPARE, case.args.clone(), false);
        assert_eq!(c.call(PREPARE, case.args.clone(), false), ready);
        let args = plan(&ready);
        let report = c.call(PLAN, args.clone(), false);
        assert_eq!(report, c.call(PLAN, args.clone(), false));
        assert_eq!(report["status"], "planned");
        assert_eq!(report["configurationWrites"], 0);
        assert_eq!(report["writeAuthorized"], false);
        assert_eq!(report["liveBaselineVerified"], false);
        let data = &report["contract"];
        assert_eq!(data["sourceFiles"], json!([BODY]));
        assert_eq!(data["captureTargets"], json!([OBJECT]));
        assert_eq!(data["payload"].as_array().unwrap().len(), 2);
        assert_eq!(data["payload"][0]["path"], DESC);
        assert_eq!(data["payload"][1]["sha256"], hash(case.changed.as_bytes()));
        assert!(!report.to_string().contains("Конец"));
        assert!(!report.to_string().contains("Сосед"));
        assert_eq!(fs::read(case.dir.join("saved").join(BODY)).unwrap(), case.saved.as_bytes());
        assert_eq!(fs::read(case.dir.join("candidate").join(PARENT)).unwrap(), case.owner.as_bytes());
        c.finish();
        let mut other = case.launch();
        assert_ne!(other.call(PREPARE, case.args.clone(), false)["changeId"], ready["changeId"]);
        other.call(PLAN, args, true);
        other.finish();
    }
}

#[test]
fn rejects_stale_identity_extra_scope_and_drift_after_freezing() {
    let case = Case::new(SHEET);
    let mut c = case.launch();
    for field in ["expectedUuid","expectedParentUuid","expectedTemplateType","expectedGoldTemplateSha256",
        "sourceRoot","objectName","extra"] {
        let mut args = case.args.clone();
        args[field] = json!("foreign");
        c.call(PREPARE, args, true);
    }
    let args = plan(&c.call(PREPARE, case.args.clone(), false));
    for field in ["fingerprint","requestKey","changeId","capture","sourceFiles"] {
        let mut wrong = args.clone();
        wrong[field] = json!("bad");
        c.call(PLAN, wrong, true);
    }
    for path in ["candidate","saved"].into_iter()
        .flat_map(|d| [PARENT,DESC,BODY].map(|f| case.dir.join(d).join(f)))
        .chain([case.dir.join("profile.json")])
    {
        let original = fs::read(&path).unwrap();
        fs::write(&path, b"changed").unwrap();
        assert_eq!(c.call(PLAN, args.clone(), true)["code"], "TEMPLATE_SOURCE_DRIFT");
        c.call(PREPARE, case.args.clone(), true);
        fs::write(&path, original).unwrap();
    }
    c.call(PLAN, args, false);
    c.finish();
}

#[test]
fn rejects_invalid_structure_even_with_matching_digests() {
    for variant in 0..11 {
        let mut case = Case::new(if variant >= 8 { DCS } else { SHEET });
        match variant {
            0 => case.owner = case.owner.replace(OWNER, ID),
            1 => case.owner = case.owner.replace("Сосед", "макет"),
            2 => case.owner = case.owner.replace("Макет", "Другое"),
            3 => case.descriptor = case.descriptor.replace(ID, OWNER),
            4 => case.descriptor = case.descriptor.replace(SHEET, DCS),
            5 => case.changed = case.changed.replace("<f>1", "<f>9"),
            6 => case.changed = case.changed.replace("Parameter", "Text"),
            7 => case.changed = case.changed.replace("</document>", "<merge><r>0</r><c>0</c><w>1</w></merge></document>"),
            8 => case.changed = case.changed.replace(">Src</dataSource>", ">Missing</dataSource>"),
            9 => case.changed = case.changed.replace("</DataCompositionSchema>", "<parameter><name>Конец</name></parameter></DataCompositionSchema>"),
            _ => case.changed.insert_str(0, "<!DOCTYPE DataCompositionSchema>"),
        }
        let mut c = case.launch();
        c.call(PREPARE, case.args.clone(), true);
        c.finish();
    }
}

#[test]
fn mismatched_profile_and_linked_input_are_rejected() {
    let case = Case::new(SHEET);
    let mut c = case.launch();
    let alias = case.dir.join("alias.xml");
    fs::hard_link(case.dir.join("saved").join(BODY), &alias).unwrap();
    assert_eq!(c.call(PREPARE, case.args.clone(), true)["code"], "TEMPLATE_SOURCE_DRIFT");
    c.finish();
    let output = command().arg("--report-template").arg(case.dir.join("profile.json"))
        .args(["--sha256", &"0".repeat(64)]).output().unwrap();
    assert!(!output.status.success() && output.stdout.is_empty());
}
