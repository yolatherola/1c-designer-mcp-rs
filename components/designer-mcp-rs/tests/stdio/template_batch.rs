use super::*;
use std::fs::OpenOptions;

const BATCH: &str = "prepare_template_batch_change";
const SINGLE: &str = "prepare_template_change";
const NS: &str = "http://v8.1c.ru/8.3/MDClasses";
const KINDS: [(&str, &str); 6] = [
    ("Report", "Reports"), ("Document", "Documents"), ("CommonTemplate", "CommonTemplates"),
    ("DataProcessor", "DataProcessors"), ("Catalog", "Catalogs"),
    ("InformationRegister", "InformationRegisters"),
];

fn uid(n: usize) -> String {
    format!("00000000-0000-0000-0000-{n:012}")
}

fn body(n: usize, side: &str) -> String {
    if n % 2 == 0 {
        format!(r#"<DataCompositionSchema xmlns="http://v8.1c.ru/8.1/data-composition-system/schema"><parameter><name>Параметр{n}_{side}</name></parameter></DataCompositionSchema>"#)
    } else {
        format!(r#"<document xmlns="http://v8.1c.ru/8.2/data/spreadsheet"><columns><size>1</size>
<columnsItem><index>0</index><column/></columnsItem></columns>
<rowsItem><index>0</index><row><c><c><f>1</f><parameter>Test{n}_{side}</parameter></c></c></row></rowsItem>
<format><fillType>Parameter</fillType></format></document>"#)
    }
}

struct Batch {
    dir: PathBuf,
    profile: Value,
    args: Value,
    paths: Vec<String>,
}

impl Batch {
    fn new(count: usize) -> Self {
        let dir = env::temp_dir().join(format!("batch-{:032x}", windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir(&dir).unwrap();
        let source = dir.join("candidate");
        let saved = dir.join("saved");
        let mut grants = Vec::new();
        let mut members = Vec::new();
        let mut paths = Vec::new();
        for n in 0..count {
            let (kind, folder) = KINDS[n % 6];
            let common = kind == "CommonTemplate";
            let owner = if common { "Configuration" } else { kind };
            let leaf = if common { "CommonTemplate" } else { "Template" };
            let name = format!("Макет{n}");
            let key = if common { format!("{kind}.{name}") } else { format!("{kind}.Demo.Template.{name}") };
            let parent = if common { "Configuration.xml".into() } else { format!("{folder}/Demo.xml") };
            let root = if common { format!("{folder}/{name}") } else { format!("{folder}/Demo/Templates/{name}") };
            let path = format!("{root}/Ext/Template.xml");
            let id = uid(100 + n);
            let pid = uid(1 + n % 6);
            let kind = if n % 2 == 0 { "DataCompositionSchema" } else { "SpreadsheetDocument" };
            let list = (n % 6..count).step_by(6)
                .map(|i| format!("<{leaf}>Макет{i}</{leaf}>")).collect::<String>();
            let parent_xml = format!(r#"<MetaDataObject xmlns="{NS}"><{owner} uuid="{pid}"><Properties><Name>Demo</Name></Properties><ChildObjects>{list}<{leaf}>Neighbor</{leaf}></ChildObjects></{owner}></MetaDataObject>"#);
            let desc = format!(r#"<MetaDataObject xmlns="{NS}"><{leaf} uuid="{id}"><Properties><Name>{name}</Name><TemplateType>{kind}</TemplateType></Properties></{leaf}></MetaDataObject>"#);
            for (base, side) in [(&source,"new"), (&saved,"old")] {
                fs::create_dir_all(base.join(&path).parent().unwrap()).unwrap();
                fs::write(base.join(&parent), &parent_xml).unwrap();
                fs::write(base.join(format!("{root}.xml")), &desc).unwrap();
                fs::write(base.join(&path), body(n,side)).unwrap();
            }
            let old = hash(body(n,"old").as_bytes());
            members.push(json!({"objectName":key,"uuid":id,"parentUuid":pid,"templateType":kind,
                "expectedGoldTemplateSha256":old}));
            grants.push(json!({"objectName":key,"uuid":id,"parentUuid":pid,"templateType":kind,
                "parentSha256":hash(parent_xml.as_bytes()),"descriptorSha256":hash(desc.as_bytes()),
                "savedSha256":old,"candidateSha256":hash(body(n,"new").as_bytes())}));
            paths.push(path);
        }
        let profile = json!({"schemaVersion":1,"sourceRoot":source,"savedRoot":saved,"members":grants});
        let args = json!({"sourceRoot":source,"members":members});
        Self {dir, profile, args, paths}
    }

    fn command(&self, flag: &str, profile: &Value) -> Command {
        let path = self.dir.join("profile.json");
        let data = serde_json::to_vec(profile).unwrap();
        fs::write(&path, &data).unwrap();
        let mut cmd = command();
        cmd.arg(flag).arg(path).args(["--sha256",&hash(&data)]);
        cmd
    }

    fn start(&self) -> Client {
        Client::start(&mut self.command("--template-batch",&self.profile))
    }

    fn one(&self, n: usize) -> (Value, Value) {
        let mut profile = self.profile["members"][n].clone();
        for key in ["schemaVersion","sourceRoot","savedRoot"] {
            profile[key] = self.profile[key].clone();
        }
        let args = json!({"sourceRoot":profile["sourceRoot"],"objectName":profile["objectName"],
            "expectedUuid":profile["uuid"],"expectedParentUuid":profile["parentUuid"],
            "expectedTemplateType":profile["templateType"],"expectedGoldTemplateSha256":profile["savedSha256"]});
        (profile,args)
    }
}
impl Drop for Batch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

#[test]
fn accepts_all_six_kinds_orders_and_rechecks_32_templates() {
    let b = Batch::new(32);
    let mut c = b.start();
    let tools = c.rpc("tools/list",json!({}));
    let list = tools["result"]["tools"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[1]["name"], BATCH);
    assert_eq!(list[1]["inputSchema"]["properties"]["members"]["maxItems"], 32);
    let info = c.call("designer_status",json!({}),false);
    assert_eq!(info["template_batch"]["members"],32);
    let ok = c.call(BATCH,b.args.clone(),false);
    let mut reversed = b.args.clone();
    reversed["members"].as_array_mut().unwrap().reverse();
    assert_eq!(ok, c.call(BATCH,reversed,false));
    assert_eq!(ok["schemaVersion"],7);
    assert_eq!(ok["kind"],"xml-template-batch");
    assert_eq!(ok["configurationWrites"],0);
    assert_eq!(ok["writeAuthorized"],false);
    assert_eq!(ok["liveBaselineVerified"],false);
    assert!(!ok.to_string().contains("Neighbor"));
    let members = ok["members"].as_array().unwrap();
    let payload = ok["payload"].as_array().unwrap();
    assert_eq!((members.len(),payload.len()), (32,64));
    let mut sorted = b.args["members"].as_array().unwrap().clone();
    sorted.sort_by(|a,b| a["objectName"].as_str().cmp(&b["objectName"].as_str()));
    assert_eq!(members,&sorted);
    for (i,m) in members.iter().enumerate() {
        let pos = b.args["members"].as_array().unwrap().iter().position(|v| v==m).unwrap();
        assert_eq!(payload[i*2]["role"],"addressing-descriptor");
        assert_eq!(payload[i*2+1]["role"],"changed-template");
        assert_eq!(payload[i*2+1]["path"],b.paths[pos]);
        assert_eq!(payload[i*2+1]["sha256"],hash(body(pos,"new").as_bytes()));
    }
    c.finish();
}

#[test]
fn whole_batch_fails_on_foreign_member_missing_file_or_writer() {
    let b = Batch::new(7);
    let mut c = b.start();
    for variant in 0..6 {
        let mut bad = b.args.clone();
        let entries = bad["members"].as_array_mut().unwrap();
        match variant {
            0 => { entries.pop(); }
            1 => entries.push(entries[0].clone()),
            2 => entries[3]["uuid"] = json!(uid(20)),
            3 => entries[6]["parentUuid"] = json!(uid(28)),
            4 => entries[2]["extra"] = json!(true),
            _ => bad["sourceRoot"] = json!(b.dir),
        }
        assert_eq!(c.call(BATCH,bad,true),json!({"code":"TEMPLATE_ARGUMENTS_REJECTED"}));
    }
    let file = b.dir.join("candidate").join(&b.paths[6]);
    let writer = OpenOptions::new().write(true).open(&file).unwrap();
    c.call(BATCH,b.args.clone(),true);
    drop(writer);
    let old = fs::read(&file).unwrap();
    fs::remove_file(&file).unwrap();
    c.call(BATCH,b.args.clone(),true);
    fs::write(&file,&old).unwrap();
    let ok = c.call(BATCH,b.args.clone(),false);
    for path in [file,b.dir.join("saved/Configuration.xml"),b.dir.join("candidate/Documents/Demo.xml")] {
        let original = fs::read(&path).unwrap();
        fs::write(&path,b"drift").unwrap();
        assert_eq!(c.call(BATCH,b.args.clone(),true),json!({"code":"TEMPLATE_SOURCE_DRIFT"}));
        fs::write(&path,original).unwrap();
    }
    assert_eq!(ok,c.call(BATCH,b.args.clone(),false));
    c.finish();
}

#[test]
fn rejects_aliases_mixed_parents_and_out_of_range_batches() {
    let b = Batch::new(7);
    for variant in 0..9 {
        let mut p = b.profile.clone();
        let entries = p["members"].as_array_mut().unwrap();
        match variant {
            0 => entries.clear(),
            1 => entries.resize(33,entries[0].clone()),
            2 => entries[3]["uuid"] = entries[1]["uuid"].clone(),
            3 => entries[4]["parentUuid"] = entries[0]["uuid"].clone(),
            4 => entries[6]["parentUuid"] = json!(uid(92)),
            5 => entries[4]["parentUuid"] = entries[1]["parentUuid"].clone(),
            6 => entries[6]["parentSha256"] = json!("1".repeat(64)),
            7 => entries[6]["objectName"] = json!("Report.demo.Template.МАКЕТ0"),
            _ => entries[0]["objectName"] = json!("Report.Demo.Template.../escape"),
        }
        let output = b.command("--template-batch",&p).output().unwrap();
        assert!(!output.status.success() && output.stdout.is_empty());
    }
}

#[test]
fn single_v6_and_batch_v7_have_distinct_domains_and_tool_lists() {
    let b = Batch::new(6);
    for n in 0..6 {
        let (p,args) = b.one(n);
        let mut c = Client::start(&mut b.command("--xml-template",&p));
        let list = c.rpc("tools/list",json!({}));
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(),2);
        assert_eq!(tools[1]["name"],SINGLE);
        let single = c.call(SINGLE,args,false);
        assert_eq!(single["schemaVersion"],6);
        c.finish();
        let mut profile = b.profile.clone();
        profile["members"] = json!([b.profile["members"][n]]);
        let mut c = Client::start(&mut b.command("--template-batch",&profile));
        let batch = c.call(BATCH,json!({"sourceRoot":profile["sourceRoot"],
            "members":[b.args["members"][n]]}),false);
        assert_eq!(batch["payload"],single["payload"]);
        assert_ne!(batch["fingerprint"],single["fingerprint"]);
        c.finish();
        if n != 0 {
            let output=b.command("--report-template",&p).output().unwrap();
            assert!(!output.status.success());
        }
    }
}

fn destination(b: &mut Batch) -> PathBuf {
    let dst = b.dir.join("packages");
    fs::create_dir(&dst).unwrap();
    b.profile["output"] = json!({"directory":dst,"changeId":"a".repeat(32)});
    dst.join("a".repeat(32))
}

#[test]
fn local_bundle_is_exclusive_and_can_be_reviewed_after_restart() {
    let mut b = Batch::new(7);
    let dst = destination(&mut b);
    let mut first = Client::start(&mut b.command("--review-template-batch",&b.profile));
    first.call(BATCH,b.args.clone(),true);
    first.finish();
    assert!(!dst.exists());

    let mut c = b.start();
    let list = c.rpc("tools/list",json!({}));
    assert_eq!(list["result"]["tools"][1]["annotations"]["readOnlyHint"],false);
    let last = b.dir.join("candidate").join(&b.paths[6]);
    let original = fs::read(&last).unwrap();
    fs::write(&last,"drift").unwrap();
    c.call(BATCH,b.args.clone(),true);
    assert!(!dst.exists());
    fs::write(&last,original).unwrap();
    let ok = c.call(BATCH,b.args.clone(),false);
    assert_eq!(ok["inMemoryOnly"],false);
    assert_eq!(ok["reviewOnly"],false);
    assert_eq!(ok["writeAuthorized"],false);
    let raw = fs::read(dst.join("bundle.json")).unwrap();
    assert_eq!(ok["bundleSha256"],hash(&raw));
    assert_eq!(serde_json::from_slice::<Value>(&raw).unwrap(),json!({
        "schemaVersion":7,"sourceRoot":b.profile["sourceRoot"],
        "changeId":"a".repeat(32),"members":ok["members"],
        "payload":ok["payload"],"fingerprint":ok["fingerprint"]}));
    for entry in ok["payload"].as_array().unwrap() {
        let path = entry["path"].as_str().unwrap();
        assert_eq!(fs::read(dst.join("source").join(path)).unwrap(),
            fs::read(b.dir.join("candidate").join(path)).unwrap());
    }
    assert_eq!(c.call(BATCH,b.args.clone(),false),ok);
    c.finish();

    let mut next = b.start();
    assert_eq!(next.call(BATCH,b.args.clone(),true)["code"],"TEMPLATE_DESTINATION_UNAVAILABLE");
    next.finish();
    let mut verify = Client::start(&mut b.command("--review-template-batch",&b.profile));
    let list = verify.rpc("tools/list",json!({}));
    assert_eq!(list["result"]["tools"][1]["annotations"]["readOnlyHint"],true);
    let check = verify.call(BATCH,b.args.clone(),false);
    assert_eq!(check["status"],"verified");
    assert_eq!(check["bundleSha256"],ok["bundleSha256"]);
    let extra = dst.join("other");
    fs::write(&extra,"unrelated").unwrap();
    verify.call(BATCH,b.args.clone(),true);
    fs::remove_file(extra).unwrap();
    let sealed = dst.join("source").join(&b.paths[6]);
    fs::write(&sealed,"modified").unwrap();
    assert_eq!(verify.call(BATCH,b.args.clone(),true)["code"],"TEMPLATE_BUNDLE_MISMATCH");
    assert_eq!(fs::read(&sealed).unwrap(),b"modified");
    fs::remove_file(&sealed).unwrap();
    verify.call(BATCH,b.args.clone(),true);
    verify.finish();
    assert!(!sealed.exists());
    assert_eq!(fs::read(dst.join("bundle.json")).unwrap(),raw);
}

#[test]
fn refuses_overlapping_outputs_and_incomplete_packages() {
    let mut b = Batch::new(1);
    let dst = destination(&mut b);
    for root in [&b.dir,b.dir.join("candidate").as_path(),b.dir.join("saved/Reports").as_path()] {
        let mut p = b.profile.clone();
        p["output"]["directory"] = json!(root);
        assert!(!b.command("--template-batch",&p).output().unwrap().status.success());
    }
    fs::create_dir(&dst).unwrap();
    let mut c = b.start();
    c.call(BATCH,b.args.clone(),true);
    c.finish();
    let mut verify = Client::start(&mut b.command("--review-template-batch",&b.profile));
    verify.call(BATCH,b.args.clone(),true);
    verify.finish();
    assert_eq!(fs::read_dir(dst).unwrap().count(),0);
}
