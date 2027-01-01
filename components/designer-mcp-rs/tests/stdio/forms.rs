use super::*;

const SINGLE:&str = "prepare_form_change";
const BATCH:&str = "prepare_form_batch_change";
const ID:&str = "abcdef0123456789abcdef0123456789";
const OLD:&str = "// old\r\n";
const NEW:&str = "\u{feff}&AtClient\r\nProcedure Run(Command)\r\nEndProcedure\r\n";
const MD:&str = "http://v8.1c.ru/8.3/MDClasses";
const NS:&str = "http://v8.1c.ru/8.3/xcf/logform";

struct Fixture {
    dir: PathBuf,
    p: Value,
    a: Value,
    base: String,
    parent: String,
}

impl Fixture {
    fn new(kinds:&[&str],v:&str) -> Self {
        let dir = env::temp_dir().join(format!("forms-{:032x}", windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir(&dir).unwrap();
        let source = dir.join("source");
        let saved = dir.join("saved");
        let output = dir.join("out");
        fs::create_dir(&output).unwrap();
        let mut members = vec![];
        let mut args = vec![];
        let mut base = String::new();
        let mut parent = String::new();
        for (n,&kind) in kinds.iter().enumerate().rev() {
            let common = kind=="Configuration";
            let tag = if common {"CommonForm"} else {"Form"};
            let leaf = format!("Форма{n:02}");
            let key = if common {format!("CommonForm.{leaf}")} else {format!("{kind}.Demo.Form.{leaf}")};
            let id = format!("{:08}-1111-2222-3333-{n:012}",1);
            let owner = kinds.iter().position(|k| *k==kind).unwrap();
            let pid = format!("{:08}-1111-2222-3333-{owner:012}",2);
            let list = kinds.iter().enumerate().filter(|(_,k)| **k==kind)
                .map(|(i,_)|format!("<{tag}>Форма{i:02}</{tag}>")).collect::<String>();
            let meta = format!(r#"<MetaDataObject xmlns="{MD}" version="{v}"><{kind} uuid="{pid}"><Properties><Name>Demo</Name></Properties><ChildObjects>{list}</ChildObjects></{kind}></MetaDataObject>"#);
            let desc = format!(r#"<MetaDataObject xmlns="{MD}" version="{v}"><{tag} uuid="{id}"><Properties><Name>{leaf}</Name><FormType>Managed</FormType></Properties></{tag}></MetaDataObject>"#);
            let before = format!(r#"<Form xmlns="{NS}" version="{v}"/>"#);
            let after = format!(r#"<Form xmlns="{NS}" version="{v}"><ChildItems><Button name="Go" id="1"><CommandName>Form.Command.Go</CommandName></Button></ChildItems><Commands><Command name="Go"><Action>Run</Action></Command></Commands></Form>"#);
            parent = if common {"Configuration.xml".into()} else {format!("{kind}s/Demo.xml")};
            base = if common {format!("CommonForms/{leaf}")} else {format!("{kind}s/Demo/Forms/{leaf}")};
            for (root,bsl,layout) in [(&source,NEW,&after),(&saved,OLD,&before)] {
                fs::create_dir_all(root.join(&base).join("Ext/Form")).unwrap();
                fs::write(root.join(&parent),&meta).unwrap();
                fs::write(root.join(format!("{base}.xml")),&desc).unwrap();
                fs::write(root.join(&base).join("Ext/Form/Module.bsl"),bsl).unwrap();
                fs::write(root.join(&base).join("Ext/Form.xml"),layout).unwrap();
            }
            members.push(json!({"objectName":key,"uuid":id,"parentUuid":pid,
                "parentSha256":hash(meta.as_bytes()),"descriptorSha256":hash(desc.as_bytes()),
                "savedFormSha256":hash(before.as_bytes()),"candidateFormSha256":hash(after.as_bytes()),
                "savedModuleSha256":hash(OLD.as_bytes()),"candidateModuleSha256":hash(NEW.as_bytes())}));
            args.push(json!({"objectName":key,"uuid":id,"parentUuid":pid,
                "expectedGoldModuleSha256":hash(OLD.as_bytes()),"expectedGoldFormSha256":hash(before.as_bytes())}));
        }
        let single = kinds.len()==1;
        let mode = if single {"single"} else {"batch"};
        let p = json!({"schemaVersion":1,"mode":mode,"sourceRoot":source,"savedRoot":saved,
            "validationBaseCommit":"1".repeat(40),"members":members,"output":{"directory":output,"changeId":ID}});
        let a = if single {
            json!({"sourceRoot":source,"objectName":args[0]["objectName"],"expectedUuid":args[0]["uuid"],
                "expectedParentUuid":args[0]["parentUuid"],"expectedGoldModuleSha256":args[0]["expectedGoldModuleSha256"],
                "expectedGoldFormSha256":args[0]["expectedGoldFormSha256"]})
        } else {json!({"sourceRoot":source,"members":args})};
        Self {dir,p,a,base,parent}
    }

    fn cmd(&self, review: bool) -> Command {
        let path = self.dir.join("profile.json");
        let data = serde_json::to_vec(&self.p).unwrap();
        fs::write(&path, &data).unwrap();
        let mut cmd = command();
        cmd.arg(if review { "--review-managed-forms" } else { "--managed-forms" })
            .arg(path).args(["--sha256", &hash(&data)]);
        cmd
    }

    fn start(&self, review: bool) -> Client {
        Client::start(&mut self.cmd(review))
    }

    fn bundle(&self) -> PathBuf {
        self.dir.join("out").join(ID)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

#[test]
fn forms_single_recheck_exact_payload_and_fingerprint() {
    for kind in ["Configuration","Document","Report","DataProcessor","Catalog"] {
        let f = Fixture::new(&[kind],"2.11");
        let mut c = f.start(false);
        assert_eq!(c.rpc("tools/list",json!({}))["result"]["tools"].as_array().unwrap().len(),2);
        let r = c.call(SINGLE,f.a.clone(),false);
        assert_eq!(r["configurationWrites"],0);
        assert_eq!(r["baselineVerified"],false);
        assert_eq!(r["captureObjects"],json!([f.a["objectName"]]));
        assert_eq!(r["payload"].as_array().unwrap().len(),3);
        assert!(!f.bundle().join("source").join(&f.parent).exists());
        let header = if kind=="Configuration" {"common-managed-form-bundle-v5"} else {"managed-form-bundle-v2"};
        let mut lines = vec![header];
        for key in ["objectName","expectedUuid","expectedParentUuid","expectedGoldModuleSha256","expectedGoldFormSha256"] {
            lines.push(f.a[key].as_str().unwrap());
        }
        lines.push(f.p["validationBaseCommit"].as_str().unwrap());
        for entry in r["payload"].as_array().unwrap() {
            for key in ["path","sha256","role"] { lines.push(entry[key].as_str().unwrap()); }
            let path = entry["path"].as_str().unwrap();
            assert_eq!(fs::read(f.dir.join("source").join(path)).unwrap(),fs::read(f.bundle().join("source").join(path)).unwrap());
        }
        assert_eq!(r["fingerprint"],hash(lines.join("\n").as_bytes()));
        assert_eq!(c.call(SINGLE,f.a.clone(),false),r);
        c.finish();
        let mut review = f.start(true);
        assert_eq!(review.call(SINGLE,f.a.clone(),false)["status"],"verified");
        fs::write(f.bundle().join("source").join(&f.parent),b"extra").unwrap();
        assert_eq!(review.call(SINGLE,f.a.clone(),true)["code"],"FORM_PACKAGE_MISMATCH");
        review.finish();
    }
}

#[test]
fn forms_batch_siblings_common_sorted_limits_and_all_or_none() {
    let mut kinds = vec!["Report";32];
    kinds[2]="Configuration";
    let f = Fixture::new(&kinds,"2.20");
    let mut c = f.start(false);
    let mut a = f.a.clone();
    a["members"][0]["parentUuid"] = json!("foreign");
    assert_eq!(c.call(BATCH,a,true)["code"],"FORM_PACKAGE_ARGUMENTS");
    let path = f.dir.join("source/Reports/Demo/Forms/Форма31/Ext/Form.xml");
    let bytes = fs::read(&path).unwrap();
    fs::write(&path,b"drift").unwrap();
    assert_eq!(c.call(BATCH,f.a.clone(),true)["code"],"FORM_PACKAGE_DRIFT");
    assert!(!f.bundle().exists());
    fs::write(&path,bytes).unwrap();
    let r = c.call(BATCH,f.a.clone(),false);
    assert_eq!(r["captureObjects"][0],"CommonForm.Форма02");
    assert_eq!(r["payload"].as_array().unwrap().len(),96);
    let mut a = f.a.clone();
    a["members"].as_array_mut().unwrap().reverse();
    assert_eq!(c.call(BATCH,a,false),r);
    c.finish();
    let mut review = f.start(true);
    assert_eq!(review.call(BATCH,f.a.clone(),false)["status"],"verified");
    review.finish();
}

#[test]
fn forms_untrusted_profiles_cannot_expand_scope_or_alias_parents() {
    let mut f = Fixture::new(&["Catalog","Document","Document"],"2.11");
    let p = f.p.clone();
    for n in 0..10 {
        f.p = p.clone();
        let rows = &mut f.p["members"];
        match n {
            0 => rows[0]["uuid"] = rows[1]["uuid"].clone(),
            1 => rows[0]["uuid"] = rows[2]["parentUuid"].clone(),
            2 => rows[2]["parentUuid"] = rows[0]["parentUuid"].clone(),
            3 => rows[0]["parentUuid"] = rows[2]["uuid"].clone(),
            4 => rows[0]["objectName"] = json!("Document.Demo.Form.форма01"),
            5 => rows[0]["objectName"] = json!("Document.Demo.Form.NUL"),
            6 => rows[0]["objectName"] = json!("Report.Demo.Form.X/../Y"),
            7 => *rows = json!(vec![rows[0].clone();33]),
            8 => f.p["output"]["directory"] = p["sourceRoot"].clone(),
            _ => f.p["validationBaseCommit"] = json!("0".repeat(40)),
        }
        let result = f.cmd(false).output().unwrap();
        assert!(!result.status.success() && result.stdout.is_empty());
        assert!(!f.bundle().exists());
    }
}

#[test]
fn forms_reject_pinned_but_invalid_metadata_layout_or_binding() {
    for case in 0..12 {
        let mut f = Fixture::new(&["Report"],"2.11");
        let (file,key) = match case {
            0..=2 => (f.parent.clone(),"parentSha256"),
            3..=4 => (format!("{}.xml",f.base),"descriptorSha256"),
            5..=8 => (format!("{}/Ext/Form.xml",f.base),"candidateFormSha256"),
            _ => (format!("{}/Ext/Form/Module.bsl",f.base),"candidateModuleSha256"),
        };
        let path = f.dir.join("source").join(&file);
        let s = fs::read_to_string(&path).unwrap();
        let data = match case {
            0 => s.replace("Форма00","Foreign"),
            1 => s.replace("</Form>","</Form><Form>форма00</Form>"),
            2 => s.replace("1111","4444"),
            3 => s.replace("Managed","Ordinary"),
            4 => s.replace("Форма00","Other"),
            5 => s.replace("2.11","2.20"),
            6 => s.replace("Form.Command.Go","Form.Command.Other"),
            7 => s.replace("Run","Missing"),
            8 => format!("<!DOCTYPE Form>{s}"),
            9 => s.replace("AtClient","AtServer"),
            10 => s.replace("Run","Other"),
            _ => format!("{s}\0"),
        };
        fs::write(&path,&data).unwrap();
        if case<5 {fs::write(f.dir.join("saved").join(&file),&data).unwrap();}
        f.p["members"][0][key] = json!(hash(data.as_bytes()));
        let mut c = f.start(false);
        assert_eq!(c.call(SINGLE,f.a.clone(),true)["code"],"FORM_PACKAGE_DRIFT","case {case}");
        c.finish();
        assert!(!f.bundle().exists());
    }
}

#[test]
fn forms_single_component_change_preserves_empty_module_or_layout() {
    for layout_only in [true,false] {
        let mut f = Fixture::new(&["Catalog"],"2.20");
        let file = if layout_only {"Ext/Form/Module.bsl"} else {"Ext/Form.xml"};
        let relative = format!("{}/{file}",f.base);
        let same = if layout_only {
            let path = f.dir.join("source").join(&f.base).join("Ext/Form.xml");
            let xml = fs::read_to_string(&path).unwrap().replace("Form.Command.Go","Form.StandardCommand.Close");
            fs::write(&path,&xml).unwrap();
            f.p["members"][0]["candidateFormSha256"] = json!(hash(xml.as_bytes()));
            f.p["members"][0]["candidateModuleSha256"] = json!(hash(b""));
            f.p["members"][0]["savedModuleSha256"] = json!(hash(b""));
            f.a["expectedGoldModuleSha256"] = json!(hash(b""));
            Vec::new()
        } else {
            f.p["members"][0]["candidateFormSha256"] = f.p["members"][0]["savedFormSha256"].clone();
            fs::read(f.dir.join("saved").join(&relative)).unwrap()
        };
        for root in ["source","saved"] {fs::write(f.dir.join(root).join(&relative),&same).unwrap();}
        let mut c = f.start(false);
        let reply = c.call(SINGLE,f.a.clone(),false);
        assert_eq!(reply["payload"].as_array().unwrap().len(),3);
        c.finish();
        let path = f.bundle().join("source").join(&relative);
        assert_eq!(fs::read(&path).unwrap(),same);
        fs::write(&path,b"tamper").unwrap();
        let mut review = f.start(true);
        assert_eq!(review.call(SINGLE,f.a.clone(),true)["code"],"FORM_PACKAGE_MISMATCH");
        review.finish();
        assert_eq!(fs::read(path).unwrap(),b"tamper");
    }
}

#[test]
fn forms_two_individually_consistent_versions_must_not_mix() {
    let mut f = Fixture::new(&["Report","Configuration"],"2.11");
    for (file,key) in [("Configuration.xml","parentSha256"),
        ("CommonForms/Форма01.xml","descriptorSha256"),
        ("CommonForms/Форма01/Ext/Form.xml","candidateFormSha256")] {
        for root in ["source","saved"] {
            let path = f.dir.join(root).join(file);
            let xml = fs::read_to_string(&path).unwrap().replace("2.11","2.20");
            fs::write(path,&xml).unwrap();
            let pin = json!(hash(xml.as_bytes()));
            if key=="candidateFormSha256" && root=="saved" {
                f.p["members"][0]["savedFormSha256"] = pin.clone();
                f.a["members"][0]["expectedGoldFormSha256"] = pin;
            } else {
                f.p["members"][0][key] = pin;
            }
        }
    }
    let mut c = f.start(false);
    assert_eq!(c.call(BATCH,f.a.clone(),true)["code"],"FORM_PACKAGE_DRIFT");
    c.finish();
    assert!(!f.bundle().exists());
}

#[test]
fn forms_existing_destination_is_never_repaired() {
    let f = Fixture::new(&["Configuration"],"2.11");
    fs::create_dir(f.bundle()).unwrap();
    let mut c = f.start(false);
    assert_eq!(c.call(SINGLE,f.a.clone(),true)["code"],"FORM_PACKAGE_DESTINATION_UNAVAILABLE");
    assert_eq!(c.call(SINGLE,f.a.clone(),true)["code"],"FORM_PACKAGE_OUTCOME_UNKNOWN");
    assert_eq!(fs::read_dir(f.bundle()).unwrap().count(),0);
    c.finish();
}
