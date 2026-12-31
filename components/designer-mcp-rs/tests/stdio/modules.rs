use super::*;

const CHANGE: &str = "prepare_bsl_module_change";
const BATCH: &str = "prepare_bsl_module_batch";
const ID: &str = "abcdef0123456789abcdef0123456789";
const OLD: &[u8] = b"// old\r\n";
const NEW: &[u8] = "\u{feff}// Изменение\r\n".as_bytes();

struct Fixture {
    dir: PathBuf,
    p: Value,
    a: Value,
    module: String,
}

impl Fixture {
    fn new(component: &str, kind: &str, count: usize) -> Self {
        let dir = env::temp_dir().join(format!("bsl-{:032x}", windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir(&dir).unwrap();
        let source = dir.join("source");
        let saved = dir.join("saved");
        let output = dir.join("out");
        fs::create_dir(&output).unwrap();
        let mut members = vec![];
        let mut args = vec![];
        let mut module = String::new();
        for n in (0..count).rev() {
            let name = format!("Ёж{n:02}");
            let key = format!("{kind}.{name}");
            let id = format!("00000000-1111-2222-3333-{n:012}");
            let xml = format!(r#"<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses"><{kind} uuid="{id}"><Properties><Name>{name}</Name></Properties></{kind}></MetaDataObject>"#);
            let stem = if component == "CommonModule" { "Module" } else { component };
            let base = format!("{kind}s/{name}");
            module = format!("{base}/Ext/{stem}.bsl");
            for (root, bytes) in [(&source, NEW), (&saved, OLD)] {
                fs::create_dir_all(root.join(&base).join("Ext")).unwrap();
                fs::write(root.join(format!("{base}.xml")), &xml).unwrap();
                fs::write(root.join(&module), bytes).unwrap();
            }
            members.push(json!({"objectName":key,"uuid":id,"descriptorSha256":hash(xml.as_bytes()),
                "savedSha256":hash(OLD),"candidateSha256":hash(NEW)}));
            args.push(json!({"objectName":key,"uuid":id,"expectedGoldModuleSha256":hash(OLD)}));
        }
        let mode = if count == 1 { "single" } else { "batch" };
        let p = json!({"schemaVersion":1,"mode":mode,"component":component,"sourceRoot":source,
            "savedRoot":saved,"members":members,"output":{"directory":output,"changeId":ID}});
        let a = if count == 1 {
            json!({"sourceRoot":source,"objectName":args[0]["objectName"],"expectedUuid":args[0]["uuid"],
                "expectedGoldModuleSha256":hash(OLD)})
        } else {
            json!({"sourceRoot":source,"members":args})
        };
        Self {dir,p,a,module}
    }

    fn cmd(&self, review: bool) -> Command {
        let path = self.dir.join("profile.json");
        let data = serde_json::to_vec(&self.p).unwrap();
        fs::write(&path, &data).unwrap();
        let mut cmd = command();
        cmd.arg(if review { "--review-bsl-modules" } else { "--bsl-modules" })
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
fn bsl_packages_preserve_bytes_and_review_all_families_after_restart() {
    for (component, kind, schema) in [
        ("CommonModule","CommonModule",1), ("ObjectModule","Document",3),
        ("ObjectModule","Catalog",3), ("ObjectModule","Report",3),
        ("ObjectModule","DataProcessor",3), ("ManagerModule","Catalog",4),
        ("ManagerModule","Document",4), ("RecordSetModule","InformationRegister",4),
    ] {
        let f = Fixture::new(component, kind, 1);
        let mut args = f.a.clone();
        let op = match component {
            "CommonModule" => "prepare_change",
            "ObjectModule" => "prepare_object_module_change",
            _ => {args["component"] = json!(component); CHANGE}
        };
        let mut c = f.start(false);
        let list = c.rpc("tools/list",json!({}));
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), if schema == 3 {3} else {2});
        assert!(!f.bundle().exists());
        let reply = c.call(op,args.clone(),false);
        assert_eq!(reply["schemaVersion"],schema);
        assert_eq!(reply["baselineVerified"],false);
        assert_eq!(reply["sourceFiles"],json!([f.module]));
        assert_eq!(reply["captureObjects"],json!([args["objectName"]]));
        assert_eq!(fs::read(f.bundle().join("source").join(&f.module)).unwrap(),NEW);
        let manifest = fs::read(f.bundle().join("bundle.json")).unwrap();
        assert_eq!(hash(&manifest),reply["bundleSha256"]);
        assert_eq!(serde_json::from_slice::<Value>(&manifest).unwrap()["fingerprint"],reply["fingerprint"]);
        assert_eq!(c.call(op,args.clone(),false),reply);
        c.finish();
        let mut review = f.start(true);
        assert_eq!(review.call(op,args.clone(),false)["status"],"verified");
        fs::write(f.bundle().join("extra.xml"),b"x").unwrap();
        assert_eq!(review.call(op,args,true)["code"],"MODULE_PACKAGE_MISMATCH");
        review.finish();
    }
}

#[test]
fn bsl_packages_batch_sorted_exact_and_pinned() {
    for (component,kind,count,op) in [
        ("CommonModule","CommonModule",2,"prepare_module_batch"),
        ("ObjectModule","Report",2,"prepare_object_module_batch"),
        ("ManagerModule","Catalog",32,BATCH),
        ("RecordSetModule","InformationRegister",2,BATCH),
    ] {
        let f = Fixture::new(component,kind,count);
        let mut args = f.a.clone();
        if op == BATCH { args["component"] = json!(component); }
        let mut c = f.start(false);
        let mut wrong = args.clone();
        wrong["members"][0] = wrong["members"][1].clone();
        assert_eq!(c.call(op,wrong,true)["code"],"MODULE_PACKAGE_ARGUMENTS");
        let mut extra = args.clone();
        extra["members"].as_array_mut().unwrap().push(json!({}));
        c.call(op,extra,true);
        assert!(!f.bundle().exists());
        let result = c.call(op,args.clone(),false);
        assert_eq!(result["payload"].as_array().unwrap().len(),2*count);
        assert_eq!(result["changedObjects"][0],format!("{kind}.Ёж00"));
        assert_eq!(result["captureObjects"],result["changedObjects"]);
        assert_eq!(result["objectName"],format!("{component}Batch.{ID}"));
        args["members"].as_array_mut().unwrap().reverse();
        assert_eq!(c.call(op,args.clone(),false),result);
        if component == "ObjectModule" {
            args["component"] = json!("ObjectModule");
            assert_eq!(c.call(BATCH,args,false),result);
        }
        c.finish();
    }
}

#[test]
fn bsl_packages_refuse_drift_and_never_repair_partial_output() {
    let f = Fixture::new("ObjectModule","Document",1);
    let mut args = f.a.clone();
    args["component"] = json!("ObjectModule");
    let mut c = f.start(false);
    for (key,value) in [("component","ManagerModule"),("expectedUuid",ID),("path","extra")] {
        let mut a = args.clone();
        a[key] = json!(value);
        c.call(CHANGE,a,true);
    }
    for path in [f.dir.join("saved").join(&f.module), f.dir.join("source").join(&f.module),
        f.dir.join("source/Documents/Ёж00.xml"),f.dir.join("profile.json")] {
        let data = fs::read(&path).unwrap();
        fs::write(&path,b"drift").unwrap();
        assert_eq!(c.call(CHANGE,args.clone(),true)["code"],"MODULE_PACKAGE_DRIFT");
        fs::write(&path,data).unwrap();
        assert!(!f.bundle().exists());
    }
    fs::create_dir(f.bundle()).unwrap();
    assert_eq!(c.call(CHANGE,args.clone(),true)["code"],"MODULE_PACKAGE_DESTINATION_UNAVAILABLE");
    assert_eq!(c.call(CHANGE,args.clone(),true)["code"],"MODULE_PACKAGE_OUTCOME_UNKNOWN");
    c.finish();
    let mut r = f.start(true);
    assert_eq!(r.call(CHANGE,args,true)["code"],"MODULE_PACKAGE_MISMATCH");
    assert_eq!(fs::read_dir(f.bundle()).unwrap().count(),0);
    r.finish();
}

#[test]
fn bsl_packages_reject_ungranted_and_ambiguous_targets() {
    let mut f = Fixture::new("ManagerModule","Document",2);
    let p = f.p.clone();
    for case in 0..9 {
        f.p = p.clone();
        match case {
            0 => f.p["members"][0]["objectName"] = json!("Document.ёж00"),
            1 => f.p["members"][0]["uuid"] = p["members"][1]["uuid"].clone(),
            2 => f.p["members"][0]["objectName"] = json!("Document.NUL"),
            3 => f.p["members"][0]["objectName"] = json!("Document.../Outside"),
            4 => f.p["component"] = json!("RecordSetModule"),
            5 => f.p["output"]["directory"] = p["savedRoot"].clone(),
            6 => f.p["members"] = json!([]),
            7 => f.p["members"] = json!(vec![p["members"][0].clone();33]),
            _ => {f.p.as_object_mut().unwrap().remove("output");}
        }
        let output = f.cmd(false).output().unwrap();
        assert!(!output.status.success() && output.stdout.is_empty());
        assert!(!f.bundle().exists());
    }
}

#[test]
fn bsl_packages_check_xml_identity_and_utf8_even_with_matching_hashes() {
    for case in 0..5 {
        let mut f = Fixture::new("CommonModule","CommonModule",1);
        if case <= 2 {
            let file = "CommonModules/Ёж00.xml";
            let raw = fs::read_to_string(f.dir.join("source").join(file)).unwrap();
            let xml = match case {
                0 => raw.replace("Ёж00","Other"),
                1 => raw.replace("1111","2222"),
                _ => raw.replace("</Name>","</Name><Name>Ёж00</Name>"),
            };
            for root in ["saved","source"] {
                fs::write(f.dir.join(root).join(file),&xml).unwrap();
            }
            f.p["members"][0]["descriptorSha256"] = json!(hash(xml.as_bytes()));
        } else {
            let bytes: &[u8] = if case == 3 { b"\xff" } else { b"  " };
            fs::write(f.dir.join("source").join(&f.module),bytes).unwrap();
            f.p["members"][0]["candidateSha256"] = json!(hash(bytes));
        }
        let mut c = f.start(false);
        assert_eq!(c.call("prepare_change",f.a.clone(),true)["code"],"MODULE_PACKAGE_DRIFT");
        c.finish();
        assert!(!f.bundle().exists());
    }
}
