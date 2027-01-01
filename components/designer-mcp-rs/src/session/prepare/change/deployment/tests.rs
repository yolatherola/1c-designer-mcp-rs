use super::*;

fn member(kind: &str, i: u32) -> Value {
    json!({"objectName":format!("{kind}.Demo{i}"),
        "uuid":format!("00000000-1111-2222-3333-{i:012}"),
        "changeId":format!("{i:032x}"),"fingerprint":format!("{i:064x}"),
        "bundleSha256":"a".repeat(64),"profileSha256":"b".repeat(64),
        "candidateSha256":"c".repeat(64)})
}

fn sample() -> Value {
    json!({"mode":MODE,"members":[member("Document",2),member("CommonModule",1)]})
}

#[test]
fn accepts_only_pinned_existing_body_types() {
    let v = sample();
    let members = parse_profile(&v).unwrap();
    assert_eq!(members[0].paths().unwrap().body, "CommonModules/Demo1/Ext/Module.bsl");
    assert_eq!(members[1].paths().unwrap().body, "Documents/Demo2/Ext/ObjectModule.bsl");
    for name in ["Report.Test","Document.Doc.Form.X","Document.","Document.X/Y",
        "Document.X\nTest","CommonModule...","CommonModule.demo1"] {
        let mut other = v.clone();
        other["members"][0]["objectName"] = json!(name);
        assert!(validate(&other).is_err());
    }
    for key in ["uuid","changeId"] {
        let mut other = v.clone();
        other["members"][0][key] = v["members"][1][key].clone();
        assert!(validate(&other).is_err());
    }
    for key in v["members"][0].as_object().unwrap().keys() {
        let mut other = v.clone();
        other["members"][0].as_object_mut().unwrap().remove(key);
        assert!(validate(&other).is_err());
    }
    for key in ["allowSave","force","output","confirmedDeployPermission"] {
        let mut other = v.clone();
        other[key] = json!(true);
        assert!(validate(&other).is_err());
    }
    for n in [0,1,2,32,33] {
        let list = (1..=n).map(|i| member("Document",i)).collect::<Vec<_>>();
        let value = json!({"mode":MODE,"members":list});
        assert_eq!(validate(&value).is_ok(), (1..=32).contains(&n));
    }
}

#[test]
fn request_binds_the_whole_set_and_permits_only_a_status_read_by_key() {
    let members = parse_profile(&sample()).unwrap();
    let key = "a".repeat(32);
    let status = json!({"requestKey":key});
    let mut args = json!({"requestKey":key,"modules":references(&members)});
    assert!(request_key(PREPARE,&status,&members).is_err());
    assert_eq!(request_key(STATUS,&status,&members).unwrap(),key);
    assert!(request_key(STATUS,&args,&members).is_err());
    assert_eq!(request_key(PREPARE,&args,&members).unwrap(),key);
    args["modules"].as_array_mut().unwrap().reverse();
    assert_eq!(request_key(PREPARE,&args,&members).unwrap(),key);
    for modules in [json!([]),json!([args["modules"][0]]),
        json!([args["modules"][0],args["modules"][0]]),json!([{},{}])] {
        let mut v = args.clone();
        v["modules"] = modules;
        assert!(request_key(PREPARE,&v,&members).is_err());
    }
    for key in ["changeId","fingerprint","sourceRoot","uuid","force"] {
        let mut v = args.clone();
        v["modules"][0][key] = json!("d".repeat(64));
        assert!(request_key(PREPARE,&v,&members).is_err());
    }
    for key in ["", "AA", "../", &"0".repeat(32), &members[0].change_id] {
        let mut v = args.clone();
        v["requestKey"] = json!(key);
        assert!(request_key(PREPARE,&v,&members).is_err());
    }
    assert!(tool("apply_mixed_package").is_none());
    assert!(tool("save_prepared_sources").is_none());
    assert!(tool("commit_repository").is_none());
}

#[test]
fn selected_main_lookup_requires_the_same_name_uuid_and_each_expected_file() {
    let members = parse_profile(&sample()).unwrap();
    let mut targets = Vec::new();
    let mut selected = Vec::new();
    let mut files = Pins::new();
    for m in &members {
        let (kind, short) = m.object_name.split_once('.').unwrap();
        targets.push(json!({"name":short,"kind":kind,"uuid":m.uuid}));
        selected.push(json!({"objectName":m.object_name,"uuid":m.uuid}));
        let p = m.paths().unwrap();
        files.insert(p.xml,"a".repeat(64));
        files.insert(p.body,"b".repeat(64));
    }
    let mut a = json!({"request_key":"1".repeat(32),"source_domain":"MainConfiguration","targets":selected});
    let targets = json!(targets);
    let selection = metadata::select_modules(&a,&targets,&files).unwrap();
    assert_eq!(selection.files, files);
    for path in files.keys() {
        let mut incomplete = files.clone();
        incomplete.remove(path);
        assert!(metadata::select_modules(&a,&targets,&incomplete).is_err());
    }
    a["targets"][0]["uuid"] = json!(members[1].uuid);
    assert!(metadata::select_modules(&a,&targets,&files).is_err());
}

#[test]
fn two_independent_packages_are_rechecked_before_combining() {
    let root = std::env::temp_dir().join(format!(
        "module-pair-{:032x}", windows::core::GUID::new().unwrap().to_u128()
    ));
    fs::create_dir(&root).unwrap();
    let mut baseline = Pins::new();
    let mut members = parse_profile(&sample()).unwrap();
    for m in &mut members {
        let p = m.paths().unwrap();
        let (kind, short) = m.object_name.split_once('.').unwrap();
        let desc = format!(r#"<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses"><{kind} uuid="{}"><Properties><Name>{short}</Name></Properties></{kind}></MetaDataObject>"#,m.uuid);
        let old = format!("// old {short}\r\n");
        let body = format!("// new {short}\r\n");
        let dir = root.join(&m.change_id);
        let output = dir.join("out");
        let saved = dir.join("saved");
        let source = dir.join("source");
        fs::create_dir_all(&output).unwrap();
        for (folder,text) in [(&saved,&old),(&source,&body)] {
            fs::create_dir_all(folder.join(&p.body).parent().unwrap()).unwrap();
            fs::write(folder.join(&p.xml),&desc).unwrap();
            fs::write(folder.join(&p.body),text).unwrap();
        }
        let xml = sha256(desc.as_bytes());
        let initial = sha256(old.as_bytes());
        baseline.insert(p.xml,xml.clone());
        baseline.insert(p.body,initial.clone());
        m.candidate_sha256 = sha256(body.as_bytes());
        let profile = dir.join("profile.json");
        let raw = serde_json::to_vec(&json!({"schemaVersion":1,"component":p.component,
            "mode":"single","sourceRoot":source,"savedRoot":saved,
            "output":{"directory":output,"changeId":m.change_id},
            "members":[{"objectName":m.object_name,"uuid":m.uuid,"descriptorSha256":xml,
                "savedSha256":initial,"candidateSha256":m.candidate_sha256}]})).unwrap();
        fs::write(&profile,&raw).unwrap();
        m.profile_sha256 = sha256(&raw);
        let prepared = Modules::open(&["--bsl-modules".into(),profile.into_os_string(),
            "--sha256".into(),m.profile_sha256.clone().into()]).unwrap()
            .call(p.tool,json!({"objectName":m.object_name,"expectedUuid":m.uuid,
                "sourceRoot":source,"expectedGoldModuleSha256":initial})).unwrap();
        m.fingerprint = prepared["fingerprint"].as_str().unwrap().into();
        m.bundle_sha256 = prepared["bundleSha256"].as_str().unwrap().into();
    }
    let mut locks = Vec::new();
    for m in &members {
        let bytes = m.verify(&root,&baseline,&mut locks).unwrap();
        assert_eq!(sha256(&bytes),m.candidate_sha256);
    }
    for m in &members {
        let file = root.join(&m.change_id).join("source").join(m.paths().unwrap().body);
        assert!(OpenOptions::new().write(true).open(file).is_err());
    }
    drop(locks);
    let doc = &members[1];
    let dir = root.join(&doc.change_id);
    for extra in [dir.join("extra.xml"),dir.join("out/extra.xml")] {
        fs::write(&extra,b"<Extra/>").unwrap();
        assert!(doc.verify(&root,&baseline,&mut Vec::new()).is_err());
        fs::remove_file(extra).unwrap();
    }
    let paths = doc.paths().unwrap();
    let mut wrong = baseline.clone();
    wrong.insert(paths.xml,"d".repeat(64));
    assert!(doc.verify(&root,&wrong,&mut Vec::new()).is_err());
    let file = dir.join("out").join(&doc.change_id).join("source").join(paths.body);
    fs::write(file,b"// changed\r\n").unwrap();
    assert!(doc.verify(&root,&baseline,&mut Vec::new()).is_err());
    fs::remove_dir_all(&root).unwrap();
}
