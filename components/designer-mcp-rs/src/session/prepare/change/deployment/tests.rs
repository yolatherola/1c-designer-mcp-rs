use super::*;

fn member(kind: &str, i: u32) -> Value {
    json!({"objectName":format!("{kind}.Demo{i}"),
        "uuid":format!("00000000-1111-2222-3333-{i:012}"),
        "changeId":format!("{i:032x}"),"fingerprint":format!("{i:064x}"),
        "bundleSha256":"a".repeat(64),"profileSha256":"b".repeat(64),
        "candidateSha256":"c".repeat(64)})
}

pub(super) fn sample() -> Value {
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
fn extended_preflight_never_inherits_a_write_grant() {
    for name in ["CommonForm.View","Report.R.Form.F","DataProcessor.P","WebService.Service",
        "Document.D.Form.F","Report.R","DataProcessor.P.Form.F"] {
        let mut v=sample();
        v["members"][0]["objectName"]=json!(name);
        for mode in [MODE,WRITE_MODE,preflight::MODE] {
            v["mode"]=json!(mode);
            assert_eq!(parse_profile(&v).is_ok(),mode==preflight::MODE);
            let mut other=v.clone();
            other["allowSave"]=json!(true);
            other["allowUpdate"]=json!(true);
            assert!(parse_profile(&other).is_err());
            if mode==preflight::MODE {assert!(!enabled(&other));}
        }
    }
    for bad in ["WebService.A.Form.X","Document.A.Form.","Report.R.Form.F.X",
        "CommonForm.A.Form.B","CommonModule.A.Form.X","Catalog.X","Report.a/b","Report."] {
        let mut v=sample();
        v["mode"]=json!(preflight::MODE);
        v["members"][0]["objectName"]=json!(bad);
        assert!(parse_profile(&v).is_err());
    }
}

#[test]
fn extended_preflight_separates_owners_sources_and_bodies() {
    let mut profile=sample();
    profile["mode"]=json!(preflight::MODE);
    profile["members"][0]["objectName"]=json!("Report.R.Form.View");
    profile["members"][1]["objectName"]=json!("Report.R.Form.Edit");
    let members=parse_profile(&profile).unwrap();
    let pin="a".repeat(64);
    let config=Pins::from([("Configuration.xml".into(),pin.clone())]);
    let selected=["Reports/R/Forms/View.xml","Reports/R/Forms/View/Ext/Form.bin",
        "Reports/R/Forms/Edit.xml","Reports/R/Forms/Edit/Ext/Form.xml",
        "Reports/R/Forms/Edit/Ext/Form/Module.bsl"].into_iter()
        .map(|p|(p.to_owned(),pin.clone())).collect::<Pins>();
    let mut baseline=selected.clone();
    baseline.insert("Reports/R.xml".into(),pin.clone());
    let scopes=preflight::scopes(&members,&selected,&baseline,&config).unwrap();
    assert_eq!(scopes.len(),2);
    assert_eq!(scopes[0].body,"Reports/R/Forms/Edit/Ext/Form/Module.bsl");
    assert_eq!(scopes[1].body,"Reports/R/Forms/View/Ext/Form.bin");
    assert!(scopes.iter().all(|s|s.references.contains_key("Reports/R.xml")));
    assert!(!scopes[0].references.contains_key("Configuration.xml"));
    assert!(preflight::scopes(&members,&baseline,&baseline,&config).is_err());
    assert!(preflight::scopes(&members,&selected,&selected,&config).is_err());
    assert!(preflight::scopes(&members,&selected,&baseline,&Pins::new()).is_err());
    for name in selected.keys() {
        let mut missing=selected.clone();
        missing.remove(name);
        assert!(preflight::scopes(&members,&missing,&baseline,&config).is_err());
        missing.insert(name.clone(),"b".repeat(64));
        assert!(preflight::scopes(&members,&missing,&baseline,&config).is_err());
    }
    baseline.insert("Reports/R/Forms/Edit/Ext/Form.bin".into(),pin);
    assert!(preflight::scopes(&members,&selected,&baseline,&config).is_err());
}

fn checked_package(managed:bool,planned:bool) {
    use crate::template::{forms, resources};
    let root=std::env::temp_dir().join(format!(
        "preflight-{:032x}", windows::core::GUID::new().unwrap().to_u128()
    ));
    let top=if managed {"CommonForm"}else{"WebService"};
    let kind=top;
    let profile=json!({"mode":preflight::MODE,"members":[member(top,2)]});
    let mut members=parse_profile(&profile).unwrap();
    let m=&mut members[0];
    let cfg="00000000-1111-2222-3333-000000000001";
    let md="http://v8.1c.ru/8.3/MDClasses";
    let xml=format!(r#"<MetaDataObject xmlns="{md}" version="2.11"><Configuration uuid="{cfg}"><Properties><Name>Demo</Name></Properties><ChildObjects><{kind}>Demo2</{kind}></ChildObjects></Configuration></MetaDataObject>"#);
    let model=if managed {"<FormType>Managed</FormType>"}else{""};
    let desc=format!(r#"<MetaDataObject xmlns="{md}" version="2.11"><{kind} uuid="{}"><Properties><Name>Demo2</Name>{model}</Properties></{kind}></MetaDataObject>"#,m.uuid);
    let layout=r#"<Form xmlns="http://v8.1c.ru/8.3/xcf/logform" version="2.11"/>"#;
    let old=b"// old\r\n";
    let new=b"// new\r\n";
    let dir=root.join(&m.change_id);
    let saved=dir.join("saved");
    let source=dir.join("source");
    let out=dir.join("out");
    let stem=format!("{top}s/Demo2");
    let descriptor=format!("{stem}.xml");
    let view=format!("{stem}/Ext/Form.xml");
    let body=format!("{stem}/Ext/{}Module.bsl",if managed {"Form/"}else{""});
    let config=Pins::from([("Configuration.xml".into(),sha256(xml.as_bytes()))]);
    let mut selected=Pins::from([(descriptor.clone(),sha256(desc.as_bytes())),(body.clone(),sha256(old))]);
    if managed {selected.insert(view.clone(),sha256(layout.as_bytes()));}
    fs::create_dir_all(&out).unwrap();
    fs::create_dir(&source).unwrap();
    for path in [&saved,&source] {
        if path==&source && !managed {continue;}
        fs::create_dir_all(path.join(&body).parent().unwrap()).unwrap();
        fs::write(path.join("Configuration.xml"),&xml).unwrap();
        fs::write(path.join(&descriptor),&desc).unwrap();
        if managed {fs::write(path.join(&view),layout).unwrap();}
    }
    fs::write(saved.join(&body),old).unwrap();
    let candidate=if managed {source.join(&body)}else{source.join(format!("{}.bsl",m.uuid))};
    fs::write(&candidate,new).unwrap();
    m.candidate_sha256=sha256(new);
    let mut row=json!({"objectName":m.object_name,"uuid":m.uuid,"parentUuid":cfg,
        "parentSha256":config["Configuration.xml"],"descriptorSha256":selected[&descriptor],
        "savedModuleSha256":selected[&body],"candidateModuleSha256":m.candidate_sha256});
    let mut p=json!({"schemaVersion":1,"mode":"single","sourceRoot":source,"savedRoot":saved,
        "output":{"directory":out,"changeId":m.change_id}});
    if managed {
        p["validationBaseCommit"]=json!("a".repeat(40));
        row["savedFormSha256"]=json!(selected[&view]);
        row["candidateFormSha256"]=json!(selected[&view]);
    } else {
        row["savedFileSha256"]=json!(selected[&body]);
        p["configurationUuid"]=json!(cfg);
        p["configurationSha256"]=json!(config["Configuration.xml"]);
    }
    if planned {p["mode"]=json!("plan");p["planName"]=json!("Review");}
    p["members"]=json!([row]);
    let path=dir.join("profile.json");
    let data=serde_json::to_vec(&p).unwrap();
    fs::write(&path,&data).unwrap();
    m.profile_sha256=sha256(&data);
    if planned {
        let open=||forms::Reader::open(&["--managed-forms".into(),path.clone().into_os_string(),
            "--sha256".into(),m.profile_sha256.clone().into()]).unwrap();
        let change=open().call("plan_change",json!({"gitBase":p["validationBaseCommit"],
            "name":"Review","changedPaths":[body]})).unwrap();
        let frozen=open().call("prepare_forms_from_plan",json!({"baselineRoot":saved,
            "planOperationId":change["operationId"],"fingerprint":change["fingerprint"]})).unwrap();
        let grant=json!({"mode":form_batch::MODE,"allowSave":true,"allowUpdate":true,
            "changeId":m.change_id,"planOperationId":change["operationId"],
            "planFingerprint":change["fingerprint"],"fingerprint":frozen["change"]["fingerprint"],
            "profileSha256":m.profile_sha256,"bundleSha256":frozen["change"]["bundleSha256"],
            "members":[{"objectName":m.object_name,"uuid":m.uuid,
                "candidateSha256":m.candidate_sha256,"layoutSha256":selected[&view]}]});
        let selection=metadata::select_modules(&json!({"request_key":"e".repeat(32),
            "source_domain":"MainConfiguration","targets":[{"objectName":m.object_name,"uuid":m.uuid}]}),
            &json!([{"kind":kind,"name":"Demo2","model":"Managed","uuid":m.uuid}]),&selected).unwrap();
        let parsed=parse_profile(&grant).unwrap();
        let scopes=preflight::scopes(&parsed,&selected,&selected,&config).unwrap();
        let mut plan=Plan{extended:Some(scopes),members:parsed,selection,request:json!({}),
            expected:Pins::from([(body.clone(),sha256(new))]),verified_resources:Pins::new()};
        let verify=|plan:&Plan| form_batch::inputs(plan,&root,vec![]);
        let locked=verify(&plan).unwrap();
        assert_eq!(locked.bodies[&body],new);
        assert!(fs::write(&candidate,old).is_err());
        drop(locked);
        for file in [saved.join("Configuration.xml"),source.join(&view),candidate,
                out.join(format!("{}.plan.json",m.change_id)),out.join(&m.change_id).join("source").join(&descriptor)] {
            let bytes=fs::read(&file).unwrap();
            fs::write(&file,b"drift").unwrap();
            assert!(verify(&plan).is_err());
            fs::write(file,bytes).unwrap();
        }
        let extra=out.join("extra.xml");
        fs::write(&extra,b"x").unwrap();
        assert!(verify(&plan).is_err());
        fs::remove_file(extra).unwrap();
        assert!(verify(&plan).is_ok());
        plan.members[0].form.as_mut().unwrap().fingerprint="d".repeat(64);
        assert!(verify(&plan).is_err());
        fs::remove_dir_all(root).unwrap();
        return;
    }
    let reply=if managed {
        forms::Reader::open(&["--managed-forms".into(),path.into_os_string(),
            "--sha256".into(),m.profile_sha256.clone().into()]).unwrap()
            .call("prepare_form_change",json!({"sourceRoot":source,"objectName":m.object_name,
                "expectedUuid":m.uuid,"expectedParentUuid":cfg,
                "expectedGoldModuleSha256":selected[&body],"expectedGoldFormSha256":selected[&view]})).unwrap()
    }else{
        resources::Reader::open(&["--resource-modules".into(),path.into_os_string(),
            "--sha256".into(),m.profile_sha256.clone().into()]).unwrap()
            .call("prepare_resource_module_change",json!({"sourceRoot":source,"objectName":m.object_name,
                "uuid":m.uuid,"parentUuid":cfg,"configurationUuid":cfg,
                "savedFileSha256":selected[&body],"savedModuleSha256":selected[&body],
                "candidateModuleSha256":m.candidate_sha256})).unwrap()
    };
    m.fingerprint=reply["fingerprint"].as_str().unwrap().into();
    m.bundle_sha256=reply["bundleSha256"].as_str().unwrap().into();
    let scopes=preflight::scopes(&members,&selected,&selected,&config).unwrap();
    let verify=|files:&mut Vec<File>|scopes[0].verify(&members[0],&root,files);
    let mut guards=vec![];
    assert_eq!(verify(&mut guards).unwrap(),new);
    assert!(fs::write(&candidate,old).is_err());
    drop(guards);
    fs::write(&candidate,old).unwrap();
    assert!(verify(&mut vec![]).is_err());
    fs::write(&candidate,new).unwrap();
    let extra=saved.join("unrelated.xml");
    fs::write(&extra,b"x").unwrap();
    assert!(verify(&mut vec![]).is_err());
    fs::remove_file(extra).unwrap();
    assert_eq!(verify(&mut vec![]).unwrap(),new);
    fs::write(out.join(&members[0].change_id).join("source").join(&body),old).unwrap();
    assert!(verify(&mut vec![]).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn extended_preflight_rechecks_a_sealed_web_service() {checked_package(false,false);}

#[test]
fn extended_preflight_rechecks_a_sealed_managed_form() {checked_package(true,false);}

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

#[test]
fn application_requires_an_explicit_profile_and_two_independent_permissions() {
    let v = sample();
    assert!(!enabled(&v));
    for save in [false,true] {
        for update in [false,true] {
            let upgraded = json!({"mode":WRITE_MODE,"members":v["members"],
                "allowSave":save,"allowUpdate":update});
            assert!(validate(&upgraded).is_ok());
            assert_eq!(enabled(&upgraded),save && update);
            for k in ["allowSave","allowUpdate"] {
                let mut missing = upgraded.clone();
                missing.as_object_mut().unwrap().remove(k);
                assert!(validate(&missing).is_err());
                missing[k] = json!(1);
                assert!(validate(&missing).is_err());
            }
            let mut older = upgraded.clone();
            older["mode"] = json!(MODE);
            assert!(validate(&older).is_err());
            assert!(!enabled(&older));
        }
    }
}

#[test]
fn application_profile_is_explicit_for_forms_and_services() {
    for name in ["CommonForm.Demo","WebService.Api","Report.R.Form.Edit",
        "Document.D.Form.View","DataProcessor.P","Report.R"] {
        let mut v = sample();
        v["members"][0]["objectName"] = json!(name);
        for mode in [MODE,WRITE_MODE,preflight::MODE,EXTENDED_WRITE] {
            v["mode"] = json!(mode);
            for save in [false,true] {
                for update in [false,true] {
                    let mut candidate = v.clone();
                    candidate["allowSave"] = json!(save);
                    candidate["allowUpdate"] = json!(update);
                    let accepted = validate(&candidate).is_ok();
                    assert_eq!(accepted,mode==EXTENDED_WRITE);
                    assert_eq!(accepted && enabled(&candidate),mode==EXTENDED_WRITE && save && update);
                    for flag in ["allowSave","allowUpdate"] {
                        let mut missing = candidate.clone();
                        missing.as_object_mut().unwrap().remove(flag);
                        assert!(validate(&missing).is_err());
                        missing[flag] = json!("true");
                        assert!(validate(&missing).is_err());
                    }
                    candidate["recursive"] = json!(true);
                    assert!(validate(&candidate).is_err());
                }
            }
        }
    }
}

#[test]
fn form_import_selects_only_the_verified_support_files() {
    let mut before = Pins::new();
    let mut changes = Pins::new();
    let mut selectors = BTreeSet::new();
    for parent in ["CommonForms/View","Documents/D/Forms/View",
        "Reports/R/Forms/View","DataProcessors/P/Forms/View"] {
        let body = format!("{parent}/Ext/Form/Module.bsl");
        let desc = format!("{parent}.xml");
        let layout = format!("{parent}/Ext/Form.xml");
        for name in [&desc,&layout,&body] {before.insert(name.clone(),"a".repeat(64));}
        changes.insert(body,"b".repeat(64));
        selectors.insert(if parent.starts_with("CommonForms/") {desc} else {layout});
    }
    for body in ["CommonModules/M/Ext/Module.bsl","WebServices/S/Ext/Module.bsl",
        "Documents/D/Ext/ObjectModule.bsl","Reports/R/Ext/ObjectModule.bsl",
        "DataProcessors/P/Ext/ObjectModule.bsl","CommonForms/Old/Ext/Form.bin",
        "Documents/D/Forms/Old/Ext/Form.bin","Reports/R/Forms/Old/Ext/Form.bin",
        "DataProcessors/P/Forms/Old/Ext/Form.bin"] {
        changes.insert(body.into(),"c".repeat(64));
        selectors.insert(body.to_owned());
        before.insert(body.into(),"d".repeat(64));
    }
    let import = preflight::import(&changes,&before).unwrap();
    assert_eq!(import.selectors,selectors);
    assert_eq!((changes.len(),import.files.len()),(13,18));
    for (path,pin) in &import.files {
        assert_eq!(pin,changes.get(path).unwrap_or(&before[path]));
        assert!(!path.ends_with("/View.xml") || path.starts_with("CommonForms/"));
    }
    for file in before.keys() {
        let mut missing = before.clone();
        missing.remove(file);
        assert!(preflight::import(&changes,&missing).is_err());
    }
    for extra in ["CommonForms/View.xml","CommonForms/View/Ext/Form.xml","Configuration.xml"] {
        let mut injected = changes.clone();
        injected.insert(extra.into(),"e".repeat(64));
        assert!(preflight::import(&injected,&before).is_err());
    }
    let mut old = before.clone();
    old.extend(changes.clone());
    assert!(preflight::import(&changes,&old).is_err());
}

#[test]
fn managed_export_bom_is_not_stored_text_or_an_ordinary_form() {
    let managed = "Documents/D/Forms/F/Ext/Form/Module.bsl";
    let bsl = b"\xef\xbb\xbf// code\r\n";
    assert_eq!(preflight::stored_bytes(managed,bsl).unwrap(),b"// code\r\n");
    assert_eq!(preflight::stored_bytes(managed,b"// code").unwrap(),b"// code");
    assert_eq!(preflight::stored_bytes("CommonModules/M/Ext/Module.bsl",bsl).unwrap(),bsl);
    assert_eq!(preflight::stored_bytes("WebServices/M/Ext/Module.bsl",bsl).unwrap(),bsl);
    assert!(preflight::stored_bytes("CommonForms/F/Ext/Form.bin",bsl).is_err());
}

#[test]
fn group_application_excludes_other_routes_and_reused_keys() {
    let members = parse_profile(&sample()).unwrap();
    let a = json!({"candidateId":"d".repeat(32),"requestKey":"e".repeat(32),
        "fingerprint":"f".repeat(64),"confirmedDeployPermission":true,
        "confirmedOrdinaryMaintenanceWindow":true});
    assert_eq!(apply::key(&a,&members).unwrap(),"e".repeat(32));
    for v in [a["candidateId"].clone(), json!(members[1].change_id),json!("0".repeat(32)),json!("..")] {
        let mut bad = a.clone();
        bad["requestKey"] = v;
        assert!(apply::key(&bad,&members).is_err());
    }
    for k in ["confirmedDeployPermission","confirmedOrdinaryMaintenanceWindow"] {
        let mut bad = a.clone();
        bad[k] = json!(false);
        assert_eq!(apply::key(&bad,&members),Err(apply::DENIED));
        bad.as_object_mut().unwrap().remove(k);
        assert!(apply::key(&bad,&members).is_err());
    }
    for k in ["force","dynamicModuleUpdate","confirmedRepositoryCommitPermission",
        "approvedPendingReview","confirmedRootRegistration","sourceRoot","modules"] {
        let mut bad = a.clone();
        bad[k] = json!(true);
        assert!(apply::key(&bad,&members).is_err());
    }
}

#[test]
fn reviewed_form_rechecks_plan_payload_and_unchanged_files() {checked_package(true,true);}

#[test]
fn reviewed_forms_require_one_grant_and_exact_managed_pairs() {
    let a="a".repeat(64);
    let b="b".repeat(64);
    let grant=json!({"mode":form_batch::MODE,"allowSave":true,"allowUpdate":true,
        "changeId":"1".repeat(32),"planOperationId":"2".repeat(32),"planFingerprint":b,
        "fingerprint":a,"profileSha256":b,"bundleSha256":a,
        "members":[{"objectName":"Document.D.Form.F","uuid":member("Document",2)["uuid"],
            "candidateSha256":b,"layoutSha256":a},
            {"objectName":"CommonForm.F","uuid":member("CommonForm",3)["uuid"],
            "candidateSha256":a,"layoutSha256":b}]});
    let members=parse_profile(&grant).unwrap();
    let refs=references(&members);
    assert_eq!(refs.len(),1);
    let mut args=json!({"modules":refs,"requestKey":"3".repeat(32)});
    assert!(request_key(PREPARE,&args,&members).is_ok());
    args["requestKey"]=grant["planOperationId"].clone();
    assert!(request_key(PREPARE,&args,&members).is_err());
    for k in ["allowSave","allowUpdate","force"] {
        let mut changed=grant.clone();
        changed[k]=json!(false);
        assert!(parse_profile(&changed).is_err());
    }
    for k in ["uuid","objectName"] {
        let mut changed=grant.clone();
        changed["members"][0][k]=grant["members"][1][k].clone();
        assert!(parse_profile(&changed).is_err());
    }
    for name in ["Document.D","WebService.X","Catalog.X.Form.F"] {
        let mut changed=grant.clone();
        changed["members"][0]["objectName"]=json!(name);
        assert!(parse_profile(&changed).is_err());
    }
    let config=Pins::from([("Configuration.xml".into(),a.clone())]);
    let common="CommonForms/F";
    let doc="Documents/D/Forms/F";
    let mut selected=Pins::new();
    for stem in [common,doc] {
        for suffix in [".xml","/Ext/Form.xml","/Ext/Form/Module.bsl"] {
            selected.insert(format!("{stem}{suffix}"),a.clone());
        }
    }
    let mut baseline=selected.clone();
    baseline.insert("Documents/D.xml".into(),a.clone());
    let scopes=preflight::scopes(&members,&selected,&baseline,&config).unwrap();
    let mut changes=Pins::new();
    for (m,scope) in members.iter().zip(&scopes) {
        m.form.as_ref().unwrap().changes(m,&scope.body,&selected,&mut changes).unwrap();
    }
    assert_eq!(changes.len(),2);
    let payload=form_batch::import(&scopes,&changes).unwrap();
    assert_eq!(payload.files.len(),5);
    assert_eq!(payload.selectors,BTreeSet::from([format!("{common}.xml"),format!("{doc}/Ext/Form.xml")]));
    assert_eq!(payload.files[&scopes[0].body],a);
    assert_eq!(payload.files[&scopes[1].body],b);
    for extra in ["CommonForms/F.xml","Documents/D.xml","Configuration.xml","Other.xml"] {
        let mut bad=changes.clone();
        bad.insert(extra.into(),b.clone());
        assert!(form_batch::import(&scopes,&bad).is_err());
    }
    changes.insert(format!("{doc}/Ext/Form.xml"),b.clone());
    assert_eq!(form_batch::import(&scopes,&changes).unwrap().files.len(),5);
    changes.remove(&format!("{common}/Ext/Form.xml"));
    assert!(form_batch::import(&scopes,&changes).is_err());
    let mut flat=grant.clone();
    flat["members"][0]["candidateSha256"]=json!(a);
    assert!(preflight::scopes(&parse_profile(&flat).unwrap(),&selected,&baseline,&config).is_err());
}
