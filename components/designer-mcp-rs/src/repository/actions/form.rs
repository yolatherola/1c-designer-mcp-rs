//! Existing managed report form. A free parent is evidence, never a write target.
use super::*;
use crate::storage::repository::history::report::{FORM, REPORT};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(in crate::repository) struct Form {
    pub(in crate::repository) report: String,
    pub(in crate::repository) name: String,
    pub(super) reviewed_plan: Option<review::Review>,
    pub(in crate::repository) initial_pack: [String; 2],
}

impl Form {
    pub(super) fn files(&self) -> [String; 3] {
        let stem = format!("Reports/{}/Forms/{}", self.report, self.name);
        [format!("{stem}.xml"), format!("{stem}/Ext/Form.xml"),
            format!("{stem}/Ext/Form/Module.bsl")]
    }

    pub(super) fn validate(&self, plan: &Plan, p: &Settings) -> Check<()> {
        if let Some(review)=&self.reviewed_plan {review.validate(plan)?;}
        need(identifier(&self.report) && identifier(&self.name)
            && hex(&self.initial_pack[0],40) && hex(&self.initial_pack[1],64)
            && p.targets[0].class_uuid == FORM && p.targets[1].class_uuid == REPORT
            && plan.module.is_empty() && plan.document.is_empty()
            && plan.baseline.len() == 3 && self.files().iter().all(|n|
                plan.baseline.get(n).is_some_and(|pin| hex(pin,64))), SCOPE)
    }

    pub(super) fn selector(&self, write: bool) -> String {
        let object = format!("Report.{}.Form.{}", self.report, self.name);
        if write {
            format!("\u{feff}<?xml version=\"1.0\"?><Objects xmlns=\"http://v8.1c.ru/8.3/config/objects\" version=\"1.0\"><Object fullName=\"{object}\" includeChildObjects=\"false\"/></Objects>")
        } else {
            format!("\u{feff}{object}\r\n")
        }
    }

    pub(super) fn verify(&self, dir: &Path, plan: &Plan, p: &Settings) -> Check<()> {
        let [descriptor, _, _] = self.files();
        let data = pinned(&dir.join(&descriptor), &plan.baseline[&descriptor], 1048576)?;
        self.managed(&data, &p.targets[0].object_uuid)
    }

    fn managed(&self, data: &[u8], id: &str) -> Check<()> {
        identity(data, "Form", &self.name, id)?;
        let xml = std::str::from_utf8(data).map_err(|_| SOURCE)?;
        let doc = roxmltree::Document::parse(xml).map_err(|_| SOURCE)?;
        let ns = "http://v8.1c.ru/8.3/MDClasses";
        let props = doc.root_element().first_element_child().ok_or(SOURCE)?
            .children().find(|n| n.has_tag_name((ns,"Properties"))).ok_or(SOURCE)?;
        let mut types = props.children().filter(|n| n.has_tag_name((ns,"FormType")));
        let kind = types.next().ok_or(SOURCE)?;
        need(types.next().is_none() && kind.first_element_child().is_none()
            && kind.text()==Some("Managed"), SOURCE)
    }
}

impl Plan {
    pub(super) fn control_state(&self) -> &'static str {
        if self.managed_report_form.is_some() { "free" } else { "owned" }
    }
    pub(super) fn load_files(&self) -> [String; 2] {
        if let Some(form) = &self.managed_report_form {
            let [_, layout, body] = form.files();
            [layout, body]
        } else {
            let [descriptor, body, ..] = paths(&self.module, &self.document);
            [descriptor, body]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> (Plan, Settings) {
        let p: Settings = serde_json::from_value(json!({
            "root":"test","platformExe":"1cv8.exe","ownerSha256":"","labSha256":"",
            "fixtureSha256":"","client":"database","rootUuid":"root","databaseId":[1,1],
            "repositoryId":[1,2],"actorSha256":"a".repeat(64),"targets":[
                {"objectUuid":"child","classUuid":FORM,"version":1},
                {"objectUuid":"parent","classUuid":REPORT,"version":1}]
        })).unwrap();
        let mut a:Plan = serde_json::from_value(json!({
            "login":"First","managedReportForm":{"report":"Income","name":"Main",
                "initialPack":["1".repeat(40),"2".repeat(64)]},
            "lockId":"1".repeat(32),"releaseId":"2".repeat(32),"baseline":{}
        })).unwrap();
        a.baseline=a.managed_report_form.as_ref().unwrap().files().into_iter()
            .map(|p|(p,"a".repeat(64))).collect();
        (a,p)
    }

    #[test]
    fn exact_nonrecursive_form_and_free_parent() {
        let (a,p)=plan();
        a.validate(&p).unwrap();
        assert_eq!(a.select(false),"\u{feff}Report.Income.Form.Main\r\n");
        let text=a.select(true);
        let doc=roxmltree::Document::parse(&text).unwrap();
        let objects=doc.root_element().children().filter(|n|n.is_element()).collect::<Vec<_>>();
        assert_eq!(objects.len(),1);
        assert_eq!(objects[0].attribute("fullName"),Some("Report.Income.Form.Main"));
        assert_eq!(objects[0].attribute("includeChildObjects"),Some("false"));
        assert_eq!(a.control_state(),"free");
        assert_eq!(a.load_files(),["Reports/Income/Forms/Main/Ext/Form.xml",
            "Reports/Income/Forms/Main/Ext/Form/Module.bsl"]);
    }

    #[test]
    fn reject_other_owner_types_extra_objects_and_mixed_profiles() {
        let (mut a,mut p)=plan();
        p.targets.swap(0,1);
        assert_eq!(a.validate(&p),Err(SCOPE));
        p.targets.swap(0,1);
        a.baseline.insert("Reports/Income.xml".into(),"f".repeat(64));
        assert_eq!(a.validate(&p),Err(SCOPE));
        a.baseline.remove("Reports/Income.xml");
        a.module="Other".into();
        assert_eq!(a.validate(&p),Err(SCOPE));
        a.module.clear();
        a.managed_report_form.as_mut().unwrap().name="Wrong.Form".into();
        assert_eq!(a.validate(&p),Err(SCOPE));
    }

    #[test]
    fn only_a_managed_form_with_the_right_name_and_id() {
        let (a,_)=plan();
        let form=a.managed_report_form.unwrap();
        let check=|name:&str,id:&str,kind:&str| {
            let xml=format!(r#"<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses"><Form uuid="{id}"><Properties><Name>{name}</Name><FormType>{kind}</FormType></Properties></Form></MetaDataObject>"#);
            form.managed(xml.as_bytes(),"child")
        };
        check("Main","child","Managed").unwrap();
        assert_eq!(check("Other","child","Managed"),Err(SOURCE));
        assert_eq!(check("Main","parent","Managed"),Err(SOURCE));
        assert_eq!(check("Main","child","Ordinary"),Err(SOURCE));
        assert_eq!(check("Main","child","Managed</FormType><FormType>Managed"),Err(SOURCE));
    }

    #[test]
    fn parent_archive_must_be_pinned_and_release_cannot_receive() {
        let (mut a,p)=plan();
        a.managed_report_form.as_mut().unwrap().initial_pack[1]="a".repeat(63);
        assert_eq!(a.validate(&p),Err(SCOPE));
        a.managed_report_form.as_mut().unwrap().initial_pack[1]="a".repeat(64);
        a.managed_report_form.as_mut().unwrap().initial_pack[0]="../index".into();
        assert_eq!(a.validate(&p),Err(SCOPE));
        a.managed_report_form.as_mut().unwrap().initial_pack[0]="b".repeat(40);
        a.validate(&p).unwrap();
        a.receive=Some(serde_json::from_value(json!({
            "login":"Other","getId":"4".repeat(32),"databaseId":[2,1],"actorSha256":"c".repeat(64)
        })).unwrap());
        assert_eq!(a.validate(&p),Err(SCOPE));
    }

    #[test]
    fn managed_get_requires_a_commit_and_complete_initial_resource() {
        let (mut plan, p) = plan();
        plan.release_id.clear();
        plan.change = Some(Change { save_id:"2".repeat(32), commit_id:"3".repeat(32),
            next_sha256:"b".repeat(64), comment:"One form".into() });
        let mut peer = json!({"login":"Other","getId":"4".repeat(32),
            "databaseId":[2,1],"actorSha256":"c".repeat(64)});
        for pin in [Value::Null, json!("d".repeat(63)), json!("z".repeat(64))] {
            peer["initialFormBodySha256"] = pin;
            plan.receive = Some(serde_json::from_value(peer.clone()).unwrap());
            assert_eq!(plan.validate(&p), Err(SCOPE));
        }
        peer["initialFormBodySha256"] = json!("d".repeat(64));
        plan.receive = Some(serde_json::from_value(peer).unwrap());
        plan.validate(&p).unwrap();
        let desc = "e".repeat(64);
        let history = json!({"version":2,"newVersionMembers":["child"],"content":{
            "savedResourcesCompared":true,"storedModuleSha256":"b".repeat(64),
            "savedResources":{"child":desc,"child.0":"f".repeat(64)}}});
        let before = json!({"descriptor":desc,"body":"d".repeat(64),"module":"a".repeat(64)});
        let saved = json!({"descriptor":desc,"body":"f".repeat(64),"module":"b".repeat(64)});
        for after in [false, true] {
            let mut pair = json!({"peerControl":"free","peerBindingVerified":true,
                "database":{"CONFIG":before,"CONFIGSAVE":saved},
                "peer":{"CONFIG":null,"CONFIGSAVE":if after { &saved } else { &before }}});
            if after {
                assert!(plan.verify_clients(&pair, &history, "child", true).is_err());
                pair["peer"]["rootMarkerSha256"] = json!("1".repeat(64));
            }
            plan.verify_clients(&pair, &history, "child", after).unwrap();
            assert!(plan.verify_clients(&pair, &history, "child", !after).is_err());
            for path in ["/peer/CONFIGSAVE/body", "/peer/CONFIGSAVE/descriptor",
                         "/peer/CONFIGSAVE/module", "/peer/CONFIG", "/peerControl",
                         "/database/CONFIG/body", "/database/CONFIGSAVE/body","/peerBindingVerified"] {
                let mut drift = pair.clone();
                *drift.pointer_mut(path).unwrap() = json!("0".repeat(64));
                assert_eq!(plan.verify_clients(&drift, &history, "child", after),
                    Err("REPOSITORY_PAIR_DRIFT"));
            }
            for path in ["/newVersionMembers", "/content/savedResourcesCompared",
                         "/content/storedModuleSha256", "/content/savedResources/child.0"] {
                let mut wrong = history.clone();
                *wrong.pointer_mut(path).unwrap() = Value::Null;
                assert!(plan.verify_clients(&pair, &wrong, "child", after).is_err());
            }
        }
    }

    #[test]
    fn save_changes_only_the_body_and_requires_distinct_receipts() {
        let (mut a,p)=plan();
        a.change=Some(Change{save_id:"2".repeat(32),commit_id:"3".repeat(32),
            next_sha256:"b".repeat(64),comment:"Comment".into()});
        assert_eq!(a.validate(&p),Err(SCOPE));
        a.release_id.clear();
        a.validate(&p).unwrap();
        let next=a.updated().unwrap();
        let diff=next.iter().filter(|(k,v)|a.baseline[*k]!=**v).collect::<Vec<_>>();
        assert_eq!(diff.len(),1);
        assert_eq!(diff[0].0,&a.load_files()[1]);
        a.change.as_mut().unwrap().next_sha256="a".repeat(64);
        assert_eq!(a.validate(&p),Err(SCOPE));
        a.change.as_mut().unwrap().next_sha256="b".repeat(64);
        a.change.as_mut().unwrap().commit_id=a.lock_id.clone();
        assert_eq!(a.validate(&p),Err(SCOPE));
    }

    fn reviewed() -> (Plan,Settings,Value) {
        let (mut a,p)=plan();
        a.release_id.clear();
        a.change=Some(Change{save_id:"2".repeat(32),commit_id:"3".repeat(32),
            next_sha256:"a".repeat(64),comment:"Edit layout".into()});
        a.receive=Some(serde_json::from_value(json!({"login":"Other","getId":"4".repeat(32),
            "databaseId":[2,1],"actorSha256":"c".repeat(64),"initialFormBodySha256":"d".repeat(64)})).unwrap());
        let grant=json!({"planFingerprint":"8".repeat(64),"planOperationId":"5".repeat(32),
            "planSha256":"b".repeat(64),"profileSha256":"b".repeat(64),"changeId":"6".repeat(32),
            "fingerprint":"7".repeat(64),"bundleSha256":"a".repeat(64),
            "layoutSha256":"f".repeat(64),"initialDescriptorSha256":"e".repeat(64)});
        a.managed_report_form.as_mut().unwrap().reviewed_plan=Some(serde_json::from_value(grant.clone()).unwrap());
        (a,p,grant)
    }

    #[test]
    fn layout_only_requires_the_reviewed_fingerprint_and_two_bound_clients() {
        let (mut a,p,grant)=reviewed();
        a.validate(&p).unwrap();
        let [layout,body]=a.load_files();
        let saved=a.updated().unwrap();
        assert_eq!(saved[&layout],"f".repeat(64));
        assert_eq!(saved[&body],a.baseline[&body]);
        for act in [Action::Capture,Action::Save,Action::Commit,Action::Get] {
            let args=act.args(&a,"child",&Value::Null);
            assert_eq!(args["planFingerprint"],grant["planFingerprint"]);
            let schema=action_schema(act.name(),true).unwrap();
            assert!(schema.input_schema["required"].as_array().unwrap().contains(&json!("planFingerprint")));
            assert!(tool(act.name()).unwrap().input_schema["properties"].get("planFingerprint").is_none());
        }
        let mut bad=grant.clone();
        bad["force"]=json!(true);
        assert!(serde_json::from_value::<review::Review>(bad).is_err());
        for (k,v) in [("planOperationId","1".repeat(32)),("changeId","4".repeat(32)),
            ("changeId","5".repeat(32)),("layoutSha256","a".repeat(64)),("planFingerprint","bad".into())] {
            let mut bad=grant.clone();
            bad[k]=json!(v);
            a.managed_report_form.as_mut().unwrap().reviewed_plan=Some(serde_json::from_value(bad).unwrap());
            assert_eq!(a.validate(&p),Err(SCOPE));
        }
        a.managed_report_form.as_mut().unwrap().reviewed_plan=Some(serde_json::from_value(grant).unwrap());
        a.receive=None;
        assert_eq!(a.validate(&p),Err(SCOPE));
    }

    #[test]
    fn a_matching_module_does_not_authorize_another_form_resource() {
        let (a,p,_)=reviewed();
        let reader=Reader{p,path:"test".into(),pin:"0".repeat(64)};
        let job=Job::new(&reader,&a,Action::Save);
        let old=json!({"descriptor":"e".repeat(64),"body":"d".repeat(64),"module":"a".repeat(64)});
        let mut state=json!({"formLayers":{"CONFIG":old,"CONFIGSAVE":null}});
        job.check_layers(&state,false).unwrap();
        assert!(job.check_layers(&state,true).is_err());
        state["formLayers"]["CONFIGSAVE"]=old;
        state["formLayers"]["CONFIGSAVE"]["body"]=json!("9".repeat(64));
        assert!(job.check_layers(&state,false).is_err());
        job.check_layers(&state,true).unwrap();
        for layer in ["CONFIG","CONFIGSAVE"] {
            for field in ["descriptor","module","body"] {
                let mut bad=state.clone();
                bad["formLayers"][layer][field]=Value::Null;
                assert!(job.check_layers(&bad,true).is_err());
            }
        }
        state["formLayers"]["CONFIGSAVE"]["body"]=json!("d".repeat(64));
        assert_eq!(job.check_layers(&state,true),Err(SOURCE));
    }

    #[test]
    fn one_sealed_plan_must_match_owner_baseline_payload_and_exact_tree() {
        let (mut a,mut p,mut g)=reviewed();
        let root=std::env::temp_dir().join(format!("form-{:032x}",windows::core::GUID::new().unwrap().to_u128()));
        p.root=root.clone();
        let parent="00000002-1111-2222-3333-000000000001";
        let child="00000001-1111-2222-3333-000000000001";
        p.targets[0].object_uuid=child.into();
        p.targets[1].object_uuid=parent.into();
        let dir=root.join("repository-plan");
        let (source,saved,out)=(dir.join("source"),dir.join("saved"),dir.join("out"));
        let [descriptor,layout,body]=a.managed_report_form.as_ref().unwrap().files();
        let reference="Reports/Income.xml";
        let ns="http://v8.1c.ru/8.3/MDClasses";
        let meta=format!(r#"<MetaDataObject xmlns="{ns}" version="2.11"><Report uuid="{parent}"><Properties><Name>Income</Name></Properties><ChildObjects><Form>Main</Form></ChildObjects></Report></MetaDataObject>"#);
        let desc=format!(r#"<MetaDataObject xmlns="{ns}" version="2.11"><Form uuid="{child}"><Properties><Name>Main</Name><FormType>Managed</FormType></Properties></Form></MetaDataObject>"#);
        let xml=r#"<Form xmlns="http://v8.1c.ru/8.3/xcf/logform" version="2.11"/>"#;
        let old=b"// old\r\n";
        let new=b"// new\r\n";
        fs::create_dir_all(&out).unwrap();
        for (path,text) in [(&source,new),(&saved,old)] {
            fs::create_dir_all(path.join(&body).parent().unwrap()).unwrap();
            fs::write(path.join(reference),&meta).unwrap();
            fs::write(path.join(&descriptor),&desc).unwrap();
            fs::write(path.join(&layout),xml).unwrap();
            fs::write(path.join(&body),text).unwrap();
        }
        let id="6".repeat(32);
        a.baseline=BTreeMap::from([(descriptor.clone(),sha256(desc.as_bytes())),
            (layout.clone(),sha256(xml.as_bytes())),(body.clone(),sha256(old))]);
        a.change.as_mut().unwrap().next_sha256=sha256(new);
        let profile=json!({"schemaVersion":1,"mode":"plan","planName":"OneForm",
            "sourceRoot":source,"savedRoot":saved,"validationBaseCommit":"d".repeat(40),
            "output":{"directory":out,"changeId":id},"members":[{"objectName":"Report.Income.Form.Main",
            "uuid":child,"parentUuid":parent,"parentSha256":sha256(meta.as_bytes()),
            "descriptorSha256":a.baseline[&descriptor],"savedFormSha256":a.baseline[&layout],
            "candidateFormSha256":a.baseline[&layout],"savedModuleSha256":sha256(old),
            "candidateModuleSha256":sha256(new)}]});
        let path=dir.join("profile.json");
        fs::write(&path,profile.to_string()).unwrap();
        let pin=sha256(profile.to_string().as_bytes());
        let open=||crate::template::forms::Reader::open(&["--managed-forms".into(),
            path.clone().into_os_string(),"--sha256".into(),pin.clone().into()]).unwrap();
        let plan=open().call("plan_change",json!({"gitBase":profile["validationBaseCommit"],
            "name":"OneForm","changedPaths":[body]})).unwrap();
        let freeze=open().call("prepare_forms_from_plan",json!({"baselineRoot":saved,
            "planOperationId":plan["operationId"],"fingerprint":plan["fingerprint"]})).unwrap();
        let record=out.join(format!("{id}.plan.json"));
        g["profileSha256"]=json!(pin);
        g["planSha256"]=json!(sha256(&fs::read(&record).unwrap()));
        g["planOperationId"]=plan["operationId"].clone();
        g["planFingerprint"]=plan["fingerprint"].clone();
        g["fingerprint"]=freeze["change"]["fingerprint"].clone();
        g["bundleSha256"]=freeze["change"]["bundleSha256"].clone();
        g["layoutSha256"]=json!(a.baseline[&layout]);
        a.managed_report_form.as_mut().unwrap().reviewed_plan=Some(serde_json::from_value(g).unwrap());
        a.validate(&p).unwrap();
        let mut guards=vec![];
        a.guard_review(&p,&mut guards).unwrap();
        assert!(fs::write(&record,b"replacement").is_err());
        drop(guards);
        let check=|p:&Settings|a.guard_review(p,&mut vec![]);
        p.targets[1].object_uuid=child.into();
        assert_eq!(check(&p),Err(SOURCE));
        p.targets[1].object_uuid=parent.into();
        for path in [record,saved.join(reference),source.join(&layout),out.join(&id).join("source").join(&body)] {
            let bytes=fs::read(&path).unwrap();
            fs::write(&path,b"drift").unwrap();
            assert_eq!(check(&p),Err(SOURCE));
            fs::write(&path,bytes).unwrap();
        }
        check(&p).unwrap();
        fs::write(source.join("other.xml"),b"x").unwrap();
        assert_eq!(check(&p),Err(SOURCE));
        fs::remove_dir_all(root).unwrap();
    }
}
