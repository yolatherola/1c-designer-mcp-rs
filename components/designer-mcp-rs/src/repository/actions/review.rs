//! Bind the existing report form to one local plan, one capture and one revision.
//! The plan supplies content, never permissions. Each action needs its own grant.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
pub(super) struct Review {
    pub(super) plan_fingerprint: String,
    plan_operation_id: String,
    plan_sha256: String,
    profile_sha256: String,
    change_id: String,
    fingerprint: String,
    bundle_sha256: String,
    pub(super) layout_sha256: String,
    initial_descriptor_sha256: String,
}

impl Plan {
    pub(super) fn review(&self) -> Option<&Review> {
        self.managed_report_form.as_ref()?.reviewed_plan.as_ref()
    }
    pub(in crate::repository) fn saved_resources(&self, sealed:&Value, id:&str)
        -> Check<Option<repository::history::report::ReviewedResources>>
    {
        let Some(review)=self.review() else { return Ok(None); };
        let original=self.receive.as_ref().and_then(|v|v.initial_form_body_sha256.as_ref()).ok_or(SCOPE)?;
        let current=sealed["target"]["history"]["content"]["savedResources"][format!("{id}.0")]
            .as_str().ok_or(SOURCE)?;
        let layout=self.baseline.get(&self.load_files()[0]).ok_or(SCOPE)?;
        need(sealed["formLayers"]["CONFIG"]["body"]==*original
            && sealed["formLayers"]["CONFIGSAVE"]["body"]==current && original!=current,SOURCE)?;
        Ok(Some(repository::history::report::ReviewedResources {
            initial:original.clone(), committed:current.into(), layout_changed:*layout!=review.layout_sha256,
        }))
    }
    pub(super) fn guard_review(&self, p:&Settings, guards:&mut Vec<File>) -> Check<()> {
        if let Some(review)=self.review() {
            review.guard(self,p,guards).map_err(|_|SOURCE)?;
        }
        Ok(())
    }
}

impl Review {
    pub(super) fn validate(&self, plan:&Plan) -> Check<()> {
        let c=plan.change()?;
        let peer=plan.receive.as_ref().ok_or(SCOPE)?;
        let ids=[&plan.lock_id,&c.save_id,&c.commit_id,&peer.get_id];
        need([&self.plan_operation_id,&self.change_id].iter().all(|v|hex(v,32) && !ids.contains(v))
            && self.plan_operation_id!=self.change_id
            && [&self.plan_fingerprint,&self.plan_sha256,&self.profile_sha256,&self.fingerprint,
                &self.bundle_sha256,&self.layout_sha256,&self.initial_descriptor_sha256]
                .iter().all(|v|hex(v,64)),SCOPE)
    }
    pub(super) fn identity(&self)->Value {
        json!({"planOperationId":self.plan_operation_id,"planFingerprint":self.plan_fingerprint,
            "changeId":self.change_id,"fingerprint":self.fingerprint,
            "bundleSha256":self.bundle_sha256,"layoutSha256":self.layout_sha256})
    }
    fn guard(&self, plan:&Plan, p:&Settings, guards:&mut Vec<File>)->Check<()> {
        let form=plan.managed_report_form.as_ref().ok_or(SCOPE)?;
        let root=p.root.join("repository-plan");
        let profile=root.join("profile.json");
        let source=root.join("source");
        let saved=root.join("saved");
        let out=root.join("out");
        let id=&self.change_id;
        let object=format!("Report.{}.Form.{}",form.report,form.name);
        let parent=format!("Reports/{}.xml",form.report);
        let [descriptor,layout,body]=form.files();
        let initial=checked(&profile,&self.profile_sha256)?;
        let row=&initial["members"][0];
        let reference=row["parentSha256"].as_str().ok_or(SOURCE)?;
        need(initial["mode"]=="plan" && initial["savedRoot"]==json!(saved)
            && initial["sourceRoot"]==json!(source)
            && initial["output"]==json!({"directory":out,"changeId":id})
            && initial["members"].as_array().is_some_and(|v|v.len()==1)
            && row["objectName"]==object && row["uuid"]==p.targets[0].object_uuid
            && row["parentUuid"]==p.targets[1].object_uuid && hex(reference,64)
            && row["descriptorSha256"]==plan.baseline[&descriptor]
            && row["savedFormSha256"]==plan.baseline[&layout]
            && row["savedModuleSha256"]==plan.baseline[&body]
            && row["candidateFormSha256"]==self.layout_sha256
            && row["candidateModuleSha256"]==plan.change()?.next_sha256,SOURCE)?;

        let mut files=BTreeMap::from([
            ("profile.json".to_string(),self.profile_sha256.clone()),
            (format!("out/{id}.plan.json"),self.plan_sha256.clone()),
            (format!("out/{id}/bundle.json"),self.bundle_sha256.clone()),
            (format!("saved/{parent}"),reference.to_string()),
            (format!("source/{parent}"),reference.to_string()),
        ]);
        for (name,pin) in &plan.baseline {files.insert(format!("saved/{name}"),pin.clone());}
        for (name,pin) in plan.updated()? {
            files.insert(format!("source/{name}"),pin.clone());
            files.insert(format!("out/{id}/source/{name}"),pin);
        }
        for name in files.keys() {
            let path=root.join(name);
            for dir in path.ancestors().skip(1).take_while(|d| d.starts_with(&root)) {
                guards.push(directory(dir)?);
            }
            guards.push(held(&path)?);
        }
        exact_files(&root,&files)?;
        let reader=crate::template::forms::Reader::open(&["--review-managed-forms".into(),
            profile.into_os_string(),"--sha256".into(),self.profile_sha256.clone().into()])?;
        let result=reader.call("prepare_forms_from_plan",json!({"baselineRoot":saved,
            "planOperationId":self.plan_operation_id,"fingerprint":self.plan_fingerprint}))?;
        let change=&result["change"];
        need(result["prepared"]==true && result["formCount"]==1 && result["writeAuthorized"]==false
            && change["kind"]=="managed-form-batch" && change["status"]=="verified"
            && change["reviewOnly"]==true && change["writeAuthorized"]==false
            && change["bundlePath"]==json!(out.join(id).join("bundle.json"))
            && change["changeId"]==*id && change["bundleSha256"]==self.bundle_sha256
            && change["fingerprint"]==self.fingerprint && change["captureObjects"]==json!([object])
            && change["changedObjects"]==json!([object]),SOURCE)
    }
}

// CONFIG stays at revision one. CONFIGSAVE, when present before the save,
// must still match the whole original form, including its layout.
impl Job<'_> {
    pub(super) fn reviewed_state(&self, record:&mut Value, after:bool) -> Check<()> {
        if self.plan.review().is_none() || self.action==Action::Get {return Ok(());}
        let p=&self.reader.p;
        let paths=self.reader.check()?;
        record["formLayers"]=with_held(receive::exclusive(&paths[0])?,|db|{
            need(database_id(db)?==p.database_id,SOURCE)?;
            let layers=repository::history::report::form_layers(db,&p.root_uuid,
                &p.targets[0].object_uuid,false)?;
            need(database_id(db)?==p.database_id && self.reader.check()?==paths,SOURCE)?;
            Ok(layers)
        })?;
        self.check_layers(record,after)
    }

    pub(super) fn check_layers(&self, record:&Value, after:bool) -> Check<()> {
        let Some(review)=self.plan.review() else {return Ok(())};
        let id=&self.reader.p.targets[0].object_uuid;
        let pin=self.plan.receive.as_ref().and_then(|v|v.initial_form_body_sha256.as_ref()).ok_or(SCOPE)?;
        let old=&self.plan.baseline[&self.plan.load_files()[1]];
        let original=json!({"descriptor":review.initial_descriptor_sha256,"body":pin,"module":old});
        let layers=if self.action==Action::Get {&record["pair"]["database"]}else{&record["formLayers"]};
        need(layers["CONFIG"]==original,SOURCE)?;
        let main=&layers["CONFIGSAVE"];
        if self.action==Action::Capture || self.action==Action::Save && !after {
            return need(main.is_null() || main==&original,SOURCE);
        }
        need(main["descriptor"]==review.initial_descriptor_sha256
            && main["body"].as_str().is_some_and(|v|hex(v,64) && v!=pin)
            && main["module"]==self.plan.change()?.next_sha256,SOURCE)?;
        if self.action==Action::Commit {
            let prior=load(&Action::Save.folder(&self.reader.p.root).join("final.json"))?;
            need(prior["formLayers"]==*layers,SOURCE)?;
        }
        if self.action==Action::Commit && after || self.action==Action::Get {
            let stored=&record["target"]["history"]["content"]["savedResources"];
            need(stored[id]==main["descriptor"] && stored[format!("{id}.0")]==main["body"],SOURCE)?;
        }
        Ok(())
    }
}
