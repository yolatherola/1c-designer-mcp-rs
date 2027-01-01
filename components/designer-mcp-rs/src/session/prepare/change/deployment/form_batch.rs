//! A single reviewed managed-form plan on the owned training FileDB.
//! This path cannot accept direct modules, new forms or a repository.
use super::*;

pub(super) const MODE:&str = "rust-managed-form-deployment-v1";

pub(super) struct Form {
    pub(super) operation:String,
    pub(super) fingerprint:String,
    layout:String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Grant {
    mode:String,
    allow_save:bool,
    allow_update:bool,
    change_id:String,
    fingerprint:String,
    bundle_sha256:String,
    profile_sha256:String,
    plan_operation_id:String,
    plan_fingerprint:String,
    members:Vec<Part>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Part {
    object_name:String,
    uuid:String,
    candidate_sha256:String,
    layout_sha256:String,
}

pub(super) fn parse(value:&Value)->Check<Vec<Member>> {
    let g:Grant=serde_json::from_value(value.clone()).map_err(|_|PROFILE)?;
    need(g.mode==MODE && (1..=32).contains(&g.members.len())
        && valid_key(&g.plan_operation_id) && valid_key(&g.change_id) && g.plan_operation_id!=g.change_id
        && [&g.fingerprint,&g.bundle_sha256,&g.profile_sha256,&g.plan_fingerprint]
            .iter().all(|v|hex(v,64))
        && g.allow_save && g.allow_update,PROFILE)?;
    let (mut ids,mut names)=(BTreeSet::new(),BTreeSet::new());
    let mut members=Vec::new();
    for p in g.members {
        let (kind,name)=p.object_name.split_once('.').ok_or(PROFILE)?;
        need((kind=="CommonForm" || name.contains(".Form.")) && preflight::valid_name(kind,name,true)
            && crate::profile::uuid(&p.uuid) && ids.insert(p.uuid.to_lowercase())
            && names.insert(p.object_name.to_lowercase())
            && hex(&p.candidate_sha256,64) && hex(&p.layout_sha256,64),PROFILE)?;
        members.push(Member{object_name:p.object_name,uuid:p.uuid,candidate_sha256:p.candidate_sha256,
            change_id:g.change_id.clone(),fingerprint:g.fingerprint.clone(),
            profile_sha256:g.profile_sha256.clone(),bundle_sha256:g.bundle_sha256.clone(),
            form:Some(Form{operation:g.plan_operation_id.clone(),fingerprint:g.plan_fingerprint.clone(),
                layout:p.layout_sha256})});
    }
    members.sort_by(|a,b|a.object_name.cmp(&b.object_name));
    Ok(members)
}

fn layout(body:&str)->Check<String> {
    Ok(format!("{}/Ext/Form.xml",body.strip_suffix("/Ext/Form/Module.bsl").ok_or(PROFILE)?))
}

impl Form {
    pub(super) fn changes(&self,m:&Member,body:&str,main:&Pins,out:&mut Pins)->Check<()> {
        let before=out.len();
        for (path,new) in [(body.to_string(),&m.candidate_sha256),(layout(body)?,&self.layout)] {
            if main.get(&path).ok_or(PROFILE)?!=new {
                need(out.insert(path,new.clone()).is_none(),PROFILE)?;
            }
        }
        need(out.len()>before,PROFILE)
    }
}

// One selector per form, including when both the layout and the module change.
// A nested selector is the layout. Common forms also need their descriptor.
pub(super) fn import(scopes:&[preflight::Scope],changes:&Pins)->Check<preflight::Import> {
    let mut selectors=BTreeSet::new();
    let mut files=Pins::new();
    let mut selected=Pins::new();
    for scope in scopes {
        let layout=layout(&scope.body)?;
        let mut paths=vec![scope.body.clone(),layout.clone()];
        let selector=if scope.body.starts_with("CommonForms/") {
            let descriptor=format!("{}.xml",layout.strip_suffix("/Ext/Form.xml").ok_or(PROFILE)?);
            paths.push(descriptor.clone());
            descriptor
        } else {
            need(layout.contains("/Forms/"),PROFILE)?;
            layout
        };
        need(selectors.insert(selector),PROFILE)?;
        let count=selected.len();
        for path in paths {
            let old=scope.main.get(&path).ok_or(PROFILE)?;
            let pin=if let Some(new)=changes.get(&path) {
                need(path!=format!("{}.xml",scope.body.strip_suffix("/Ext/Form/Module.bsl").ok_or(PROFILE)?)
                    && old!=new && selected.insert(path.clone(),new.clone()).is_none(),PROFILE)?;
                new
            } else {old};
            need(files.insert(path,pin.clone()).is_none(),PROFILE)?;
        }
        need(selected.len()>count,PROFILE)?;
    }
    need(!selectors.is_empty() && selected==*changes,PROFILE)?;
    Ok(preflight::Import{selectors,files})
}

pub(super) fn inputs(plan:&Plan,root:&Path,mut guards:Vec<File>)->Check<Inputs> {
    let scopes=plan.extended.as_ref().ok_or(INPUT)?;
    let m=&plan.members[0];
    let form=m.form.as_ref().ok_or(INPUT)?;
    let id=m.change_id.as_str();
    let dir=root.join(id);
    let source=dir.join("source");
    let saved=dir.join("saved");
    let out=dir.join("out");
    let folder=out.join(id);
    let manifest=folder.join("bundle.json");
    let profile=dir.join("profile.json");
    let record=format!("{id}.plan.json");
    for path in [&dir,&out,&folder] {guards.push(directory(path)?);}
    for path in [&profile,&manifest,&out.join(&record)] {guards.push(held(path)?);}
    exact_children(root,&[id])?;
    exact_children(&dir,&["profile.json","source","saved","out"])?;
    exact_children(&out,&[&record,id])?;
    exact_children(&folder,&["source","bundle.json"])?;
    let p=pin_json(&profile,&m.profile_sha256)?;
    need(p["mode"]=="plan" && p["sourceRoot"]==json!(source) && p["savedRoot"]==json!(saved)
        && p["output"]==json!({"directory":out,"changeId":id}),INPUT)?;
    let rows=p["members"].as_array().ok_or(INPUT)?;
    need(rows.len()==plan.members.len() && scopes.len()==rows.len(),INPUT)?;
    let mut original=plan.selection.files.clone();
    for (member,scope) in plan.members.iter().zip(scopes) {
        let row=rows.iter().find(|r|r["objectName"]==member.object_name).ok_or(INPUT)?;
        need(row["uuid"]==member.uuid && row["candidateModuleSha256"]==member.candidate_sha256
            && row["candidateFormSha256"]==member.form.as_ref().ok_or(INPUT)?.layout,INPUT)?;
        for (path,pin) in &scope.references {
            need(original.insert(path.clone(),pin.clone()).is_none_or(|old|old==*pin),INPUT)?;
        }
    }
    let mut candidate=original.clone();
    candidate.extend(plan.expected.clone());
    let mut payload=plan.selection.files.clone();
    payload.extend(plan.expected.clone());
    preflight::lock_tree(&saved,&original,&mut guards)?;
    preflight::lock_tree(&source,&candidate,&mut guards)?;
    preflight::lock_tree(&folder.join("source"),&payload,&mut guards)?;
    let reader=crate::template::forms::Reader::open(&["--review-managed-forms".into(),
        profile.into_os_string(),"--sha256".into(),m.profile_sha256.clone().into()])?;
    let reply=reader.call("prepare_forms_from_plan",json!({"baselineRoot":saved,
        "planOperationId":form.operation,"fingerprint":form.fingerprint}))?;
    let change=&reply["change"];
    let names=plan.members.iter().map(|m|&m.object_name).collect::<Vec<_>>();
    need(reply["prepared"]==true && reply["writeAuthorized"]==false
        && change["kind"]=="managed-form-batch" && change["status"]=="verified"
        && change["reviewOnly"]==true && change["writeAuthorized"]==false
        && change["changeId"]==id && change["captureObjects"]==json!(names)
        && change["changedObjects"]==json!(names) && change["bundlePath"]==json!(manifest)
        && change["fingerprint"]==m.fingerprint && change["bundleSha256"]==m.bundle_sha256,INPUT)?;
    let mut bodies=BTreeMap::new();
    for (path,pin) in &payload {
        if path.ends_with("/Ext/Form/Module.bsl") || plan.expected.contains_key(path) {
            bodies.insert(path.clone(),pinned(&folder.join("source").join(path),pin,M)?);
        }
    }
    Ok(Inputs{bodies,_files:guards})
}
