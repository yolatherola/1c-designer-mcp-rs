//! Exact preflight, file dependencies and stored text for synthetic modules.
use super::*;
use crate::template::{forms, resources};

pub(super) const MODE: &str = "rust-module-preflight-v3";

// Resolve the platform import separately from the changed bodies. The old
// profile never admits managed forms. Only dependencies in the verified Main
// selection can enter the extra file set, always with their original hashes.
pub(super) struct Import {
    pub(super) selectors: BTreeSet<String>,
    pub(super) files: Pins,
}

pub(super) fn import(bodies:&Pins, main:&Pins) -> Check<Import> {
    let mut selectors = BTreeSet::new();
    let mut files = bodies.clone();
    for (body,pin) in bodies {
        need(main.get(body).is_some_and(|old|old!=pin),PROFILE)?;
        let selector = if let Some(stem)=body.strip_suffix("/Ext/Form/Module.bsl") {
            let layout = format!("{stem}/Ext/Form.xml");
            let descriptor = format!("{stem}.xml");
            let owner = main.get(&descriptor).ok_or(PROFILE)?;
            need(files.insert(layout.clone(),main.get(&layout).ok_or(PROFILE)?.clone()).is_none(),PROFILE)?;
            if stem.starts_with("CommonForms/") {
                need(files.insert(descriptor.clone(),owner.clone()).is_none(),PROFILE)?;
                descriptor
            } else {
                need(stem.contains("/Forms/"),PROFILE)?;
                layout
            }
        } else {
            need(body.ends_with("/Ext/Module.bsl") || body.ends_with("/Ext/ObjectModule.bsl")
                || body.ends_with("/Ext/Form.bin"),PROFILE)?;
            body.clone()
        };
        need(selectors.insert(selector),PROFILE)?;
    }
    need(!selectors.is_empty() && selectors.len()==bodies.len(),PROFILE)?;
    Ok(Import{selectors,files})
}

// The exported managed BSL file carries a UTF-8 BOM outside the stored text.
// Ordinary modules are a named stream, not the entire Form.bin container.
pub(super) fn stored_bytes(path:&str, data:&[u8]) -> Check<Vec<u8>> {
    if path.ends_with("/Ext/Form.bin") {
        crate::resource::ordinary_module(data)
    } else if path.ends_with("/Ext/Form/Module.bsl") {
        Ok(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data).to_vec())
    } else {
        Ok(data.to_vec())
    }
}

pub(super) fn valid_name(kind: &str, name: &str, extended: bool) -> bool {
    let ident = |s: &str| (1..=128).contains(&s.chars().count())
        && s.chars().all(|c| c.is_alphanumeric() || c == '_');
    if extended && matches!(kind,"Document"|"Report"|"DataProcessor") {
        if let Some((owner,form)) = name.split_once(".Form.") {
            return ident(owner) && ident(form);
        }
    }
    ident(name) && (matches!(kind,"CommonModule"|"Document")
        || (extended && matches!(kind,"Report"|"DataProcessor"|"CommonForm"|"WebService")))
}

#[derive(PartialEq,Eq)]
enum Kind { Bsl, Managed, Resource }

pub(super) struct Scope {
    kind: Kind,
    pub(super) body: String,
    pub(super) main: Pins,
    pub(super) references: Pins,
}

// The requested Main set, the sealed reference descriptors, and the payload
// are deliberately distinct. A parent is selected only by its own request.
pub(super) fn scopes(members:&[Member], selected:&Pins, baseline:&Pins, seed:&Pins)
    -> Check<Vec<Scope>>
{
    let mut union = Pins::new();
    let mut scopes = Vec::new();
    for m in members {
        let (top,name) = m.object_name.split_once('.').ok_or(PROFILE)?;
        need(valid_name(top,name,true),PROFILE)?;
        let stem = format!("{top}s/{}",name.replace(".Form.","/Forms/"));
        let xml = format!("{stem}.xml");
        let nested = name.split_once(".Form.");
        let form = nested.is_some() || top=="CommonForm";
        let service = top=="WebService";
        let layout = format!("{stem}/Ext/Form.xml");
        let (kind,body) = if form && baseline.contains_key(&layout) {
            (Kind::Managed,format!("{stem}/Ext/Form/Module.bsl"))
        } else if form {
            (Kind::Resource,format!("{stem}/Ext/Form.bin"))
        } else if service {
            (Kind::Resource,format!("{stem}/Ext/Module.bsl"))
        } else {
            (Kind::Bsl,m.paths()?.body)
        };
        let mut main = Pins::new();
        let mut references = Pins::new();
        let mut paths = vec![xml,body.clone()];
        if form {
            let bin = format!("{stem}/Ext/Form.bin");
            let module = format!("{stem}/Ext/Form/Module.bsl");
            need(baseline.contains_key(&module)==(kind==Kind::Managed)
                && baseline.contains_key(&bin)==(kind==Kind::Resource),PROFILE)?;
            if kind==Kind::Managed {paths.push(layout);}
            if let Some((owner,_)) = nested {
                let parent = format!("{top}s/{owner}.xml");
                references.insert(parent.clone(),baseline.get(&parent).ok_or(PROFILE)?.clone());
            }
        }
        if kind==Kind::Resource || top=="CommonForm" {
            let config = "Configuration.xml";
            references.insert(config.into(),seed.get(config).ok_or(PROFILE)?.clone());
        }
        for path in paths {
            let hash = baseline.get(&path).ok_or(PROFILE)?;
            need(union.insert(path.clone(),hash.clone()).is_none(),PROFILE)?;
            main.insert(path,hash.clone());
        }
        if let Some(form) = &m.form {
            need(kind==Kind::Managed,PROFILE)?;
            form.changes(m,&body,&main,&mut Pins::new())?;
        } else {
            need(main.get(&body).is_some_and(|h|h!=&m.candidate_sha256),PROFILE)?;
        }
        scopes.push(Scope{kind,body,main,references});
    }
    need(!scopes.is_empty() && &union==selected,PROFILE)?;
    Ok(scopes)
}

pub(super) fn lock_tree(dir:&Path, files:&Pins, guards:&mut Vec<File>) -> Check<()> {
    for name in files.keys() {
        let path = dir.join(name);
        for ancestor in path.ancestors().skip(1).take_while(|p|p.starts_with(dir)) {
            guards.push(directory(ancestor)?);
        }
        guards.push(held(&path)?);
    }
    exact_files(dir,files)
}

impl Scope {
    pub(super) fn verify(&self, m:&Member, root:&Path, guards:&mut Vec<File>) -> Check<Vec<u8>> {
        if self.kind==Kind::Bsl {
            return m.verify(root,&self.main,guards);
        }
        let dir = root.join(&m.change_id);
        let source = dir.join("source");
        let saved = dir.join("saved");
        let output = dir.join("out");
        let folder = output.join(&m.change_id);
        let sealed = folder.join("source");
        let manifest = folder.join("bundle.json");
        let profile = dir.join("profile.json");
        for path in [&dir,&output,&folder] {guards.push(directory(path)?);}
        guards.push(held(&profile)?);
        guards.push(held(&manifest)?);
        exact_children(&dir,&["source","saved","out","profile.json"])?;
        exact_children(&output,&[&m.change_id])?;
        exact_children(&folder,&["source","bundle.json"])?;
        let p = pin_json(&profile,&m.profile_sha256)?;
        let rows = p["members"].as_array().ok_or(INPUT)?;
        need(rows.len()==1 && p["mode"]=="single"
            && p["sourceRoot"]==json!(source) && p["savedRoot"]==json!(saved)
            && p["output"]==json!({"directory":output,"changeId":m.change_id}),INPUT)?;
        let row = &rows[0];
        need(row["objectName"]==m.object_name && row["uuid"]==m.uuid,INPUT)?;
        let mut originals = self.main.clone();
        originals.extend(self.references.clone());
        lock_tree(&saved,&originals,guards)?;
        let mut replacement = self.main.clone();
        replacement.insert(self.body.clone(),m.candidate_sha256.clone());
        let args = ["".into(),profile.into_os_string(),"--sha256".into(),m.profile_sha256.clone().into()];
        let reply = if self.kind==Kind::Managed {
            let mut candidates = replacement.clone();
            candidates.extend(self.references.clone());
            lock_tree(&source,&candidates,guards)?;
            lock_tree(&sealed,&replacement,guards)?;
            let mut args = args;
            args[0] = "--review-managed-forms".into();
            let reader = forms::Reader::open(&args)?;
            reader.call("prepare_form_change",json!({"sourceRoot":source,"objectName":m.object_name,
                "expectedUuid":m.uuid,"expectedParentUuid":row["parentUuid"],
                "expectedGoldModuleSha256":row["savedModuleSha256"],
                "expectedGoldFormSha256":row["savedFormSha256"]}))?
        } else {
            let candidate = field(row,"candidateModuleSha256")?;
            lock_tree(&source,&Pins::from([(format!("{}.bsl",m.uuid),candidate.into())]),guards)?;
            lock_tree(&sealed,&Pins::from([(self.body.clone(),m.candidate_sha256.clone())]),guards)?;
            let mut args = args;
            args[0] = "--review-resource-modules".into();
            let reader = resources::Reader::open(&args)?;
            reader.call("prepare_resource_module_change",json!({"sourceRoot":source,
                "configurationUuid":p["configurationUuid"],"objectName":m.object_name,
                "uuid":m.uuid,"parentUuid":row["parentUuid"],"savedFileSha256":row["savedFileSha256"],
                "savedModuleSha256":row["savedModuleSha256"],"candidateModuleSha256":candidate}))?
        };
        need(reply["status"]=="verified" && reply["reviewOnly"]==true
            && reply["writeAuthorized"]==false && reply["bundlePath"]==json!(manifest)
            && reply["fingerprint"]==m.fingerprint && reply["changeId"]==m.change_id
            && reply["bundleSha256"]==m.bundle_sha256
            && reply["changedObjects"]==json!([m.object_name])
            && reply["captureObjects"]==json!([m.object_name]),INPUT)?;
        let bytes = pinned(&sealed.join(&self.body),&m.candidate_sha256,M)?;
        if self.kind==Kind::Managed {
            let text = |b:&[u8]| -> Check<String> {
                let s = crate::resource::utf8(b)?.replace("\r\n","\n");
                need(!s.trim().is_empty() && !s.contains(['\r','\0','\u{feff}']),INPUT)?;
                Ok(s)
            };
            let old = pinned(&saved.join(&self.body),self.main.get(&self.body).ok_or(INPUT)?,M)?;
            let bom = b"\xef\xbb\xbf";
            need(old.starts_with(bom)==bytes.starts_with(bom) && text(&old)?!=text(&bytes)?,INPUT)?;
        }
        Ok(bytes)
    }
}
