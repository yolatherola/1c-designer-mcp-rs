//! Explicit paths, identity checks and v6/v7 fingerprints for XML templates.
use super::{BAD, PROFILE, Package, Profile, valid_name};
use crate::resource::{Check, need};
use designer_mcp::sha256;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub(super) const MAX: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Batch {
    schema_version: u32,
    source_root: PathBuf,
    saved_root: PathBuf,
    members: Vec<Member>,
    output: Option<super::output::Grant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Member {
    object_name: String,
    uuid: String,
    parent_uuid: String,
    template_type: String,
    parent_sha256: String,
    descriptor_sha256: String,
    saved_sha256: String,
    candidate_sha256: String,
}

pub(super) struct Target<'a> {
    pub kind: &'static str,
    pub owner: Option<&'a str>,
    pub name: &'a str,
    pub parent: String,
    pub base: String,
}

impl<'a> Target<'a> {
    pub fn parse(object: &'a str) -> Check<Self> {
        let mut parts = object.split('.');
        let kind = parts.next().ok_or(PROFILE)?;
        let name = parts.next().filter(|s| valid_name(s)).ok_or(PROFILE)?;
        if kind == "CommonTemplate" {
            need(parts.next().is_none(), PROFILE)?;
            return Ok(Self {
                kind: "Configuration", owner: None, name,
                parent: "Configuration.xml".into(),
                base: format!("CommonTemplates/{name}"),
            });
        }
        let (kind, dir) = match kind {
            "Document" => ("Document", "Documents"),
            "Catalog" => ("Catalog", "Catalogs"),
            "Report" => ("Report", "Reports"),
            "InformationRegister" => ("InformationRegister", "InformationRegisters"),
            "DataProcessor" => ("DataProcessor", "DataProcessors"),
            _ => return Err(PROFILE),
        };
        need(parts.next() == Some("Template"), PROFILE)?;
        let leaf = parts.next().filter(|s| valid_name(s)).ok_or(PROFILE)?;
        need(parts.next().is_none(), PROFILE)?;
        Ok(Self {
            kind, owner: Some(name), name: leaf,
            parent: format!("{dir}/{name}.xml"),
            base: format!("{dir}/{name}/Templates/{leaf}"),
        })
    }
}

pub(super) fn profiles(raw: &[u8]) -> Check<(Vec<Profile>, Option<super::output::Grant>)> {
    let batch: Batch = serde_json::from_slice(raw).map_err(|_| PROFILE)?;
    need(batch.schema_version == 1 && (1..=MAX).contains(&batch.members.len()), PROFILE)?;
    let mut list = Vec::new();
    for m in batch.members {
        list.push(Profile {
            schema_version: batch.schema_version,
            source_root: batch.source_root.clone(),
            saved_root: batch.saved_root.clone(),
            object_name: m.object_name,
            uuid: m.uuid,
            parent_uuid: m.parent_uuid,
            template_type: m.template_type,
            parent_sha256: m.parent_sha256,
            descriptor_sha256: m.descriptor_sha256,
            saved_sha256: m.saved_sha256,
            candidate_sha256: m.candidate_sha256,
        });
    }
    // Allowed identifiers are all in the BMP. UTF-8 order agrees with ordinal UTF-16.
    list.sort_unstable_by(|a, b| a.object_name.cmp(&b.object_name));
    validate(&list)?;
    Ok((list, batch.output))
}

fn validate(list: &[Profile]) -> Check<()> {
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut parents = BTreeMap::new();
    let mut owners = BTreeMap::new();
    for m in list {
        m.validate()?;
        let target = Target::parse(&m.object_name)?;
        need(names.insert(m.object_name.to_lowercase()) && ids.insert(&m.uuid), PROFILE)?;
        let identity = (target.parent.as_str(), &m.parent_uuid, &m.parent_sha256);
        let key = target.parent.to_lowercase();
        if let Some((path, id, hash)) = parents.get(&key) {
            need((String::as_str(path), *id, *hash) == identity, PROFILE)?;
        }
        if let Some(path) = owners.get(&m.parent_uuid) {
            need(path == &target.parent, PROFILE)?;
        }
        owners.insert(&m.parent_uuid, target.parent.clone());
        parents.insert(key, (target.parent, &m.parent_uuid, &m.parent_sha256));
    }
    need(ids.iter().all(|id| !owners.contains_key(id)), PROFILE)
}

pub(super) fn members(list: &[Profile]) -> Vec<Value> {
    list.iter().map(|m| json!({"objectName":m.object_name,"uuid":m.uuid,
        "parentUuid":m.parent_uuid,"templateType":m.template_type,
        "expectedGoldTemplateSha256":m.saved_sha256})).collect()
}

pub(super) fn arguments(args: &Value, list: &[Profile]) -> Check<()> {
    let rows = args["members"].as_array().ok_or(BAD)?;
    need(rows.len() == list.len() && args.as_object().is_some_and(|o| o.len() == 2)
        && args["sourceRoot"] == json!(list[0].source_root), BAD)?;
    let mut ordered: Vec<_> = rows.iter().collect();
    ordered.sort_unstable_by_key(|r| r["objectName"].as_str());
    need(ordered.iter().zip(members(list)).all(|(got, wanted)| **got == wanted), BAD)
}

pub(super) fn fingerprint(list: &[Profile], packages: &[Package], batch: bool) -> Check<String> {
    need(list.len() == packages.len() && !list.is_empty(), PROFILE)?;
    let mut fields = vec![if batch { "xml-template-batch-v7" } else { "xml-template-bundle-v6" }];
    for m in list {
        fields.extend([m.object_name.as_str(), &m.uuid, &m.parent_uuid, &m.template_type, &m.saved_sha256]);
    }
    for p in packages {
        for entry in &p.payload {
            for key in ["path", "sha256", "role"] {
                fields.push(entry[key].as_str().ok_or(PROFILE)?);
            }
        }
    }
    Ok(sha256(fields.join("\n").as_bytes()))
}
