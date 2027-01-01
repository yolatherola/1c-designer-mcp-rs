//! Prepare existing BSL modules from two pinned local snapshots. No 1C session.
use super::{Package, SIZE, hex, local, locked, output, pinned, uuid, valid_name, xml};
use super::capabilities::{self, Family};
use crate::{resource::{Check, need}, session::prepare::directory};
use designer_mcp::sha256;
use rmcp::model::{Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeSet, ffi::OsString, fs::File, path::PathBuf, sync::Mutex};

const PROFILE: &str = "MODULE_PACKAGE_PROFILE";
const ARGS: &str = "MODULE_PACKAGE_ARGUMENTS";
const DRIFT: &str = "MODULE_PACKAGE_DRIFT";
pub(super) const COMMON: &str = "prepare_change";
pub(super) const COMMON_BATCH: &str = "prepare_module_batch";
pub(super) const OBJECT: &str = "prepare_object_module_change";
pub(super) const OBJECT_BATCH: &str = "prepare_object_module_batch";
pub(super) const BSL: &str = "prepare_bsl_module_change";
pub(super) const BSL_BATCH: &str = "prepare_bsl_module_batch";
// The FileDB tool catalog already contributes the common module single.
pub const ADDITIONAL: [&str; 5] = [COMMON_BATCH, OBJECT, OBJECT_BATCH, BSL, BSL_BATCH];

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Profile {
    schema_version: u32,
    mode: String,
    component: String,
    source_root: PathBuf,
    saved_root: PathBuf,
    members: Vec<Member>,
    output: output::Grant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Member {
    object_name: String,
    uuid: String,
    descriptor_sha256: String,
    saved_sha256: String,
    candidate_sha256: String,
}

struct Target {
    kind: &'static str,
    base: String,
    module: String,
}

impl Member {
    fn target(&self, component: &str) -> Check<Target> {
        let (kind, name) = self.object_name.split_once('.').ok_or(PROFILE)?;
        need(valid_name(name) && uuid(&self.uuid) && self.saved_sha256 != self.candidate_sha256
            && [&self.descriptor_sha256, &self.saved_sha256, &self.candidate_sha256]
                .iter().all(|v| hex(v, 64)), PROFILE)?;
        let spec = Family::find(component).ok_or(PROFILE)?;
        let (kind, dir) = capabilities::owner(kind, spec.kinds).ok_or(PROFILE)?;
        let base = format!("{dir}/{name}");
        Ok(Target { kind, module: format!("{base}/Ext/{}",spec.file), base })
    }

    fn row(&self) -> Value {
        json!({"objectName":self.object_name, "uuid":self.uuid,
            "expectedGoldModuleSha256":self.saved_sha256})
    }
}

pub struct Reader {
    path: PathBuf,
    pin: String,
    source: PathBuf,
    saved: PathBuf,
    spec: &'static Family,
    component: String,
    batch: bool,
    items: Vec<(Member, Target)>,
    out: output::Destination,
    ready: Mutex<bool>,
}

impl Reader {
    pub fn open(args: &[OsString]) -> Check<Self> {
        need(args.len() == 4 && args[2] == "--sha256", PROFILE)?;
        let review = args[0] == "--review-bsl-modules";
        need(review || args[0] == "--bsl-modules", PROFILE)?;
        let path = PathBuf::from(&args[1]);
        let pin = args[3].to_str().ok_or(PROFILE)?.to_string();
        need(hex(&pin, 64), PROFILE)?;
        let mut p: Profile = serde_json::from_slice(&pinned(&path, &pin, 65536)?).map_err(|_| PROFILE)?;
        let batch = p.mode == "batch";
        need(p.schema_version == 1 && (1..=super::batch::MAX).contains(&p.members.len())
            && (batch || (p.mode == "single" && p.members.len() == 1)), PROFILE)?;
        let spec = Family::find(&p.component).ok_or(PROFILE)?;
        let mut names = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut items = Vec::new();
        p.members.sort_unstable_by(|a,b| a.object_name.cmp(&b.object_name));
        for m in p.members {
            need(names.insert(m.object_name.to_lowercase()) && ids.insert(m.uuid.clone()), PROFILE)?;
            let target = m.target(&p.component)?;
            items.push((m, target));
        }
        local(&p.source_root)?;
        local(&p.saved_root)?;
        let source = p.source_root;
        let saved = p.saved_root;
        need(source != saved, PROFILE)?;
        let out = output::Destination::for_roots(p.output, &source, &saved, review)?;
        Ok(Self { path, pin, source, saved, spec, component:p.component, batch, items,
            out, ready:Mutex::new(false) })
    }

    pub fn primary(&self) -> &'static str {
        if self.batch { self.spec.batch } else { self.spec.single }
    }

    pub fn status(&self) -> Value {
        json!({"offline":true,"component":self.component,"members":self.items.len(),
            "reviewOnly":self.out.review,"localBundleCreation":!self.out.review,"writeAuthorized":false})
    }

    fn explicit(&self, name: &str) -> bool {
        name == if self.batch { BSL_BATCH } else { BSL } && self.spec.name != "common-module"
    }

    pub fn tool(&self, name: &str) -> Option<Tool> {
        if name != self.primary() && !self.explicit(name) {
            return None;
        }
        let text = json!({"type":"string","minLength":1});
        let digest = json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
        let mut props = json!({"sourceRoot":text});
        if self.batch {
            props["members"] = json!({"type":"array","minItems":1,"maxItems":super::batch::MAX,
                "items":{"type":"object","properties":{"objectName":text,"uuid":text,
                "expectedGoldModuleSha256":digest},"additionalProperties":false,
                "required":["objectName","uuid","expectedGoldModuleSha256"]}});
        } else {
            props["objectName"] = text.clone();
            props["expectedUuid"] = text;
            props["expectedGoldModuleSha256"] = digest;
        }
        if self.explicit(name) {
            props["component"] = json!({"type":"string","const":self.component});
        }
        let required = props.as_object()?.keys().collect::<Vec<_>>();
        let schema = json!({"type":"object","properties":props,"required":required,"additionalProperties":false});
        let help = if self.out.review { "Verify a sealed local BSL bundle. No repair or 1C access." }
            else { "Create a single local BSL bundle from pinned snapshots. No capture, save or 1C access." };
        Some(Tool::new(name.to_owned(), help, schema.as_object()?.clone()).with_annotations(
            ToolAnnotations::new().read_only(self.out.review).destructive(false)
                .idempotent(self.out.review).open_world(false)))
    }

    fn arguments(&self, name: &str, mut args: Value) -> Check<()> {
        need(name == self.primary() || self.explicit(name), ARGS)?;
        let m = &self.items[0].0;
        let mut expected = if self.batch {
            let rows = args.get_mut("members").and_then(Value::as_array_mut).ok_or(ARGS)?;
            need(rows.len() == self.items.len(), ARGS)?;
            rows.sort_unstable_by(|a,b| a["objectName"].as_str().cmp(&b["objectName"].as_str()));
            json!({"sourceRoot":self.source,"members":self.items.iter().map(|(m,_)|m.row()).collect::<Vec<_>>()})
        } else {
            json!({"sourceRoot":self.source,"objectName":m.object_name,"expectedUuid":m.uuid,
                "expectedGoldModuleSha256":m.saved_sha256})
        };
        if self.explicit(name) {
            expected["component"] = json!(self.component);
        }
        need(args == expected, ARGS)
    }

    fn packages(&self, held: &mut Vec<File>) -> Check<Vec<Package>> {
        let mut dirs = BTreeSet::new();
        output::protect(&mut dirs, self.path.parent().ok_or(DRIFT)?)?;
        for (_, target) in &self.items {
            for root in [&self.source, &self.saved] {
                output::protect(&mut dirs, &root.join(&target.base).join("Ext"))?;
            }
        }
        for dir in dirs {
            held.push(directory(&dir)?);
        }
        locked(&self.path, &self.pin, 65536, held)?;
        let mut result = Vec::new();
        for (m, target) in &self.items {
            let path = format!("{}.xml", target.base);
            let name = m.object_name.split_once('.').ok_or(PROFILE)?.1;
            let descriptor = locked(&self.source.join(&path), &m.descriptor_sha256, SIZE, held)?;
            let previous = locked(&self.saved.join(&path), &m.descriptor_sha256, SIZE, held)?;
            need(descriptor == previous, DRIFT)?;
            xml::module(&descriptor, target.kind, &m.uuid, name)?;
            let old = locked(&self.saved.join(&target.module), &m.saved_sha256, SIZE, held)?;
            let body = locked(&self.source.join(&target.module), &m.candidate_sha256, SIZE, held)?;
            for data in [&old, &body] {
                let text = std::str::from_utf8(data).map_err(|_| DRIFT)?;
                need(!text.contains('\0'), DRIFT)?;
            }
            if self.spec.name == "common-module" {
                let text = std::str::from_utf8(&body).map_err(|_| DRIFT)?;
                need(!text.trim_matches('\u{feff}').trim().is_empty(), DRIFT)?;
            }
            result.push(Package { descriptor, body, payload:[
                json!({"path":path,"role":"addressing-descriptor","sha256":m.descriptor_sha256}),
                json!({"path":target.module,"role":"changed-module","sha256":m.candidate_sha256}),
            ]});
        }
        Ok(result)
    }

    fn manifest(&self, packages: &[Package]) -> Check<(Value, Value)> {
        let (first, target) = &self.items[0];
        let extended = matches!(self.spec.name, "manager-module" | "recordset-module");
        let (version, kind, object) = if self.batch {
            (if extended { 2 } else { 1 }, format!("{}-batch", self.spec.name),
                format!("{}Batch.{}", self.component, self.out.change))
        } else if self.spec.name == "common-module" {
            (1, self.spec.name.to_owned(), first.object_name.clone())
        } else {
            (if extended { 4 } else { 3 }, format!("{}-{}", target.kind.to_ascii_lowercase(), self.spec.name),
                first.object_name.clone())
        };
        let header = if self.batch { format!("{kind}-v{version}") } else { format!("{kind}-bundle-v{version}") };
        let mut fields = vec![header.as_str()];
        for (m, _) in &self.items {
            fields.extend([m.object_name.as_str(), &m.uuid, &m.saved_sha256]);
        }
        let payload = packages.iter().flat_map(|p| &p.payload).collect::<Vec<_>>();
        for row in &payload {
            for key in ["path", "sha256", "role"] {
                fields.push(row[key].as_str().ok_or(PROFILE)?);
            }
        }
        let fingerprint = sha256(fields.join("\n").as_bytes());
        let names = self.items.iter().map(|(m,_)| &m.object_name).collect::<Vec<_>>();
        let mut manifest = json!({"schemaVersion":version,"sourceRoot":self.source,
            "changeId":self.out.change,"fingerprint":fingerprint,"payload":payload});
        if self.batch {
            manifest["members"] = json!(self.items.iter().map(|(m,_)| m.row()).collect::<Vec<_>>());
        } else {
            manifest["objectName"] = json!(object);
            manifest["uuid"] = json!(first.uuid);
            manifest["expectedGoldModuleSha256"] = json!(first.saved_sha256);
            manifest["changedObjects"] = json!(names);
            manifest["captureObjects"] = json!(names);
        }
        if extended {
            manifest["moduleFamily"] = json!(self.spec.name);
        }
        let reply = json!({"status":"prepared","kind":kind,"schemaVersion":version,
            "objectName":object,"sourceRoot":self.source,"changeId":self.out.change,
            "bundlePath":self.out.manifest_path(),"fingerprint":fingerprint,
            "payload":payload,"changedObjects":names,"captureObjects":names,
            "sourceFiles":self.items.iter().map(|(_,t)| &t.module).collect::<Vec<_>>(),
            "baselineVerified":false,"sourceDomain":"localSnapshots",
            "writeAuthorized":false,"configurationWrites":0});
        Ok((manifest, reply))
    }

    pub fn call(&self, name: &str, args: Value) -> Check<Value> {
        self.arguments(name, args)?;
        let mut ready = self.ready.try_lock().map_err(|_| "MODULE_PACKAGE_BUSY")?;
        let mut held = Vec::new();
        let packages = self.packages(&mut held).map_err(|_| DRIFT)?;
        let (manifest, mut reply) = self.manifest(&packages)?;
        self.out.finish_manifest(&mut reply, &packages, *ready, &manifest).map_err(|code| match code {
            "TEMPLATE_DESTINATION_UNAVAILABLE" => "MODULE_PACKAGE_DESTINATION_UNAVAILABLE",
            "TEMPLATE_BUNDLE_MISMATCH" => "MODULE_PACKAGE_MISMATCH",
            _ => "MODULE_PACKAGE_OUTCOME_UNKNOWN",
        })?;
        *ready = true;
        Ok(reply)
    }
}

#[test]
fn advertised_components_resolve_only_existing_module_paths() {
    let catalogue = capabilities::catalogue();
    let reg = &catalogue["registry"];
    let mut accepted = 0;
    for (family, component) in [("common-module","CommonModule"),("object-module","ObjectModule"),
        ("manager-module","ManagerModule"),("recordset-module","RecordSetModule")] {
        let entry = &reg["families"][family];
        assert_eq!(entry["profileComponent"],component);
        for (kind, info) in reg["types"].as_object().unwrap() {
            let member = Member {
                object_name:format!("{kind}.Example"),
                uuid:"11223344-5566-7788-99aa-bbccddeeff00".into(),
                descriptor_sha256:"1".repeat(64), saved_sha256:"2".repeat(64),
                candidate_sha256:"3".repeat(64),
            };
            let target = member.target(component);
            assert_eq!(target.is_ok(),entry["types"].as_array().unwrap().iter().any(|k| k == kind));
            if let Ok(target) = target {
                let expected = entry["module"].as_str().unwrap()
                    .replace("{directory}",info["directory"].as_str().unwrap()).replace("{name}","Example");
                assert_eq!(target.module,expected);
                accepted += 1;
            }
        }
    }
    assert_eq!(accepted,8);
}
