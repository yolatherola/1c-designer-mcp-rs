//! Offline preparation of existing XML templates. No import or capture.
mod batch;
pub(crate) mod capabilities;
pub(crate) mod modules;
pub(crate) mod forms;
pub(crate) mod nested;
pub(crate) mod descriptor;
pub(crate) mod resources;
mod output;
mod xml;
use crate::{
    profile::{hex, local, pinned, single_file, uuid},
    resource::{Check, need},
};
use designer_mcp::sha256;
use rmcp::model::{Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{ffi::OsString, path::PathBuf, sync::Mutex};

pub const PREPARE: &str = "prepare_template_change";
const PLAN: &str = "prepare_report_template_deployment";
const BATCH: &str = "prepare_template_batch_change";
pub const TOOLS: [&str; 3] = [PREPARE, PLAN, BATCH];
const PROFILE: &str = "TEMPLATE_PROFILE_REJECTED";
const BAD: &str = "TEMPLATE_ARGUMENTS_REJECTED";
const DRIFT: &str = "TEMPLATE_SOURCE_DRIFT";
const SIZE: u64 = 2 * 1024 * 1024;

fn tool(name: &str, writes: bool) -> Option<Tool> {
    let digest = json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
    let key = json!({"type":"string","pattern":"^[a-f0-9]{32}$"});
    let text = json!({"type":"string","minLength":1});
    let (name, description, props) = match name {
        PREPARE => (PREPARE, "Freeze one pinned XML template in this process only. No database or repository access.",
            json!({"sourceRoot":text,"objectName":text,"expectedUuid":text,"expectedParentUuid":text,
                "expectedTemplateType":{"type":"string","enum":capabilities::CONTENT},
                "expectedGoldTemplateSha256":digest})),
        BATCH => {
            let item = json!({"type":"object","additionalProperties":false,
                "properties":{"objectName":text,"uuid":text,"parentUuid":text,
                    "templateType":{"type":"string","enum":capabilities::CONTENT},
                    "expectedGoldTemplateSha256":digest},
                "required":["objectName","uuid","parentUuid","templateType","expectedGoldTemplateSha256"]});
            let description = if writes {
                "Create one new local XML bundle in the pinned output directory. Never replace or import."
            } else {
                "Verify 1 to 32 existing XML templates together. No database, file writes or repository access."
            };
            (BATCH, description,
                json!({"sourceRoot":text,"members":{"type":"array","minItems":1,"maxItems":batch::MAX,"items":item}}))
        }
        PLAN => (PLAN, "Recheck the sealed report template and both local snapshots. Return a read-only plan without granting or applying anything.",
            json!({"requestKey":key,"changeId":key,"fingerprint":digest})),
        _ => return None,
    };
    let required = props.as_object()?.keys().collect::<Vec<_>>();
    let schema = json!({"type":"object","properties":props,"required":required,"additionalProperties":false});
    Some(Tool::new(name, description, schema.as_object()?.clone()).with_annotations(
        ToolAnnotations::new().read_only(!writes).destructive(false).idempotent(!writes).open_world(false),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Profile {
    schema_version: u32,
    source_root: PathBuf,
    saved_root: PathBuf,
    object_name: String,
    uuid: String,
    parent_uuid: String,
    template_type: String,
    parent_sha256: String,
    descriptor_sha256: String,
    saved_sha256: String,
    candidate_sha256: String,
}

struct Package {
    descriptor: Vec<u8>,
    body: Vec<u8>,
    payload: [Value; 2],
}

#[derive(PartialEq, Eq)]
enum Mode {
    Report,
    Single,
    Batch,
}

pub struct Reader {
    path: PathBuf,
    pin: String,
    grants: Vec<Profile>,
    mode: Mode,
    output: Option<output::Destination>,
    change: String,
    prepared: Mutex<Option<Vec<Package>>>,
}

fn valid_name(s: &str) -> bool {
    let upper = s.to_ascii_uppercase();
    let reserved = matches!(upper.as_str(), "CON" | "NUL" | "AUX" | "PRN")
        || (upper.len() == 4 && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit());
    !reserved && (1..=128).contains(&s.chars().count()) && s.chars().enumerate().all(|(i, c)| {
        c.is_ascii_alphabetic() || matches!(c, '_' | 'А'..='я' | 'ё' | 'Ё')
            || (i > 0 && c.is_ascii_digit())
    })
}

impl Profile {
    fn validate(&self) -> Check<()> {
        batch::Target::parse(&self.object_name)?;
        local(&self.source_root)?;
        local(&self.saved_root)?;
        need(self.schema_version == 1 && self.source_root != self.saved_root
            && uuid(&self.uuid) && uuid(&self.parent_uuid) && self.uuid != self.parent_uuid
            && capabilities::CONTENT.contains(&self.template_type.as_str())
            && [&self.parent_sha256, &self.descriptor_sha256, &self.saved_sha256, &self.candidate_sha256]
                .iter().all(|pin| hex(pin, 64))
            && self.saved_sha256 != self.candidate_sha256, PROFILE)
    }

    fn arguments(&self) -> Value {
        json!({"sourceRoot":self.source_root,"objectName":self.object_name,
            "expectedUuid":self.uuid,"expectedParentUuid":self.parent_uuid,
            "expectedTemplateType":self.template_type,"expectedGoldTemplateSha256":self.saved_sha256})
    }

    fn package(&self, held: &mut Vec<std::fs::File>) -> Check<Package> {
        let target = batch::Target::parse(&self.object_name)?;
        let base = &target.base;
        let descriptor_path = format!("{base}.xml");
        let body_path = format!("{base}/Ext/Template.xml");
        let mut files = Vec::new();
        for (root, pin) in [(&self.saved_root, &self.saved_sha256), (&self.source_root, &self.candidate_sha256)] {
            let mut read = |file: &str, hash: &str| locked(&root.join(file), hash, SIZE, held);
            let owner = read(&target.parent, &self.parent_sha256)?;
            let descriptor = read(&descriptor_path, &self.descriptor_sha256)?;
            let body = read(&body_path, pin)?;
            xml::metadata(&owner, &descriptor, self, &target)?;
            xml::body(&body, &self.template_type)?;
            files.push((descriptor, body));
        }
        let (descriptor, body) = files.pop().ok_or(DRIFT)?;
        need(descriptor == files[0].0 && body != files[0].1, DRIFT)?;
        Ok(Package { descriptor, body, payload: [
            json!({"path":descriptor_path,"role":"addressing-descriptor","sha256":self.descriptor_sha256}),
            json!({"path":body_path,"role":"changed-template","sha256":self.candidate_sha256}),
        ] })
    }

    fn contract(&self, p: &Package) -> Check<Value> {
        let mut contract = json!({"route":"report-xml-template-body-v1","objectName":self.object_name,
            "uuid":self.uuid,"parentUuid":self.parent_uuid,"templateType":self.template_type,
            "expectedSavedTemplateSha256":self.saved_sha256,"captureTargets":[self.object_name],
            "sourceFiles":[p.payload[1]["path"]],"payload":p.payload});
        contract.sort_all_objects();
        let fingerprint = sha256(&serde_json::to_vec(&contract).map_err(|_| PROFILE)?);
        contract["fingerprint"] = json!(fingerprint);
        Ok(contract)
    }
}

// Deny replacement and writing through the last check of this request.
// The trusted roots are local and every file must be a single, regular entry.
pub(crate) fn locked(path: &std::path::Path, pin: &str, max: u64, held: &mut Vec<std::fs::File>) -> Check<Vec<u8>> {
    use std::{fs::OpenOptions, io::Read, os::windows::fs::OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};
    local(path).map_err(|_| DRIFT)?;
    let f = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path).map_err(|_| DRIFT)?;
    single_file(&f).map_err(|_| DRIFT)?;
    let info = f.metadata().map_err(|_| DRIFT)?;
    need(info.is_file() && info.len() <= max, DRIFT)?;
    let mut bytes = Vec::with_capacity(info.len() as usize + 1);
    (&f).take(max + 1).read_to_end(&mut bytes).map_err(|_| DRIFT)?;
    need(bytes.len() as u64 == info.len() && sha256(&bytes) == pin, DRIFT)?;
    held.push(f);
    Ok(bytes)
}

impl Reader {
    pub fn open(args: &[OsString]) -> Check<Self> {
        need(args.len() == 4 && args[2] == "--sha256", PROFILE)?;
        let path = PathBuf::from(&args[1]);
        let pin = args[3].to_str().ok_or(PROFILE)?.to_string();
        need(hex(&pin, 64), PROFILE)?;
        let raw = pinned(&path, &pin, 65536)?;
        let (mode, grants, output) = match args[0].to_str() {
            Some("--template-batch" | "--review-template-batch") => {
                let review = args[0] == "--review-template-batch";
                let (list, out) = batch::profiles(&raw)?;
                need(!review || out.is_some(), PROFILE)?;
                let destination = out.map(|o| output::Destination::open(o, &list[0], review)).transpose()?;
                (Mode::Batch, list, destination)
            }
            Some("--report-template" | "--xml-template") => {
                let grant: Profile = serde_json::from_slice(&raw).map_err(|_| PROFILE)?;
                grant.validate()?;
                let mode = if args[0] == "--report-template" {
                    need(grant.object_name.starts_with("Report."), PROFILE)?;
                    Mode::Report
                } else {
                    Mode::Single
                };
                (mode, vec![grant], None)
            }
            _ => return Err(PROFILE),
        };
        let change = match &output {
            Some(out) => out.change.clone(),
            None => format!("{:032x}", windows::core::GUID::new().map_err(|_| PROFILE)?.to_u128()),
        };
        Ok(Self {path, pin, grants, mode, output, change, prepared:Mutex::new(None)})
    }

    pub fn primary(&self) -> &'static str {
        if self.mode == Mode::Batch { BATCH } else { PREPARE }
    }

    pub fn status_key(&self) -> &'static str {
        match self.mode {
            Mode::Report => "report_template",
            Mode::Single => "xml_template",
            Mode::Batch => "template_batch",
        }
    }

    pub fn status(&self) -> Value {
        json!({"configured":true,"offline":true,"inMemoryOnly":self.output.is_none(),
            "localBundleCreation":self.output.as_ref().is_some_and(|o| !o.review),
            "reviewOnly":self.output.as_ref().is_some_and(|o| o.review),"writeAuthorized":false,
            "members":self.grants.len()})
    }

    pub fn tool(&self, name: &str) -> Option<Tool> {
        if name == self.primary() || (self.mode == Mode::Report && name == PLAN) {
            tool(name, self.output.as_ref().is_some_and(|o| !o.review))
        } else {
            None
        }
    }

    pub fn call(&self, name: &str, args: Value) -> Check<Value> {
        let mut state = self.prepared.try_lock().map_err(|_| "TEMPLATE_BUSY")?;
        let grant = &self.grants[0];
        let batch = self.mode == Mode::Batch;
        match name {
            PREPARE if !batch => need(args == grant.arguments(), BAD)?,
            BATCH if batch => batch::arguments(&args, &self.grants)?,
            PLAN if self.mode == Mode::Report => {
                let frozen = state.as_ref().ok_or("TEMPLATE_NOT_PREPARED")?;
                let key = args["requestKey"].as_str().ok_or(BAD)?;
                let fingerprint = batch::fingerprint(&self.grants, frozen, false)?;
                need(hex(key, 32) && args == json!({"requestKey":key,"changeId":self.change,
                    "fingerprint":fingerprint}), BAD)?;
            }
            _ => return Err(BAD),
        }
        let mut held = Vec::new();
        let _parents = output::lock_inputs(&self.path, &self.grants)?;
        locked(&self.path, &self.pin, 65536, &mut held)?;
        let mut pending = Vec::new();
        for (i, profile) in self.grants.iter().enumerate() {
            let next = profile.package(&mut held)?;
            if let Some(first) = state.as_ref() {
                let item = first.get(i).ok_or(DRIFT)?;
                need(item.body == next.body && item.descriptor == next.descriptor
                    && item.payload == next.payload, DRIFT)?;
            } else {
                pending.push(next);
            }
        }
        let packages = state.as_ref().unwrap_or(&pending);
        let fingerprint = batch::fingerprint(&self.grants, packages, batch)?;
        let mut reply = json!({"changeId":self.change,"fingerprint":fingerprint,
            "objectName":grant.object_name,"inMemoryOnly":true,"writeAuthorized":false,
            "sourceDomain":"localSnapshots","liveBaselineVerified":false,"configurationWrites":0});
        if name == PLAN {
            reply["status"] = json!("planned");
            reply["requestKey"] = args["requestKey"].clone();
            reply["contract"] = grant.contract(&packages[0])?;
        } else {
            reply["status"] = json!("prepared");
            reply["kind"] = json!(if batch { "xml-template-batch" }
                else if grant.object_name.starts_with("CommonTemplate.") { "common-xml-template" }
                else { "xml-template" });
            if batch {
                reply["objectName"] = json!(format!("XmlTemplateBatch.{}", self.change));
            }
            if self.mode != Mode::Report {
                reply["schemaVersion"] = json!(if batch { 7 } else { 6 });
                reply["members"] = json!(batch::members(&self.grants));
                reply["payload"] = Value::Array(packages.iter()
                    .flat_map(|p| p.payload.iter().cloned()).collect());
            }
            if let Some(out) = &self.output {
                out.finish(&mut reply, grant, packages, state.is_some())?;
            }
            // Publish only after every member and the complete fingerprint passed.
            if state.is_none() {
                *state = Some(pending);
            }
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_names_cannot_escape_the_grant_or_select_devices() {
        for value in ["", "..", "Bad/leaf", "X\\Y", "A:stream", "7x", "Nul", "con", "Com1", "LPT2", "A."] {
            assert!(!valid_name(value));
        }
        assert!(valid_name("Ёлка_1") && valid_name(&"я".repeat(128)));
        assert!(!valid_name(&"я".repeat(129)));
    }

    #[test]
    fn unsupported_roots_and_entities_are_rejected() {
        for xml in [
            "<document/>",
            "<!DOCTYPE document [<!ENTITY test 'abc'>]><document/>",
            "<!DOCTYPE document><document/>",
            "<document>\0</document>",
        ] {
            assert!(xml::body(xml.as_bytes(), "SpreadsheetDocument").is_err());
        }
    }
}
