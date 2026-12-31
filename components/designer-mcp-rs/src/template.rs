//! Offline preparation of one existing report template. No import or capture.
mod xml;
use crate::{
    profile::{hex, local, pinned, uuid},
    resource::{Check, need},
};
use designer_mcp::sha256;
use rmcp::model::{Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{ffi::OsString, path::PathBuf, sync::Mutex};

pub const PREPARE: &str = "prepare_template_change";
const PLAN: &str = "prepare_report_template_deployment";
pub const TOOLS: [&str; 2] = [PREPARE, PLAN];
const PROFILE: &str = "TEMPLATE_PROFILE_REJECTED";
const BAD: &str = "TEMPLATE_ARGUMENTS_REJECTED";
const DRIFT: &str = "TEMPLATE_SOURCE_DRIFT";
const SIZE: u64 = 2 * 1024 * 1024;

pub fn tool(name: &str) -> Option<Tool> {
    let digest = json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
    let key = json!({"type":"string","pattern":"^[a-f0-9]{32}$"});
    let text = json!({"type":"string","minLength":1});
    let (name, description, props) = match name {
        PREPARE => (PREPARE, "Freeze one pinned report XML template in this process only. No database or repository access.",
            json!({"sourceRoot":text,"objectName":text,"expectedUuid":text,"expectedParentUuid":text,
                "expectedTemplateType":{"type":"string","enum":["SpreadsheetDocument","DataCompositionSchema"]},
                "expectedGoldTemplateSha256":digest})),
        PLAN => (PLAN, "Recheck the sealed report template and both local snapshots. Return a read-only plan without granting or applying anything.",
            json!({"requestKey":key,"changeId":key,"fingerprint":digest})),
        _ => return None,
    };
    let required = props.as_object()?.keys().collect::<Vec<_>>();
    let schema = json!({"type":"object","properties":props,"required":required,"additionalProperties":false});
    Some(Tool::new(name, description, schema.as_object()?.clone()).with_annotations(
        ToolAnnotations::new().read_only(true).destructive(false).idempotent(true).open_world(false),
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
    fingerprint: String,
    contract: Value,
}

pub struct Reader {
    path: PathBuf,
    pin: String,
    grant: Profile,
    change: String,
    prepared: Mutex<Option<Package>>,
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
    fn names(&self) -> Check<(&str, &str)> {
        let mut parts = self.object_name.split('.');
        let (Some("Report"), Some(report), Some("Template"), Some(name), None) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else { return Err(PROFILE) };
        need(valid_name(report) && valid_name(name), PROFILE)?;
        Ok((report, name))
    }

    fn validate(&self) -> Check<()> {
        self.names()?;
        local(&self.source_root)?;
        local(&self.saved_root)?;
        need(self.schema_version == 1 && self.source_root != self.saved_root
            && uuid(&self.uuid) && uuid(&self.parent_uuid) && self.uuid != self.parent_uuid
            && matches!(self.template_type.as_str(), "SpreadsheetDocument" | "DataCompositionSchema")
            && [&self.parent_sha256, &self.descriptor_sha256, &self.saved_sha256, &self.candidate_sha256]
                .iter().all(|pin| hex(pin, 64))
            && self.saved_sha256 != self.candidate_sha256, PROFILE)
    }

    fn arguments(&self) -> Value {
        json!({"sourceRoot":self.source_root,"objectName":self.object_name,
            "expectedUuid":self.uuid,"expectedParentUuid":self.parent_uuid,
            "expectedTemplateType":self.template_type,"expectedGoldTemplateSha256":self.saved_sha256})
    }

    fn package(&self) -> Check<Package> {
        let (report, name) = self.names()?;
        let parent = format!("Reports/{report}.xml");
        let base = format!("Reports/{report}/Templates/{name}");
        let descriptor_path = format!("{base}.xml");
        let body_path = format!("{base}/Ext/Template.xml");
        let mut files = Vec::new();
        for (root, pin) in [(&self.saved_root, &self.saved_sha256), (&self.source_root, &self.candidate_sha256)] {
            let read = |file: &str, hash: &str| pinned(&root.join(file), hash, SIZE).map_err(|_| DRIFT);
            let owner = read(&parent, &self.parent_sha256)?;
            let descriptor = read(&descriptor_path, &self.descriptor_sha256)?;
            let body = read(&body_path, pin)?;
            xml::metadata(&owner, &descriptor, self, report, name)?;
            xml::body(&body, &self.template_type)?;
            files.push((descriptor, body));
        }
        let (descriptor, body) = files.pop().ok_or(DRIFT)?;
        need(descriptor == files[0].0 && body != files[0].1, DRIFT)?;
        // Legacy single-template bundle v6: ordered UTF-8 lines without a trailing LF.
        let canonical = ["xml-template-bundle-v6", &self.object_name, &self.uuid,
            &self.parent_uuid, &self.template_type, &self.saved_sha256, &descriptor_path,
            &self.descriptor_sha256, "addressing-descriptor", &body_path, &self.candidate_sha256,
            "changed-template"].join("\n");
        let mut contract = json!({"route":"report-xml-template-body-v1","objectName":self.object_name,
            "uuid":self.uuid,"parentUuid":self.parent_uuid,"templateType":self.template_type,
            "expectedSavedTemplateSha256":self.saved_sha256,"captureTargets":[self.object_name],
            "sourceFiles":[body_path],"payload":[
                {"path":descriptor_path,"role":"addressing-descriptor","sha256":self.descriptor_sha256},
                {"path":body_path,"role":"changed-template","sha256":self.candidate_sha256}]});
        contract.sort_all_objects();
        let fingerprint = sha256(&serde_json::to_vec(&contract).map_err(|_| PROFILE)?);
        contract["fingerprint"] = json!(fingerprint);
        Ok(Package { descriptor, body, fingerprint: sha256(canonical.as_bytes()), contract })
    }
}

impl Reader {
    pub fn open(args: &[OsString]) -> Check<Self> {
        need(args.len() == 4 && args[0] == "--report-template" && args[2] == "--sha256", PROFILE)?;
        let path = PathBuf::from(&args[1]);
        let pin = args[3].to_str().ok_or(PROFILE)?.to_string();
        need(hex(&pin, 64), PROFILE)?;
        let grant: Profile = serde_json::from_slice(&pinned(&path, &pin, 65536)?).map_err(|_| PROFILE)?;
        grant.validate()?;
        let id = windows::core::GUID::new().map_err(|_| PROFILE)?.to_u128();
        Ok(Self {path, pin, grant, change:format!("{id:032x}"), prepared:Mutex::new(None)})
    }

    pub fn call(&self, name: &str, args: Value) -> Check<Value> {
        let mut state = self.prepared.try_lock().map_err(|_| "TEMPLATE_BUSY")?;
        match name {
            PREPARE => need(args == self.grant.arguments(), BAD)?,
            PLAN => {
                let package = state.as_ref().ok_or("TEMPLATE_NOT_PREPARED")?;
                let key = args["requestKey"].as_str().ok_or(BAD)?;
                need(hex(key, 32) && args == json!({"requestKey":key,"changeId":self.change,
                    "fingerprint":package.fingerprint}), BAD)?;
            }
            _ => return Err(BAD),
        }
        pinned(&self.path, &self.pin, 65536).map_err(|_| DRIFT)?;
        let next = self.grant.package()?;
        pinned(&self.path, &self.pin, 65536).map_err(|_| DRIFT)?;
        if let Some(first) = state.as_ref() {
            need(first.body == next.body && first.descriptor == next.descriptor
                && first.fingerprint == next.fingerprint && first.contract == next.contract, DRIFT)?;
        }
        let mut reply = json!({"changeId":self.change,"fingerprint":next.fingerprint,
            "objectName":self.grant.object_name,"inMemoryOnly":true,"writeAuthorized":false,
            "sourceDomain":"localSnapshots","liveBaselineVerified":false,"configurationWrites":0});
        if name == PREPARE {
            reply["status"] = json!("prepared");
            reply["kind"] = json!("xml-template");
            *state = Some(next);
        } else {
            reply["status"] = json!("planned");
            reply["requestKey"] = args["requestKey"].clone();
            reply["contract"] = next.contract;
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
