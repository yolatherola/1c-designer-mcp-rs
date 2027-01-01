//! Pinned form inspection with an optional, separate local HTML grant.
use crate::{
    profile::{bounded, hex, local, pinned},
    resource::{Check, need, utf8},
};
use designer_mcp::sha256;
use rmcp::model::{Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
};
mod compare;
mod managed;
mod ordinary;
mod preview;
#[cfg(test)]
mod tests;

// Only explicit local button references are checked. This does not run BSL.
pub(crate) fn validate_package(data: &[u8], module: &[u8]) -> Check<()> {
    const INVALID: &str = "FORM_PACKAGE_BINDING";
    need(!utf8(module)?.contains('\0'), INVALID)?;
    let report = managed::commands(data, Some(module))?;
    for control in report["controls"].as_array().ok_or(INVALID)? {
        if let Some(binding) = control.get("commandBinding") {
            need(matches!(binding["status"].as_str(),
                Some("procedure_found" | "outside_form_commands" | "no_command")), INVALID)?;
        }
    }
    Ok(())
}
pub const INSPECT: &str = "inspect_form_layout";
const COMPARE: &str = "compare_form_layout";
const PREVIEW: &str = "render_form_preview";
pub const TOOLS: [&str; 3] = [INSPECT, COMPARE, PREVIEW];
const BAD: &str = "FORM_LAYOUT_ARGUMENTS_OR_SOURCE_REJECTED";
const DRIFT: &str = "FORM_SOURCE_DRIFT";
const LIMIT: &str = "FORM_TREE_LIMIT";
const SIZE: u64 = 8 * 1024 * 1024;
const MAX_REPORT: usize = 32 * 1024 * 1024;
fn key(path: &[usize]) -> String {
    path.iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join("/")
}
fn kind(v: &Value) -> Check<&'static str> {
    match v["kind"].as_str() {
        Some("ordinary") => Ok("ordinary"),
        Some("managed") => Ok("managed"),
        _ => Err(BAD),
    }
}
fn schema(name: &str) -> Option<Value> {
    let path = json!({"type":"string","minLength":1,"maxLength":1200});
    let sha = json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
    let (mut props, required) = match name {
        INSPECT => (
            json!({"source_path":path,"kind":{"type":"string","enum":["ordinary","managed"]},
                "expected_sha256":sha,"check_commands":{"type":"boolean","const":true},
                "expected_module_sha256":sha}),
            json!(["source_path", "kind", "expected_sha256"]),
        ),
        COMPARE | PREVIEW => (
            json!({"ordinary_path":path,"managed_path":path,"expected_ordinary_sha256":sha,"expected_managed_sha256":sha}),
            json!([
                "ordinary_path",
                "managed_path",
                "expected_ordinary_sha256",
                "expected_managed_sha256"
            ]),
        ),
        _ => return None,
    };
    if name == PREVIEW {
        props["observations_path"] = path;
        props["expected_observations_sha256"] = sha;
        props["title"] = json!({"type":"string","minLength":1,"maxLength":160});
    } else {
        if name == COMPARE {
            props["mapping_path"] = path;
            props["expected_mapping_sha256"] = sha;
        }
        props["offset"] = json!({"type":"integer","minimum":0});
        props["count"] = json!({"type":"integer","minimum":1,"maximum":100});
        props["nocache"] = json!({"type":"boolean","const":true,"default":true});
    }
    Some(
        json!({"type":"object","properties":props,"required":required,"additionalProperties":false}),
    )
}
fn tool(name: &str) -> Option<Tool> {
    let (name, desc) = match name {
        INSPECT => (
            INSPECT,
            "Inspect a pinned Form.xml or Form.bin. For managed forms check_commands optionally resolves form commands and a pinned companion BSL module. No code execution or database access.",
        ),
        COMPARE => (
            COMPARE,
            "Compare pinned ordinary and managed form sources, optionally with an explicit mapping. Names alone do not prove equivalence.",
        ),
        PREVIEW => (
            PREVIEW,
            "Publish a local HTML diagram of pinned Form.bin and Form.xml, optionally with pinned observations. No 1C session or visual verification.",
        ),
        _ => return None,
    };
    Some(
        Tool::new(name, desc, schema(name)?.as_object()?.clone()).with_annotations(
            ToolAnnotations::new()
                .read_only(name != PREVIEW)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        ),
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    path: PathBuf,
    sha256: String,
    #[serde(rename = "moduleSha256")]
    module: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    files: Vec<Grant>,
    #[serde(rename = "previewDirectory")]
    output: Option<PathBuf>,
}
pub struct Reader {
    manifest: PathBuf,
    pin: String,
    files: BTreeMap<PathBuf, String>,
    modules: BTreeMap<PathBuf, String>,
    output: Option<preview::Directory>,
}
fn suffix(path: &Path) -> Check<String> {
    path.extension()
        .and_then(|v| v.to_str())
        .map(str::to_ascii_lowercase)
        .ok_or("FORM_SOURCE_SUFFIX_REJECTED")
}
fn validate(name: &str, args: &Value) -> Check<(usize, usize)> {
    let schema = schema(name).ok_or(BAD)?;
    for k in schema["required"].as_array().ok_or(BAD)? {
        need(args.get(k.as_str().ok_or(BAD)?).is_some(), BAD)?;
    }
    for (k, v) in args.as_object().ok_or(BAD)? {
        need(schema["properties"].get(k).is_some(), BAD)?;
        match k.as_str() {
            "offset" => need(v.as_u64().is_some(), BAD)?,
            "title" => need(
                v.as_str()
                    .is_some_and(|s| (1..=160).contains(&s.chars().count()) && !s.contains('\0')),
                BAD,
            )?,
            "count" => need(v.as_u64().is_some_and(|x| (1..=100).contains(&x)), BAD)?,
            "kind" => {
                kind(args)?;
            }
            "nocache" | "check_commands" => need(v == true, BAD)?,
            _ if k.ends_with("_path") => need(
                v.as_str()
                    .is_some_and(|s| (1..=1200).contains(&s.chars().count())),
                BAD,
            )?,
            _ => need(v.as_str().is_some_and(|s| hex(s, 64)), BAD)?,
        }
    }
    if args.get("check_commands").is_some() || args.get("expected_module_sha256").is_some() {
        need(name == INSPECT && args["kind"] == "managed" && args["check_commands"] == true, BAD)?;
    }
    Ok((
        args["offset"].as_u64().unwrap_or(0) as usize,
        args["count"].as_u64().unwrap_or(40) as usize,
    ))
}
impl Reader {
    pub fn tools(&self) -> &'static [&'static str] {
        if self.output.is_some() {
            &TOOLS
        } else {
            &TOOLS[..2]
        }
    }
    pub fn tool(&self, name: &str) -> Option<Tool> {
        if self.tools().contains(&name) {
            tool(name)
        } else {
            None
        }
    }
    pub fn status(&self) -> Value {
        json!({"configured":true,"readOnly":self.output.is_none(),"tools":self.tools(),"visualVerified":false})
    }
    pub fn open(args: &[OsString]) -> Check<Self> {
        need(
            args.len() == 4 && args[0] == "--form-layout" && args[2] == "--sha256",
            "FORM_PROFILE_OPTIONS",
        )?;
        let manifest = PathBuf::from(&args[1]);
        let pin = args[3].to_str().ok_or(BAD)?.to_owned();
        let data: Manifest = serde_json::from_slice(&pinned(&manifest, &pin, 1048576)?)
            .map_err(|_| "FORM_PROFILE")?;
        need((1..=512).contains(&data.files.len()), "FORM_PROFILE")?;
        let mut files = BTreeMap::new();
        let mut modules = BTreeMap::new();
        for g in data.files {
            local(&g.path)?;
            if let Some(pin) = g.module {
                need(g.path.file_name().is_some_and(|s| s == "Form.xml")
                    && hex(&pin, 64), "FORM_MODULE_PROFILE")?;
                modules.insert(g.path.clone(), pin);
            }
            need(
                g.path != manifest
                    && matches!(suffix(&g.path)?.as_str(), "bin" | "xml" | "json")
                    && hex(&g.sha256, 64)
                    && files.insert(g.path, g.sha256).is_none(),
                "FORM_PROFILE",
            )?;
        }
        Ok(Self {
            manifest,
            pin,
            files,
            modules,
            output: data.output.map(preview::Directory::open).transpose()?,
        })
    }
    fn source(&self, path: &Path, ext: &str, hash: &str) -> Check<Vec<u8>> {
        need(suffix(path)? == ext, "FORM_SOURCE_SUFFIX_REJECTED")?;
        let expected = self.files.get(path).ok_or("FORM_SOURCE_SCOPE")?;
        need(expected == hash, DRIFT)?;
        let data = bounded(path, SIZE).map_err(|e| match e {
            "PROFILE_SIZE" => "FORM_SOURCE_SIZE_REJECTED",
            "PROFILE_DRIFT" => DRIFT,
            _ => BAD,
        })?;
        need(!data.is_empty(), "FORM_SOURCE_SIZE_REJECTED")?;
        need(sha256(&data) == hash, DRIFT)?;
        Ok(data)
    }
    // The owner grants a single conventional sibling, never a caller-supplied path.
    fn module(&self, form: &Path, requested: Option<&str>) -> Check<Option<Vec<u8>>> {
        match (self.modules.get(form), requested) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err("FORM_MODULE_SCOPE"),
            (Some(_), None) => Err("FORM_MODULE_PIN_REQUIRED"),
            (Some(pin), Some(hash)) => {
                need(hash == pin, "FORM_MODULE_DRIFT")?;
                let path = form.with_file_name("Form").join("Module.bsl");
                pinned(&path, pin, 4 * 1024 * 1024)
                    .map(Some)
                    .map_err(|e| match e {
                        "PROFILE_DRIFT" => "FORM_MODULE_DRIFT",
                        "PROFILE_SIZE" => "FORM_MODULE_SIZE_REJECTED",
                        _ => "FORM_MODULE_UNAVAILABLE",
                    })
            }
        }
    }
    fn execute(&self, name: &str, a: &Value) -> Check<Value> {
        let (offset, count) = validate(name, a)?;
        let check = || pinned(&self.manifest, &self.pin, 1048576).map_err(|_| DRIFT);
        check()?;
        if name == PREVIEW {
            return preview::render(self, a);
        }
        if name == INSPECT && a["check_commands"] == true {
            let path = Path::new(a["source_path"].as_str().ok_or(BAD)?);
            let hash = a["expected_sha256"].as_str().ok_or(BAD)?;
            let module_pin = a["expected_module_sha256"].as_str();
            let xml = self.source(path, "xml", hash)?;
            let module = self.module(path, module_pin)?;
            let mut report = managed::commands(&xml, module.as_deref())?;
            self.module(path, module_pin)?;
            self.source(path, "xml", hash)?;
            check()?;
            page(&mut report, "controls", offset, count)?;
            return Ok(report);
        }
        let mut inputs = Vec::new();
        let mut read = |path: &str, pin: &str, ext: &'static str| -> Check<Vec<u8>> {
            let p = PathBuf::from(a[path].as_str().ok_or(BAD)?);
            let h = a[pin].as_str().ok_or(BAD)?;
            let bytes = self.source(&p, ext, h)?;
            inputs.push((p, ext, h));
            Ok(bytes)
        };
        let (mut report, collection) = if name == INSPECT {
            let r = if kind(a)? == "ordinary" {
                ordinary::inspect(&read("source_path", "expected_sha256", "bin")?)?
            } else {
                managed::inspect(&read("source_path", "expected_sha256", "xml")?)?
            };
            (r, "controls")
        } else {
            let old = read("ordinary_path", "expected_ordinary_sha256", "bin")?;
            let new = read("managed_path", "expected_managed_sha256", "xml")?;
            need(
                a.get("mapping_path").is_some() == a.get("expected_mapping_sha256").is_some(),
                "FORM_MAPPING_PIN_REQUIRED",
            )?;
            let mapping = if a.get("mapping_path").is_some() {
                let value: Value = serde_json::from_slice(&read(
                    "mapping_path",
                    "expected_mapping_sha256",
                    "json",
                )?)
                .map_err(|_| BAD)?;
                need(!value.is_null(), "FORM_MAPPING_DRIFT_OR_SCHEMA")?;
                Some(value)
            } else {
                None
            };
            (
                compare::run(
                    ordinary::inspect(&old)?,
                    managed::inspect(&new)?,
                    mapping.as_ref(),
                )?,
                "rows",
            )
        };
        for (p, ext, h) in inputs {
            self.source(&p, ext, h)?;
        }
        check()?;
        page(&mut report, collection, offset, count)?;
        Ok(report)
    }
    pub fn call(&self, name: &str, a: Value) -> Result<Value, Value> {
        self.execute(name, &a)
            .map_err(|code| json!({"status":"refused","code":code,"visualVerified":false}))
    }
}
fn page(r: &mut Value, key: &str, offset: usize, count: usize) -> Check<()> {
    let rows = r[key].as_array_mut().ok_or(BAD)?;
    let total = rows.len();
    let next = offset.saturating_add(count);
    rows.truncate(next);
    rows.drain(..offset.min(rows.len()));
    r["paging"] = json!({"offset":offset,"total":total,"nextOffset":(next<total).then_some(next)});
    r["status"] = json!("analyzed");
    for k in ["pages", "commands"] {
        if let Some(items) = r.get_mut(k).and_then(Value::as_array_mut) {
            let n = items.len();
            items.truncate(100);
            r[format!("{k}Total")] = json!(n);
            r[format!("{k}Truncated")] = json!(n > 100);
        }
    }
    Ok(())
}
