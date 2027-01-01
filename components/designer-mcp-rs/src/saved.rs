//! Saved modules from a pinned, exclusively readable FileDB. No live fallback.
use crate::{
    profile::{hex, uuid},
    resource::{Check, need},
    session::{self, after, prepare},
};
use designer_mcp::sha256;
use rmcp::model::{Tool, ToolAnnotations};
use serde_json::{Value, json};
use std::{collections::BTreeMap, ffi::OsString, sync::Mutex};
mod index;
mod refresh;
pub(crate) use index::incoming;
pub(crate) use index::form_methods;
#[cfg(test)]
mod tests;

pub const HEALTH: &str = "saved_health";
const OPEN: &str = "saved_open_saved_session";
const OBSERVE: &str = "saved_observe_module";
const SLICE: &str = "saved_read_module_slice";
const SEARCH: &str = "saved_search_symbols";
const CONTEXT: &str = "saved_get_context";
const REFRESH: &str = "saved_refresh_observed";
const CLOSE: &str = "saved_close_saved_session";
pub const TOOLS: [&str; 8] = [
    HEALTH, OPEN, OBSERVE, SLICE, SEARCH, CONTEXT, REFRESH, CLOSE,
];
const BAD: &str = "SAVED_ARGUMENTS";
const STALE: &str = "SAVED_STALE_BINDING";
const UNKNOWN: &str = "APPLIED_COMMON_MODULE_CLOSE_UNKNOWN";
fn unknown(code: &str) -> bool {
    matches!(
        code,
        UNKNOWN | crate::repository::actions::UNKNOWN | "SAVED_UNKNOWN_RETAIN"
            | "SAVED_APPLICATION_UNKNOWN"
    )
}
const MAX: u64 = (1 << 53) - 1;
const RESPONSE: usize = 131072;

fn schema(name: &str) -> Option<(&'static str, Value)> {
    let desc = match name {
        HEALTH => "Check saved session metadata without opening the database.",
        OPEN => {
            "Open a read-only binding to the explicitly selected closed FileDB and source domain."
        }
        OBSERVE => "Read and index one saved module. No live editor or write access.",
        SLICE => {
            "Read raw Unicode code points including BOM and CRLF. Pin the source hash for continuation."
        }
        SEARCH => "Search observed symbols only. Applied and committed profiles reread sources for integrity without expanding the index.",
        CONTEXT => "Get direct calls. Optional incoming searches fresh observations for qualified calls to a unique common-module export. Applied and committed profiles recheck source integrity. No semantic resolution.",
        REFRESH => "Refresh up to four stale observations, or explicitly recheck one to four pinned observations in this binding.",
        CLOSE => "Retire only the exact saved binding, dropping all observations.",
        _ => return None,
    };
    let mut props = json!({"nocache":{"type":"boolean","const":true,"default":true}});
    let mut req = vec![];
    if !matches!(name, HEALTH | OPEN) {
        props["binding_token"] = json!({"type":"string","pattern":"^[0-9a-f]{32}$"});
        props["generation"] = json!({"type":"integer","minimum":1,"maximum":MAX});
        props["source_domain"] = json!({"type":"string","enum":["main_saved","database_saved"]});
        req.extend(["binding_token", "generation", "source_domain"]);
    }
    if matches!(name, OBSERVE | SLICE | CONTEXT) {
        for key in ["object_uuid", "property_uuid"] {
            props[key] =
                json!({"type":"string","pattern":"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"});
            req.push(key);
        }
    }
    if name == REFRESH {
        props["targets"] = refresh::schema();
    }
    if matches!(name, SLICE | SEARCH) {
        props["offset"] = json!({"type":"integer","minimum":0,"maximum":1048576,"default":0});
    }
    if name == SLICE {
        props["count"] = json!({"type":"integer","minimum":1,"maximum":16384,"default":4096});
        props["expected_sha256"] = json!({"anyOf":[{"type":"string","pattern":"^[0-9a-f]{64}$"},{"type":"null"}],"default":null});
    }
    if matches!(name, SEARCH | CONTEXT) {
        props["include_stale"] = json!({"type":"boolean","default":false});
        if name == SEARCH {
            props["query"] = json!({"type":"string","maxLength":256,"default":""});
            props["limit"] = json!({"type":"integer","minimum":1,"maximum":100,"default":25});
        } else {
            req.push("method_name");
            props["incoming"] = incoming::schema();
            props["method_name"] = json!({"type":"string","minLength":1,"maxLength":256});
        }
    }
    Some((
        desc,
        json!({"type":"object","properties":props,"required":req,"additionalProperties":false}),
    ))
}
pub fn tool(name: &str) -> Option<Tool> {
    let (desc, s) = schema(name)?;
    Some(
        Tool::new(
            *TOOLS.iter().find(|k| **k == name)?,
            desc,
            s.as_object()?.clone(),
        )
        .with_annotations(
            ToolAnnotations::new()
                .read_only(name != CLOSE)
                .destructive(false)
                .idempotent(false)
                .open_world(false),
        ),
    )
}
fn validate(name: &str, args: &Value) -> Check<()> {
    let (_, s) = schema(name).ok_or(BAD)?;
    need(
        serde_json::to_vec(args).is_ok_and(|v| v.len() <= 16384),
        BAD,
    )?;
    for required in s["required"].as_array().ok_or(BAD)? {
        need(args.get(required.as_str().ok_or(BAD)?).is_some(), BAD)?;
    }
    for (k, v) in args.as_object().ok_or(BAD)? {
        let spec = s["properties"].get(k).ok_or(BAD)?;
        let ok = match k.as_str() {
            "nocache" => v == true,
            "expected_sha256" => v.is_null() || v.as_str().is_some_and(|s| hex(s, 64)),
            "binding_token" => v.as_str().is_some_and(|s| hex(s, 32)),
            "incoming" => incoming::valid(v),
            "targets" => refresh::valid(v),
            "object_uuid" | "property_uuid" => v
                .as_str()
                .is_some_and(|s| uuid(s) && s == s.to_ascii_lowercase()),
            "source_domain" => v == "main_saved" || v == "database_saved",
            "include_stale" => v.is_boolean(),
            "method_name" | "query" => v.as_str().is_some_and(|s| {
                (k == "query" || !s.is_empty())
                    && s.chars().count() <= 256
                    && !s.chars().any(|c| c < ' ' || c == '\u{7f}')
            }),
            _ => v.as_u64().is_some_and(|n| {
                spec["minimum"].as_u64().is_some_and(|lo| n >= lo)
                    && spec["maximum"].as_u64().is_some_and(|hi| n <= hi)
            }),
        };
        need(ok, BAD)?;
    }
    if name == SLICE && args["offset"].as_u64().unwrap_or(0) > 0 {
        need(
            !args["expected_sha256"].is_null(),
            "SAVED_CONTINUATION_HASH",
        )?;
    }
    if name == SEARCH {
        need(args["offset"].as_u64().unwrap_or(0) <= 100000, BAD)?;
    }
    Ok(())
}

enum Db {
    Committed(Box<crate::repository::Reader>),
    Applied(Box<prepare::change::deployment::Applied>),
    Prepared(prepare::Reader),
    Verified(after::Reader),
    #[cfg(test)]
    Fake(tests::Fake),
}
impl Db {
    fn identity(&self) -> Check<(String, Value)> {
        match self {
            Self::Prepared(p) => p.saved_identity(),
            Self::Applied(p) => p.identity(),
            Self::Committed(p) => p.committed_identity(),
            Self::Verified(p) => p.saved_identity(),
            #[cfg(test)]
            Self::Fake(f) => f.identity(),
        }
    }
    fn read(&self, id: &str, main: bool) -> Check<Value> {
        match self {
            Self::Prepared(p) => p.module_source(id, Some(main)),
            Self::Applied(p) => p.read(id, main),
            Self::Committed(p) => p.committed_source(id, main),
            Self::Verified(p) => p.module_source(id, Some(main)),
            #[cfg(test)]
            Self::Fake(f) => f.read(id, main),
        }
    }
}
pub(crate) fn token() -> Check<String> {
    Ok(format!(
        "{:032x}",
        windows::core::GUID::new()
            .map_err(|_| "SAVED_ID")?
            .to_u128()
    ))
}
// Use the same monotonic time base as Windows clients for valid_until.
pub(crate) fn now() -> Check<f64> {
    use windows_sys::Win32::System::Performance::{
        QueryPerformanceCounter, QueryPerformanceFrequency,
    };
    let (mut value, mut freq) = (0, 0);
    // SAFETY: both pointers are valid live i64 outputs.
    need(
        unsafe {
            QueryPerformanceFrequency(&mut freq) != 0 && QueryPerformanceCounter(&mut value) != 0
        } && freq > 0
            && value >= 0,
        "SAVED_CLOCK",
    )?;
    Ok(value as f64 / freq as f64)
}
pub struct Reader {
    db: Db,
    domain: &'static str,
    root: String,
    properties: BTreeMap<String, String>,
    common: BTreeMap<String, String>,
    session: String,
    state: Mutex<State>,
}
#[derive(Default)]
struct State {
    token: String,
    generation: u64,
    until: f64,
    closed: bool,
    unknown: bool,
    sequence: u64,
    records: Vec<Observation>,
}
struct Observation {
    id: String,
    property: String,
    fresh_until: f64,
    revision: u64,
    digest: String,
    parsed: Option<index::Module>,
}
/// Same lexical parser as saved sources, with a separate editable scope.
/// The live owner verifies expiry before access. No body is stored here.
pub(crate) struct LiveIndex {
    observation: Observation,
    scope: Value,
}
impl LiveIndex {
    pub(crate) fn incoming<'a>(
        &self, args: &Value, sources: impl Iterator<Item = (&'a Self, &'a Value, Option<&'a str>)>,
        granted: usize, at: f64, common_name: &str,
    ) -> Check<Value> {
        let mut candidates = Vec::new();
        for (index, capture, name) in sources {
            need(index.scope["root_uuid"] == self.scope["root_uuid"]
                && index.scope["container_token"] == self.scope["container_token"],
                "BSL_INCOMING_SCOPE")?;
            candidates.push((&index.observation, Some(capture), name));
        }
        incoming::query(args, &self.observation, candidates.into_iter(), granted, at, common_name)
    }

    pub(crate) fn build(meta: &Value, body: &str, revision: u64) -> Check<Self> {
        let string = |key: &str| meta[key].as_str().map(str::to_owned).ok_or(BAD);
        Ok(Self {
            observation: Observation {
                id: string("object_uuid")?,
                property: string("property_uuid")?,
                fresh_until: meta["valid_until"].as_f64().ok_or(BAD)?,
                revision,
                digest: string("source_sha256")?,
                parsed: Some(index::parse(body)?),
            },
            scope: json!({"root_uuid":meta["root_uuid"],"container_token":meta["operation_id"],
                "generation":revision,"source_kind":"editable"}),
        })
    }
    pub(crate) fn search(&self, a: &Value, at: f64) -> Check<Value> {
        need(!self.observation.stale(at), "LIVE_CAPTURE_EXPIRED")?;
        index::query(std::slice::from_ref(&self.observation), &self.scope, a, at)
    }
    pub(crate) fn context(&self, method: &str, body: &str, at: f64) -> Check<Value> {
        need(!self.observation.stale(at), "LIVE_CAPTURE_EXPIRED")?;
        index::context::build(&self.observation, &self.scope, method, body, at)
    }
}
impl Observation {
    fn stale(&self, t: f64) -> bool {
        self.fresh_until <= t
    }
    fn target(&self) -> Value {
        json!({"object_uuid":self.id,"property_uuid":self.property})
    }
}
impl Reader {
    pub fn open(args: &[OsString]) -> Check<Self> {
        let [flag, domain, mode, rest @ ..] = args else {
            return Err(BAD);
        };
        need(flag == "--saved-modules", BAD)?;
        let domain = match domain.to_str() {
            Some("main_saved") => "main_saved",
            Some("database_saved") => "database_saved",
            _ => return Err(BAD),
        };
        let mut old = vec![mode.clone()];
        old.extend_from_slice(rest);
        let db = if mode == "--prepared-modules" {
            Db::Prepared(prepare::Reader::open(&old)?)
        } else if mode == "--applied-modules" {
            Db::Applied(Box::new(prepare::change::deployment::Applied::open(&old)?))
        } else if mode == "--committed-module" {
            old[0] = "--repository-change".into();
            Db::Committed(Box::new(crate::repository::Reader::open(&old)?))
        } else if mode == "--verified-modules" {
            Db::Verified(after::Reader::open(&old)?)
        } else {
            return Err(BAD);
        };
        Self::new(db, domain)
    }
    fn new(db: Db, domain: &'static str) -> Check<Self> {
        let (root, grants) = db.identity()?;
        let mut properties = BTreeMap::new();
        let mut common = BTreeMap::new();
        for (id, grant) in grants.as_object().ok_or(BAD)? {
            if grant["kind"] == "CommonModule" {
                let name = grant["metadata_name"].as_str().ok_or("SAVED_SCOPE")?;
                common.insert(id.clone(), name.to_owned());
            }
            let prop = grant["wire"]["property_uuid"].as_str().ok_or(BAD)?;
            need(uuid(id) && uuid(prop) && prop != id, BAD)?;
            properties.insert(id.clone(), prop.to_owned());
        }
        need(uuid(&root) && (1..=32).contains(&properties.len()), BAD)?;
        Ok(Self {
            db,
            domain,
            root,
            properties,
            common,
            session: token()?,
            state: Mutex::default(),
        })
    }
    pub fn status(&self) -> Value {
        let unknown = self.state.lock().map_or(true, |s| s.unknown);
        json!({"configured":true,"source_domain":self.domain,"writer_authorized":false,"outcomeUnknown":unknown,"automaticRetry":false})
    }
    pub fn call(&self, name: &str, a: Value) -> Result<Value, Value> {
        let run = || -> Check<Value> {
            validate(name, &a)?;
            let mut st = self.state.try_lock().map_err(|_| "SAVED_BUSY")?;
            let v = self.run(&mut st, name, &a);
            if name == OPEN && v.is_err() {
                // A failed revalidation cannot leave a previous index queryable.
                st.until = 0.;
                st.records.clear();
            }
            if v.as_ref().is_err_and(|e| unknown(e)) {
                st.unknown = true;
            }
            let mut v = v?;
            // Mirror the saved gateway envelope even for empty search pages,
            // refresh, open and close. A saved read never grants editor access.
            if name != HEALTH || matches!(v["status"].as_str(), Some("READY" | "STALE_BINDING")) {
                v["generation"] = json!(st.generation);
                v["source_view"] = json!(self.domain);
                v["source_domain"] = json!(self.domain);
                v["editor_buffer_equivalence_verified"] = json!(false);
            }
            v["native_install_performed"] = json!(false);
            v["native_binding_verified"] = json!(false);
            v["writer_authorized"] = json!(false);
            let applied = matches!(self.db, Db::Applied(_));
            let committed = matches!(self.db, Db::Committed(_))
                && (matches!(name, OPEN | OBSERVE | SLICE)
                    || (matches!(name, SEARCH | CONTEXT | REFRESH)
                        && st.records.iter().any(|r| !r.digest.is_empty())));
            if (applied || committed) && !matches!(name, HEALTH | CLOSE) {
                if applied {
                    v["application_verified"] = json!(true);
                }
                v["source_read_performed"] = json!(true);
                if v.get("incoming").is_some_and(Value::is_object) {
                    v["incoming"]["source_read_performed"] = json!(true);
                }
            }
            need(
                serde_json::to_vec(&v).is_ok_and(|b| b.len() <= RESPONSE),
                "SAVED_RESPONSE_LIMIT",
            )?;
            Ok(v)
        };
        run().map_err(|code| {
            let status = if unknown(code) { "unknown" } else { "refused" };
            json!({"code":code,"status":status,"automaticRetry":false})
        })
    }
    fn run(&self, s: &mut State, name: &str, a: &Value) -> Check<Value> {
        let t = now()?;
        if name == HEALTH {
            let status = if s.unknown {
                "UNKNOWN_RETAIN"
            } else if s.closed {
                "CLOSED"
            } else if s.generation == 0 {
                "DISCONNECTED"
            } else if t >= s.until {
                "STALE_BINDING"
            } else {
                "READY"
            };
            let connected = matches!(status, "READY" | "STALE_BINDING");
            let mut v = json!({
                "status":status, "generation":s.generation, "source_domain":self.domain,
                "binding_token":connected.then_some(&s.token), "binding_retired":s.closed,
                "body_retained":false, "source_read_performed":false, "transport_open_performed":false
            });
            if connected {
                v["provider_binding"] = json!("pinned_closed_filedb");
                v["last_error"] = Value::Null;
            }
            return Ok(v);
        }
        need(!s.unknown, "SAVED_UNKNOWN_RETAIN")?;
        need(!s.closed, "SAVED_CLOSED")?;
        if name == OPEN {
            let (root, grants) = self.db.identity()?;
            need(
                root == self.root
                    && grants
                        .as_object()
                        .is_some_and(|o| o.len() == self.properties.len())
                    && self
                        .properties
                        .iter()
                        .all(|(id, p)| grants[id]["wire"]["property_uuid"] == *p
                            && self.common.contains_key(id) == (grants[id]["kind"] == "CommonModule")
                            && self.common.get(id).is_none_or(|name| grants[id]["metadata_name"] == *name)),
                "SAVED_SCOPE",
            )?;
            let t = now()?;
            if s.generation == 0 || t >= s.until {
                need(s.generation < MAX, "SAVED_GENERATION")?;
                if s.token.is_empty() {
                    s.token = token()?;
                }
                s.generation += 1;
                s.records.clear();
                s.sequence = 0;
                s.until = t + 60.;
            }
            return Ok(
                json!({"status":"BINDING_OPEN","binding":{"root_uuid":self.root,"session_id":self.session,"process_id":std::process::id(),
 "birth":session::server_birth()?,"generation":s.generation,"source_domain":self.domain,"valid_until":s.until},
 "binding_token":s.token,"binding_retired":false}),
            );
        }
        need(
            s.generation > 0
                && a["generation"] == s.generation
                && a["source_domain"] == self.domain
                && a["binding_token"] == s.token,
            STALE,
        )?;
        if name == CLOSE {
            s.closed = true;
            s.records.clear();
            return Ok(
                json!({"status":"CLOSED","binding_token":std::mem::take(&mut s.token),"binding_retired":true}),
            );
        }
        need(t < s.until, STALE)?;
        let id = a["object_uuid"].as_str().unwrap_or("");
        if matches!(name, OBSERVE | SLICE | CONTEXT) {
            need(
                self.properties
                    .get(id)
                    .is_some_and(|p| a["property_uuid"] == *p),
                "SAVED_TARGET",
            )?;
        }
        // A valid in-memory index cannot substitute for a still-valid
        // receipt and current bytes of its observed modules.
        let t = if matches!(self.db, Db::Applied(_) | Db::Committed(_)) {
            if matches!(name, SEARCH | CONTEXT | REFRESH) {
                let observed: Vec<_> = s.records.iter()
                    .filter(|r| !r.digest.is_empty())
                    .map(|r| (r.id.as_str(),r.digest.as_str())).collect();
                let main = self.domain == "main_saved";
                let check = match &self.db {
                    Db::Applied(reader) => reader.recheck(&observed, main),
                    Db::Committed(reader) => observed.iter().try_for_each(|(id, expected)| {
                        let data = reader.committed_source(id, main)?;
                        let text = data["text"].as_str().ok_or("SAVED_TEXT")?;
                        need(sha256(text.as_bytes()) == *expected, "SAVED_COMMIT_DRIFT")
                    }),
                    _ => unreachable!(),
                };
                if let Err(code) = check {
                    s.until = 0.;
                    s.records.clear();
                    return Err(code);
                }
            }
            now()?
        } else { t };
        need(t < s.until, STALE)?;
        let mut out = match name {
            OBSERVE | SLICE => self.obtain(s, id, if name == SLICE { Some(a) } else { None })?,
            SEARCH | CONTEXT => {
                let scope = json!({"root_uuid":self.root,"container_token":self.session,"generation":s.generation,
 "source_kind":if self.domain=="main_saved"{"editable"}else{"database"}});
                let mut result = index::query(&s.records, &scope, a, t)?;
                if a.get("incoming").is_some() {
                    let common_name = self.common.get(id).ok_or("BSL_INCOMING_COMMON_REQUIRED")?;
                    let target = s.records.iter().find(|r| r.id == id).ok_or("BSL_INCOMING_STALE")?;
                    let sources = s.records.iter().map(|r| (r, None, self.common.get(&r.id).map(String::as_str)));
                    let extra = incoming::query(a, target, sources, self.properties.len(), t, common_name)?;
                    result["incoming"] = extra;
                }
                result
            }
            REFRESH if a.get("targets").is_some() => self.refresh_selected(s, &a["targets"])?,
            REFRESH => {
                let ids: Vec<_> = s
                    .records
                    .iter()
                    .filter(|r| r.stale(t))
                    .take(4)
                    .map(|r| r.id.clone())
                    .collect();
                let (mut done, mut failed, mut unindexed) = (0, 0, 0);
                for id in ids {
                    match self.obtain(s, &id, None) {
                        Ok(v) if v["index_fresh"] == true => done += 1,
                        Ok(_) => unindexed += 1,
                        Err(e) if unknown(e) || e == STALE => return Err(e),
                        Err(_) => failed += 1,
                    }
                }
                let end = now()?;
                json!({"refreshed":done,"refused":failed,"unindexable":unindexed,"remaining_stale":s.records.iter().filter(|r|r.stale(end)).count(),"refresh_budget":4})
            }
            _ => return Err(BAD),
        };
        let end = now()?;
        need(end < s.until, STALE)?;
        if a.get("incoming").is_some() {
            need(out["incoming"]["valid_until"].as_f64().is_some_and(|until| end < until),
                "BSL_INCOMING_STALE")?;
        }
        out["binding_token"] = json!(s.token);
        out["binding_retired"] = json!(false);
        Ok(out)
    }
    fn obtain(&self, s: &mut State, id: &str, slice: Option<&Value>) -> Check<Value> {
        let start = now()?;
        need(start < s.until, STALE)?;
        let pos = if let Some(i) = s.records.iter().position(|r| r.id == id) {
            i
        } else {
            let prop = self.properties.get(id).ok_or("SAVED_TARGET")?;
            s.records.push(Observation {
                id: id.to_owned(),
                property: prop.clone(),
                fresh_until: 0.,
                revision: 0,
                digest: String::new(),
                parsed: None,
            });
            s.records.len() - 1
        };
        let record = &mut s.records[pos];
        record.fresh_until = 0.;
        need(s.sequence < MAX, "SAVED_REVISION")?;
        s.sequence += 1;
        let main = self.domain == "main_saved";
        let data = self.db.read(id, main)?;
        let deadline = s.until.min(start + 5.);
        need(now()? < deadline, "SAVED_SNAPSHOT_EXPIRED")?;
        let text = data["text"].as_str().ok_or("SAVED_TEXT")?;
        let total = text.chars().count();
        need(
            text.len() <= 4 * 1048576
                && total <= 1048576
                && !text.contains('\0')
                && data["main"] == main
                && data["range"].as_str().is_some_and(|p| hex(p, 64)),
            "SAVED_RECEIPT",
        )?;
        let hash = sha256(text.as_bytes());
        let mut result = json!({"object_uuid":id,"property_uuid":record.property,"source_domain":self.domain,
 "generation":s.generation,"source_sha256":hash,"revision":s.sequence,"byte_count":text.len(),
 "bom_present":text.starts_with('\u{feff}'),"crlf_count":text.matches("\r\n").count(),
 "editor_buffer_equivalence_verified":false,"source_view":self.domain,"saved_resource_sha256":data["range"],
 "writer_authorized":false,"body_retained":false,"read_verified":true});
        let state = if hash == record.digest && record.parsed.is_some() {
            "UNCHANGED"
        } else {
            match index::parse(text) {
                Ok(module) => {
                    record.parsed = Some(module);
                    "APPLIED"
                }
                Err(reason) => {
                    result["index_reason"] = json!(reason);
                    "UNINDEXABLE"
                }
            }
        };
        let fresh = state != "UNINDEXABLE";
        if fresh {
            record.revision = s.sequence;
            record.digest = hash.clone();
            record.fresh_until = deadline;
        }
        result["status"] = json!(state);
        result["index_status"] = json!(state);
        result["index_fresh"] = json!(fresh);
        if let Some(a) = slice {
            need(
                a["expected_sha256"].is_null() || a["expected_sha256"] == hash,
                "SAVED_SOURCE_CHANGED",
            )?;
            let offset = a["offset"].as_u64().unwrap_or(0) as usize;
            let count = a["count"].as_u64().unwrap_or(4096) as usize;
            need(offset <= total, "SAVED_OFFSET_AFTER_END")?;
            let next = (offset + count).min(total);
            result["status"] = json!("SOURCE_SLICE");
            result["text"] = json!(text.chars().skip(offset).take(count).collect::<String>());
            result["offset"] = json!(offset);
            result["next_offset"] = json!((next < total).then_some(next));
            result["total_code_points"] = json!(total);
            result["position_unit"] = json!("unicode_code_points");
            result["offset_base"] = json!(0);
        }
        need(now()? < deadline, "SAVED_SNAPSHOT_EXPIRED")?;
        Ok(result)
    }
}
