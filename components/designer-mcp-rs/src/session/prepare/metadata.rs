//! Exact saved MainConfiguration selections. Dedicated, previously prepared
//! artificial database. No editor, updates or repository commands in this mode.
use super::*;
use crate::resource::{ordinary_module, utf8};
use rmcp::model::{Tool, ToolAnnotations};
use std::io::Read;

const MODE: &str = "rust-selected-v1";
const DOMAIN: &str = "MainConfiguration";
pub(super) const DIR: &str = "selected-main";
pub(super) const INDEX: &str = "route.log";
const LIMIT: usize = 64;
const START_READ: &str = "read_metadata";
const STATUS: &str = "read_metadata_status";
const PAGE: &str = "read_metadata_page";
pub(crate) const TOOLS: [&str; 3] = [START_READ, STATUS, PAGE];
const ARG: &str = "METADATA_ARGUMENTS_REJECTED";
const BAD_TARGET: &str = "METADATA_TARGETS_REJECTED";
const BAD_PAGE: &str = "METADATA_PAGE_REJECTED";
const UNKNOWN: &str = "METADATA_OUTCOME_UNKNOWN";
const BUSY: &str = "METADATA_ROUTE_BUSY";

pub(crate) fn tool(name: &str) -> Option<Tool> {
    let key = json!({"type":"string","pattern":"^[a-f0-9]{32}$"});
    let (id, description, props, required) = match name {
        START_READ => (
            START_READ,
            "Export one exact saved selection in a dedicated artificial FileDB. Reuse this key to retrieve the same result. Never restart an uncertain read.",
            json!({"request_key":key,"source_domain":{"type":"string","const":DOMAIN},
            "targets":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"object","required":["objectName","uuid"],
            "additionalProperties":false,"properties":{"objectName":{"type":"string"},"uuid":{"type":"string","format":"uuid"}}}}}),
            vec!["request_key", "source_domain", "targets"],
        ),
        STATUS => (
            STATUS,
            "Verify an existing saved selection and its terminal receipt without launching Designer.",
            json!({"request_key":key}),
            vec!["request_key"],
        ),
        PAGE => (
            PAGE,
            "Read a bounded UTF-8 page of one verified component. Later pages require its source SHA-256.",
            json!({"request_key":key,"object_name":{"type":"string"},"component_path":{"type":"string"},
            "expected_sha256":{"type":"string","pattern":"^[a-f0-9]{64}$"},"offset":{"type":"integer","minimum":0},
            "count":{"type":"integer","minimum":1,"maximum":120}}),
            vec!["request_key", "object_name"],
        ),
        _ => return None,
    };
    let schema = json!({"type":"object","properties":props,"required":required,"additionalProperties":false});
    Some(
        Tool::new(id, description, schema.as_object()?.clone()).with_annotations(
            ToolAnnotations::new()
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        ),
    )
}

pub(super) fn validate_mode(seed: &Seed) -> Check<()> {
    if let Some(mode) = seed.install.get("metadata") {
        need(
            mode == MODE
                && seed.assets.len() == 38
                && seed.install.get("session").is_none()
                && seed.install.get("supervisor").is_none()
                && seed.install.get("guard").is_none(),
            "METADATA_MODE",
        )?;
    }
    Ok(())
}

pub(super) fn initialize(dir: &Path, ready: &mut Value) -> Check<()> {
    let base = dir.join(DIR);
    fs::create_dir(&base).map_err(|_| "METADATA_OCCUPIED")?;
    let folder = directory(&base)?;
    let file = File::create_new(base.join(INDEX)).map_err(|_| "METADATA_OCCUPIED")?;
    file.sync_all().map_err(|_| UNKNOWN)?;
    ready["metadata"] =
        json!({"mode":MODE,"dir":database_id(&folder)?,"index":database_id(&file)?});
    Ok(())
}

pub(super) fn verify_root(dir: &Path, ready: &Value) -> Check<()> {
    let folder = directory(&dir.join(DIR))?;
    need(
        ready["metadata"]["mode"] == MODE
            && ready["metadata"]["dir"] == json!(database_id(&folder)?),
        "METADATA_DIRECTORY",
    )
}

fn digest(v: &Value) -> Check<String> {
    Ok(sha256(&serde_json::to_vec(v).map_err(|_| ARG)?))
}
fn load(p: &Path) -> Check<Value> {
    parse(&bounded(p, M)?)
}
fn request_key(a: &Value) -> Check<&str> {
    a["request_key"].as_str().filter(|s| hex(s, 32)).ok_or(ARG)
}
fn only(v: &Value, fields: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.keys().all(|k| fields.contains(&k.as_str())))
}

struct Object {
    target: Value,
    default: String,
    files: Pins,
}
pub(super) struct Selection {
    list: Vec<u8>,
    objects: Vec<Object>,
    pub(super) files: Pins,
}
fn select(a: &Value, targets: &Value, base: &Pins) -> Check<Selection> {
    select_bound(a, targets, base, 8)
}
pub(super) fn select_modules(a: &Value, targets: &Value, base: &Pins) -> Check<Selection> {
    select_bound(a, targets, base, 32)
}
fn select_bound(a: &Value, targets: &Value, base: &Pins, limit: usize) -> Check<Selection> {
    let _ = request_key(a)?;
    need(only(a, &["request_key", "source_domain", "targets"]), ARG)?;
    match a["source_domain"].as_str() {
        Some(DOMAIN) => {}
        Some("editor") => return Err("METADATA_EDITOR_OWNER_REQUIRED"),
        _ => return Err("METADATA_SOURCE_DOMAIN_REJECTED"),
    }
    let items = a["targets"]
        .as_array()
        .filter(|t| (1..=limit).contains(&t.len()))
        .ok_or(BAD_TARGET)?;
    let mut list = String::from("\u{feff}");
    let mut objects = Vec::new();
    let mut files = Pins::new();
    let mut seen = BTreeSet::new();
    for target in items {
        let uid = field(target, "uuid").map_err(|_| BAD_TARGET)?;
        let spec = targets
            .as_array()
            .ok_or(BAD_TARGET)?
            .iter()
            .find(|t| t["uuid"] == uid)
            .ok_or(BAD_TARGET)?;
        let kind = field(spec, "kind")?;
        let top = kind.split('.').next().ok_or(BAD_TARGET)?;
        let name = field(spec, "name")?;
        let path = format!("{top}.{name}");
        need(
            only(target, &["uuid", "objectName"])
                && target["objectName"] == path
                && seen.insert(uid)
                && !path.contains(['\n', '\r', '\0', '/', '\\']),
            BAD_TARGET,
        )?;
        let stem = format!("{top}s/{}", name.replace(".Form.", "/Forms/"));
        let descriptor = format!("{stem}.xml");
        let mut paths = vec![descriptor.clone()];
        let default = match kind {
            "CommonModule" => format!("{stem}/Ext/Module.bsl"),
            "WebService" => {
                paths.push(format!("{stem}/Ext/Module.bsl"));
                descriptor
            }
            "Report" | "DataProcessor" | "Document" => {
                paths.push(format!("{stem}/Ext/ObjectModule.bsl"));
                descriptor
            }
            "CommonForm" | "Report.Form" | "DataProcessor.Form" | "Document.Form" => {
                let module = match spec["model"].as_str() {
                    Some("Managed") => {
                        paths.push(format!("{stem}/Ext/Form.xml"));
                        format!("{stem}/Ext/Form/Module.bsl")
                    }
                    Some("Ordinary") => format!("{stem}/Ext/Form.bin"),
                    _ => return Err(BAD_TARGET),
                };
                // Only nested forms default to the module in the existing API.
                if kind == "CommonForm" {
                    paths.push(module);
                    descriptor
                } else {
                    module
                }
            }
            _ => return Err(BAD_TARGET),
        };
        if !paths.contains(&default) {
            paths.push(default.clone());
        }
        let mut scoped = Pins::new();
        for p in paths {
            let h = base.get(&p).ok_or(BAD_TARGET)?;
            need(files.insert(p.clone(), h.clone()).is_none(), BAD_TARGET)?;
            scoped.insert(p, h.clone());
        }
        objects.push(Object {
            target: target.clone(),
            default,
            files: scoped,
        });
        list.push_str(&path);
        list.push('\n');
    }
    // The existing adapter exposes an explicitly selected nested form under
    // both identities when the parent was also requested. Only use the exact
    // union already selected, never the unfiltered baseline or a directory scan.
    for obj in &mut objects {
        if let Some(parent) = obj.default.strip_suffix(".xml") {
            let prefix = format!("{parent}/Forms/");
            for (p, h) in &files {
                if p.starts_with(&prefix) {
                    obj.files.insert(p.clone(), h.clone());
                }
            }
        }
    }
    Ok(Selection {
        list: list.into_bytes(),
        objects,
        files,
    })
}

fn source(raw: &[u8], path: &str) -> Check<String> {
    if path.ends_with("/Ext/Form.bin") {
        return Ok(utf8(&ordinary_module(raw)?)?
            .replace("\r\n", "\n")
            .replace('\r', "\n"));
    }
    Ok(utf8(raw)?.to_owned())
}
// Match the existing Windows path order: compare case-insensitive components.
// In particular, "Thing/Ext/..." precedes its sibling "Thing.xml".
fn ordered(files: &Pins) -> Vec<(&String, &String)> {
    let mut list = files.iter().collect::<Vec<_>>();
    list.sort_by_cached_key(|(p, _)| p.split('/').map(str::to_lowercase).collect::<Vec<_>>());
    list
}
fn object_rows(dir: &Path, selection: &Selection) -> Check<(Value, String)> {
    exact_files(dir, &selection.files)?;
    let mut manifest = Vec::new();
    for (p, h) in ordered(&selection.files) {
        let data = pinned(&dir.join(p), h, 8 * M)?;
        manifest.push(json!({"path":p,"sha256":h,"bytes":data.len()}));
    }
    let snapshot = digest(&Value::Array(manifest.clone()))?;
    let mut objects = Vec::new();
    for item in &selection.objects {
        let components = manifest
            .iter()
            .filter(|v| {
                v["path"]
                    .as_str()
                    .is_some_and(|p| item.files.contains_key(p))
            })
            .collect::<Vec<_>>();
        let mut row = item.target.clone();
        let h = item.files.get(&item.default).ok_or(BAD_TARGET)?;
        let data = pinned(&dir.join(&item.default), h, 8 * M)?;
        let text = source(&data, &item.default)?;
        row["sha256"] = json!(sha256(text.as_bytes()));
        row["fileSha256"] = json!(h);
        row["totalLines"] = json!(text.lines().count());
        row["defaultComponent"] = json!(item.default);
        row["sourceDomain"] = json!(DOMAIN);
        row["components"] = json!(components);
        objects.push(row);
    }
    Ok((Value::Array(objects), snapshot))
}
fn page(a: &Value, dir: &Path, s: &Selection) -> Check<Value> {
    need(
        only(
            a,
            &[
                "request_key",
                "object_name",
                "component_path",
                "offset",
                "count",
                "expected_sha256",
            ],
        ),
        BAD_PAGE,
    )?;
    let name = field(a, "object_name").map_err(|_| BAD_PAGE)?;
    let item = s
        .objects
        .iter()
        .find(|t| t.target["objectName"] == name)
        .ok_or(BAD_PAGE)?;
    let path = match a.get("component_path") {
        Some(v) => v.as_str().ok_or(BAD_PAGE)?,
        None => &item.default,
    };
    let pin = item.files.get(path).ok_or(BAD_PAGE)?;
    let raw = pinned(&dir.join(path), pin, 8 * M)?;
    let text = source(&raw, path)?;
    let hash = sha256(text.as_bytes());
    let bound = |k: &str, d: u64| a.get(k).map_or(Ok(d), |v| v.as_u64().ok_or(BAD_PAGE));
    let offset = bound("offset", 0)? as usize;
    let count = bound("count", 40)? as usize;
    need(
        (1..=120).contains(&count)
            && ((offset == 0 && a.get("expected_sha256").is_none())
                || a["expected_sha256"] == hash),
        BAD_PAGE,
    )?;
    let mut out = String::new();
    let mut returned = 0;
    for line in text.lines().skip(offset).take(count) {
        if out.len() + usize::from(returned != 0) + line.len() > 24000 {
            break;
        }
        if returned != 0 {
            out.push('\n');
        }
        out.push_str(line);
        returned += 1;
    }
    let total = text.lines().count();
    need(
        offset >= total || returned > 0,
        "INSPECTION_SINGLE_LINE_LIMIT",
    )?;
    Ok(
        json!({"status":"ok","code":"METADATA_PAGE_VERIFIED","resourcesClosed":true,"readOnly":true,
        "requestKey":request_key(a)?,"sourceDomain":DOMAIN,"objectName":name,"uuid":item.target["uuid"],
        "componentPath":path,"fileSha256":pin,"sourceSha256":hash,"offset":offset,"returned":returned,
        "totalLines":total,"text":out,"eof":offset.saturating_add(returned)>=total}),
    )
}

// The pinned index itself is the interprocess lock. Each claim is flushed before
// any invocation. Missing, truncated or unpaired records stop further work.
pub(super) struct Entry {
    pub(super) key: String,
    pub(super) request: String,
    pub(super) result: Option<String>,
}
fn entries(raw: &str) -> Check<Vec<Entry>> {
    need(raw.is_empty() || raw.ends_with('\n'), UNKNOWN)?;
    let mut keys = BTreeSet::new();
    let mut rows: Vec<Entry> = Vec::new();
    for (i, s) in raw.split_terminator('\n').enumerate() {
        if i % 2 == 0 {
            let (key, req) = s.split_once(' ').ok_or(UNKNOWN)?;
            need(
                hex(key, 32) && hex(req, 64) && keys.insert(key) && rows.len() < LIMIT,
                UNKNOWN,
            )?;
            rows.push(Entry {
                key: key.into(),
                request: req.into(),
                result: None,
            });
        } else {
            need(hex(s, 64), UNKNOWN)?;
            rows.last_mut().ok_or(UNKNOWN)?.result = Some(s.into());
        }
    }
    Ok(rows)
}
pub(super) fn append(file: &mut File, line: &str) -> Check<()> {
    writeln!(file, "{line}")
        .and_then(|_| file.sync_all())
        .map_err(|_| UNKNOWN)
}
pub(super) fn read_index(f: &mut File, base: &Path) -> Check<Vec<Entry>> {
    let mut raw = String::new();
    need(f.metadata().map_err(|_| UNKNOWN)?.len() <= 16384, UNKNOWN)?;
    f.read_to_string(&mut raw).map_err(|_| UNKNOWN)?;
    let rows = entries(&raw)?;
    let mut allowed: BTreeSet<_> = rows.iter().map(|r| r.key.as_str()).collect();
    allowed.insert(INDEX);
    for e in fs::read_dir(base).map_err(|_| UNKNOWN)? {
        let e = e.map_err(|_| UNKNOWN)?;
        need(
            e.file_name().to_str().is_some_and(|s| allowed.remove(s)),
            UNKNOWN,
        )?;
        local(&e.path())?;
    }
    need(allowed.is_empty(), UNKNOWN)?;
    Ok(rows)
}

fn export_args(stand: &Path, job: &Path) -> Check<Vec<String>> {
    let path = |p: PathBuf| -> Check<String> {
        let s = p.to_str().ok_or(ARG)?;
        need(!s.contains([';', '=', '"', '\r', '\n', '\0']), ARG)?;
        Ok(s.to_owned())
    };
    Ok(vec![
        "DESIGNER".into(),
        "/F".into(),
        path(stand.join("database"))?,
        "/DisableStartupDialogs".into(),
        "/DisableStartupMessages".into(),
        "/DisableUnrecoverableErrorMessage".into(),
        "/Out".into(),
        path(job.join("export.log"))?,
        "/DumpConfigToFiles".into(),
        path(job.join("files"))?,
        "-Format".into(),
        "Hierarchical".into(),
        "-ListFile".into(),
        path(job.join("selection.txt"))?,
        "/UseHwLicenses+".into(),
    ])
}

// Keep the checked directories, selection and platform image locked through
// validation and publication, including callers that stage a separate payload.
pub(super) struct Export {
    pub(super) job: PathBuf,
    _guards: [File; 7],
}

pub(super) struct Route<'a> {
    pub(super) reader: &'a Reader,
    pub(super) base: PathBuf,
    pub(super) db: [u64; 2],
    pub(super) files: Pins,
    pub(super) exe: String,
    _directory: File,
    pub(super) index: File,
}
impl<'a> Route<'a> {
    pub(super) fn open(r: &'a Reader) -> Check<Self> {
        let f = &r.fixture;
        let base = f.seed.dir.join(DIR);
        let folder = directory(&base)?;
        let ready = pin_json(&f.root.join(PREPARED), &r.pin)?;
        let mut options = OpenOptions::new();
        let file = options
            .read(true)
            .append(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(base.join(INDEX))
            .map_err(|e| {
                if e.raw_os_error() == Some(32) {
                    BUSY
                } else {
                    UNKNOWN
                }
            })?;
        single_file(&file)?;
        need(
            ready["metadata"]["index"] == json!(database_id(&file)?),
            UNKNOWN,
        )?;
        let db = f.validate(&r.pin)?;
        let exe = std::env::current_exe().map_err(|_| ARG)?;
        // current_exe can have a verbatim prefix. The image is read only from
        // the running binary, never a path submitted by an MCP request.
        let exe = exe.to_str().ok_or(ARG)?;
        let exe = sha256(&bounded(
            Path::new(exe.strip_prefix(r"\\?\").unwrap_or(exe)),
            64 * M,
        )?);
        Ok(Self {
            reader: r,
            base,
            db,
            files: manifest(&ready["files"], 30)?,
            exe,
            _directory: folder,
            index: file,
        })
    }
    pub(super) fn check(&self) -> Check<()> {
        let f = &self.reader.fixture;
        need(f.validate(&self.reader.pin)? == self.db, UNKNOWN)?;
        let db = database(&f.seed.dir.join("database/1Cv8.1CD"), self.db, true)?;
        crate::profile::with_held(db, |_| Ok(Value::Null))?;
        Ok(())
    }
    pub(super) fn request(&self, a: &Value) -> Value {
        json!({"prepared":self.reader.pin,"install":self.reader.fixture.seal,
               "adapterSha256":self.exe,"database":self.db,"arguments":a,"automaticRetry":false})
    }
    pub(super) fn verify_export(&self, job: &Path, req: &Value, selection: &Selection) -> Check<Value> {
        let args = &req["arguments"];
        let f = &self.reader.fixture;
        let argv = export_args(&f.seed.dir, job)?;
        need(
            req == &self.request(args)
                && load(&job.join("request.json"))? == *req
                && load(&job.join("intent.json"))?
                    == json!({"args":argv,"request":digest(req)?,"selection":sha256(&selection.list)})
                && bounded(&job.join("selection.txt"), 65536)? == selection.list
                && load(&job.join("exit.json"))? == json!({"exit":0}),
            UNKNOWN,
        )?;
        let state = load(&job.join("process.json"))?;
        after::gone(&state)?;
        Ok(state)
    }
    fn receipt(&self, job: &Path, req: &Value, selection: &Selection) -> Check<Value> {
        let key = request_key(&req["arguments"])?;
        let state = self.verify_export(job, req, selection)?;
        let (objects, snapshot) = object_rows(&job.join("files"), selection)?;
        let result = json!({"status":"ok","code":"INSPECTION_VERIFIED","sourceDomain":DOMAIN,
            "requestKey":key,"adapterSha256":self.exe,"requestSha256":digest(req)?,
            "snapshotSha256":snapshot,"process":state,"objects":objects,"readOnly":true,
            "resourcesClosed":true,"platformStopped":true,"leaseReleased":true,"nativeStarted":true,"automaticRetry":false});
        need(
            serde_json::to_vec(&result).map_err(|_| UNKNOWN)?.len() <= 120000,
            UNKNOWN,
        )?;
        Ok(result)
    }
    pub(super) fn export(&mut self, req: &Value, selection: &Selection) -> Check<Export> {
        let f = &self.reader.fixture;
        let key = request_key(&req["arguments"])?;
        let job = self.base.join(key);
        let out = job.join("files");
        let argv = export_args(&f.seed.dir, &job)?;
        command_line(f.image.to_str().ok_or(ARG)?, &argv)?;
        let _root = directory(&f.root)?;
        let _stand = directory(&f.seed.dir)?;
        let _db = directory(&f.seed.dir.join("database"))?;
        no_file(&job)?;
        append(&mut self.index, &format!("{key} {}", digest(req)?))?;
        fs::create_dir(&job).map_err(|_| UNKNOWN)?;
        let _job = directory(&job)?;
        fs::create_dir(&out).map_err(|_| UNKNOWN)?;
        let _out = directory(&out)?;
        let pin = persist(&job.join("request.json"), req.clone())?;
        let file = job.join("selection.txt");
        let mut list = OpenOptions::new()
            .create_new(true)
            .write(true)
            .share_mode(0)
            .open(&file)
            .map_err(|_| UNKNOWN)?;
        single_file(&list)?;
        list.write_all(&selection.list)
            .and_then(|_| list.sync_all())
            .map_err(|_| UNKNOWN)?;
        drop(list);
        // Keep the list and the platform image open without write/delete sharing.
        let hold = |p: &Path| -> Check<File> {
            local(p)?;
            let h = OpenOptions::new()
                .read(true)
                .share_mode(1)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(p)
                .map_err(|_| UNKNOWN)?;
            single_file(&h)?;
            Ok(h)
        };
        let _list = hold(&file)?;
        let _image = hold(&f.image)?;
        let intent = persist(
            &job.join("intent.json"),
            json!({"args":argv,"request":pin,"selection":sha256(&selection.list)}),
        )?;
        self.check()?;
        need(
            runtime(&f.root, &f.seed.assets)? == f.image
                && pin_json(&job.join("request.json"), &pin)? == *req
                && bounded(&file, 65536)? == selection.list
                && fs::read_dir(&out).map_err(|_| UNKNOWN)?.next().is_none(),
            UNKNOWN,
        )?;
        for name in [
            "export.log",
            "process.json",
            "exit.json",
            "receipt.json",
            "receipt.publishing",
        ] {
            no_file(&job.join(name))?;
        }
        pinned(&job.join("intent.json"), &intent, M)?;
        let (child, pid, birth) = launch_platform(&f.image, &f.root, &argv)?;
        let state = json!({"pid":pid,"birth":birth});
        let stamp = persist(&job.join("process.json"), state.clone())?;
        let mut code = 0;
        // SAFETY: the retained handle belongs to this single owned CLI child.
        let known = unsafe {
            WaitForSingleObject(child.as_raw_handle(), 120000) == 0
                && GetExitCodeProcess(child.as_raw_handle(), &mut code) != 0
        };
        need(known, UNKNOWN)?;
        drop(child);
        persist(&job.join("exit.json"), json!({"exit":code}))?;
        need(
            code == 0 && pin_json(&job.join("process.json"), &stamp)? == state,
            UNKNOWN,
        )?;
        self.check()?;
        Ok(Export { job, _guards: [_root, _stand, _db, _job, _out, _list, _image] })
    }
    fn execute(&mut self, req: &Value, selection: &Selection) -> Check<Value> {
        let export = self.export(req, selection)?;
        let result = self.receipt(&export.job, req, selection)?;
        let terminal = publish_signal(&export.job.join("receipt.json"), result.clone())?;
        append(&mut self.index, &terminal)?;
        Ok(result)
    }
    fn run(&mut self, name: &str, a: &Value) -> Check<Value> {
        let key = request_key(a)?;
        let targets = &self.reader.fixture.seed.targets;
        let plan = match name {
            START_READ => Some(select(a, targets, &self.files)?),
            STATUS if only(a, &["request_key"]) => None,
            PAGE => None,
            _ => return Err(ARG),
        };
        let rows = read_index(&mut self.index, &self.base)?;
        let mut found = None;
        for row in &rows {
            let job = self.base.join(&row.key);
            let _slot = directory(&job)?;
            let req = pin_json(&job.join("request.json"), &row.request)?;
            let original = &req["arguments"];
            need(
                request_key(original)? == row.key && self.request(original) == req,
                UNKNOWN,
            )?;
            if row.key == key && plan.is_some() {
                need(original == a, "METADATA_REPLAY_SCOPE_CHANGED")?;
            }
            let terminal = row.result.as_ref().ok_or(UNKNOWN)?;
            let scope = select(original, targets, &self.files)?;
            let stored = pin_json(&job.join("receipt.json"), terminal)?;
            need(self.receipt(&job, &req, &scope)? == stored, UNKNOWN)?;
            if row.key == key {
                let mut value = stored;
                value["replayed"] = json!(true);
                if name == PAGE {
                    value = page(a, &job.join("files"), &scope)?;
                }
                found = Some(value);
            }
        }
        if let Some(value) = found {
            return Ok(value);
        }
        let scope = plan.ok_or("METADATA_STATUS_UNAVAILABLE")?;
        need(rows.len() < LIMIT, "METADATA_LIMIT")?;
        // Distinguish a known refusal before the claim from an interrupted
        // launch. Once claimed, even an early exit must retain the barrier.
        self.check()?;
        environment::check_inherited()?;
        let request = self.request(a);
        self.execute(&request, &scope).map_err(|_| UNKNOWN)
    }
}

impl Reader {
    pub(crate) fn selected(&self, name: &str, a: Value) -> Result<Value, Value> {
        let result = Route::open(self).and_then(|mut route| {
            let result = route.run(name, &a);
            crate::profile::with_held(route.index, |_| result)
        });
        result.map_err(|code| {
            let status = match code {
                BUSY => "pending",
                c if environment::refused(c) => "refused",
                ARG
                | BAD_TARGET
                | BAD_PAGE
                | "METADATA_EDITOR_OWNER_REQUIRED"
                | "METADATA_SOURCE_DOMAIN_REJECTED"
                | "METADATA_REPLAY_SCOPE_CHANGED"
                | "METADATA_LIMIT"
                | "SESSION_DATABASE_ACCESS"
                | "INSPECTION_SINGLE_LINE_LIMIT" => "refused",
                "METADATA_STATUS_UNAVAILABLE" => "unavailable",
                _ => "needs-review",
            };
            json!({"status":status,"requestKey":request_key(&a).ok(),"code":code,
                "readOnly":true,"resourcesClosed":false,"automaticRetry":false})
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> (Value, Value, Pins) {
        let key = "a".repeat(32);
        let id = "12f9ed00-dc96-4f4f-803c-a3a7d7880091";
        let target = json!({"objectName":"Report.Sample.Form.Test","uuid":id});
        let args = json!({"request_key":key,"targets":[target],"source_domain":DOMAIN});
        let specs =
            json!([{"kind":"Report.Form","name":"Sample.Form.Test","uuid":id,"model":"Managed"}]);
        let pins = [
            "Reports/Sample.xml",
            "Reports/Sample/Forms/Test.xml",
            "Reports/Sample/Forms/Test/Ext/Form.xml",
            "Reports/Sample/Forms/Test/Ext/Form/Module.bsl",
        ]
        .into_iter()
        .map(|p| (p.into(), sha256(p.as_bytes())))
        .collect();
        (args, specs, pins)
    }
    #[test]
    fn service_and_common_forms_keep_descriptor_defaults_and_exact_modules() {
        let specs = json!([
            {"kind":"WebService","name":"Endpoint","uuid":"a"},
            {"kind":"CommonForm","name":"View","model":"Managed","uuid":"b"},
            {"kind":"CommonForm","name":"Legacy","model":"Ordinary","uuid":"c"}
        ]);
        let args = json!({"request_key":"a".repeat(32),"source_domain":DOMAIN,"targets":[
            {"objectName":"WebService.Endpoint","uuid":"a"},
            {"objectName":"CommonForm.View","uuid":"b"},
            {"objectName":"CommonForm.Legacy","uuid":"c"}
        ]});
        let groups: [&[&str]; 3] = [
            &[
                "WebServices/Endpoint.xml",
                "WebServices/Endpoint/Ext/Module.bsl",
            ],
            &[
                "CommonForms/View.xml",
                "CommonForms/View/Ext/Form.xml",
                "CommonForms/View/Ext/Form/Module.bsl",
            ],
            &["CommonForms/Legacy.xml", "CommonForms/Legacy/Ext/Form.bin"],
        ];
        let mut pins: Pins = groups
            .iter()
            .flat_map(|group| group.iter())
            .map(|&p| (p.to_owned(), sha256(p.as_bytes())))
            .collect();
        pins.insert("CommonForms/Other.xml".into(), sha256(b"foreign"));
        let scope = select(&args, &specs, &pins).unwrap();
        assert_eq!(scope.files.len(), 7);
        assert_eq!(scope.objects.len(), 3);
        for (row, group) in scope.objects.iter().zip(groups) {
            assert_eq!(row.default, group[0]);
            assert_eq!(row.files.len(), group.len());
            for &p in group {
                assert_eq!(row.files.get(p), pins.get(p));
                let mut missing = pins.clone();
                missing.remove(p);
                assert!(matches!(select(&args, &specs, &missing), Err(BAD_TARGET)));
            }
        }
        let mut changed = args.clone();
        changed["targets"][1]["uuid"] = json!("c");
        assert!(matches!(select(&changed, &specs, &pins), Err(BAD_TARGET)));
        let mut wrong = specs.clone();
        wrong[1]["model"] = json!("Ordinary");
        assert!(matches!(select(&args, &wrong, &pins), Err(BAD_TARGET)));
        wrong[1]["model"] = Value::Null;
        assert!(matches!(select(&args, &wrong, &pins), Err(BAD_TARGET)));
    }
    #[test]
    fn parent_sees_only_explicitly_selected_form_components() {
        let (mut a, mut t, mut pins) = sample();
        let id = "12f9ed00-dc96-4f4f-803c-a3a7d7880092";
        t.as_array_mut()
            .unwrap()
            .push(json!({"kind":"Report","name":"Sample","uuid":id}));
        pins.insert(
            "Reports/Sample/Ext/ObjectModule.bsl".into(),
            sha256(b"module"),
        );
        pins.insert("Reports/Sample/Forms/Other.xml".into(), sha256(b"other"));
        let form = a["targets"][0].clone();
        a["targets"] = json!([{"objectName":"Report.Sample","uuid":id}]);
        let single = select(&a, &t, &pins).unwrap();
        assert_eq!(single.files.len(), 2);
        assert_eq!(single.objects[0].files, single.files);
        a["targets"].as_array_mut().unwrap().push(form);
        let joint = select(&a, &t, &pins).unwrap();
        assert_eq!(joint.files.len(), 5);
        assert_eq!(joint.objects[0].files, joint.files);
        assert_eq!(joint.objects[1].files.len(), 3);
        assert!(!joint.files.contains_key("Reports/Sample/Forms/Other.xml"));
        let names = ordered(&joint.files)
            .into_iter()
            .map(|(p, _)| p.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "Reports/Sample/Ext/ObjectModule.bsl",
                "Reports/Sample/Forms/Test/Ext/Form/Module.bsl",
                "Reports/Sample/Forms/Test/Ext/Form.xml",
                "Reports/Sample/Forms/Test.xml",
                "Reports/Sample.xml"
            ]
        );
    }
    #[test]
    fn only_listed_form_not_parent() {
        let (a, t, base) = sample();
        let scope = select(&a, &t, &base).unwrap();
        assert_eq!(scope.list, "\u{feff}Report.Sample.Form.Test\n".as_bytes());
        assert_eq!(scope.files.len(), 3);
        assert!(!scope.files.contains_key("Reports/Sample.xml"));
        let argv = export_args(Path::new("stand"), Path::new("job")).unwrap();
        assert_eq!(argv.iter().filter(|s| *s == "-ListFile").count(), 1);
        assert_eq!(
            argv[argv.len() - 2],
            Path::new("job").join("selection.txt").to_str().unwrap()
        );
        assert!(
            !argv
                .iter()
                .any(|a| a.contains("Update") || a.contains("Load"))
        );
    }
    #[test]
    fn scope_cannot_be_extended_or_retargeted() {
        let (a, t, base) = sample();
        for (k, v) in [
            ("uuid", "other"),
            ("objectName", "Report.Sample"),
            ("extra", "true"),
        ] {
            let mut other = a.clone();
            other["targets"][0][k] = json!(v);
            assert!(select(&other, &t, &base).is_err());
        }
        for (k, v) in [
            ("request_key", json!("A".repeat(32))),
            ("source_domain", json!("DBConfiguration")),
            ("source_domain", json!("editor")),
            ("targets", json!([])),
            ("targets", json!([a["targets"][0], a["targets"][0]])),
            ("targets", json!(vec![a["targets"][0].clone(); 9])),
            ("path", json!("other")),
        ] {
            let mut other = a.clone();
            other[k] = v;
            assert!(select(&other, &t, &base).is_err());
        }
        for p in base.keys().filter(|p| p.contains("/Forms/")) {
            let mut changed = base.clone();
            changed.remove(p);
            assert!(select(&a, &t, &changed).is_err());
        }
    }
    #[test]
    fn interrupted_index_never_authorizes_a_new_slot() {
        let k = "a".repeat(32);
        let pin = sha256(b"first");
        let claim = format!("{k} {pin}\n");
        let full = format!("{claim}{pin}\n");
        assert!(entries(&claim).unwrap()[0].result.is_none());
        for len in 1..full.len() {
            assert!(!entries(&full[..len]).is_ok_and(|v| v.iter().any(|r| r.result.is_some())));
        }
        assert_eq!(
            entries(&full).unwrap()[0].result.as_deref(),
            Some(pin.as_str())
        );
        for invalid in [
            format!("{full}{claim}"),
            format!("{claim}{claim}"),
            format!("{full}\n"),
            format!("{pin}\n"),
        ] {
            assert!(entries(&invalid).is_err());
        }
    }
    #[test]
    fn page_bound_to_object_and_source_hash() {
        let (a, t, mut base) = sample();
        let content = "\u{feff}Текст 🧪\r\nСтрока 2\r\n";
        let p = "Reports/Sample/Forms/Test/Ext/Form/Module.bsl";
        base.insert(p.into(), sha256(content.as_bytes()));
        let selection = select(&a, &t, &base).unwrap();
        let root = std::env::temp_dir().join(format!(
            "saved-{:032x}",
            windows::core::GUID::new().unwrap().to_u128()
        ));
        fs::create_dir(&root).unwrap();
        fs::create_dir_all(root.join(p).parent().unwrap()).unwrap();
        File::create_new(root.join(p))
            .unwrap()
            .write_all(content.as_bytes())
            .unwrap();
        let args = json!({"request_key":a["request_key"],"object_name":a["targets"][0]["objectName"],"count":1});
        let first = page(&args, &root, &selection).unwrap();
        assert_eq!(first["text"], "Текст 🧪");
        assert_eq!(first["totalLines"], 2);
        assert_ne!(first["sourceSha256"], first["fileSha256"]);
        for (k, v) in [
            ("offset", json!(1)),
            ("count", json!(121)),
            ("offset", json!(-1)),
            ("count", json!(true)),
            ("expected_sha256", json!("f".repeat(64))),
            ("component_path", json!("Reports/Sample.xml")),
            ("object_name", json!("Report.Other")),
        ] {
            let mut other = args.clone();
            other[k] = v;
            assert!(page(&other, &root, &selection).is_err());
        }
        let mut next = args;
        next["offset"] = json!(1);
        next["expected_sha256"] = first["sourceSha256"].clone();
        assert_eq!(page(&next, &root, &selection).unwrap()["text"], "Строка 2");
        fs::write(root.join(p), b"drift").unwrap();
        assert_eq!(page(&next, &root, &selection), Err("PROFILE_DRIFT"));
        fs::remove_dir_all(root).unwrap();
    }
}
