//! Two separately authorized changes on an owned standalone FileDB only.
//! The manifest commits to an exact XML/BSL pair before the DB exists.
//! No caller can supply a path for a native command or authorize a different DB.
use super::metadata::{self, Route};
use super::*;
use rmcp::model::{Tool, ToolAnnotations};
mod bundle;
pub(crate) mod deployment;

const PREPARE: &str = "prepare_change";
const SAVE: &str = "save_prepared_sources";
const PLAN: &str = "prepare_saved_configuration_update";
const UPDATE: &str = "apply_saved_configuration_update";
const STATUS: &str = "operation_status";
pub(crate) const TOOLS: [&str; 5] = [PREPARE, SAVE, PLAN, UPDATE, STATUS];
const ARG: &str = "CHANGE_ARGUMENTS";
const MODE: &str = "CHANGE_PROFILE";
const UNKNOWN: &str = "CHANGE_OUTCOME_UNKNOWN";
const DRIFT: &str = "CHANGE_SOURCE_DRIFT";
const FOREIGN: &str = "CHANGE_PENDING_SCOPE";
const DENIED: &str = "CHANGE_PERMISSION";
const REPLAY: &str = "CHANGE_REPLAY_CONFLICT";
const PREVIOUS: &str = "CHANGE_SAVE_REQUIRED";
const STOPPED: &str = "CHANGE_PREFLIGHT_STOPPED";
const PACKAGE: &str = "change-source";

pub(crate) fn tool(name: &str) -> Option<Tool> {
    let id = json!({"type":"string","pattern":"^[a-f0-9]{32}$"});
    let digest = json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
    let yes = json!({"type":"boolean","const":true});
    let (key, help, props, required) = match name {
        PREPARE => (
            PREPARE,
            "Verify the sealed common module package for this isolated FileDB. Does not launch 1C.",
            json!({"expectedGoldModuleSha256":digest,"expectedUuid":{"type":"string"},"objectName":{"type":"string"},"sourceRoot":{"type":"string"}}),
            vec![
                "expectedGoldModuleSha256",
                "expectedUuid",
                "objectName",
                "sourceRoot",
            ],
        ),
        SAVE => (
            SAVE,
            "Save only the pinned BSL in MainConfiguration. Never updates the database.",
            json!({"changeId":id,"fingerprint":digest,"requestKey":id,"confirmedDeployPermission":yes,
            "confirmedAlreadyCaptured":{"type":"boolean","const":false},"confirmedLockPermission":{"type":"boolean","const":false}}),
            vec![
                "changeId",
                "fingerprint",
                "requestKey",
                "confirmedDeployPermission",
            ],
        ),
        PLAN => (
            PLAN,
            "Derive an update plan from a verified save receipt. Apply rechecks both versions and pending scope.",
            json!({}),
            vec![],
        ),
        UPDATE => (
            UPDATE,
            "Apply the one verified saved module during an authorized ordinary maintenance window. No load or capture.",
            json!({"planId":id,"fingerprint":digest,"requestKey":id,"confirmedDatabaseUpdatePermission":yes,
                "confirmedOrdinaryMaintenanceWindow":yes}),
            vec![
                "planId",
                "fingerprint",
                "requestKey",
                "confirmedDatabaseUpdatePermission",
                "confirmedOrdinaryMaintenanceWindow",
            ],
        ),
        STATUS => (
            STATUS,
            "Read the durable operation receipt by changeId or planId. Does not launch 1C.",
            json!({"operationId":id}),
            vec!["operationId"],
        ),
        _ => return None,
    };
    let schema = json!({"type":"object","properties":props,"required":required,"additionalProperties":false});
    let write = matches!(key, SAVE | UPDATE);
    Some(
        Tool::new(key, help, schema.as_object()?.clone()).with_annotations(
            ToolAnnotations::new()
                .read_only(!write)
                .destructive(write)
                .idempotent(true)
                .open_world(false),
        ),
    )
}
fn only(a: &Value, keys: &[&str]) -> bool {
    a.as_object()
        .is_some_and(|obj| obj.keys().all(|k| keys.contains(&k.as_str())))
}
fn hash(data: &Value) -> Check<String> {
    Ok(sha256(&serde_json::to_vec(data).map_err(|_| ARG)?))
}
pub(super) fn enabled(seed: &Seed) -> bool {
    seed.install.get("commonChange").is_some() || seed.install.get("moduleDeployment").is_some()
}
pub(super) fn validate_mode(seed: &Seed) -> Check<()> {
    if !enabled(seed) {
        return Ok(());
    }
    if let Some(profile) = seed.install.get("moduleDeployment") {
        need(seed.assets.len() == 38
            && ["metadata", "session", "supervisor", "guard", "commonChange"]
                .iter().all(|k| seed.install.get(k).is_none()), MODE)?;
        return deployment::validate(profile);
    }
    let a = &seed.install["commonChange"];
    need(
        seed.assets.len() == 38
            && ["metadata", "session", "supervisor", "guard"]
                .iter()
                .all(|k| seed.install.get(k).is_none())
            && only(
                a,
                &[
                    "mode",
                    "uuid",
                    "initial",
                    "descriptor",
                    "before",
                    "after",
                    "next",
                    "allowSave",
                    "allowUpdate",
                    "bundle",
                ],
            )
            && bundle::valid(a)
            && a["uuid"] == seed.install["syntax"]
            && a["initial"] == seed.install["saved"]
            && a["initial"] != a["next"]
            && a["before"] != a["after"]
            && ["initial", "descriptor", "before", "after", "next"]
                .iter()
                .all(|k| a[k].as_str().is_some_and(|s| hex(s, 64)))
            && a["allowSave"].is_boolean()
            && a["allowUpdate"].is_boolean(),
        MODE,
    )
}
fn normalized(data: &[u8]) -> Check<String> {
    let s = crate::resource::utf8(data)?.replace("\r\n", "\n");
    need(
        !s.is_empty() && s.len() <= 262144 && !s.contains(['\0', '\r', '\u{feff}']),
        DRIFT,
    )?;
    Ok(sha256(s.as_bytes()))
}
struct Scope {
    name: String,
    uid: String,
    xml: String,
    bsl: String,
    initial: String,
    next: String,
    original: Pins,
    proposed: Pins,
    save: bool,
    update: bool,
    binding: Value,
}
impl Scope {
    fn new(route: &Route) -> Check<Self> {
        let f = &route.reader.fixture;
        let (uid, name, initial) = f.common()?;
        let a = &f.seed.install["commonChange"];
        let short = name.strip_prefix("CommonModule.").ok_or(MODE)?;
        need(
            !short.is_empty() && short.chars().all(|c| c.is_alphanumeric() || c == '_'),
            MODE,
        )?;
        let xml = format!("CommonModules/{short}.xml");
        let bsl = format!("CommonModules/{short}/Ext/Module.bsl");
        let original = Pins::from([
            (xml.clone(), field(a, "descriptor")?.to_owned()),
            (bsl.clone(), field(a, "before")?.to_owned()),
        ]);
        need(
            original.iter().all(|(p, h)| route.files.get(p) == Some(h)),
            DRIFT,
        )?;
        let mut proposed = original.clone();
        proposed.insert(bsl.clone(), field(a, "after")?.into());
        let binding = json!({"profile":f.seal,"prepared":route.reader.pin,"scope":a,"database":route.db,"server":route.exe,"name":name});
        Ok(Self {
            name: name.into(),
            uid: uid.into(),
            xml,
            bsl,
            initial: initial.into(),
            next: field(a, "next")?.into(),
            original,
            proposed,
            save: a["allowSave"] == true,
            update: a["allowUpdate"] == true,
            binding,
        })
    }
    fn package(&self, f: &Fixture) -> Check<()> {
        let dir = f.root.join(PACKAGE);
        exact_files(&dir, &self.proposed)?;
        need(
            normalized(&pinned(&dir.join(&self.bsl), &self.proposed[&self.bsl], M)?)? == self.next,
            DRIFT,
        )
    }
    fn main(&self, path: &Path, new: bool) -> Check<()> {
        let files = if new { &self.proposed } else { &self.original };
        exact_files(path, files).map_err(|_| DRIFT)?;
        let raw = pinned(&path.join(&self.bsl), &files[&self.bsl], M)?;
        need(
            normalized(&raw)? == *if new { &self.next } else { &self.initial },
            DRIFT,
        )
    }
    fn db(&self, r: &Route, new: bool) -> Check<Value> {
        r.check()?;
        let file = database(
            &r.reader.fixture.seed.dir.join("database/1Cv8.1CD"),
            r.db,
            true,
        )?;
        let v = crate::profile::read_held(
            file,
            &self.uid,
            &self.name,
            if new { &self.next } else { &self.initial },
        )?;
        need(
            v["resourcesReleased"] == true
                && v["proof"]["table"] == "CONFIG"
                && v["proof"]["sourceRereadVerified"] == true,
            DRIFT,
        )?;
        Ok(v)
    }
    fn plan(&self, previous: Option<&str>) -> Check<Plan> {
        let kind = if previous.is_some() { UPDATE } else { SAVE };
        let stamp = hash(&json!({"binding":self.binding,"kind":kind,"previousReceipt":previous}))?;
        Ok(Plan {
            kind,
            id: stamp[..32].to_owned(),
            stamp,
        })
    }
}
struct Plan {
    kind: &'static str,
    id: String,
    stamp: String,
}
impl Plan {
    fn update(&self) -> bool {
        self.kind == UPDATE
    }
    fn validate(&self, a: &Value, permitted: bool) -> Check<()> {
        let slot = if self.update() { "planId" } else { "changeId" };
        need(permitted, DENIED)?;
        if self.update() {
            need(
                only(
                    a,
                    &[
                        "planId",
                        "requestKey",
                        "fingerprint",
                        "confirmedDatabaseUpdatePermission",
                        "confirmedOrdinaryMaintenanceWindow",
                    ],
                ),
                ARG,
            )?;
            need(
                a["confirmedDatabaseUpdatePermission"] == true
                    && a["confirmedOrdinaryMaintenanceWindow"] == true,
                DENIED,
            )?;
        } else {
            need(
                only(
                    a,
                    &[
                        "changeId",
                        "requestKey",
                        "fingerprint",
                        "confirmedDeployPermission",
                        "confirmedAlreadyCaptured",
                        "confirmedLockPermission",
                    ],
                ),
                ARG,
            )?;
            need(
                a["confirmedDeployPermission"] == true
                    && ["confirmedAlreadyCaptured", "confirmedLockPermission"]
                        .iter()
                        .all(|k| a.get(k).is_none_or(|v| v == false)),
                DENIED,
            )?;
        }
        need(
            a[slot] == self.id
                && a["fingerprint"] == self.stamp
                && a["requestKey"].as_str().is_some_and(|s| hex(s, 32)),
            ARG,
        )
    }
    fn request(&self, a: &Value) -> Value {
        json!({"operationId":self.id,"kind":self.kind,"arguments":a,"automaticRetry":false})
    }
    fn receipt(&self, a: &Value, steps: &Value, s: &Scope) -> Value {
        json!({"operationId":self.id,"kind":self.kind,"fingerprint":self.stamp,"requestKey":a["requestKey"],
            "state":"Succeeded","diagnosticCode":null,"exitCode":0,
            "summary":{"uuid":s.uid,"objectName":s.name,"mainSha256":s.next,"databaseSha256":if self.update(){&s.next}else{&s.initial},
            "sourceSaved":true,"databaseUpdated":self.update(),"nativeCommands":steps,"pending":if self.update(){json!([])}else{json!([s.name])},
            "resourcesReleased":true,"resultKnown":true,"automaticRetry":false}})
    }
}

// Brief is intentionally strict for the approved Russian 8.3.18 test runtime.
// Unknown formats and every additional difference fail closed.
fn report_text(raw: &[u8]) -> Check<String> {
    let text = match raw.strip_prefix(b"\xff\xfe") {
        Some(body) => crate::resource::utf16(body),
        None => crate::resource::utf8(raw).map(str::to_owned),
    }
    .map_err(|_| FOREIGN)?;
    Ok(text.replace("\r\n", "\n"))
}
const HEADING: &str = "\n\t***- Объект изменен\n\t-->- Объект присутствует только в конфигурации базы данных\n\t<--- Объект присутствует только в основной конфигурации\n\t^- Порядок объекта изменен\n\n";
fn brief(raw: &[u8], name: &str, pending: bool) -> Check<()> {
    let txt = report_text(raw)?;
    let mut expected = String::from(HEADING);
    if pending {
        let short = name.strip_prefix("CommonModule.").ok_or(MODE)?;
        expected.push_str(&format!("\t- ***Конфигурация.EditorFixture\n\t\t- ***ОбщийМодуль.{short}\n\t\t\t- Модуль - Изменено\n"));
    }
    need(txt == expected, FOREIGN)
}
fn write_once(path: &Path, bytes: &[u8]) -> Check<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .open(path)
        .map_err(|_| UNKNOWN)?;
    single_file(&file)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| UNKNOWN)
}
fn held(p: &Path) -> Check<File> {
    local(p)?;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(p)
        .map_err(|_| UNKNOWN)?;
    single_file(&file)?;
    Ok(file)
}
const PHASES: [&str; 5] = ["before", "pending", "write", "after", "final"];
// Absence of a write intent alone never proves a refusal. This check is
// additional to a completed read, its observed mismatch and the sealed receipt.
fn refusal_files(root: &Path, phase: &str, update: bool) -> Check<()> {
    for item in fs::read_dir(root).map_err(|_| UNKNOWN)? {
        let name = item.map_err(|_| UNKNOWN)?.file_name();
        let allowed = match name.to_str().ok_or(UNKNOWN)? {
            "request.json"
            | "receipt.json"
            | "select.txt"
            | "before"
            | "before.log"
            | "before-intent.json"
            | "before-process.json"
            | "before-exit.json" => true,
            "payload" | "load.txt" => !update,
            "pending.txt"
            | "pending.log"
            | "pending-intent.json"
            | "pending-process.json"
            | "pending-exit.json" => phase == "pending",
            _ => false,
        };
        need(allowed, UNKNOWN)?;
    }
    Ok(())
}
fn arguments(dir: &Path, job: &Path, phase: &str, update: bool) -> Check<Vec<String>> {
    let path = |p: PathBuf| -> Check<String> {
        let s = p.to_str().ok_or(ARG)?;
        need(!s.contains([';', '=', '"', '\r', '\n', '\0']), ARG)?;
        Ok(s.to_owned())
    };
    let mut v = vec![
        "DESIGNER".into(),
        "/F".into(),
        path(dir.join("database"))?,
        "/DisableStartupDialogs".into(),
        "/DisableStartupMessages".into(),
        "/DisableUnrecoverableErrorMessage".into(),
        "/Out".into(),
        path(job.join(format!("{phase}.log")))?,
    ];
    match phase {
        "before" | "after" => v.extend([
            "/DumpConfigToFiles".into(),
            path(job.join(phase))?,
            "-Format".into(),
            "Hierarchical".into(),
            "-ListFile".into(),
            path(job.join("select.txt"))?,
        ]),
        "pending" | "final" => v.extend([
            "/CompareCfg".into(),
            "-FirstConfigurationType".into(),
            "DBConfiguration".into(),
            "-SecondConfigurationType".into(),
            "MainConfiguration".into(),
            "-ReportType".into(),
            "Brief".into(),
            "-IncludeChangedObjects".into(),
            "-IncludeDeletedObjects".into(),
            "-IncludeAddedObjects".into(),
            "-ReportFormat".into(),
            "txt".into(),
            "-ReportFile".into(),
            path(job.join(format!("{phase}.txt")))?,
        ]),
        "write" if update => v.extend([
            "/UpdateDBCfg".into(),
            "-Dynamic-".into(),
            "-WarningsAsErrors".into(),
        ]),
        "write" => v.extend([
            "/LoadConfigFromFiles".into(),
            path(job.join("payload"))?,
            "-Format".into(),
            "Hierarchical".into(),
            "-ListFile".into(),
            path(job.join("load.txt"))?,
        ]),
        _ => return Err(ARG),
    }
    v.push("/UseHwLicenses+".into());
    Ok(v)
}
struct Job<'a> {
    root: PathBuf,
    plan: &'a Plan,
    scope: &'a Scope,
    request: String,
}
impl Job<'_> {
    fn file(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
    fn check_inputs(&self) -> Check<()> {
        need(
            bounded(&self.file("select.txt"), 1024)?
                == format!("\u{feff}{}\r\n", self.scope.name).as_bytes(),
            DRIFT,
        )?;
        if self.plan.update() {
            no_file(&self.file("load.txt"))?;
            no_file(&self.file("payload"))?;
        } else {
            let s = self.scope;
            need(
                bounded(&self.file("load.txt"), 1024)?
                    == format!("\u{feff}{}\r\n", s.bsl).as_bytes(),
                DRIFT,
            )?;
            exact_files(
                &self.file("payload"),
                &Pins::from([(s.bsl.clone(), s.proposed[&s.bsl].clone())]),
            )?;
        }
        pin_json(&self.file("request.json"), &self.request)?;
        Ok(())
    }
    fn create(&self, f: &Fixture, req: &Value, source: Option<&Path>) -> Check<Vec<File>> {
        fs::create_dir(&self.root).map_err(|_| UNKNOWN)?;
        let mut guards = vec![directory(&self.root)?];
        need(
            persist(&self.file("request.json"), req.clone())? == self.request,
            UNKNOWN,
        )?;
        write_once(
            &self.file("select.txt"),
            format!("\u{feff}{}\r\n", self.scope.name).as_bytes(),
        )?;
        guards.push(held(&self.file("select.txt"))?);
        if !self.plan.update() {
            let s = self.scope;
            let file = self.file("payload").join(&s.bsl);
            fs::create_dir_all(file.parent().ok_or(ARG)?).map_err(|_| UNKNOWN)?;
            for parent in file.ancestors().skip(1).take_while(|p| *p != self.root) {
                guards.push(directory(parent)?);
            }
            let proposed = source.map(Path::to_path_buf).unwrap_or_else(|| f.root.join(PACKAGE));
            for p in [&s.xml, &s.bsl] {
                guards.push(held(&proposed.join(p))?);
            }
            s.package(f)?;
            write_once(
                &file,
                &pinned(&proposed.join(&s.bsl), &s.proposed[&s.bsl], M)?,
            )?;
            write_once(
                &self.file("load.txt"),
                format!("\u{feff}{}\r\n", s.bsl).as_bytes(),
            )?;
            guards.push(held(&self.file("load.txt"))?);
            guards.push(held(&file)?);
        }
        self.check_inputs()?;
        Ok(guards)
    }
    fn native(&self) -> Native<'_> {
        Native { root: &self.root, request: &self.request, update: self.plan.update() }
    }
    fn launch(&self, r: &Route, phase: &str) -> Check<()> {
        let f = &r.reader.fixture;
        self.check_inputs()?;
        r.check()?;
        need(runtime(&f.root, &f.seed.assets)? == f.image, MODE)?;
        if phase == "write" {
            if !self.plan.update() {
                self.scope.package(f)?;
            }
            self.verify_phase(f, "before")?;
            self.verify_phase(f, "pending")?;
            self.scope.db(r, false)?;
            // Repeat the inventory check after native preflight. The original
            // review's file handles remain live in run() across all phases.
            self.scope.review(&f.root)?;
        }
        self.native().launch(r, phase)
    }
    fn command(&self, f: &Fixture, phase: &str) -> Check<Value> {
        self.native().command(f, phase)
    }
}

// Both the single-module and group routes use the same fixed command lines,
// durable intent, process ownership checks and exit evidence.
struct Native<'a> {
    root: &'a Path,
    request: &'a str,
    update: bool,
}
impl Native<'_> {
    fn file(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
    fn load(&self, name: &str) -> Check<Value> {
        parse(&bounded(&self.file(name), M)?)
    }
    fn intent(&self, f: &Fixture, phase: &str) -> Check<Value> {
        Ok(
            json!({"request":self.request,"phase":phase,"args":arguments(&f.seed.dir,self.root,phase,self.update)?}),
        )
    }
    fn launch(&self, r: &Route, phase: &str) -> Check<()> {
        let f = &r.reader.fixture;
        let argv = arguments(&f.seed.dir, self.root, phase, self.update)?;
        let _dir = if matches!(phase, "before" | "after") {
            fs::create_dir(self.file(phase)).map_err(|_| UNKNOWN)?;
            Some(directory(&self.file(phase))?)
        } else {
            None
        };
        for suffix in [".log", ".txt", "-process.json", "-exit.json"] {
            no_file(&self.file(&format!("{phase}{suffix}")))?;
        }
        r.check()?;
        need(runtime(&f.root, &f.seed.assets)? == f.image, MODE)?;
        let intent = self.file(&format!("{phase}-intent.json"));
        let pin = persist(&intent, self.intent(f, phase)?)?;
        pinned(&intent, &pin, M)?;
        let (child, pid, birth) = launch_platform(&f.image, &f.root, &argv)?;
        let state = json!({"pid":pid,"birth":birth});
        persist(&self.file(&format!("{phase}-process.json")), state.clone())?;
        let _process = Process::open(pid, &birth, Some(&f.image))?;
        let mut code = 0;
        // SAFETY: this is the live handle returned by our one launch. Timeout,
        // failed exit lookup and lost responses retain the durable claim.
        let known = unsafe {
            WaitForSingleObject(child.as_raw_handle(), 120000) == 0
                && GetExitCodeProcess(child.as_raw_handle(), &mut code) != 0
        };
        need(known, UNKNOWN)?;
        persist(
            &self.file(&format!("{phase}-exit.json")),
            json!({"exit":code}),
        )?;
        need(code == 0, UNKNOWN)?;
        after::gone(&state)?;
        r.check()
    }
    fn command(&self, f: &Fixture, phase: &str) -> Check<Value> {
        let process = self.load(&format!("{phase}-process.json"))?;
        let intent = self.intent(f, phase)?;
        need(
            self.load(&format!("{phase}-intent.json"))? == intent
                && self.load(&format!("{phase}-exit.json"))? == json!({"exit":0}),
            UNKNOWN,
        )?;
        after::gone(&process)?;
        Ok(json!({"phase":phase,"intentSha256":hash(&intent)?,"process":process,"exit":0}))
    }
}
impl Job<'_> {
    fn verify_phase(&self, f: &Fixture, phase: &str) -> Check<Value> {
        let mut step = self.command(f, phase)?;
        match phase {
            "before" | "after" => {
                let changed = phase == "after" || self.plan.update();
                self.scope.main(&self.file(phase), changed)?;
                step["mainSha256"] = json!(if changed {
                    &self.scope.next
                } else {
                    &self.scope.initial
                });
            }
            "pending" | "final" => {
                let bytes = bounded(&self.file(&format!("{phase}.txt")), 65536)?;
                brief(
                    &bytes,
                    &self.scope.name,
                    (phase == "pending") == self.plan.update(),
                )?;
                step["reportSha256"] = json!(sha256(&bytes));
            }
            "write" => {}
            _ => return Err(ARG),
        }
        Ok(step)
    }
    fn refusal(&self, f: &Fixture, a: &Value, phase: &str) -> Check<Value> {
        self.check_inputs()?;
        let s = self.scope;
        let mut step = self.command(f, phase)?;
        let mut steps = Vec::new();
        let reason = match phase {
            "before" => {
                let path = self.file(phase);
                let raw = bounded(&path.join(&s.bsl), M)?;
                let actual = Pins::from([
                    (s.xml.clone(), sha256(&bounded(&path.join(&s.xml), M)?)),
                    (s.bsl.clone(), sha256(&raw)),
                ]);
                exact_files(&path, &actual)?;
                let expected = if self.plan.update() {
                    &s.proposed
                } else {
                    &s.original
                };
                need(&actual != expected, UNKNOWN)?;
                step["mainSha256"] = json!(normalized(&raw)?);
                step["files"] = json!(actual);
                DRIFT
            }
            "pending" => {
                let before = self.verify_phase(f, "before")?;
                need(before["process"] != step["process"], UNKNOWN)?;
                steps.push(before);
                let bytes = bounded(&self.file("pending.txt"), 65536)?;
                need(
                    report_text(&bytes)?.starts_with(HEADING)
                        && brief(&bytes, &s.name, self.plan.update()) == Err(FOREIGN),
                    UNKNOWN,
                )?;
                step["reportSha256"] = json!(sha256(&bytes));
                FOREIGN
            }
            _ => return Err(UNKNOWN),
        };
        steps.push(step);
        refusal_files(&self.root, phase, self.plan.update())?;
        Ok(
            json!({"operationId":self.plan.id,"kind":self.plan.kind,"fingerprint":self.plan.stamp,
            "requestKey":a["requestKey"],"state":"Failed","diagnosticCode":reason,
            "summary":{"uuid":s.uid,"objectName":s.name,"stoppedAt":phase,"databaseSha256":s.initial,
                "writeStarted":false,"databaseUpdated":false,"nativeCommands":steps,
                "resultKnown":true,"resourcesReleased":true,"automaticRetry":false}}),
        )
    }
    fn verified(&self, f: &Fixture, a: &Value) -> Check<Value> {
        self.check_inputs()?;
        let mut steps = Vec::new();
        let mut processes = BTreeSet::new();
        for phase in PHASES {
            let step = self.verify_phase(f, phase)?;
            need(processes.insert(step["process"].to_string()), UNKNOWN)?;
            steps.push(step);
        }
        Ok(self.plan.receipt(a, &Value::Array(steps), self.scope))
    }
    fn execute(&self, r: &Route, req: &Value, source: Option<&Path>) -> Check<Value> {
        let f = &r.reader.fixture;
        let _guards = self.create(f, req, source)?;
        for phase in PHASES {
            self.launch(r, phase)?;
            match (phase, self.verify_phase(f, phase)) {
                ("before", Err(DRIFT)) | ("pending", Err(FOREIGN)) => {
                    // This is the only creation site. Never finalize a claim on restart.
                    self.scope.db(r, false)?;
                    return self.refusal(f, &req["arguments"], phase);
                }
                (_, result) => {
                    result?;
                }
            }
        }
        self.scope.db(r, self.plan.update())?;
        self.verified(f, &req["arguments"])
    }
}

fn accepted(receipt: Value, replay: bool) -> Value {
    json!({"accepted":receipt["state"]=="Succeeded","diagnosticCode":receipt["diagnosticCode"],
        "operation":receipt,"replayed":replay,"automaticRetry":false})
}
fn unknown(id: &str) -> Value {
    json!({"operationId":id,"state":"NeedsReview","diagnosticCode":UNKNOWN,
        "summary":{"resultKnown":false,"resourcesReleased":false,"automaticRetry":false}})
}
fn run(r: &mut Route, name: &str, a: &Value) -> Check<Value> {
    let s = Scope::new(r)?;
    let f = &r.reader.fixture;
    let rows = metadata::read_index(&mut r.index, &r.base).map_err(|_| UNKNOWN)?;
    need(rows.len() <= 2, UNKNOWN)?;
    let mut previous = None;
    let mut keys = BTreeSet::new();
    if name == STATUS {
        need(
            only(a, &["operationId"]) && a["operationId"].as_str().is_some_and(|id| hex(id, 32)),
            ARG,
        )?;
    }
    for row in &rows {
        let plan = s.plan(previous)?;
        need(plan.id == row.key, UNKNOWN)?;
        if row.result.is_none() {
            if name == STATUS && a["operationId"] == row.key {
                return Ok(unknown(&row.key));
            }
            return Err(UNKNOWN);
        }
        let job = Job {
            root: r.base.join(&row.key),
            plan: &plan,
            scope: &s,
            request: row.request.clone(),
        };
        let req = pin_json(&job.file("request.json"), &row.request)?;
        let original = &req["arguments"];
        need(
            plan.request(original) == req && keys.insert(field(original, "requestKey")?.to_owned()),
            UNKNOWN,
        )?;
        plan.validate(original, if plan.update() { s.update } else { s.save })?;
        let terminal = row.result.as_deref().ok_or(UNKNOWN)?;
        let receipt = pin_json(&job.file("receipt.json"), terminal)?;
        let failed = receipt["state"] == "Failed";
        let checked = if failed {
            need(rows.last().is_some_and(|last| last.key == row.key), UNKNOWN)?;
            let phase = receipt["summary"]["stoppedAt"].as_str().ok_or(UNKNOWN)?;
            job.refusal(f, original, phase).map_err(|_| UNKNOWN)?
        } else {
            job.verified(f, original)?
        };
        need(checked == receipt, UNKNOWN)?;
        if name == STATUS && a["operationId"] == row.key {
            return Ok(receipt);
        }
        if name == plan.kind {
            need(a == original, REPLAY)?;
            return Ok(accepted(receipt, true));
        }
        if failed {
            if name == "read_applied_common_module" {
                need(a == &json!({"objectUuid":s.uid,"nocache":true}), ARG)?;
                return s.db(r, false);
            }
            return Err(STOPPED);
        }
        previous = Some(terminal);
    }
    if name == STATUS {
        return Err("CHANGE_STATUS_UNAVAILABLE");
    }
    if name == "read_applied_common_module" {
        need(a == &json!({"objectUuid":s.uid,"nocache":true}), ARG)?;
        return s.db(r, rows.len() == 2);
    }
    need(rows.len() < 2, "CHANGE_COMPLETE")?;
    let plan = s.plan(previous)?;
    match name {
        PREPARE => {
            need(previous.is_none(), REPLAY)?;
            let dir = f.root.join(PACKAGE);
            need(a == &s.arguments(&f.root), ARG)?;
            if let Some(verified) = s.review(&f.root)? {
                let source = &verified.review;
                return Ok(json!({"changeId":plan.id,"fingerprint":plan.stamp,"objectName":s.name,
                    "kind":"CommonModule","sourceRoot":dir,"bundlePath":source["bundlePath"],
                    "bundleSha256":source["bundleSha256"],"payload":source["payload"],
                    "sourceChangeId":source["changeId"],"sourceFingerprint":source["fingerprint"],
                    "captureObjects":[],"changedObjects":[s.name],"bundleVerified":true,
                    "baselineVerified":false,"writeAuthorized":false,"automaticRetry":false}));
            }
            s.package(f)?;
            return Ok(
                json!({"changeId":plan.id,"fingerprint":plan.stamp,"objectName":s.name,
                "kind":"CommonModule","sourceRoot":dir,"bundlePath":dir,"bundleSha256":hash(&json!(s.proposed))?,
                "payload":[{"path":s.xml,"role":"descriptor","sha256":s.proposed[&s.xml]},
                {"path":s.bsl,"role":"module","sha256":s.proposed[&s.bsl]}],"captureObjects":[],"changedObjects":[s.name],
                "baselineVerified":false,"automaticRetry":false}),
            );
        }
        PLAN => {
            need(a == &json!({}), ARG)?;
            need(previous.is_some(), PREVIOUS)?;
            s.review(&f.root)?;
            s.db(r, false)?;
            return Ok(json!({"ready":true,"diagnosticCode":null,"plan":{
                "planId":plan.id,"fingerprint":plan.stamp,"affectedObjects":[s.name],"alreadyEqual":false,
                "mainSha256":s.next,"databaseSha256":s.initial,"reportSha256":previous,
                "executorVersion":s.binding["scope"]["mode"],"baselineKind":"verified-save-receipt",
                "updateMode":"ordinary","schemaVersion":1,"requiresFreshPreflight":true}}));
        }
        SAVE | UPDATE => need(name == plan.kind, PREVIOUS)?,
        _ => return Err(ARG),
    }
    plan.validate(a, if plan.update() { s.update } else { s.save })?;
    need(!keys.contains(field(a, "requestKey")?), REPLAY)?;
    let verified = s.review(&f.root)?;
    if !plan.update() {
        s.package(f)?;
    }
    s.db(r, false)?;
    let req = plan.request(a);
    let job = Job {
        root: r.base.join(&plan.id),
        plan: &plan,
        scope: &s,
        request: hash(&req)?,
    };
    let _root = directory(&f.root)?;
    let _stand = directory(&f.seed.dir)?;
    let _db = directory(&f.seed.dir.join("database"))?;
    let _image = held(&f.image)?;
    no_file(&job.root)?;
    environment::check_inherited()?;
    metadata::append(&mut r.index, &format!("{} {}", plan.id, job.request)).map_err(|_| UNKNOWN)?;
    let source = verified.as_ref().map(|v| v.source.as_path());
    let receipt = job.execute(r, &req, source).map_err(|e| match e {
        "APPLIED_COMMON_MODULE_CLOSE_UNKNOWN" => e,
        _ => UNKNOWN,
    })?;
    let terminal = persist(&job.file("receipt.json"), receipt.clone()).map_err(|_| UNKNOWN)?;
    metadata::append(&mut r.index, &terminal).map_err(|_| UNKNOWN)?;
    Ok(accepted(receipt, false))
}
impl Reader {
    pub(crate) fn deployment(&self) -> bool {
        self.fixture.seed.install.get("moduleDeployment").is_some()
    }
    pub(crate) fn deployment_apply(&self) -> bool {
        deployment::enabled(&self.fixture.seed.install["moduleDeployment"])
    }
    pub(crate) fn change_call(&self, name: &str, a: Value) -> Result<Value, Value> {
        if self.deployment() {
            return deployment::dispatch(self, name, &a);
        }
        let result = Route::open(self).and_then(|mut route| {
            let answer = run(&mut route, name, &a);
            crate::profile::with_held(route.index, |_| answer)
        });
        let mut reply = result.map_err(|code|{
            let state=match code{
                "METADATA_ROUTE_BUSY"=>"pending",
                c if environment::refused(c) => "refused",
                ARG|DENIED|REPLAY|PREVIOUS|STOPPED|"CHANGE_BUNDLE_MISMATCH"|"SESSION_DATABASE_ACCESS"|"CHANGE_COMPLETE"=>"refused",
                "CHANGE_STATUS_UNAVAILABLE"=>"unavailable",
                _=>"needs-review"
            };
            json!({"status":state,"code":code,"operationId":a.get("operationId").or(a.get("changeId")).or(a.get("planId")),
                "automaticRetry":false})
        })?;
        if matches!(name, SAVE | UPDATE) && reply["accepted"] == false {
            reply["status"] = json!("refused");
            reply["code"] = reply["diagnosticCode"].clone();
            reply["operationId"] = reply["operation"]["operationId"].clone();
            return Err(reply);
        }
        Ok(reply)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refusal_cannot_cover_a_later_command() {
        let dir = std::env::temp_dir().join(format!("change-refusal-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let pending = dir.join("pending-intent.json");
        write_once(&pending, b"{}").unwrap();
        assert_eq!(refusal_files(&dir, "before", false), Err(UNKNOWN));
        refusal_files(&dir, "pending", true).unwrap();
        for item in [
            "write-intent.json",
            "write.log",
            "after",
            "final.txt",
            "unknown",
        ] {
            let path = dir.join(item);
            write_once(&path, b"{}").unwrap();
            assert_eq!(refusal_files(&dir, "pending", true), Err(UNKNOWN));
            fs::remove_file(path).unwrap();
        }
        fs::remove_file(pending).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn exact_pending_scope_or_no_update() {
        let heading = "\r\n\t***- Объект изменен\r\n\t-->- Объект присутствует только в конфигурации базы данных\r\n\t<--- Объект присутствует только в основной конфигурации\r\n\t^- Порядок объекта изменен\r\n\r\n";
        let name = "CommonModule.Sample";
        let one = format!(
            "{heading}\t- ***Конфигурация.EditorFixture\r\n\t\t- ***ОбщийМодуль.Sample\r\n\t\t\t- Модуль - Изменено\r\n"
        );
        assert!(brief(heading.as_bytes(), name, false).is_ok());
        let wide = |s: &str| {
            std::iter::once(0xfeffu16)
                .chain(s.encode_utf16())
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        let empty = wide(heading);
        assert_eq!(empty.len(), 350);
        assert!(brief(&empty, name, false).is_ok());
        assert!(brief(&wide(&one), name, true).is_ok());
        assert_eq!(brief(&empty[2..], name, false), Err(FOREIGN));
        assert_eq!(brief(&empty[..empty.len() - 1], name, false), Err(FOREIGN));
        assert_eq!(
            brief(&wide(&format!("{one}extra")), name, true),
            Err(FOREIGN)
        );
        assert!(brief(heading.as_bytes(), name, true).is_err());
        assert!(brief(one.as_bytes(), name, true).is_ok());
        assert!(brief(one.as_bytes(), name, false).is_err());
        for v in [
            one.replace("Sample", "Other"),
            one.replace("Модуль -", "Имя -"),
            format!("{one}\t\t- <--Роль.Other\r\n"),
            String::new(),
        ] {
            assert_eq!(brief(v.as_bytes(), name, true), Err(FOREIGN));
        }
    }
    #[test]
    fn independent_permissions_and_exact_replay_inputs() {
        let save = Plan {
            kind: SAVE,
            id: "a".repeat(32),
            stamp: "b".repeat(64),
        };
        let update = Plan {
            kind: UPDATE,
            id: "c".repeat(32),
            stamp: "d".repeat(64),
        };
        let a = json!({"changeId":save.id,"fingerprint":save.stamp,"requestKey":"1".repeat(32),"confirmedDeployPermission":true});
        let b = json!({"planId":update.id,"fingerprint":update.stamp,"requestKey":"2".repeat(32),"confirmedDatabaseUpdatePermission":true,"confirmedOrdinaryMaintenanceWindow":true});
        for (plan, args) in [(&save, &a), (&update, &b)] {
            assert_eq!(plan.validate(args, false), Err(DENIED));
            assert!(plan.validate(args, true).is_ok());
            for key in args.as_object().unwrap().keys() {
                let mut missing = args.clone();
                missing.as_object_mut().unwrap().remove(key);
                assert!(plan.validate(&missing, true).is_err());
            }
            for key in [
                "path",
                "force",
                "profile",
                "confirmedAlreadyCaptured",
                "confirmedLockPermission",
            ] {
                let mut extended = args.clone();
                extended[key] = json!(true);
                assert!(plan.validate(&extended, true).is_err());
            }
        }
        assert!(update.validate(&a, true).is_err());
        assert!(save.validate(&b, true).is_err());
    }
    #[test]
    fn no_load_in_update_or_update_in_save() {
        for step in PHASES {
            for update in [true, false] {
                let args = arguments(Path::new("stand"), Path::new("work"), step, update).unwrap();
                let has = |s: &str| args.iter().any(|a| a == s);
                assert_eq!(has("/UpdateDBCfg"), step == "write" && update);
                assert_eq!(has("/LoadConfigFromFiles"), step == "write" && !update);
                if has("/DumpConfigToFiles") || has("/LoadConfigFromFiles") {
                    assert!(has("-ListFile"));
                }
                if has("/UpdateDBCfg") {
                    assert!(has("-Dynamic-") && has("-WarningsAsErrors"));
                }
                assert!(!has("/DumpCfg") && !has("/LoadCfg"));
            }
        }
    }
}
