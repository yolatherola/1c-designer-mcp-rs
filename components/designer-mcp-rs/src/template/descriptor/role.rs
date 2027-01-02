//! Explicit application and durable status for closed, unbound role, subscription and scheduled job fixtures.
mod xml;
use super::*;
use crate::{
    owner::Process,
    profile::{bounded, single_file},
    session::{after, database_id, environment, launch_in, persist_bytes},
    storage::role::{Phase, Scope},
};
use std::{
    fs::OpenOptions,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, IntoRawHandle},
        process::CommandExt,
    },
    process::{self, Command, Stdio},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME},
    System::Threading::*,
};
pub(crate) const APPLY: &str = "apply_and_test_role";
pub(crate) const EVENT: &str = "apply_and_test_event_subscription";
pub(crate) const SCHEDULE: &str = "apply_and_test_scheduled_job";
const JOB: &str = "ScheduledJobs/FixtureSchedule.xml";
const INTERVAL: &str = "ScheduledJobs/FixtureSchedule/Ext/Schedule.xml";
const CHECKS: &[&str] = &["pre-client", "post-client"];
const SUB: &str = "EventSubscriptions/FixtureSubscription.xml";
const EVENT_SLOTS: &[&str] = &["control", "check-control", "trigger", "check-trigger"];
const ROLE_SLOTS: &[&str] = &["allowed", "denied"];
const OP: &str = "operation_status";
const INVALID: &str = "ROLE_PROFILE";
const UNSURE: &str = "ROLE_UNKNOWN";
const OWNER: &str = "ROLE_OWNER";
const DESC: &str = "Roles/FixtureReader.xml";
const RIGHTS: &str = "Roles/FixtureReader/Ext/Rights.xml";
const DENIED: &str = r#"{CommonModule.FixtureHooks.Module(8)}: Ошибка при вызове метода контекста (Execute): Недостаточно прав для работы с таблицей "Catalog.FixtureCatalog""#;
fn hashes(pins: &Hashes) -> bool {
    pins.len() == 2
        && [DESC, RIGHTS]
            .iter()
            .all(|rel| pins.get(*rel).is_some_and(|p| hex(p, 64)))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Runtime {
    version: String,
    platform_exe: PathBuf,
    com_connector_dll: PathBuf,
    thin_client_exe: PathBuf,
    hashes: Hashes,
}
impl Runtime {
    fn verify(&self, g: &Grant, held: &mut Vec<File>) -> Check<()> {
        let bin = self.platform_exe.parent().ok_or(INVALID)?;
        need(
            self.version == "8.3.18.1208"
                && self.platform_exe == g.platform_exe
                && self.platform_exe == bin.join("1cv8.exe")
                && self.com_connector_dll == bin.join("comcntr.dll")
                && self.thin_client_exe == bin.join("1cv8c.exe")
                && self.hashes.get("1cv8.exe").map(String::as_str)
                    == Some(crate::profile::PLATFORM)
                && self.hashes.get("comcntr.dll").map(String::as_str)
                    == Some("24b3c144abd072bea555adeffeece6f12eb2157fa914cacc80fc7f82b6dcb7df")
                && (!g.resources.scheduled()
                    || self.hashes.get("1cv8c.exe").map(String::as_str)
                        == Some(crate::session::SCHEDULE_CLIENT))
                && self.hashes.contains_key("techsys.dll")
                && self.hashes.len() <= 16,
            INVALID,
        )?;
        for (name, pin) in &self.hashes {
            need(
                name.len() <= 64
                    && !name.starts_with('.')
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                    && (name.ends_with(".dll") || name.ends_with(".exe"))
                    && hex(pin, 64),
                INVALID,
            )?;
            locked(&bin.join(name), pin, 64 * 1024 * 1024, held)?;
        }
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Grant {
    schema_version: u8,
    #[serde(default, deserialize_with = "present_counter")]
    initial_counter: Option<u8>,
    runtime_sha256: String,
    baseline: Hashes,
    candidate: Hashes,
    saved: Hashes,
    resources: Scope,
    root: PathBuf,
    operation_id: String,
    database_id: [u64; 2],
    pid: u32,
    birth: String,
    ticket_sha256: String,
    artificial: bool,
    object_uuid: String,
    package_sha256: String,
    allow_load: bool,
    allow_update: bool,
    allow_scheduled_client: Option<bool>,
    allow_read_users: Option<bool>,
    allow_control_write: Option<bool>,
    allow_trigger_write: Option<bool>,
    worker_sha256: String,
    platform_exe: PathBuf,
}
fn present_counter<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u8>, D::Error> {
    <u8 as serde::Deserialize>::deserialize(d).map(Some)
}
pub(crate) struct Reader {
    g: Grant,
    pin: String,
    review: bool,
    busy: Mutex<()>,
}
fn bytes(v: &Value) -> Check<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| UNSURE)
}
fn read(p: &Path) -> Check<Value> {
    serde_json::from_slice(&bounded(p, LIMIT)?).map_err(|_| UNSURE)
}
fn write(p: &Path, v: &Value) -> Check<String> {
    persist_bytes(p, &bytes(v)?)
}
fn birth(h: windows_sys::Win32::Foundation::HANDLE) -> Check<u64> {
    let mut t = [FILETIME::default(); 4];
    need(
        unsafe { GetProcessTimes(h, &mut t[0], &mut t[1], &mut t[2], &mut t[3]) } != 0,
        OWNER,
    )?;
    Ok((t[0].dwHighDateTime as u64) << 32 | t[0].dwLowDateTime as u64)
}
impl Reader {
    pub(crate) fn open(args: &[OsString]) -> Check<Self> {
        need(
            args.len() == 6 && args[2] == "--sha256" && args[4] == "--worker-sha256",
            INVALID,
        )?;
        let mode = args[0].to_str().ok_or(INVALID)?;
        let schedule = matches!(
            mode,
            "--schedule-application" | "--review-schedule-application"
        );
        let (event, review) = match args[0].to_str() {
            Some("--schedule-application") => (false, false),
            Some("--review-schedule-application") => (false, true),
            Some("--review-event-application") => (true, true),
            Some("--event-application") => (true, false),
            Some("--review-role-application") => (false, true),
            Some("--role-application") => (false, false),
            _ => return Err(INVALID),
        };
        let path = PathBuf::from(&args[1]);
        let pin = args[3]
            .to_str()
            .filter(|s| hex(s, 64))
            .ok_or(INVALID)?
            .to_string();
        let g: Grant = serde_json::from_slice(&pinned(&path, &pin, LIMIT)?).map_err(|_| INVALID)?;
        need(
            g.resources.event() == event
                && g.resources.scheduled() == schedule
                && g.allow_scheduled_client == schedule.then_some(true)
                && matches!(
                    (schedule, event, g.schema_version, g.initial_counter),
                    (false, false, 1, None)
                        | (false, true, 2, None)
                        | (false, true, 3, Some(0))
                        | (true, false, 4, Some(0))
                )
                && g.root.parent().and_then(Path::file_name).is_some_and(|s| {
                    s == if schedule {
                        "schedule-application"
                    } else if event {
                        "event-application"
                    } else {
                        "role-application"
                    }
                })
                && g.root
                    .to_str()
                    .is_some_and(|s| s.len() <= 164 && !s.contains(['"', ';', '%', '\n', '\r']))
                && g.platform_exe
                    .to_str()
                    .is_some_and(|s| !s.contains(['"', ';', '%', '\n', '\r']))
                && g.root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| hex(s, 32))
                && path == g.root.join("grant.json")
                && g.artificial
                && hex(&g.operation_id, 32)
                && g.pid != 0
                && hex(&g.worker_sha256, 64)
                && args[5].to_str() == Some(g.worker_sha256.as_str())
                && hex(&g.runtime_sha256, 64)
                && g.operation_id != "0".repeat(32)
                && !g.database_id.contains(&0)
                && hex(&g.birth, 16)
                && hex(&g.ticket_sha256, 64)
                && g.package_sha256 == sha256(&bytes(&json!(g.candidate))?)
                && g.allow_load
                && g.allow_update,
            INVALID,
        )?;
        let permitted = if schedule {
            g.allow_read_users.is_none()
                && g.allow_control_write.is_none()
                && g.allow_trigger_write.is_none()
                && [&g.baseline, &g.saved, &g.candidate].iter().all(|m| {
                    m.len() == 2
                        && [JOB, INTERVAL]
                            .iter()
                            .all(|name| m.get(*name).is_some_and(|p| hex(p, 64)))
                })
                && g.baseline[JOB] != g.saved[JOB]
                && g.baseline[JOB] != g.candidate[JOB]
                && g.baseline[INTERVAL] == g.saved[INTERVAL]
        } else if event {
            g.allow_control_write == Some(true)
                && g.allow_trigger_write == Some(true)
                && g.allow_read_users.is_none()
                && [&g.baseline, &g.saved, &g.candidate]
                    .iter()
                    .all(|m| m.len() == 1 && m.get(SUB).is_some_and(|p| hex(p, 64)))
                && g.baseline[SUB] != g.saved[SUB]
                && g.baseline[SUB] != g.candidate[SUB]
        } else {
            g.allow_read_users == Some(true)
                && g.allow_control_write.is_none()
                && g.allow_trigger_write.is_none()
                && hashes(&g.baseline)
                && hashes(&g.saved)
                && hashes(&g.candidate)
                && g.baseline[DESC] == g.saved[DESC]
                && g.baseline[RIGHTS] != g.saved[RIGHTS]
        };
        need(permitted, INVALID)?;
        g.resources.validate(&g.object_uuid)?;
        Ok(Self {
            g,
            pin,
            review,
            busy: Mutex::new(()),
        })
    }
    pub(crate) fn domain(&self) -> &'static str {
        if self.schedule() {
            "scheduledJob"
        } else if self.event() {
            "subscription"
        } else {
            "role"
        }
    }
    fn schedule(&self) -> bool {
        self.g.resources.scheduled()
    }
    fn event(&self) -> bool {
        self.g.resources.event()
    }
    fn slots(&self) -> &'static [&'static str] {
        if self.schedule() {
            CHECKS
        } else if self.event() {
            EVENT_SLOTS
        } else {
            ROLE_SLOTS
        }
    }
    fn claim(&self) -> PathBuf {
        self.g.root.join(if self.schedule() {
            "schedule.claim"
        } else if self.event() {
            "event.claim"
        } else {
            "role.claim"
        })
    }
    fn dir(&self) -> PathBuf {
        self.g.root.join(if self.schedule() {
            "schedule-operation"
        } else if self.event() {
            "event-operation"
        } else {
            "role-operation"
        })
    }
    pub(crate) fn primary(&self) -> &'static str {
        if self.review {
            OP
        } else if self.schedule() {
            SCHEDULE
        } else if self.event() {
            EVENT
        } else {
            APPLY
        }
    }
    pub(crate) fn status(&self) -> Value {
        json!({"operationId":self.g.operation_id,"reviewOnly":self.review,"automaticRetry":false,"repository":false})
    }
    fn args(&self, key: &str) -> Option<Value> {
        match key {
            OP => Some(json!({"operationId":self.g.operation_id})),
            APPLY | EVENT | SCHEDULE if self.primary() == key && !self.review => Some(
                json!({"objectUuid":self.g.object_uuid,"expectedPackageSha256":self.g.package_sha256,"nocache":true}),
            ),
            _ => None,
        }
    }
    pub(crate) fn tool(&self, key: &str) -> Option<Tool> {
        let fields = self.args(key)?;
        let props = fields
            .as_object()?
            .iter()
            .map(|(k, v)| {
                (
                    k,
                    json!({"type":if v.is_string(){"string"}else{"boolean"},"const":v}),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let schema = json!({"type":"object","properties":props,"required":props.keys().collect::<Vec<_>>(),"additionalProperties":false});
        let (name, help) = if key == OP {
            (OP, "Verify the sealed fixture receipt without starting 1C.")
        } else if key == SCHEDULE {
            (
                SCHEDULE,
                "Enable one training job, run the scheduler once and verify two independent counter reads.",
            )
        } else if key == EVENT {
            (
                EVENT,
                "Switch one OnWrite handler on the training FileDB and verify two authorized test writes.",
            )
        } else {
            (
                APPLY,
                "Apply one prepared role to the authorized training FileDB and check two users.",
            )
        };
        Some(
            Tool::new(name, help, schema.as_object()?.clone()).with_annotations(
                ToolAnnotations::new()
                    .read_only(key == OP)
                    .idempotent(key == OP)
                    .destructive(key != OP)
                    .open_world(false),
            ),
        )
    }
    fn intent(&self) -> Value {
        json!({"operationId":self.g.operation_id,"authority":self.pin,"databaseId":self.g.database_id,
        "package":self.g.package_sha256,"worker":self.g.worker_sha256,"automaticRetry":false,"request":self.args(if self.schedule(){SCHEDULE}else if self.event(){EVENT}else{APPLY}).unwrap_or_else(||
            json!({"objectUuid":self.g.object_uuid,"expectedPackageSha256":self.g.package_sha256,"nocache":true}))})
    }
    fn inputs(&self, held: &mut Vec<File>) -> Check<()> {
        let r = &self.g.root;
        locked(&r.join("grant.json"), &self.pin, LIMIT, held)?;
        let g = &self.g;
        locked(&r.join("runtime.json"), &g.runtime_sha256, LIMIT, held)?;
        for (name, pins) in [
            ("candidate", &g.candidate),
            ("baseline", &g.baseline),
            ("saved", &g.saved),
        ] {
            let files = load_exact(&r.join(name), pins, held)?;
            if self.schedule() {
                xml::schedule(&files, &g.object_uuid, name != "baseline")
                    .map_err(|_| "SCHEDULE_XML")?;
            } else if self.event() {
                xml::subscription(
                    files.get(SUB).ok_or("EVENT_XML")?,
                    &g.object_uuid,
                    name != "baseline",
                )
                .map_err(|_| "EVENT_XML")?;
            } else {
                xml::check(&files, &g.object_uuid, name != "baseline")?;
            }
        }
        let selectors = if self.schedule() {
            [
                ("read.txt", "\u{feff}ScheduledJob.FixtureSchedule\r\n"),
                (
                    "load.txt",
                    "\u{feff}ScheduledJobs/FixtureSchedule.xml\r\nScheduledJobs/FixtureSchedule/Ext/Schedule.xml\r\n",
                ),
            ]
        } else if self.event() {
            [
                (
                    "read.txt",
                    "\u{feff}EventSubscription.FixtureSubscription\r\n",
                ),
                (
                    "load.txt",
                    "\u{feff}EventSubscriptions/FixtureSubscription.xml\r\n",
                ),
            ]
        } else {
            [
                ("read.txt", "\u{feff}Role.FixtureReader\r\n"),
                (
                    "load.txt",
                    "\u{feff}Roles/FixtureReader.xml\r\nRoles/FixtureReader/Ext/Rights.xml\r\n",
                ),
            ]
        };
        for (name, data) in selectors {
            locked(&r.join(name), &sha256(data.as_bytes()), LIMIT, held)?;
        }
        Ok(())
    }
    fn review(&self) -> Check<Value> {
        let d = self.dir();
        let mut held = Vec::new();
        self.inputs(&mut held)?;
        need(read(&d.join("intent.json"))? == self.intent(), UNSURE)?;
        let pin = String::from_utf8(bounded(&d.join("seal"), 64)?).map_err(|_| UNSURE)?;
        let proof = locked(&d.join("verified.json"), &pin, LIMIT, &mut held)?;
        let mut v: Value = serde_json::from_slice(&proof).map_err(|_| UNSURE)?;
        let actual = self.evidence(&mut held)?;
        need(v == actual, UNSURE)?;
        v["receiptSha256"] = json!(pin);
        Ok(v)
    }
    fn execute(&self, key: &str, args: Value) -> Check<Value> {
        need(self.args(key).is_some_and(|a| a == args), "ROLE_ARGUMENTS")?;
        let _one = self.busy.try_lock().map_err(|_| "ROLE_BUSY")?;
        let dir = self.dir();
        if exists(&dir).map_err(|_| UNSURE)? || exists(&self.claim()).map_err(|_| UNSURE)? {
            return self.review().map_err(|_| UNSURE);
        }
        if key == OP {
            return Ok(
                json!({"operationId":self.g.operation_id,"state":"NotStarted","automaticRetry":false}),
            );
        }
        let mut job = Job::open(self)?;
        persist_bytes(&self.claim(), self.pin.as_bytes()).map_err(|_| UNSURE)?;
        fs::create_dir(&dir).map_err(|_| UNSURE)?;
        job.apply().map_err(|_| UNSURE)?;
        self.review().map_err(|_| UNSURE)
    }
    pub(crate) fn call(&self, key: &str, args: Value) -> Result<Value, Value> {
        self.execute(key, args).map_err(|code| {
            let reported=if self.schedule(){code.replacen("ROLE_","SCHEDULE_",1)}else if self.event(){code.replacen("ROLE_","EVENT_",1)}else{code.to_owned()};
            json!({"code":reported,"operationId":self.g.operation_id,
            "writeAuthorized":false,"state":if code==UNSURE{"Unknown"}else{"Refused"},"automaticRetry":false})
        })
    }
}

struct Job<'a> {
    reader: &'a Reader,
    live: Process,
    held: Vec<File>,
    dir: PathBuf,
}
impl<'a> Job<'a> {
    fn open(r: &'a Reader) -> Check<Self> {
        let g = &r.g;
        let ticket = std::env::var(if r.schedule() {
            "DESIGNER_SCHEDULE_FIXTURE_TICKET"
        } else if r.event() {
            "DESIGNER_EVENT_FIXTURE_TICKET"
        } else {
            "DESIGNER_ROLE_FIXTURE_TICKET"
        })
        .map_err(|_| OWNER)?;
        need(
            hex(&ticket, 32) && sha256(ticket.as_bytes()) == g.ticket_sha256,
            OWNER,
        )?;
        let live = Process::open(g.pid, &g.birth, None).map_err(|_| OWNER)?;
        environment::check_private()?;
        let mut held = vec![directory(&g.root)?, directory(&g.root.join("database"))?];
        r.inputs(&mut held)?;
        for name in r.slots() {
            let slot = g.root.join(name);
            load_exact(
                &slot,
                &Hashes::from([("worker.exe".into(), g.worker_sha256.clone())]),
                &mut held,
            )?;
        }
        let rt: Runtime = serde_json::from_slice(&pinned(
            &g.root.join("runtime.json"),
            &g.runtime_sha256,
            LIMIT,
        )?)
        .map_err(|_| INVALID)?;
        rt.verify(g, &mut held)?;
        let image = crate::platform::pilot_image(&g.platform_exe)?;
        locked(
            &g.platform_exe,
            &sha256(&image),
            image.len() as u64,
            &mut held,
        )?;
        let mut job = Self {
            reader: r,
            live,
            held,
            dir: r.dir(),
        };
        job.check(Phase::Before)?;
        Ok(job)
    }
    fn check(&mut self, phase: Phase) -> Check<()> {
        self.live.verify()?;
        let g = &self.reader.g;
        need(!exists(&g.root.join("repository"))?, OWNER)?;
        let path = g.root.join("database/1Cv8.1CD");
        local(&path)?;
        let mut f = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(path)
            .map_err(|_| "ROLE_BUSY")?;
        single_file(&f)?;
        need(database_id(&f)? == g.database_id, OWNER)?;
        g.resources.inspect(&mut f, &g.object_uuid, phase)?;
        need(unsafe { CloseHandle(f.into_raw_handle()) } != 0, UNSURE)
    }
    fn note(&mut self, name: &str, v: Value) -> Check<()> {
        let path = self.dir.join(format!("{name}.json"));
        let pin = write(&path, &v)?;
        locked(&path, &pin, LIMIT, &mut self.held)?;
        Ok(())
    }
    fn designer(&mut self, label: &str, phase: Phase, action: &str, next: Phase) -> Check<()> {
        let r = self.reader;
        let root = &r.g.root;
        let string = |path: PathBuf| path.to_str().map(str::to_string).ok_or(INVALID);
        let mut args = vec![
            "DESIGNER".into(),
            "/F".into(),
            string(root.join("database"))?,
        ];
        if !r.event() && !r.schedule() {
            args.extend(["/N".into(), "FixtureAdmin".into()]);
        }
        let dest = self.dir.join(label);
        let load = action == "load";
        if action == "update" {
            args.extend([
                "/UpdateDBCfg".into(),
                "-Dynamic-".into(),
                "-WarningsAsErrors".into(),
            ]);
        } else {
            if !load {
                fs::create_dir(&dest).map_err(|_| UNSURE)?;
            }
            args.extend([
                if load {
                    "/LoadConfigFromFiles"
                } else {
                    "/DumpConfigToFiles"
                }
                .into(),
                string(if load {
                    root.join("candidate")
                } else {
                    dest.clone()
                })?,
                "-Format".into(),
                "Hierarchical".into(),
                "-ListFile".into(),
                string(root.join(if load { "load.txt" } else { "read.txt" }))?,
            ]);
        }
        args.extend([
            "/UseHwLicenses+".into(),
            "/DisableStartupDialogs".into(),
            "/DisableStartupMessages".into(),
            "/DisableUnrecoverableErrorMessage".into(),
            "/Out".into(),
            string(self.dir.join(format!("{label}.private.log")))?,
        ]);
        self.note(
            &format!("{label}-intent"),
            json!({"stage":label,"authority":r.pin,"automaticRetry":false}),
        )?;
        r.inputs(&mut self.held)?;
        self.check(phase)?;
        let (child, pid, birth) = launch_in(&r.g.platform_exe, &self.dir, &args, Some(&self.dir))?;
        let info = json!({"pid":pid,"birth":birth,"stage":label});
        self.note(&format!("{label}-process"), info.clone())?;
        let mut code = 0;
        let known = unsafe {
            WaitForSingleObject(child.as_raw_handle(), 180000) == 0
                && GetExitCodeProcess(child.as_raw_handle(), &mut code) != 0
        };
        let closed = unsafe { CloseHandle(child.into_raw_handle()) } != 0;
        need(known && closed, UNSURE)?;
        after::gone(&info)?;
        self.note(
            &format!("{label}-exit"),
            json!({"stage":label,"code":code,"closed":closed}),
        )?;
        need(code == 0, UNSURE)?;
        self.check(next)?;
        if action == "read" {
            load_exact(
                &dest,
                if label == "before" {
                    &r.g.baseline
                } else {
                    &r.g.saved
                },
                &mut self.held,
            )?;
        }
        Ok(())
    }

    fn run_client(&mut self) -> Check<()> {
        let r = self.reader;
        need(
            r.schedule() && r.g.allow_scheduled_client == Some(true),
            INVALID,
        )?;
        let image = r.g.platform_exe.with_file_name("1cv8c.exe");
        let label = "client";
        self.note(
            "client-intent",
            json!({"stage":label,"authority":r.pin,"automaticRetry":false}),
        )?;
        r.inputs(&mut self.held)?;
        r.observe("pre-client", &mut self.held)?;
        self.check(Phase::Applied)?;
        for (name, _) in OUTPUTS {
            need(!exists(&self.dir.join(name))?, UNSURE)?;
        }
        self.live.verify()?;
        let (child, pid, birth) = crate::session::scheduled_client(&image, &r.g.root)?;
        let info = json!({"pid":pid,"birth":birth,"stage":label});
        self.note("client-process", info.clone())?;
        let mut code = 0;
        // A timeout leaves the claim in place. Never terminate or re-launch.
        let known = unsafe {
            WaitForSingleObject(child.as_raw_handle(), 240000) == 0
                && GetExitCodeProcess(child.as_raw_handle(), &mut code) != 0
        };
        let closed = unsafe { CloseHandle(child.into_raw_handle()) } != 0;
        need(known && closed, UNSURE)?;
        after::gone(&info)?;
        self.note(
            "client-exit",
            json!({"stage":label,"code":code,"closed":closed}),
        )?;
        need(code == 0, UNSURE)?;
        self.check(Phase::Applied)?;
        r.client_results(&mut self.held)?;
        Ok(())
    }
    fn witness(&mut self, label: &str) -> Check<()> {
        let r = self.reader;
        need(r.slots().contains(&label), UNSURE)?;
        let phase = if matches!(label, "control" | "check-control") {
            Phase::Before
        } else {
            Phase::Applied
        };
        let dir = r.g.root.join(label);
        let profile = dir.join("profile");
        let local = profile.join("AppData").join("Local");
        let temp = local.join("Temp");
        let roam = profile.join("AppData").join("Roaming");
        let config = roam.join("1C/1CEStart");
        for path in [
            &profile,
            &profile.join("AppData"),
            &local,
            &temp,
            &roam,
            &roam.join("1C"),
            &config,
        ] {
            fs::create_dir(path).map_err(|_| UNSURE)?;
            self.held.push(directory(path)?);
        }
        let data: Vec<u8> = "\u{FEFF}UseHWLicenses=1\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let cfg = config.join("1CEStart.cfg");
        let pin = persist_bytes(&cfg, &data)?;
        locked(&cfg, &pin, 1024, &mut self.held)?;
        let pid = process::id();
        let parent_birth = birth(unsafe { GetCurrentProcess() })?;
        let job = dir.join("job.json");
        let grant = r.job(label, pid, parent_birth)?;
        let pin = write(&job, &grant)?;
        locked(&job, &pin, LIMIT, &mut self.held)?;
        let system = std::env::var("SYSTEMROOT").map_err(|_| OWNER)?;
        let worker = dir.join("worker.exe");
        let mut cmd = Command::new(&worker);
        cmd.arg(&pin)
            .current_dir(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                File::create_new(dir.join("worker.private.log")).map_err(|_| UNSURE)?,
            ))
            .env_clear()
            .env("PATH", format!("{system}\\System32;{system}"))
            .env("USERPROFILE", &profile)
            .env("APPDATA", &roam)
            .env("LOCALAPPDATA", &local)
            .env("TEMP", &temp)
            .env("TMP", &temp)
            .env("DOTNET_ADD_GLOBAL_TOOLS_TO_PATH", "false")
            .creation_flags(CREATE_NO_WINDOW);
        for k in [
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "PROGRAMDATA",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "SYSTEMDRIVE",
            "COMPUTERNAME",
            "USERNAME",
            "USERDOMAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        self.check(phase)?;
        r.inputs(&mut self.held)?;
        let child = cmd.spawn().map_err(|_| UNSURE)?;
        let child_pid = child.id();
        let start = birth(child.as_raw_handle())?;
        let info = json!({"pid":child_pid,"birth":format!("{start:016x}"),"stage":label,
            "server":pid,"serverBirth":parent_birth,"request":pin});
        self.note(&format!("{label}-process"), info.clone())?;
        let mut code = 0;
        let known = unsafe {
            WaitForSingleObject(child.as_raw_handle(), 90000) == 0
                && GetExitCodeProcess(child.as_raw_handle(), &mut code) != 0
        };
        let closed = unsafe { CloseHandle(child.into_raw_handle()) } != 0;
        need(known && closed, UNSURE)?;
        after::gone(&info)?;
        self.note(
            &format!("{label}-exit"),
            json!({"stage":label,"closed":true,"code":code}),
        )?;
        need(code == 0, UNSURE)?;
        self.check(phase)?;
        r.observe(label, &mut self.held)?;
        Ok(())
    }
    fn apply(&mut self) -> Check<()> {
        let r = self.reader;
        self.held.push(directory(&self.dir)?);
        self.note("intent", r.intent())?;
        for leaf in ["local", "roaming", "temp"] {
            let path = self.dir.join(leaf);
            fs::create_dir(&path).map_err(|_| UNSURE)?;
            self.held.push(directory(&path)?);
        }
        self.designer("before", Phase::Before, "read", Phase::Before)?;
        if r.event() {
            self.witness("control")?;
            self.witness("check-control")?;
        }
        self.designer("load", Phase::Before, "load", Phase::Loaded)?;
        self.designer("saved", Phase::Loaded, "read", Phase::Loaded)?;
        self.designer("update", Phase::Loaded, "update", Phase::Applied)?;
        self.designer("final", Phase::Applied, "read", Phase::Applied)?;
        if r.schedule() {
            self.witness("pre-client")?;
            self.run_client()?;
            self.witness("post-client")?;
        } else if r.event() {
            self.witness("trigger")?;
            self.witness("check-trigger")?;
        } else {
            self.witness("allowed")?;
            self.witness("denied")?;
        }
        let result = r.evidence(&mut self.held)?;
        self.check(Phase::Applied)?;
        let pin = write(&self.dir.join("verified.json"), &result)?;
        persist_bytes(&self.dir.join("seal"), pin.as_bytes())?;
        Ok(())
    }
}
const OUTPUTS: [(&str, &[u8]); 2] = [
    ("client-owned.schedule-witness.txt", b"\xef\xbb\xbf1\r\n"),
    (
        "client-owned.schedule-state.txt",
        b"\xef\xbb\xbf1;enabled;15\r\n",
    ),
];
impl Reader {
    fn client_results(&self, held: &mut Vec<File>) -> Check<Value> {
        for (name, expected) in OUTPUTS {
            let path = self.dir().join(name);
            locked(&path, &sha256(expected), 64, held)?;
        }
        Ok(json!({"instances":1,"use":true,"repeatPeriodInDay":15}))
    }
    fn job(&self, label: &str, pid: u32, birth: u64) -> Check<Value> {
        need(self.slots().contains(&label), UNSURE)?;
        let mut job = json!({"root":self.g.root,"pid":pid,"birth":birth,"artificial":true,
            "database":self.g.database_id,"worker":self.g.worker_sha256,"request":sha256(&bytes(&self.intent())?),
            "operation":self.g.operation_id,"authority":self.pin,"runtime":self.g.runtime_sha256});
        if self.schedule() {
            job["schedule_step"] = json!(label);
            job["initial_counter"] = json!(0);
        } else if self.event() {
            job["event_step"] = json!(label);
            if let Some(base) = self.g.initial_counter {
                job["initial_counter"] = json!(base);
            }
        } else {
            job["allowed"] = json!(label == "allowed")
        }
        Ok(job)
    }
    fn observe(&self, label: &str, held: &mut Vec<File>) -> Check<Value> {
        let d = self.g.root.join(label);
        let info = read(&self.dir().join(format!("{label}-process.json")))?;
        let server = info["server"]
            .as_u64()
            .and_then(|i| u32::try_from(i).ok())
            .ok_or(UNSURE)?;
        let job = self.job(label, server, info["serverBirth"].as_u64().ok_or(UNSURE)?)?;
        let pin = sha256(&bytes(&job)?);
        need(info["request"] == pin, UNSURE)?;
        locked(&d.join("job.json"), &pin, LIMIT, held)?;
        locked(
            &d.join("worker.exe"),
            &self.g.worker_sha256,
            4 * 1024 * 1024,
            held,
        )?;
        let mut extra = Vec::new();
        let row = if self.schedule() {
            extra.push(("observation", label));
            for name in ["write-intent.json", "write-returned.json"] {
                need(!exists(&d.join(name))?, UNSURE)?;
            }
            json!({"counter":u8::from(label=="post-client"),"writes":0})
        } else if self.event() {
            let base = self.g.initial_counter.unwrap_or(1);
            let (code, before, after, write) = match label {
                "control" => ("EVENT04", base, base, 1),
                "check-control" => ("EVENT04", base, base, 0),
                "trigger" => ("EVENT05", base, base + 1, 1),
                "check-trigger" => ("EVENT05", base + 1, base + 1, 0),
                _ => return Err(UNSURE),
            };
            extra.push(("observation", label));
            if write == 1 {
                extra.extend([("write-intent", code), ("write-returned", code)]);
            } else {
                for name in ["write-intent.json", "write-returned.json"] {
                    need(!exists(&d.join(name))?, UNSURE)?;
                }
            }
            json!({"step":label,"code":code,"controlPresent":true,"triggerPresent":after>base,
                "counterBefore":before,"counterAfter":after,"invocations":after-before,"testWrites":write})
        } else {
            let allowed = label == "allowed";
            let (user, role, status, code, err) = if allowed {
                ("FixtureAllowed", "FixtureReader", "completed", "ROLE01", "")
            } else {
                (
                    "FixtureDenied",
                    "FixtureBarred",
                    "platform-denied",
                    "",
                    DENIED,
                )
            };
            extra.push(("query-intent", user));
            json!({"authenticatedUser":user,"role":role,"roleAvailable":true,"readRight":allowed,
                "queryStatus":status,"selectedCode":code,"secondRow":false,"queryDiagnostic":err})
        };
        let pid = &info["pid"];
        let expected = json!({"pid":pid,"request":pin,"operation":self.g.operation_id,"profileClosed":true,
            "regFreeCom":true,"witness":row});
        let result = sha256(&bytes(&expected)?);
        locked(&d.join("result.json"), &result, LIMIT, held)?;
        let nonce = read(&d.join("profile-intent.json"))?["value"]
            .as_str()
            .filter(|s| hex(s, 32))
            .ok_or(UNSURE)?
            .to_owned();
        for (event, value) in [
            ("intent", pin.as_str()),
            ("profile-intent", &nonce),
            ("profile-verified", &nonce),
            ("profile-closed", &nonce),
            ("com-closed", "released"),
            ("verified", &result),
        ]
        .into_iter()
        .chain(extra)
        {
            let hash = sha256(&bytes(&json!({"event":event,"pid":pid,"value":value}))?);
            locked(&d.join(format!("{event}.json")), &hash, LIMIT, held)?;
        }
        Ok(json!({"resultSha256":result,"profileNonce":nonce,"witness":row}))
    }
    fn evidence(&self, held: &mut Vec<File>) -> Check<Value> {
        let d = self.dir();
        locked(&self.claim(), &sha256(self.pin.as_bytes()), 64, held)?;
        locked(
            &d.join("intent.json"),
            &sha256(&bytes(&self.intent())?),
            LIMIT,
            held,
        )?;
        let mut journal = Hashes::new();
        let mut native = std::collections::BTreeMap::new();
        let mut last = None;
        let order: &[&str] = if self.schedule() {
            &[
                "before",
                "load",
                "saved",
                "update",
                "final",
                "pre-client",
                "client",
                "post-client",
            ]
        } else if self.event() {
            &[
                "before",
                "control",
                "check-control",
                "load",
                "saved",
                "update",
                "final",
                "trigger",
                "check-trigger",
            ]
        } else {
            &[
                "before", "load", "saved", "update", "final", "allowed", "denied",
            ]
        };
        for &stage in order {
            let task = self.slots().contains(&stage);
            for suffix in ["intent", "process", "exit"] {
                if task && suffix == "intent" {
                    continue;
                }
                let name = format!("{stage}-{suffix}.json");
                let path = d.join(&name);
                let value = read(&path)?;
                let pin = sha256(&bytes(&value)?);
                locked(&path, &pin, LIMIT, held)?;
                journal.insert(name, pin);
                match suffix {
                    "intent" => need(
                        value == json!({"stage":stage,"authority":self.pin,"automaticRetry":false}),
                        UNSURE,
                    )?,
                    "exit" => {
                        need(
                            value == json!({"stage":stage,"code":0,"closed":true}),
                            UNSURE,
                        )?;
                        if matches!(stage, "load" | "update" | "client") {
                            native.insert(
                                stage,
                                json!({"exitCode":value["code"],"handleClosed":value["closed"]}),
                            );
                        }
                    }
                    _ => {
                        let time = value["birth"]
                            .as_str()
                            .filter(|s| hex(s, 16))
                            .ok_or(UNSURE)?;
                        need(
                            value["stage"] == stage
                                && value["pid"]
                                    .as_u64()
                                    .is_some_and(|p| p > 0 && p <= u32::MAX as u64)
                                && last.as_ref().is_none_or(|t: &String| t.as_str() < time),
                            UNSURE,
                        )?;
                        last = Some(time.to_owned());
                    }
                }
            }
        }
        for label in ["before", "saved", "final"] {
            load_exact(
                &d.join(label),
                if label == "before" {
                    &self.g.baseline
                } else {
                    &self.g.saved
                },
                held,
            )?;
        }
        let mut witnesses = Vec::new();
        let mut profiles = std::collections::BTreeSet::new();
        let mut server = None;
        for &label in self.slots() {
            let info = read(&d.join(format!("{label}-process.json")))?;
            let id = (
                info["server"].as_u64().ok_or(UNSURE)?,
                info["serverBirth"].as_u64().ok_or(UNSURE)?,
            );
            need(
                id.0 > 0 && id.1 > 0 && server.replace(id).is_none_or(|old| old == id),
                UNSURE,
            )?;
            let observation = self.observe(label, held)?;
            need(
                profiles.insert(
                    observation["profileNonce"]
                        .as_str()
                        .ok_or(UNSURE)?
                        .to_owned(),
                ),
                UNSURE,
            )?;
            witnesses.push(observation);
        }
        let (object, proof) = if self.schedule() {
            let observed = self.client_results(held)?;
            let client = native.remove("client").ok_or(UNSURE)?;
            (
                "ScheduledJob.FixtureSchedule",
                json!({
                    "before":witnesses[0]["witness"],"after":witnesses[1]["witness"],"observations":witnesses,
                    "client":{"native":client,"observedCount":1,"scheduledJobsEnabled":true,
                    "invokedHandlerDirectly":false,"observedSchedule":observed},
                    "schedule":{"repeatPeriodInDay":15,"use":true,"predefined":true,"methodName":"CommonModule.FixtureHooks.ScheduledRun"}
                }),
            )
        } else if self.event() {
            (
                "EventSubscription.FixtureSubscription",
                json!({"event":"OnWrite","controlWrites":1,"triggerWrites":1,"observations":witnesses}),
            )
        } else {
            (
                "Role.FixtureReader",
                json!({"sameAction":"read-known-catalog-row","users":witnesses}),
            )
        };
        let mut receipt = json!({"state":"Succeeded","status":"passed","code":"METADATA_WITNESS_PASSED",
            "operationId":self.g.operation_id,"resultKnown":true,"automaticRetry":false,
            "objectUuid":self.g.object_uuid,"objectName":object,"packageSha256":self.g.package_sha256,
            "databaseId":self.g.database_id,"authoritySha256":self.pin,"journal":journal,
            "verifiedFiles":self.g.saved,"proof":proof,
            "targetedObjects":1,"fullExports":0,"repository":false,"writeAuthorized":false});
        if self.g.schema_version == 3 {
            // Derive the scenario summary only after all four observations and native exits were verified.
            receipt["proof"]["beforeChange"] =
                receipt["proof"]["observations"][0]["witness"].clone();
            receipt["proof"]["afterChange"] =
                receipt["proof"]["observations"][2]["witness"].clone();
        }
        if self.g.schema_version >= 3 {
            receipt["loadNative"] = native.remove("load").ok_or(UNSURE)?;
            receipt["updateNative"] = native.remove("update").ok_or(UNSURE)?;
            receipt["kind"] = json!(if self.schedule() {
                "scheduled-job"
            } else {
                "subscription"
            });
            receipt["platformVersion"] = json!("8.3.18.1208");
            receipt["resourcesReleased"] = json!(true);
            receipt["trace"] = json!({"targetedObjectCount":1,"fullConfigurationPass":false,
                "fullConfigurationExport":false,"fullConfigurationSnapshot":false});
        }
        Ok(receipt)
    }
}
