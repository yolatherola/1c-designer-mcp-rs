//! One-shot creation of an owned, synthetic 13-target FileDB. No existing
//! database, repository, executable path or command is accepted from MCP.
use super::sources::Seed;
pub(crate) mod change;
pub(crate) mod metadata;
mod saved;
use super::*;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

const START: &str = "rust-prepare.json";
const PREPARED: &str = "prepared.json";
const STEPS: [&str; 3] = ["create", "seed-load", "baseline"];
const MODE: &str = "rust-fixture-v1";
type Pins = BTreeMap<String, String>;

pub(super) fn rooted(path: &Path) -> Check<&Path> {
    let root = path.parent().ok_or("PREPARE_ROOT")?;
    let name = root
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("host-"))
        .ok_or("PREPARE_ROOT")?;
    need(
        path.file_name().is_some_and(|s| s == "install.json")
            && name.len() == 8
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
            && !root
                .to_str()
                .ok_or("PREPARE_ROOT")?
                .contains([';', '=', '"', '\r', '\n', '\0']),
        "PREPARE_ROOT",
    )?;
    local(root)?;
    Ok(root)
}

fn args(dir: &Path, phase: &str) -> Check<Vec<String>> {
    let path = |name: &str| {
        dir.join(name)
            .into_os_string()
            .into_string()
            .map_err(|_| "PREPARE_PATH")
    };
    let db = path("database")?;
    need(
        !db.contains([';', '=', '"', '\r', '\n', '\0']),
        "PREPARE_PATH",
    )?;
    let mut list = match phase {
        "create" => vec!["CREATEINFOBASE".into(), format!("File={db};")],
        "seed-load" | "baseline" => vec!["DESIGNER".into(), "/F".into(), db],
        _ => return Err("PREPARE_PHASE"),
    };
    list.extend([
        "/DisableStartupDialogs".into(),
        "/DisableStartupMessages".into(),
        "/DisableUnrecoverableErrorMessage".into(),
        "/Out".into(),
        path(&format!("{phase}.log"))?,
    ]);
    match phase {
        "seed-load" => list.extend([
            "/LoadConfigFromFiles".into(),
            path("seed")?,
            "/UpdateDBCfg".into(),
            "/UseHwLicenses+".into(),
        ]),
        "baseline" => list.extend([
            "/DumpConfigToFiles".into(),
            path("baseline")?,
            "-Format".into(),
            "Hierarchical".into(),
            "-ListFile".into(),
            path("selection.txt")?,
            "/UseHwLicenses+".into(),
        ]),
        _ => {}
    }
    Ok(list)
}

fn names(seed: &Seed) -> Check<Vec<String>> {
    seed.targets
        .as_array()
        .ok_or("PREPARE_LIST")?
        .iter()
        .map(|t| {
            let k = field(t, "kind")?.split('.').next().ok_or("PREPARE_KIND")?;
            Ok(format!("{k}.{}", field(t, "name")?))
        })
        .collect()
}

pub(crate) fn directory(path: &Path) -> Check<File> {
    local(path)?;
    let handle = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(3)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| "PREPARE_DIRECTORY")?;
    local(path)?;
    need(
        handle.metadata().is_ok_and(|m| m.is_dir()),
        "PREPARE_DIRECTORY",
    )?;
    Ok(handle)
}

fn idle(root: &Path, dir: &Path) -> Check<()> {
    for name in [
        "retained.json",
        client::FILE,
        dispatch::DIR,
        dispatch::STDIO,
        dispatch::supervisor::DIR,
        roundtrip::PENDING,
        roundtrip::FILE,
        "ready.publishing",
        "rust-session.publishing",
        "handoff.json",
        "proof.json",
        "ready.json",
        "launch.json",
        "rust-start.json",
        "rust-born.json",
        "rust-session.json",
        "rust-close.json",
        "closed.json",
    ] {
        no_file(&root.join(name))?;
    }
    for name in [
        "process-intent.json",
        "process.publishing",
        "process.json",
        "coordination",
        "native-observer",
        "after",
    ] {
        no_file(&dir.join(name))?;
    }
    Ok(())
}

struct Fixture {
    root: PathBuf,
    seal: String,
    seed: Seed,
    image: PathBuf,
    selection: Vec<String>,
}

impl Fixture {
    fn open(root: &Path, seal: &str) -> Check<Self> {
        let seed = sources::seed(root, seal)?;
        metadata::validate_mode(&seed)?;
        change::validate_mode(&seed)?;
        need(seed.install["preparation"] == MODE, "PREPARE_PERMISSION")?;
        seed.configuration()?;
        let image = runtime(root, &seed.assets)?;
        let selection = names(&seed)?;
        let this = Self {
            root: root.to_owned(),
            seal: seal.to_owned(),
            seed,
            image,
            selection,
        };
        this.verify()?;
        Ok(this)
    }
    fn verify(&self) -> Check<()> {
        let dir = &self.seed.dir;
        idle(&self.root, dir)?;
        pinned(&self.root.join("install.json"), &self.seal, M)?;
        verify_files(&self.root, &self.seed.assets)?;
        exact_names(&dir.join("seed"), &self.seed.files)?;
        let key = format!(
            "build/{}/selection.txt",
            field(&self.seed.install, "stand")?
        );
        let selected = pinned(
            &dir.join("selection.txt"),
            self.seed.assets.get(&key).ok_or("PREPARE_SELECTION")?,
            65536,
        )?;
        need(
            self.selection.len() == 13
                && crate::resource::utf8(&selected)?
                    .lines()
                    .eq(self.selection.iter().map(String::as_str)),
            "PREPARE_SELECTION",
        )?;
        Ok(())
    }
    fn fresh(&self) -> Check<()> {
        for name in [START, PREPARED] {
            no_file(&self.root.join(name))?;
        }
        let dir = &self.seed.dir;
        for name in ["database", "baseline"] {
            no_file(&dir.join(name))?;
        }
        for step in STEPS {
            for suffix in ["-intent.json", ".json", "-exit.json", ".log"] {
                no_file(&dir.join(format!("{step}{suffix}")))?;
            }
            command_line(
                self.image.to_str().ok_or("PREPARE_IMAGE")?,
                &args(dir, step)?,
            )?;
        }
        let mut allowed = BTreeSet::from(["owner.json", "targets.json", "selection.txt", "seed"]);
        for entry in fs::read_dir(dir).map_err(|_| "PREPARE_DIRECTORY")? {
            let item = entry.map_err(|_| "PREPARE_DIRECTORY")?;
            need(
                item.file_name().to_str().is_some_and(|s| allowed.remove(s)),
                "PREPARE_EXTRA",
            )?;
        }
        need(allowed.is_empty(), "PREPARE_MISSING")?;
        environment::check_inherited()
    }
    fn begin(&self) -> Value {
        json!({"install":self.seal,"mode":MODE,"selection":self.selection,
               "steps":STEPS,"automaticRetry":false})
    }
    fn phase(
        &self,
        phase: &str,
        prior: Option<[u64; 2]>,
        request: &str,
        proof: &mut Pins,
    ) -> Check<[u64; 2]> {
        let dir = &self.seed.dir;
        let db = dir.join("database/1Cv8.1CD");
        let argv = args(dir, phase)?;
        let intent = format!("{phase}-intent.json");
        let state_file = format!("{phase}.json");
        let exit = format!("{phase}-exit.json");
        let pin = persist(&dir.join(&intent), json!({"args":argv}))?;
        self.verify()?;
        pinned(&self.root.join(START), request, M)?;
        for (name, digest) in proof.iter() {
            pinned(&dir.join(name), digest, M)?;
        }
        let image = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&self.image)
            .map_err(|_| "PREPARE_IMAGE")?;
        single_file(&image)?;
        need(
            runtime(&self.root, &self.seed.assets)? == self.image,
            "PREPARE_RUNTIME",
        )?;
        no_file(&dir.join(format!("{phase}.log")))?;
        no_file(&dir.join(&state_file))?;
        no_file(&dir.join(&exit))?;
        if let Some(id) = prior {
            drop(database(&db, id, true)?);
        } else {
            need(
                phase == "create"
                    && fs::read_dir(dir.join("database"))
                        .map_err(|_| "PREPARE_DIRECTORY")?
                        .next()
                        .is_none(),
                "PREPARE_OCCUPIED",
            )?;
        }
        pinned(&dir.join(&intent), &pin, M)?;
        proof.insert(intent, pin);
        let (child, pid, birth) = launch_platform(&self.image, &self.root, &argv)?;
        let state = json!({"pid":pid,"birth":birth});
        proof.insert(
            state_file.clone(),
            persist(&dir.join(state_file), state.clone())?,
        );
        let _owned = Process::open(pid, &birth, Some(&self.image))?;
        let mut code = 0;
        // SAFETY: this is the retained handle of this one new CLI invocation.
        // On timeout leave the process and every intent intact for diagnosis.
        let known = unsafe {
            WaitForSingleObject(child.as_raw_handle(), 120000) == 0
                && GetExitCodeProcess(child.as_raw_handle(), &mut code) != 0
        };
        need(known, "PREPARE_UNKNOWN")?;
        proof.insert(
            exit.clone(),
            persist(&dir.join(exit), json!({"exit":code}))?,
        );
        need(code == 0, "PREPARE_FAILED")?;
        after::gone(&state)?;
        let file = open_database(&db, true)?;
        let id = database_id(&file)?;
        need(
            prior.is_none_or(|old| old == id),
            "SESSION_DATABASE_CHANGED",
        )?;
        Ok(id)
    }
    fn common(&self) -> Check<(&str, &str, &str)> {
        let uid = field(&self.seed.install, "syntax")?;
        let name = self
            .selection
            .iter()
            .find(|s| s.starts_with("CommonModule."))
            .ok_or("PREPARE_COMMON")?;
        Ok((uid, name, field(&self.seed.install, "saved")?))
    }
    fn applied(&self, db: [u64; 2]) -> Check<Value> {
        let (uid, name, expected) = self.common()?;
        let file = database(&self.seed.dir.join("database/1Cv8.1CD"), db, true)?;
        crate::profile::read_held(file, uid, name, expected)
    }
    fn prepare(&self) -> Check<Value> {
        self.fresh()?;
        let dir = &self.seed.dir;
        let _root = directory(&self.root)?;
        let _stand = directory(dir)?;
        let request = persist(&self.root.join(START), self.begin())?;
        let mut proof = Pins::new();
        fs::create_dir(dir.join("database")).map_err(|_| "PREPARE_OCCUPIED")?;
        let _db = directory(&dir.join("database"))?;
        let first = self.phase("create", None, &request, &mut proof)?;
        let second = self.phase("seed-load", Some(first), &request, &mut proof)?;
        fs::create_dir(dir.join("baseline")).map_err(|_| "PREPARE_OUTPUT")?;
        let _out = directory(&dir.join("baseline"))?;
        let id = self.phase("baseline", Some(second), &request, &mut proof)?;
        let mut files = Pins::new();
        let base = dir.join("baseline");
        for name in self
            .seed
            .files
            .keys()
            .filter(|n| *n != "Configuration.xml" && !n.starts_with("Languages/"))
        {
            files.insert(name.clone(), sha256(&bounded(&base.join(name), 8 * M)?));
        }
        need(files.len() == 30, "PREPARE_COUNT")?;
        self.seed.baseline(&files)?;
        self.verify()?;
        let body = self.applied(id)?;
        need(
            body["sourceDomain"] == "DBConfiguration"
                && body["resourcesReleased"] == true
                && body["proof"]["sourceRereadVerified"] == true,
            "PREPARE_APPLIED",
        )?;
        let mut ready =
            json!({"install":self.seal,"files":files,"db":id,"request":request,"steps":proof});
        if self.seed.install.get("metadata").is_some() || change::enabled(&self.seed) {
            metadata::initialize(dir, &mut ready)?;
        }
        receipts(dir, &self.seed.install, &ready)?;
        let pin = persist(&self.root.join(PREPARED), ready)?;
        self.report(&pin)
    }
    fn validate(&self, pin: &str) -> Check<[u64; 2]> {
        self.verify()?;
        let ready = pin_json(&self.root.join(PREPARED), pin)?;
        need(
            ready["install"] == self.seal
                && pin_json(&self.root.join(START), field(&ready, "request")?)? == self.begin(),
            "PREPARE_BINDING",
        )?;
        receipts(&self.seed.dir, &self.seed.install, &ready)?;
        self.seed.baseline(&manifest(&ready["files"], 30)?)?;
        if self.seed.install.get("metadata").is_some() || change::enabled(&self.seed) {
            metadata::verify_root(&self.seed.dir, &ready)?;
        }
        serde_json::from_value(ready["db"].clone()).map_err(|_| "PREPARE_ID")
    }
    fn report(&self, pin: &str) -> Check<Value> {
        let db = self.validate(pin)?;
        drop(database(
            &self.seed.dir.join("database/1Cv8.1CD"),
            db,
            true,
        )?);
        Ok(
            json!({"status":"prepared","install":self.seal,"prepared":pin,"targets":13,"files":30,
            "steps":STEPS,"sourceSha256":self.seed.install["saved"],"automaticRetry":false}),
        )
    }
}

pub(super) fn extend(assets: &mut Pins, stand: &str, ready: &Value) -> Check<()> {
    need(
        assets
            .insert(START.into(), field(ready, "request")?.into())
            .is_none(),
        "PREPARE_COLLISION",
    )?;
    for (name, pin) in manifest(&ready["steps"], 9)? {
        need(
            assets
                .insert(format!("build/{stand}/{name}"), pin)
                .is_none(),
            "PREPARE_COLLISION",
        )?;
    }
    Ok(())
}

pub(super) fn receipts(dir: &Path, install: &Value, ready: &Value) -> Check<()> {
    need(install["preparation"] == MODE, "PREPARE_PERMISSION")?;
    let root = dir.parent().and_then(Path::parent).ok_or("PREPARE_ROOT")?;
    let start = pin_json(&root.join(START), field(ready, "request")?)?;
    let selection = pinned(
        &dir.join("selection.txt"),
        field(
            &install["assets"],
            &format!("build/{}/selection.txt", field(install, "stand")?),
        )?,
        65536,
    )?;
    need(
        start["install"] == ready["install"]
            && start["selection"]
                == json!(
                    crate::resource::utf8(&selection)?
                        .lines()
                        .collect::<Vec<_>>()
                )
            && start["mode"] == MODE
            && start["steps"] == json!(STEPS)
            && start["automaticRetry"] == false,
        "PREPARE_BINDING",
    )?;
    let pins = manifest(&ready["steps"], 9)?;
    let get = |key: String| pin_json(&dir.join(&key), pins.get(&key).ok_or("PREPARE_STEP")?);
    let mut identities = BTreeSet::new();
    for step in STEPS {
        let state = get(format!("{step}.json"))?;
        let pid = state["pid"].as_u64().ok_or("PREPARE_PID")?;
        let birth = field(&state, "birth")?;
        need(
            pid > 0
                && pid <= u32::MAX as u64
                && hex(birth, 16)
                && identities.insert((pid, birth.to_owned()))
                && get(format!("{step}-intent.json"))? == json!({"args":args(dir,step)?})
                && get(format!("{step}-exit.json"))? == json!({"exit":0}),
            "PREPARE_RECEIPT",
        )?;
        after::gone(&state)?;
    }
    Ok(())
}

fn diagnostic(root: &Path, seal: &str) -> Check<Value> {
    let data = pin_json(&root.join("install.json"), seal)?;
    let name = field(&data, "stand")?;
    need(
        data["preparation"] == MODE && component(name, "owned-existing-designer-"),
        "PREPARE_PERMISSION",
    )?;
    let dir = root.join("build").join(name);
    let exists = |path: PathBuf| -> Check<bool> {
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                local(&path)?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err("PREPARE_ACCESS"),
        }
    };
    if exists(root.join(PREPARED))? {
        let pin = sha256(&bounded(&root.join(PREPARED), M)?);
        return Fixture::open(root, seal)?.report(&pin);
    }
    let started = exists(root.join(START))?;
    let mut steps = Vec::new();
    for step in STEPS {
        let intent = exists(dir.join(format!("{step}-intent.json")))?;
        let state = dir.join(format!("{step}.json"));
        let exit = dir.join(format!("{step}-exit.json"));
        let pid = if exists(state.clone())? {
            let record = parse(&bounded(&state, 4096)?)?;
            let pid = record["pid"]
                .as_u64()
                .filter(|v| *v > 0 && *v <= u32::MAX as u64)
                .ok_or("PREPARE_PID")?;
            let birth = field(&record, "birth")?;
            need(hex(birth, 16), "PREPARE_PID")?;
            json!({"pid":pid,"birth":birth})
        } else {
            Value::Null
        };
        let code = if exists(exit.clone())? {
            let record = parse(&bounded(&exit, 4096)?)?;
            json!({"exit":record["exit"].as_u64().filter(|v|*v<=u32::MAX as u64).ok_or("PREPARE_EXIT")?})
        } else {
            Value::Null
        };
        let status = if !intent && pid.is_null() && code.is_null() {
            "absent"
        } else if !intent || pid.is_null() || code.is_null() {
            "UNKNOWN"
        } else if code["exit"] == 0 {
            "exit_zero"
        } else {
            "failed"
        };
        steps.push(
            json!({"phase":step,"intent":intent,"process":pid,"outcome":code,"status":status}),
        );
    }
    Ok(
        json!({"status":"not_verified","requestPresent":started,"steps":steps,"automaticRetry":false}),
    )
}

pub(crate) fn run(args: &[OsString]) -> Check<Value> {
    let [cmd, path, tag, pin] = args else {
        return Err("PREPARE_ARGS");
    };
    need(tag == "--sha256", "PREPARE_ARGS")?;
    let root = rooted(Path::new(path))?;
    let seal = pin.to_str().ok_or("PREPARE_PIN")?;
    if cmd == "--review-owned-preparation" {
        return diagnostic(root, seal);
    }
    let fixture = Fixture::open(root, seal)?;
    if cmd == "--check-owned-fixture" {
        fixture.fresh()?;
        return Ok(json!({"status":"checked","targets":13,"launched":false,"writes":0}));
    }
    need(cmd == "--prepare-owned-fixture", "PREPARE_ARGS")?;
    fixture.prepare()
}

pub(crate) struct Reader {
    fixture: Fixture,
    pin: String,
    pub(crate) modules: bool,
    pub(crate) metadata: bool,
    pub(crate) change: bool,
}
impl Reader {
    pub(crate) fn open(args: &[OsString]) -> Check<Self> {
        let [cmd, path, tag, seal, other, pin] = args else {
            return Err("PREPARE_ARGS");
        };
        let modules = cmd == "--prepared-modules";
        let metadata = cmd == "--prepared-metadata";
        let change = cmd == "--prepared-change";
        need(
            (cmd == "--prepared-filedb" || modules || metadata || change)
                && tag == "--sha256"
                && other == "--prepared",
            "PREPARE_ARGS",
        )?;
        let root = rooted(Path::new(path))?;
        let fixture = Fixture::open(root, seal.to_str().ok_or("PREPARE_PIN")?)?;
        let pin = pin.to_str().ok_or("PREPARE_PIN")?.to_owned();
        need(change == change::enabled(&fixture.seed), "CHANGE_DISABLED")?;
        if metadata {
            need(
                fixture.seed.install.get("metadata").is_some(),
                "METADATA_DISABLED",
            )?;
            fixture.validate(&pin)?;
        } else {
            fixture.report(&pin)?;
        }
        Ok(Self {
            fixture,
            pin,
            modules,
            metadata,
            change,
        })
    }
    pub(crate) fn saved_identity(&self) -> Check<(String, Value)> {
        need(self.modules, "SAVED_SCOPE")?;
        self.fixture.report(&self.pin)?;
        self.fixture.seed.saved_identity()
    }
    pub(crate) fn read(&self, id: &str) -> Check<Value> {
        self.module_source(id, None)
    }
    pub(crate) fn module_source(&self, id: &str, main: Option<bool>) -> Check<Value> {
        if let Some(domain) = main {
            return self.saved_page(id, domain);
        }
        if self.modules {
            need(self.fixture.seed.grants.get(id).is_some(), "APPLIED_SCOPE")?;
            let db = self.fixture.validate(&self.pin)?;
            let body = self.fixture.seed.module_source(db, id, main)?;
            need(self.fixture.validate(&self.pin)? == db, "PREPARE_DRIFT")?;
            let file = database(&self.fixture.seed.dir.join("database/1Cv8.1CD"), db, true)?;
            return crate::profile::with_held(file, |_| Ok(body));
        }
        need(self.fixture.common()?.0 == id, "APPLIED_SCOPE")?;
        let db = self.fixture.validate(&self.pin)?;
        let body = self.fixture.applied(db)?;
        need(self.fixture.validate(&self.pin)? == db, "PREPARE_DRIFT")?;
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_fresh_local_database_and_exact_list() {
        let dir = Path::new(r"F:\sample space\owned");
        let create = args(dir, "create").unwrap();
        assert_eq!(create[1], r"File=F:\sample space\owned\database;");
        assert_eq!(create.len(), 7);
        let load = args(dir, "seed-load").unwrap();
        assert_eq!(
            &load[8..],
            [
                "/LoadConfigFromFiles",
                r"F:\sample space\owned\seed",
                "/UpdateDBCfg",
                "/UseHwLicenses+"
            ]
        );
        let select = args(dir, "baseline").unwrap();
        assert_eq!(
            &select[8..],
            [
                "/DumpConfigToFiles",
                r"F:\sample space\owned\baseline",
                "-Format",
                "Hierarchical",
                "-ListFile",
                r"F:\sample space\owned\selection.txt",
                "/UseHwLicenses+"
            ]
        );
        assert!(args(Path::new(r"C:\sample;other"), "create").is_err());
        assert!(args(dir, "process").is_err());
    }
    #[test]
    fn no_mcp_write_or_extra_arguments() {
        for name in [
            "--prepare-owned-fixture",
            "--review-owned-preparation",
            "--check-owned-fixture",
        ] {
            let args = [name, "bad", "--sha256", "invalid", "/S"].map(OsString::from);
            assert_eq!(run(&args), Err("PREPARE_ARGS"));
            assert!(Reader::open(&args).is_err());
        }
    }
}
