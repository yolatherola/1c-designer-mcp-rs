//! Single-use bootstrap for the prepared 13-module laboratory session.
//! The caller supplies two pins and a channel mode, never a launch profile,
//! supervisor PID, target list or command line.
use super::*;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};

pub(crate) mod channels;
const MARK: &str = "rust-controller.json";

pub(crate) struct Started {
    pub(crate) path: PathBuf,
    pub(crate) pin: String,
    pub(crate) input: File,
    pub(crate) output: File,
    pub(crate) supervisor: Supervisor,
    pub(crate) pairs: Option<channels::Pairs>,
}

pub(crate) struct Supervisor {
    child: Child,
    root: PathBuf,
    seal: String,
    restored: Value,
    _marker: File,
    _channels: Option<channels::Lease>,
}

struct Plan {
    root: PathBuf,
    exe: PathBuf,
    guard: String,
    profile: Value,
    report: Value,
}

fn mode(install: &Value) -> Check<()> {
    need(
        install["version"] == 2
            && install["platform"] == PLATFORM
            && install["preparation"] == "rust-fixture-v1"
            && install["session"]["kind"] == "rustSources"
            && install["outbound"] == "rust-v2-all"
            && ["metadata", "compiler", "change"].iter().all(|k| install.get(k).is_none())
            && ["supervisor", "handoff", "directStdio", "dispatchGate", "hostCodec", "clientRegistry"]
                .iter().all(|&k| install[k] == "rust-v1"),
        "BOOTSTRAP_MODE",
    )
}

fn unused(root: &Path) -> Check<()> {
    for name in [MARK, "rust-controller.publishing", "rust-channels.json",
        "rust-channels.publishing", "rust-permit-1.json", "rust-permit-2.json",
        "rust-permit-3.json", "launch.publishing",
        "launch.json", "serve-runtime.json", "retained.json", "serve-modules.json"] {
        no_file(&root.join(name))?;
    }
    Ok(())
}

impl Plan {
    fn open(path: &Path, seal: &str, prepared: &OsString, approval: bool) -> Check<Self> {
        let pin = prepared.to_str().ok_or("BOOTSTRAP_PIN")?;
        need(hex(pin, 64) && hex(seal, 64), "BOOTSTRAP_PIN")?;
        need(path.is_absolute(), "BOOTSTRAP_PATH")?;
        let root = prepare::rooted(path)?;
        local(root)?;
        unused(root)?;
        let install = pin_json(path, seal)?;
        mode(&install)?;
        let assets = manifest(&install["assets"], 512)?;
        need(resolver(&install, &assets)?, "BOOTSTRAP_RESOLVER")?;
        let guard = field(&install, "guard")?.to_owned();
        let exe = dispatch::supervisor::image(&guard)?;
        let stand = field(&install, "stand")?;
        let stage = field(&install, "stage")?;
        need(component(stand, "owned-existing-designer-") && component(stage, "designer-v43-"),
            "BOOTSTRAP_STAND")?;
        let dir = root.join("build").join(stand);
        let owner = assets.get(&format!("build/{stand}/owner.json")).ok_or("BOOTSTRAP_OWNER")?;
        let library = assets.get(&format!("build/{stage}/rustpilot.dll")).ok_or("BOOTSTRAP_LIBRARY")?;
        let record = pin_json(&dir.join("owner.json"), owner)?;
        need(record["artificial"] == true && record["root"] == json!(dir)
            && record["database"] == json!(dir.join("database")), "BOOTSTRAP_OWNER")?;
        prepare::Reader::open(&[
            "--prepared-modules".into(), path.as_os_str().to_owned(), "--sha256".into(),
            seal.into(), "--prepared".into(), prepared.clone(),
        ])?;
        let targets = sources::derive(root, seal, pin)?;
        let receipt = pin_json(&root.join("prepared.json"), pin)?;
        let files = manifest(&receipt["files"], 256)?;
        need(targets.as_object().is_some_and(|m| m.len() == 13) && files.len() == 30,
            "BOOTSTRAP_FIXTURE")?;
        let profile = json!({"root":root,"seal":seal,"prepared":pin,"owner":owner,
            "library":library,"targets":targets,"rust_coordinator":true});
        let mut report = json!({"status":"checked","targets":13,"saved_files":files.len(),
            "command_digest":sha256(json!(Scope::args_for(&dir)?).to_string().as_bytes()),"started":false});
        if approval {
            // Only the preflight process sees this value. Never authorize a
            // session with a digest supplied by the running editor or a grant.
            let platform = runtime(root, &assets)?;
            report["approval"] = json!(approval_pin(&profile, &guard, &receipt["db"],
                &platform, &report["command_digest"]));
        }
        environment::check_inherited()?;
        Ok(Self { root: root.into(), exe, guard, profile, report })
    }
}

fn approval_pin(profile: &Value, guard: &str, db: &Value, platform: &Path, command: &Value) -> String {
    let data = json!({"version":1,"profile":profile,"server":guard,
        "db":db,"platform":platform,"command":command});
    sha256(data.to_string().as_bytes())
}

pub(crate) fn check(args: &[OsString]) -> Check<Value> {
    let [cmd, path, tag, seal, other, prepared] = args else {
        return Err("BOOTSTRAP_ARGS");
    };
    let detailed = cmd == "--plan-assigned-bootstrap";
    let assigned = detailed || cmd == "--check-assigned-bootstrap";
    need((assigned || cmd == "--check-owned-bootstrap") && tag == "--sha256" && other == "--prepared",
        "BOOTSTRAP_ARGS")?;
    let plan = Plan::open(Path::new(path), seal.to_str().ok_or("BOOTSTRAP_PIN")?, prepared, assigned)?;
    if detailed {
        // The exact sources that entered the approval. No second read or
        // second process between deriving the targets and checking the plan.
        return Ok(json!({"check":plan.report,"targets":plan.profile["targets"]}));
    }
    Ok(plan.report)
}

fn intent(guard: &str, seal: &str, prepared: &str) -> Check<Value> {
    Ok(json!({"server":std::process::id(),"serverBirth":server_birth()?,"guard":guard,
        "seal":seal,"prepared":prepared,"automaticRetry":false}))
}

pub(super) fn check_controller(scope: &Scope) -> Check<()> {
    let c = &scope.config;
    no_file(&c.root.join("rust-controller.publishing"))?;
    let marker = c.root.join(MARK);
    if no_file(&marker).is_ok() {
        return Ok(()); // Legacy caller with a manually pinned profile.
    }
    let guard = scope.supervisor.as_deref().ok_or("BOOTSTRAP_MODE")?;
    need(parse(&bounded(&marker, 4096)?)? == intent(guard, &c.seal, &c.prepared)?,
        "BOOTSTRAP_CONTROLLER")
}

fn lock(path: &Path, pin: &str) -> Check<File> {
    let file = OpenOptions::new().read(true).share_mode(1)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path).map_err(|_| "BOOTSTRAP_LOCK")?;
    single_file(&file)?;
    pinned(path, pin, 64 * M)?;
    Ok(file)
}

fn child_birth(child: &Child) -> Check<String> {
    let [mut t, mut e, mut k, mut u] = [FILETIME::default(); 4];
    // SAFETY: Child retains its handle and all four outputs remain live.
    need(unsafe { GetProcessTimes(child.as_raw_handle(), &mut t, &mut e, &mut k, &mut u) } != 0,
        "BOOTSTRAP_TIME")?;
    Ok(format!("{:08x}{:08x}", t.dwHighDateTime, t.dwLowDateTime))
}

pub(crate) fn start(path: &Path, seal: &str, prepared: &OsString,
    broker: Option<channels::Broker>) -> Check<Started> {
    let Plan { root, exe, guard, mut profile, .. } = Plan::open(path, seal, prepared, false)?;
    let system = std::env::var_os("SystemRoot").ok_or("BOOTSTRAP_SYSTEM")?;
    let _image = lock(&exe, &guard)?;
    let marker = root.join(MARK);
    let data = intent(&guard, seal, field(&profile, "prepared")?)?;
    let marker_pin = publish_signal(&marker, data)?;
    let marker = lock(&marker, &marker_pin)?;
    // From this point even a failed start consumes the attempt.
    let (pairs, lease) = if let Some(broker) = broker {
        let (pairs, lease) = broker.connect(&root, &marker_pin)?;
        (Some(pairs), Some(lease))
    } else {
        (None, None)
    };
    let mut child = Command::new(&exe)
        .arg("--supervise-owned").arg(path).arg("--sha256").arg(seal)
        .current_dir(&root).env_clear().env("SystemRoot", system)
        .env("PATH", "").env("DOTNET_ADD_GLOBAL_TOOLS_TO_PATH", "false")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit())
        .spawn().map_err(|_| "BOOTSTRAP_START")?;
    let birth = child_birth(&child)?;
    Process::open(child.id(), &birth, Some(&exe))?.verify()?;
    profile["service_pid"] = json!(child.id());
    profile["service_birth"] = json!(birth);
    let path = root.join("launch.json");
    let restored: BTreeMap<_, _> = profile["targets"].as_object().ok_or("BOOTSTRAP_FIXTURE")?
        .iter().map(|(id, t)| (id, &t["initial"])).collect();
    let restored = json!(restored);
    let pin = publish_signal(&path, profile)?;
    let input = File::from(OwnedHandle::from(child.stdout.take().ok_or("BOOTSTRAP_OUTPUT")?));
    let output = File::from(OwnedHandle::from(child.stdin.take().ok_or("BOOTSTRAP_INPUT")?));
    let supervisor = Supervisor { child, root, seal: seal.to_owned(), restored,
        _marker: marker, _channels: lease };
    Ok(Started { path, pin, input, output, supervisor, pairs })
}

fn terminal(proof: &Value, seal: &str, restored: &Value) -> Check<()> {
    need(proof["seal"] == seal && proof["restored"] == *restored
        && proof["operations"].as_array().is_some_and(|a| a.len() == 26), "BOOTSTRAP_HANDOFF")
}

impl Supervisor {
    pub(crate) fn finish(mut self) -> Check<()> {
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| "BOOTSTRAP_WAIT")? {
                need(status.success(), "BOOTSTRAP_EXIT")?;
                break;
            }
            need(Instant::now() < until, "BOOTSTRAP_PENDING")?;
            std::thread::sleep(Duration::from_millis(30));
        }
        no_file(&self.root.join("retained.json"))?;
        let handoff = parse(&bounded(&self.root.join("handoff.json"), M)?)?;
        terminal(&handoff["proof"], &self.seal, &self.restored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bootstrap_only_takes_pinned_inputs() {
        let mut args = ["--check-owned-bootstrap", "install.json", "--sha256", "a",
            "--prepared", "b"].map(OsString::from);
        assert_eq!(check(&args), Err("BOOTSTRAP_PIN"));
        args[3] = "a".repeat(64).into();
        args[5] = "b".repeat(64).into();
        assert_eq!(check(&args), Err("BOOTSTRAP_PATH"));
        args[0] = "--check-assigned-bootstrap".into();
        assert_eq!(check(&args), Err("BOOTSTRAP_PATH"));
        args[0] = "--plan-assigned-bootstrap".into();
        assert_eq!(check(&args), Err("BOOTSTRAP_PATH"));
        let mut extra = args.to_vec();
        extra.push("--start".into());
        assert_eq!(check(&extra), Err("BOOTSTRAP_ARGS"));
        args[4] = "--pid".into();
        assert_eq!(check(&args), Err("BOOTSTRAP_ARGS"));
        assert_eq!(check(&args[..5]), Err("BOOTSTRAP_ARGS"));
    }

    #[test]
    fn verify_assigned_plan_before_launch() {
        use designer_mcp::assigned::{Expected, Pins, Preflight};
        let root = Path::new(r"C:\lab\example");
        let platform = Path::new(r"C:\lab\example.exe");
        let (server, seal, prepared) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let (owner, library) = ("d".repeat(64), "e".repeat(64));
        let command = sha256(b"example");
        let database = [5, 17];
        let mut targets = json!({});
        for i in 0..13 {
            targets[i.to_string()] = json!({"initial":i,"kind":"example"});
        }
        let profile = json!({"root":root,"seal":seal,"prepared":prepared,"owner":owner,
            "library":library,"targets":targets,"rust_coordinator":true});
        let approval = approval_pin(&profile, &server, &json!(database), platform, &json!(command));
        let output = json!({"check":{"status":"checked","approval":approval,"targets":13,
            "saved_files":30,"started":false,"command_digest":command},"targets":targets});
        let target_pin = sha256(targets.to_string().as_bytes());
        let expected = || Expected {
            pins: Pins { executable:&server, installation:&seal, prepared:&prepared },
            root, platform, database, owner:&owner, library:&library, command:&command, targets:&target_pin,
        };
        let good = format!("{output}\n");
        for line in [&good, &format!("{output}\r\n")] {
            let plan = Preflight::verify(line.as_bytes(), &expected()).unwrap();
            assert_eq!(plan.approval(), approval);
            assert_eq!(plan.targets(), &targets);
        }
        for i in 0..11 {
            let mut other = expected();
            match i {
                0 => other.pins.installation = &server,
                1 => other.pins.prepared = &server,
                2 => other.pins.executable = &prepared,
                3 => other.root = platform,
                4 => other.platform = root,
                5 => other.database[1] += 1,
                6 => other.owner = &server,
                7 => other.library = &server,
                8 => other.command = &server,
                9 => other.targets = &server,
                _ => other.root = Path::new("relative"),
            }
            assert!(Preflight::verify(good.as_bytes(), &other).is_err());
        }
        for (path, value) in [
            ("/check/started",json!(true)), ("/check/approval",json!(server)),
            ("/check/command_digest",json!(server)), ("/check/status",json!("unknown")),
            ("/check/saved_files",json!(31)), ("/check/targets",json!(12)),
            ("/targets/0/initial",json!(42)),
        ] {
            let mut changed = output.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(Preflight::verify(format!("{changed}\n").as_bytes(), &expected()).is_err());
        }
        for invalid in [output.to_string(), format!("{good}{good}"),
            good.replace("\"started\":false", "\"started\":true,\"started\":false"),
            good.replace("\"started\":false", "\"started\":false,\"other\":null"),
            "x".repeat(65537)] {
            assert!(Preflight::verify(invalid.as_bytes(), &expected()).is_err());
        }
    }

    #[test]
    fn bootstrap_rejects_mixed_modes() {
        let mut data = json!({"version":2,"platform":PLATFORM,"preparation":"rust-fixture-v1",
            "session":{"kind":"rustSources"},"outbound":"rust-v2-all","supervisor":"rust-v1",
            "handoff":"rust-v1","directStdio":"rust-v1","dispatchGate":"rust-v1",
            "hostCodec":"rust-v1","clientRegistry":"rust-v1"});
        mode(&data).unwrap();
        data["metadata"] = json!(false);
        assert!(mode(&data).is_err());
        data.as_object_mut().unwrap().remove("metadata");
        data["supervisor"] = json!("foreign");
        assert!(mode(&data).is_err());
    }

    #[test]
    fn bootstrap_consumes_attempt_before_spawn() {
        let dir = std::env::temp_dir().join(format!("bootstrap-{}-{}", std::process::id(), server_birth().unwrap()));
        fs::create_dir(&dir).unwrap();
        unused(&dir).unwrap();
        let marker = dir.join(MARK);
        let attempt = intent("guard", "a", "b").unwrap();
        publish_signal(&marker, attempt.clone()).unwrap();
        assert!(unused(&dir).is_err());
        assert!(publish_signal(&marker, intent("guard", "x", "y").unwrap()).is_err());
        assert_eq!(parse(&bounded(&marker, 4096).unwrap()).unwrap(), attempt);
        fs::remove_file(marker).unwrap();
        assert!(unused(&dir).is_err());
        fs::remove_file(dir.join("rust-controller.publishing")).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn bootstrap_requires_all_restorations() {
        let expected = json!({"m":"a"});
        let mut data = json!({"seal":"s","restored":expected,"operations":vec![1;26]});
        terminal(&data,"s",&expected).unwrap();
        assert!(terminal(&data,"other",&expected).is_err());
        assert!(terminal(&data,"s",&json!({"m":"b"})).is_err());
        data["operations"].as_array_mut().unwrap().pop();
        assert!(terminal(&data,"s",&expected).is_err());
    }
}
