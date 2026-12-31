//! Independent, source-free control process for the fixed 13-module exercise.
//! The lab supplies the already approved helper. No executable, command line,
//! script body, handle or editor text can be selected over this protocol.
use super::*;
use std::io::{BufRead, Read};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

mod assignment;
pub(crate) use assignment::Assignments;

pub(in crate::session) const DIR: &str = "rust-supervisor";
const RUNTIME_FILE: &str = "serve-runtime.json";

pub(in crate::session) fn image(pin: &str) -> Check<PathBuf> {
    let exe = std::env::current_exe().map_err(|_| "SUPERVISOR_EXE")?;
    need(
        exe.file_name().is_some_and(|s| s == "designer-mcp.exe") && hex(pin, 64),
        "SUPERVISOR_EXE",
    )?;
    pinned(&exe, pin, 64 * M)?;
    let normal = fs::canonicalize(exe).map_err(|_| "SUPERVISOR_PATH")?;
    Ok(PathBuf::from(
        normal
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .ok_or("SUPERVISOR_PATH")?,
    ))
}

pub(in crate::session) fn birth() -> Check<String> {
    let (mut t, mut e, mut k, mut u) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: all four buffers are live and the handle is for this process.
    need(
        unsafe { GetProcessTimes(GetCurrentProcess(), &mut t, &mut e, &mut k, &mut u) } != 0,
        "SUPERVISOR_TIME",
    )?;
    Ok(format!("{:08x}{:08x}", t.dwHighDateTime, t.dwLowDateTime))
}
fn read(path: &Path) -> Check<Value> {
    parse(&bounded(path, M)?)
}
fn wait(path: &Path, seconds: u64) -> Check<Value> {
    let until = Instant::now() + Duration::from_secs(seconds);
    while !path.try_exists().map_err(|_| "SUPERVISOR_STAT")? {
        need(Instant::now() < until, "SUPERVISOR_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(20));
    }
    read(path)
}
fn input(stream: &mut impl BufRead) -> Check<Option<Value>> {
    let mut raw = Vec::new();
    let n = stream
        .take(4096)
        .read_until(b'\n', &mut raw)
        .map_err(|_| "SUPERVISOR_IO")?;
    if n == 0 {
        return Ok(None);
    }
    need(n < 4096 && raw.ends_with(b"\n"), "SUPERVISOR_LINE")?;
    let v = parse(&raw)?;
    need(v.is_object(), "SUPERVISOR_MESSAGE")?;
    Ok(Some(v))
}
fn send(stream: &mut impl Write, v: Value) -> Check<()> {
    writeln!(stream, "{v}")
        .and_then(|_| stream.flush())
        .map_err(|_| "SUPERVISOR_IO")
}
fn digest(v: &Value) -> Check<String> {
    Ok(sha256(
        &serde_json::to_vec(v).map_err(|_| "SUPERVISOR_JSON")?,
    ))
}
fn info(scope: &Scope) -> Value {
    json!({"runtime":"rust","image":scope.supervisor,"pid":scope.config.service_pid,
         "birth":scope.config.service_birth,"launch":scope.pin,"imports":0})
}
fn opening(launch: &str, state: &Value, lease: &str, index: usize, previous: u32) -> Value {
    json!({"launch":launch,"state":state,"lease":lease,"index":index,"previous":previous})
}
fn answer(request: &Value, host: &Value) -> Check<Value> {
    Ok(json!({"request":digest(request)?,"host":host}))
}

// Also run from offline verification. Rebuild the three assignments from
// independent client evidence, not from claims in the supervisor files.
pub(in crate::session) fn review(scope: &Scope) -> Check<()> {
    let root = &scope.config.root;
    let state = read(&scope.dir.join("process.json"))?;
    let client = read(&root.join(client::FILE))?;
    let rows = client["sessions"].as_array().ok_or("SUPERVISOR_SESSIONS")?;
    let start = read(&root.join("rust-start.json"))?;
    need(
        rows.len() == 3
            && start["serverImage"] == scope.supervisor.as_deref().ok_or("SUPERVISOR_MODE")?
            && hex(field(&start, "serverBirth")?, 16)
            && start["server"] == client["server"]
            && read(&root.join(RUNTIME_FILE))? == info(scope)
            && read(&root.join("serve-modules.json"))? == json!([]),
        "SUPERVISOR_RUNTIME",
    )?;
    let channels = root.join("rust-channels.json");
    let assigned = if no_file(&channels).is_ok() {
        false
    } else {
        let record = read(&channels)?;
        need(record["server"] == start["server"] && record["serverBirth"] == start["serverBirth"]
            && record["pairs"] == 3 && record["automaticRetry"] == false
            && record["controller"] == sha256(&bounded(&root.join("rust-controller.json"),4096)?)
            && (record.get("assignment").is_none() || record["assignment"] == "rust-v1"),
            "ASSIGNMENT_CHANNELS")?;
        record["assignment"] == "rust-v1"
    };
    let mut previous = 0;
    let mut expected = BTreeMap::new();
    for (i, s) in rows.iter().enumerate() {
        let n = i + 1;
        let req = opening(&scope.pin, &state, field(s, "lease")?, n, previous);
        assignment::review_permit(root, n, &req, assigned)?;
        let end = &s["end"];
        let host = json!({"pid":end["hostPid"],"birth":end["hostBirth"]});
        expected.insert(format!("open-{n}.json"), digest(&req)?);
        expected.insert(format!("host-{n}.json"), digest(&answer(&req, &host)?)?);
        previous = number(&end["sequence"])?;
    }
    exact_files(&root.join(DIR), &expected)
}

struct Controller {
    gate: Gate,
    server: Process,
    helper: Option<(Value, Process)>,
    frames: Vec<FrameProof>,
    flags: BTreeMap<String, Value>,
    operations: Vec<String>,
    last: Option<Value>,
    leases: Vec<String>,
}

impl Controller {
    fn connect(&mut self, stream: &mut impl BufRead, out: &mut impl Write) -> Check<Value> {
        let g = &self.gate;
        let n = g.leases.len();
        need(
            self.helper.is_none() && n == self.leases.len() + 1,
            "SUPERVISOR_ACTIVE",
        )?;
        let lease = g.lease.as_deref().ok_or("SUPERVISOR_LEASE")?;
        let stage = &g.scope.stage;
        if let Some(end) = &self.last {
            need(
                read(&stage.join("disconnect.json"))? == *end && end["sequence"] == g.sequence,
                "SUPERVISOR_RECONNECT",
            )?;
            after::gone(&json!({"pid":end["hostPid"],"birth":end["hostBirth"]}))?;
        } else {
            need(n == 1 && g.sequence == 0, "SUPERVISOR_FIRST")?;
        }
        let name = if n == 1 {
            "attach-intent.json".to_owned()
        } else {
            format!(
                "reconnect-{:032x}.json",
                windows::core::GUID::new()
                    .map_err(|_| "SUPERVISOR_ID")?
                    .to_u128()
            )
        };
        let mut attempt = g.state.clone();
        attempt["sourceWrites"] = json!(0);
        attempt["acknowledgedReconnect"] = json!(false);
        attempt["previousSequence"] = json!(g.sequence);
        persist(&stage.join(name), attempt)?;
        let dir = g.scope.config.root.join(DIR);
        let req = opening(&g.scope.pin, &g.state, lease, n, g.sequence);
        publish_signal(&dir.join(format!("open-{n}.json")), req.clone())?;
        let response = wait(&dir.join(format!("host-{n}.json")), 25)?;
        let host = &response["host"];
        let pid = number(&host["pid"])?;
        let birth = field(host, "birth")?;
        need(
            hex(birth, 16) && pid != g.server && response == answer(&req, host)?,
            "SUPERVISOR_HOST",
        )?;
        persist(
            &stage.join(format!("host-{pid}-{birth}.json")),
            host.clone(),
        )?;
        let (process, _) = g.verify_helper(host)?;
        self.server.verify()?;
        send(out, json!({"id":g.serial,"host":host}))?;
        need(
            input(stream)? == Some(json!({"id":g.serial,"connected":host})),
            "SUPERVISOR_CONNECT",
        )?;
        process.verify()?;
        let attached = stage.join("attach-receipt.json");
        if n == 1 {
            persist(&attached, json!({"status":"connected"}))?;
        }
        need(
            read(&attached)? == json!({"status":"connected"}),
            "SUPERVISOR_RECEIPT",
        )?;
        self.helper = Some((host.clone(), process));
        self.leases.push(lease.to_owned());
        Ok(json!({"connected":true}))
    }

    fn step(
        &mut self,
        mut job: Value,
        stream: &mut impl BufRead,
        out: &mut impl Write,
    ) -> Check<Value> {
        self.server.verify()?;
        self.gate.scope.observe(false)?;
        let name = field(&job, "name")?.to_owned();
        if name == ATTACH || name == "confirm" {
            self.gate.control(&job)?;
            if name == ATTACH {
                return self.connect(stream, out);
            }
            self.helper
                .as_ref()
                .ok_or("SUPERVISOR_INACTIVE")?
                .1
                .verify()?;
            let a = &job["arguments"];
            self.operations.push(field(a, "operation")?.to_owned());
            return Ok(json!({"observed":a["operation"],"digest":a["digest"]}));
        }
        let obj = job.as_object_mut().ok_or("SUPERVISOR_JOB")?;
        let pin = obj.remove("permit").ok_or("SUPERVISOR_PERMIT")?;
        let request = obj.remove("request").ok_or("SUPERVISOR_REQUEST")?;
        let g = &mut self.gate;
        let permit = g.check_intent(&job, None, request.as_str().ok_or("SUPERVISOR_REQUEST")?)?;
        let (host, process) = self.helper.as_ref().ok_or("SUPERVISOR_INACTIVE")?;
        let n = g.sequence + 1;
        let file = g
            .scope
            .config
            .root
            .join(super::DIR)
            .join(format!("{n:06}.json"));
        need(
            pin_json(&file, pin.as_str().ok_or("SUPERVISOR_PERMIT")?)? == permit,
            "SUPERVISOR_MISMATCH",
        )?;
        process.verify()?;
        self.server.verify()?;
        send(
            out,
            json!({"id":g.serial,"host":host,"ready":pin,"request":request}),
        )?;
        let ack = input(stream)?.ok_or("SUPERVISOR_INTERRUPTED")?;
        let r = &ack["decoded"];
        need(
            ack["id"] == g.serial
                && ack.as_object().is_some_and(|o| o.len() == 3)
                && hex(field(&ack, "response")?, 64)
                && r.as_object().is_some_and(|o| o.len() == 6)
                && hex(field(r, "sourceSha256")?, 64)
                && ["beforeFlags", "afterFlags", "captureVersion"]
                    .iter()
                    .all(|k| number(&r[*k]).is_ok()),
            "SUPERVISOR_ACK",
        )?;
        g.accept(&job, r)?;
        let a = &job["arguments"];
        self.frames.push(FrameProof::parse(
            &json!({"id":g.serial,"sequence":n,"request":request,"response":ack["response"],
            "frame":a["frame"],"pending":a["pending"]}),
        )?);
        let mut result = json!({"sequence":n});
        if name == DETACH {
            need(process.wait(10000)?, "SUPERVISOR_EXIT")?;
            let mut end = g.state.clone();
            end["sequence"] = json!(n);
            end["hostPid"] = host["pid"].clone();
            end["hostBirth"] = host["birth"].clone();
            end["status"] = json!("disconnected");
            end["originalProcessClosed"] = json!(false);
            end["nativeBindingsRetainedUntilOriginalExit"] = json!(true);
            let path = g.scope.stage.join("disconnect.json");
            if let Some(last) = &self.last {
                need(read(&path)? == *last, "SUPERVISOR_CHANGE")?;
                let temp = path.with_extension("publishing");
                persist(&temp, end.clone())?;
                fs::rename(&temp, &path).map_err(|_| "SUPERVISOR_DISCONNECT")?;
            } else {
                persist(&path, end.clone())?;
            }
            need(read(&path)? == end, "SUPERVISOR_DISCONNECT")?;
            self.last = Some(end);
            self.helper = None;
            result["disconnected"] = json!(true);
        } else {
            process.verify()?;
            if name == EDIT {
                result["operation"] = a["operation"].clone();
            }
            if name == READ {
                self.flags
                    .insert(field(a, "uid")?.to_owned(), r["afterFlags"].clone());
            }
        }
        Ok(result)
    }

    fn finish(&self) -> Check<()> {
        let g = &self.gate;
        let s = &g.scope;
        let root = &s.config.root;
        g.editor.verify()?;
        s.observe(false)?;
        need(
            g.lease.is_none()
                && self.helper.is_none()
                && self.leases.len() == 3
                && g.pending.is_none()
                && self.operations.len() == 26
                && g.serial == 136 + g.opens + 3 * u32::from(s.compiler.is_some())
                && g.sequence == 107 + g.opens + 3 * u32::from(s.compiler.is_some())
                && self.frames.len() == g.sequence as usize,
            "SUPERVISOR_UNFINISHED",
        )?;
        no_file(&g.registry.with_extension("lease"))?;
        let mut reg = g.state.clone();
        reg["phase"] = json!("disconnected");
        reg["root"] = json!(s.stage);
        need(read(&g.registry)? == reg, "SUPERVISOR_REGISTRY")?;
        let receipt = read(&root.join(client::FILE))?;
        let sessions = receipt["sessions"]
            .as_array()
            .ok_or("SUPERVISOR_SESSIONS")?;
        need(
            receipt["frames"] == json!(self.frames)
                && sessions.len() == 3
                && sessions
                    .iter()
                    .zip(&self.leases)
                    .all(|(entry, lease)| entry["lease"] == lease.as_str()),
            "SUPERVISOR_TRACE",
        )?;
        review(s)?;
        let pending = roundtrip::check_pending(s)?;
        need(
            pending["state"] == g.state
                && pending["proof"]["operations"] == json!(self.operations)
                && pending["proof"]["flags"] == json!(self.flags),
            "SUPERVISOR_HANDOFF",
        )?;
        let outbound: Vec<_> = self
            .frames
            .iter()
            .map(|f| json!({"sequence":f.sequence,"frame":f.frame,"pending":f.pending}))
            .collect();
        persist(&root.join("outbound.json"), json!(outbound))?;
        persist(
            &root.join("control.json"),
            json!({"openRequests":g.opens,"totalRequests":g.serial,"binary":g.sequence}),
        )?;
        persist(
            &root.join("driver-summary.json"),
            json!({"sessionOwner":"rust","confirmations":self.operations.len(),
            "commands":g.serial,"decodedTextReceived":false,"pythonEditorLoaded":false,"pythonObserverLoaded":false}),
        )?;
        let mut methods = json!({(ATTACH):3,(READ):78,(EDIT):26,(DETACH):3});
        if s.compiler.is_some() {
            methods[READ] = json!(80);
            methods[crate::editor::COMPILE] = json!(1);
        }
        persist(
            &root.join("wire-summary.json"),
            json!({"methods":methods,
            "externalMcp":false,"rawFrames":g.sequence}),
        )?;
        let dest = root.join("handoff.json");
        no_file(&dest)?;
        g.editor.verify()?;
        let source = root.join(roundtrip::PENDING);
        pinned(&source, &digest(&pending)?, M)?;
        let from = crate::session::wide(source.to_str().ok_or("SUPERVISOR_PATH")?)?;
        let to = crate::session::wide(dest.to_str().ok_or("SUPERVISOR_PATH")?)?;
        // SAFETY: local paths in one folder, no replacement of prior evidence.
        need(
            unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } != 0,
            "SUPERVISOR_PUBLISH",
        )?;
        roundtrip::review(s, &pending)
    }
    fn serve(&mut self) -> Check<()> {
        let g = &self.gate;
        let root = &g.scope.config.root;
        fs::create_dir(root.join(DIR)).map_err(|_| "SUPERVISOR_USED")?;
        let kinds: BTreeMap<_, _> = g
            .scope
            .config
            .targets
            .iter()
            .map(|(k, t)| (k, &t.kind))
            .collect();
        persist(&root.join("serve-modules.json"), json!([]))?;
        persist(&root.join(RUNTIME_FILE), info(&g.scope))?;
        publish_signal(
            &root.join("ready.json"),
            json!({"pid":g.state["pid"],"birth":g.state["birth"],
           "coordinator":"rust","wire":2,"observer":"rust","session_owner":"rust",
           "seal":g.scope.config.seal,"targets":kinds}),
        )?;
        let mut stream = std::io::stdin().lock();
        let mut out = std::io::stdout().lock();
        while let Some(job) = input(&mut stream)? {
            let result = self.step(job, &mut stream, &mut out)?;
            self.gate.editor.verify()?;
            self.server.verify()?;
            self.gate.scope.observe(false)?;
            send(&mut out, json!({"id":self.gate.serial,"result":result}))?;
        }
        self.finish()
    }
}

pub(crate) fn run(args: &[OsString]) -> Check<()> {
    let [cmd, path, flag, pin] = args else {
        return Err("SUPERVISOR_ARGS");
    };
    let path = Path::new(path);
    let seal = pin.to_str().ok_or("SUPERVISOR_PIN")?;
    need(
        cmd == "--supervise-owned" && flag == "--sha256" && hex(seal, 64),
        "SUPERVISOR_ARGS",
    )?;
    let root = prepare::rooted(path)?;
    let install = pin_json(path, seal)?;
    let assets = manifest(&install["assets"], 512)?;
    need(
        install["supervisor"] == "rust-v1" && resolver(&install, &assets)?,
        "SUPERVISOR_MODE",
    )?;
    let guard = field(&install, "guard")?;
    let exe = image(guard)?;
    let stand = field(&install, "stand")?;
    need(
        component(stand, "owned-existing-designer-")
            && std::env::current_dir().map_err(|_| "SUPERVISOR_ROOT")? == root,
        "SUPERVISOR_ROOT",
    )?;
    let dir = root.join("build").join(stand);
    for name in [
        DIR,
        "handoff.json",
        "ready.json",
        "retained.json",
        "serve-modules.json",
        RUNTIME_FILE,
    ] {
        no_file(&root.join(name))?;
    }
    let state = wait(&dir.join("process.json"), 120)?;
    let start = read(&root.join("rust-start.json"))?;
    let mut scope = Scope::sealed(&root.join("launch.json"), field(&start, "profile")?)?;
    let c = &scope.config;
    let server = number(&start["server"])?;
    need(
        c.root == root
            && c.seal == seal
            && c.service_pid == std::process::id()
            && c.service_birth == birth()?
            && server != c.service_pid
            && start["serverImage"] == guard
            && start["monitor"] == 1
            && start["automaticRetry"] == false
            && start["database_id"] == json!(scope.identity)
            && scope.supervisor.as_deref() == Some(guard)
            && scope.dir == dir,
        "SUPERVISOR_BINDING",
    )?;
    let peer = Process::open(server, field(&start, "serverBirth")?, Some(&exe))?;
    let intent = dir.join("process-intent.json");
    need(
        read(&intent)? == json!({"args":scope.args()?})
            && read(&root.join("rust-born.json"))?
                == json!({"state":state,"start":digest(&start)?,
            "intent":sha256(&bounded(&intent,8192)?)}),
        "SUPERVISOR_BORN",
    )?;
    let pid = number(&state["pid"])?;
    let born = field(&state, "birth")?;
    need(
        pid != server && pid != c.service_pid && state == json!({"pid":pid,"birth":born}),
        "SUPERVISOR_EDITOR",
    )?;
    let editor = Process::open(pid, born, Some(&scope.platform))?;
    // Preserve the fixture's startup interval. A process handle alone does not
    // establish editor readiness. The handshake is still mandatory afterwards.
    std::thread::sleep(std::time::Duration::from_secs(4));
    editor.verify()?;
    peer.verify()?;
    let registry = root
        .join("artifacts/designer-bridge/existing-editor")
        .join(format!("{pid}-{born}.json"));
    scope.service = Some(Process::open(c.service_pid, &c.service_birth, Some(&exe))?);
    scope.observe(false)?;
    sources::check(&scope)?;
    let gate = Gate {
        server,
        scope,
        editor,
        state: state.clone(),
        registry,
        nonce: String::new(),
        leases: BTreeSet::new(),
        lease: None,
        serial: 0,
        sequence: 0,
        opens: 0,
        opened: false,
        capture: None,
        operations: BTreeSet::new(),
        pending: None,
    };
    let mut controller = Controller {
        gate,
        server: peer,
        helper: None,
        frames: vec![],
        flags: BTreeMap::new(),
        operations: vec![],
        last: None,
        leases: vec![],
    };
    let result = controller.serve();
    if result.is_err() {
        let _ = persist(
            &root.join("retained.json"),
            json!({"process":state,"retry":false}),
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_control_lines_never_treat_damage_as_eof() {
        assert_eq!(input(&mut b"".as_slice()).unwrap(), None);
        for bad in [b"null\n".as_slice(), b"{}", b"{}\r", b"{\n", b"[]\n"] {
            assert!(input(&mut &bad[..]).is_err());
        }
        let oversized = format!("{{\"text\":\"{}\"}}\n", "a".repeat(4096));
        assert!(input(&mut oversized.as_bytes()).is_err());
        assert_eq!(input(&mut b"{}\n".as_slice()).unwrap(), Some(json!({})));
    }
    #[test]
    fn opening_is_bound_to_each_lease_and_host() {
        let st = json!({"pid":5,"birth":"created"});
        let req = opening("launch", &st, "lease", 1, 0);
        let host = json!({"pid":9,"birth":"later"});
        let ok = answer(&req, &host).unwrap();
        for field in ["launch", "state", "lease", "index", "previous"] {
            let mut other = req.clone();
            other[field] = Value::Null;
            assert_ne!(answer(&other, &host).unwrap(), ok);
        }
        assert_ne!(answer(&req, &st).unwrap(), ok);
    }
}
