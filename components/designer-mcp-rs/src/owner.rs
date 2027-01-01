//! The caller supplies two inherited control pipes to a preselected editor
//! owner. A sealed direct fixture also requires three private stdio pairs.
//! Neither endpoint nor process creation is exposed to MCP requests.
use crate::profile::{PLATFORM, bounded, hex, pinned, uuid};
use crate::resource::{Check, need};
use designer_mcp::sha256;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, SyncSender},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{
        DUPLICATE_SAME_ACCESS, DuplicateHandle, FILETIME, GetHandleInformation, HANDLE,
        HANDLE_FLAG_INHERIT, SetHandleInformation,
    },
    Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
    System::{
        Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
        Threading::{
            GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess,
            PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        },
    },
};

const MAX: u64 = 1024 * 1024;
fn parse(raw: &[u8]) -> Check<Value> {
    serde_json::from_slice(raw).map_err(|_| "OWNER_JSON")
}
pub(crate) fn pipe(arg: &OsString) -> Check<File> {
    duplicate_pipe(arg, false)
}

// Confine the original handle as well as the private duplicate to this
// process before a change session can start an optional syntax worker.
pub(crate) fn private_pipe(arg: &OsString) -> Check<File> {
    duplicate_pipe(arg, true)
}

fn duplicate_pipe(arg: &OsString, private: bool) -> Check<File> {
    let h = arg
        .to_str()
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or("PIPE")? as HANDLE;
    let mut flags = 0;
    let mut duplicate = std::ptr::null_mut();
    // SAFETY: operate only on valid inherited pipes. Ownership of the original
    // remains with the launcher. Only the private duplicate becomes a Rust File.
    unsafe {
        need(
            !h.is_null()
                && GetHandleInformation(h, &mut flags) != 0
                && flags & HANDLE_FLAG_INHERIT != 0
                && GetFileType(h) == FILE_TYPE_PIPE
                && [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
                    .iter()
                    .all(|&id| GetStdHandle(id) != h),
            "OWNER_PIPE",
        )?;
        if private {
            need(SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) != 0, "OWNER_INHERIT")?;
            need(GetHandleInformation(h, &mut flags) != 0 && flags & HANDLE_FLAG_INHERIT == 0,
                 "OWNER_INHERIT")?;
        }
        let current = GetCurrentProcess();
        need(
            DuplicateHandle(
                current,
                h,
                current,
                &mut duplicate,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            ) != 0,
            "OWNER_DUP",
        )?;
        Ok(File::from_raw_handle(duplicate))
    }
}
pub(crate) struct Process {
    handle: OwnedHandle,
    birth: String,
}
impl Process {
    pub(crate) fn open(pid: u32, birth: &str, exe: Option<&Path>) -> Check<Self> {
        Self::acquire(pid, birth, exe, 0)
    }
    pub(crate) fn waitable(pid: u32, birth: &str, exe: &Path) -> Check<Self> {
        Self::acquire(
            pid,
            birth,
            Some(exe),
            windows_sys::Win32::System::Threading::PROCESS_SYNCHRONIZE,
        )
    }
    pub(crate) fn wait(&self, ms: u32) -> Check<bool> {
        // SAFETY: this live handle is retained throughout the bounded wait.
        unsafe {
            let h = self.handle.as_raw_handle();
            match windows_sys::Win32::System::Threading::WaitForSingleObject(h, ms) {
                258 => Ok(false),
                0 => {
                    let mut code = 259;
                    need(
                        GetExitCodeProcess(h, &mut code) != 0 && code == 0,
                        "CLOSE_EXIT_CODE",
                    )?;
                    Ok(true)
                }
                _ => Err("CLOSE_WAIT"),
            }
        }
    }
    fn acquire(pid: u32, birth: &str, exe: Option<&Path>, extra: u32) -> Check<Self> {
        need(pid != 0 && hex(birth, 16), "PROCESS_ID")?;
        // SAFETY: use a query-only process handle, owned until this session ends.
        let handle = unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | extra, 0, pid);
            need(!h.is_null(), "PROCESS_UNAVAILABLE")?;
            OwnedHandle::from_raw_handle(h)
        };
        if let Some(exe) = exe {
            let mut path = vec![0u16; 32768];
            let mut size = path.len() as u32;
            // SAFETY: size describes the entire writable UTF-16 output buffer.
            let ok = unsafe {
                QueryFullProcessImageNameW(handle.as_raw_handle(), 0, path.as_mut_ptr(), &mut size)
            };
            need(
                ok != 0
                    && Path::new(&String::from_utf16(&path[..size as usize]).map_err(|_| "IMAGE")?)
                        == exe,
                "IMAGE",
            )?;
        }
        let p = Self {
            handle,
            birth: birth.into(),
        };
        p.verify()?;
        Ok(p)
    }
    pub(crate) fn verify(&self) -> Check<()> {
        let h = self.handle.as_raw_handle();
        let (mut birth, mut exit, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        let mut code = 0;
        // SAFETY: h stays owned and all output pointers reference valid storage.
        let ok = unsafe {
            GetProcessTimes(h, &mut birth, &mut exit, &mut kernel, &mut user) != 0
                && GetExitCodeProcess(h, &mut code) != 0
        };
        need(
            ok && code == 259
                && exit.dwLowDateTime == 0
                && exit.dwHighDateTime == 0
                && format!("{:08x}{:08x}", birth.dwHighDateTime, birth.dwLowDateTime) == self.birth,
            "PROCESS_CHANGED",
        )
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub start: usize,
    pub stop: usize,
    pub replacement: String,
    pub candidate: String,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub kind: String,
    pub wire: Value,
    pub form_type: Value,
    pub initial: String,
    pub changes: Vec<Grant>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub pid: u32,
    pub birth: String,
    service_pid: u32,
    service_birth: String,
    root: PathBuf,
    platform: PathBuf,
    seal: String,
    ready: String,
    owner: String,
    library: String,
    pub targets: BTreeMap<String, Target>,
}
pub(crate) fn component(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|s| hex(s, 32))
}
pub(crate) fn no_file(path: &Path) -> Check<()> {
    need(
        matches!(std::fs::symlink_metadata(path),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        "EDITOR_PENDING",
    )
}
impl Settings {
    fn check(&self) -> Check<PathBuf> {
        no_file(&self.root.join("retained.json"))?;
        no_file(&self.root.join("handoff.json"))?;
        let (_, stage) = self.evidence()?;
        crate::platform::pilot_pair(&self.platform, &stage.join("rustpilot.dll"), &self.library)?;
        Ok(stage)
    }
    pub(crate) fn evidence(&self) -> Check<(&Path, PathBuf)> {
        let root = &self.root;
        let install = parse(&pinned(&root.join("install.json"), &self.seal, MAX)?)?;
        let ready = parse(&pinned(&root.join("ready.json"), &self.ready, MAX)?)?;
        let stand = install["stand"].as_str().ok_or("STAND")?;
        let stage = install["stage"].as_str().ok_or("STAGE")?;
        need(
            component(stand, "owned-existing-designer-")
                && component(stage, "designer-v43-")
                && install["version"] == 2
                && install["platform"] == PLATFORM
                && ready["seal"] == self.seal
                && ready["pid"] == self.pid
                && ready["birth"] == self.birth,
            "EDITOR_PROFILE",
        )?;
        let dir = root.join("build").join(stand);
        let owner = parse(&pinned(&dir.join("owner.json"), &self.owner, 65536)?)?;
        need(
            owner["artificial"] == true
                && owner["root"] == json!(dir)
                && owner["database"] == json!(dir.join("database"))
                && parse(&bounded(&dir.join("process.json"), 4096)?)?
                    == json!({"pid":self.pid,"birth":self.birth}),
            "EDITOR_OWNER",
        )?;
        validate_targets(&self.targets, &ready["targets"], &install["pins"])?;
        let dir = root.join("build").join(stage);
        need(
            install["assets"][format!("build/{stage}/rustpilot.dll")] == self.library,
            "LIBRARY",
        )?;
        Ok((root, dir))
    }
}
pub(crate) fn validate_targets(
    targets: &BTreeMap<String, Target>,
    ready: &Value,
    pins: &Value,
) -> Check<()> {
    need(
        (1..=64).contains(&targets.len())
            && ready.as_object().is_some_and(|m| m.len() == targets.len())
            && pins.as_object().is_some_and(|m| m.len() == targets.len()),
        "TARGETS",
    )?;
    for (uid, t) in targets {
        need(
            uuid(uid)
                && !t.kind.is_empty()
                && ready[uid] == t.kind
                && hex(&t.initial, 64)
                && pins[uid] == t.initial
                && t.wire.is_object()
                && t.wire["class_uuid"].as_str().is_some_and(uuid)
                && t.wire["property_uuid"].as_str().is_some_and(uuid)
                && t.wire["parent_uuid"]
                    .as_str()
                    .is_some_and(|v| uuid(v) || v == "00000000-0000-0000-0000-000000000000")
                && t.changes.len() <= 16
                && t.changes.iter().all(|g| {
                    g.start <= g.stop
                        && g.stop <= 524288
                        && hex(&g.replacement, 64)
                        && hex(&g.candidate, 64)
                }),
            "TARGET",
        )?;
    }
    Ok(())
}

mod driver;
mod wire;
pub(crate) use wire::{read_edit_frame, verify_edit_frame};
// Keep the full source separate from metadata returned to the MCP client.
type Reply = (Value, Option<String>);
enum Job {
    Rpc(Value),
    Direct(Value, Option<Box<wire::Expected>>),
}
pub struct Channel {
    managed: Option<crate::session::Active>,
    editor: Process,
    service: Process,
    path: PathBuf,
    pin: String,
    stage: PathBuf,
    nonce: Option<String>,
    dispatch: Option<driver::Dispatch>,
    claim: Option<(crate::journal::Intent, usize)>,
    decoded: Option<(u64, Value)>,
    tx: SyncSender<Job>,
    source: Option<(u64, String)>,
    rx: Receiver<Check<Reply>>,
    counter: u64,
}
fn io_loop(
    input: File,
    mut output: File,
    queue: Receiver<Job>,
    send: SyncSender<Check<Reply>>,
    host_codec: bool,
    mut gate: Option<crate::session::dispatch::Gate>,
    mut direct: Option<wire::host::Direct>,
) {
    let mut input = BufReader::new(input);
    for job in queue {
        let exchange = || -> Check<Reply> {
            let request = match job {
                Job::Rpc(request) => {
                    need(gate.is_none(), "DISPATCH_RPC")?;
                    request
                }
                Job::Direct(request, expected) => {
                    if host_codec {
                        if let Some(frame) = expected {
                            return wire::host::run_guarded(
                                &mut input,
                                &mut output,
                                &request,
                                *frame,
                                gate.as_mut(),
                                direct.as_mut(),
                            );
                        }
                        need(
                            matches!(
                                request["name"].as_str(),
                                Some(crate::editor::ATTACH | "confirm")
                            ),
                            "HOST_REQUIRED",
                        )?;
                    }
                    if let Some(g) = gate.as_mut() {
                        g.control(&request)?;
                    }
                    if let Some(link) = direct.as_mut() {
                        if request["name"] == crate::editor::ATTACH {
                            return link.connect(
                                &mut input,
                                &mut output,
                                &request,
                                gate.as_ref().ok_or("DIRECT_GATE")?,
                            );
                        }
                    }
                    let reply = wire::run(&mut input, &mut output, &request, expected.map(|e| *e))?;
                    if gate.is_some() {
                        driver::check_ack(
                            request["name"].as_str().ok_or("DISPATCH_NAME")?,
                            &request["arguments"],
                            &reply.0["body"],
                        )?;
                    }
                    return Ok(reply);
                }
            };
            writeln!(output, "{request}")
                .and_then(|_| output.flush())
                .map_err(|_| "OWNER_WRITE")?;
            if request.get("id").is_none() {
                return Ok((Value::Null, None));
            }
            let mut line = Vec::new();
            (&mut input)
                .take(MAX)
                .read_until(b'\n', &mut line)
                .map_err(|_| "OWNER_READ")?;
            need(line.ends_with(b"\n"), "OWNER_EOF")?;
            let frame = parse(&line)?;
            need(
                frame["jsonrpc"] == "2.0"
                    && frame["id"] == request["id"]
                    && frame.get("error").is_none()
                    && frame["result"].is_object(),
                "OWNER_ENVELOPE",
            )?;
            Ok((frame["result"].clone(), None))
        };
        let result = exchange();
        let stop = result.is_err();
        if send.send(result).is_err() || stop {
            break;
        }
    }
}
impl Channel {
    pub fn claim(
        &mut self,
        cfg: &Settings,
        edit: &crate::journal::Intent,
        units: usize,
    ) -> Check<()> {
        if self.managed.as_ref().is_some_and(|s| s.rust_coordinator()) {
            need(self.nonce.is_some() && self.claim.is_none(), "WIRE_CLAIM")?;
            self.verify(cfg)?;
            let operation = self
                .managed
                .as_mut()
                .ok_or("AUDIT_REQUIRED")?
                .claim(edit, units)?;
            self.dispatch = Some(driver::Dispatch::start(&self.stage, edit, operation)?);
            self.claim = Some((edit.clone(), units));
        }
        Ok(())
    }
    pub fn complete(&mut self, key: &str, id: &str, receipt: &str) -> Check<()> {
        if let Some(session) = &mut self.managed {
            session.complete(key, id, receipt)?;
        }
        Ok(())
    }
    pub fn audit_head(&self) -> Check<Option<(usize, String)>> {
        self.managed.as_ref().map(|m| m.audit_head()).transpose()
    }
    pub fn managed(&self) -> bool {
        self.managed.is_some()
    }
    // Both handles were verified at startup. Never open a PID from the request.
    pub(crate) fn verify_identity(&self, cfg: &Settings) -> Check<()> {
        let active = self.managed.as_ref().ok_or("SESSION_INACTIVE")?;
        pinned(&self.path, &self.pin, MAX)?;
        active.verify_identity(cfg)?;
        self.editor.verify()?;
        self.service.verify()?;
        need(cfg.check()? == self.stage, "EDITOR_DRIFT")?;
        self.editor.verify()
    }
    pub(crate) fn live_identity(&self, cfg: &Settings) -> Check<(String, String, BTreeMap<String, String>)> {
        need(
            self.managed() && self.nonce.is_some(),
            "LIVE_BINARY_OWNER_REQUIRED",
        )?;
        self.verify(cfg)?;
        let (root, grants, names) = crate::session::sources::live_identity(&cfg.root, &cfg.seal)?;
        need(grants == json!(cfg.targets), "LIVE_GRANTS")?;
        Ok((root, self.pin.clone(), names))
    }
    pub fn create_journal(&self, cfg: &Settings) -> Check<crate::journal::Journal> {
        self.verify(cfg)?;
        crate::journal::Journal::create(&cfg.root, &self.pin)
    }
    pub fn open(args: &[OsString]) -> Check<(Self, Settings, Option<crate::session::bootstrap::Supervisor>)> {
        let [flag, path, tag, pin, read, write, extra @ ..] = args else {
            return Err("EDITOR_ARGS");
        };
        let pin = pin.to_str().ok_or("PIN")?.to_owned();
        need(
            (flag == "--editor" || flag == "--owned-editor")
                && tag == "--sha256"
                && hex(&pin, 64)
                && read != write,
            "EDITOR_ARGS",
        )?;
        let path = PathBuf::from(path);
        let (path, pin, input, output, direct, supervisor) = if read == "--prepared" {
            need(flag == "--owned-editor", "EDITOR_ARGS")?;
            let broker = crate::session::bootstrap::channels::Broker::parse(extra)?;
            let assignments = broker.as_ref().map(|b| b.assignments()).transpose()?.flatten();
            let inherited = if broker.is_none() {
                Some(wire::host::Direct::private(extra)?)
            } else {
                None
            };
            let started = crate::session::bootstrap::start(&path, &pin, write, broker)?;
            let direct = match (inherited, started.pairs) {
                (Some(direct), None) => direct,
                (None, Some(pairs)) => wire::host::Direct::local(pairs, assignments),
                _ => return Err("DIRECT_PIPES"),
            };
            (started.path, started.pin, started.input, started.output, Some(direct), Some(started.supervisor))
        } else {
            let direct = wire::host::Direct::open(flag, read, write, extra)?;
            (path, pin, pipe(read)?, pipe(write)?, direct, None)
        };
        let (path, pin, managed) = if flag == "--owned-editor" {
            let (resolved, digest, session) = crate::session::start(&path, &pin, direct.is_some())?;
            (resolved, digest, Some(session))
        } else {
            (path, pin, None)
        };
        let cfg: Settings =
            serde_json::from_slice(&pinned(&path, &pin, MAX)?).map_err(|_| "EDITOR_SETTINGS")?;
        if managed.is_none() {
            no_file(&cfg.root.join("rust-start.json"))?;
        }
        let stage = cfg.check()?;
        no_file(&stage.join("command-000001.json"))?;
        no_file(&stage.join("attach-intent.json"))?;
        need(
            cfg.platform.file_name().is_some_and(|n| n == "1cv8.exe") && cfg.pid != cfg.service_pid,
            "EDITOR_PLATFORM",
        )?;
        pinned(&cfg.platform, PLATFORM, 16 * MAX)?;
        let editor = Process::open(cfg.pid, &cfg.birth, Some(&cfg.platform))?;
        let service = Process::open(cfg.service_pid, &cfg.service_birth, None)?;
        let (tx, queue) = mpsc::sync_channel(1);
        let (send, rx) = mpsc::sync_channel(1);
        let gate = managed.as_ref().map(|s| s.gate()).transpose()?.flatten();
        let host_codec = managed.as_ref().is_some_and(|s| s.host_codec());
        std::thread::Builder::new()
            .name("owner".into())
            .spawn(move || io_loop(input, output, queue, send, host_codec, gate, direct))
            .map_err(|_| "OWNER_THREAD")?;
        let nonce = match managed.as_ref() {
            Some(active) => active.wire_nonce()?,
            None => None,
        };
        let mut channel = Self {
            nonce,
            dispatch: None,
            claim: None,
            decoded: None,
            source: None,
            managed,
            editor,
            service,
            path,
            pin,
            stage,
            tx,
            rx,
            counter: 0,
        };
        if channel.nonce.is_some() {
            channel.verify(&cfg)?;
            return Ok((channel, cfg, supervisor));
        }
        let welcome=channel.rpc("initialize",json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"designer-mcp","version":env!("CARGO_PKG_VERSION")}}))?;
        need(welcome["serverInfo"]["name"] == "rust-editor", "OWNER_INIT")?;
        channel.exchange(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))?;
        let result = channel.rpc("tools/list", json!({}))?;
        let tools = result["tools"].as_array().ok_or("OWNER_TOOLS")?;
        need(
            crate::editor::TOOLS
                .iter()
                .all(|n| tools.iter().filter(|v| v["name"] == *n).count() == 1),
            "OWNER_TOOLS",
        )?;
        channel.verify(&cfg)?;
        Ok((channel, cfg, supervisor))
    }
    fn exchange(&self, v: Value) -> Check<Value> {
        self.dispatch(Job::Rpc(v)).map(|(result, _)| result)
    }
    fn dispatch(&self, job: Job) -> Check<Reply> {
        self.tx.try_send(job).map_err(|_| "OWNER_SEND")?;
        self.rx
            .recv_timeout(Duration::from_secs(90))
            .map_err(|_| "OWNER_TIMEOUT")?
    }
    fn rpc(&mut self, method: &str, params: Value) -> Check<Value> {
        self.counter += 1;
        self.exchange(json!({"jsonrpc":"2.0","id":self.counter,"method":method,"params":params}))
    }
    pub fn verify(&self, cfg: &Settings) -> Check<()> {
        pinned(&self.path, &self.pin, MAX)?;
        if let Some(session) = &self.managed {
            session.verify(cfg)?;
        }
        self.service.verify()?;
        self.editor.verify()?;
        need(cfg.check()? == self.stage, "EDITOR_DRIFT")
    }
    pub fn take_source(&mut self, seq: u64) -> Check<Option<String>> {
        match (self.nonce.is_some(), self.source.take()) {
            (true, Some((tag, source))) if tag == seq => Ok(Some(source)),
            (false, None) => Ok(None),
            _ => Err("WIRE_CAPTURE"),
        }
    }
    pub(crate) fn compiler(&self) -> Option<&crate::session::Active> {
        self.managed.as_ref().filter(|a| a.compiler_uid().is_some())
    }
    pub(crate) fn live_terminal(&self) -> Option<&crate::session::Active> {
        self.managed.as_ref().filter(|a| a.terminal_supported())
    }
    fn control_target(&self) -> Option<&str> {
        self.managed.as_ref()?.control_target()
    }

    fn lifecycle(&mut self, op: wire::Lifecycle, seq: u64) -> Check<(Value, Value)> {
        let name = match op {
            wire::Lifecycle::Open => wire::OPEN,
            wire::Lifecycle::Detach => crate::editor::DETACH,
        };
        need(
            self.claim.is_none() && self.dispatch.is_none() && self.source.is_none(),
            "CONTROL_PENDING",
        )?;
        let uid = self.control_target().ok_or("CONTROL_MODE")?;
        let mut frame =
            wire::Expected::lifecycle(self.nonce.as_deref().ok_or("WIRE_STAGE")?, seq, uid, op)?;
        let mut control = json!({"sequence":seq,"uid":uid});
        let pending = frame.begin(&self.stage, &mut control)?;
        self.counter += 1;
        let request = json!({"id":self.counter,"name":name,"arguments":control});
        let (reply, text) = self.dispatch(Job::Direct(request, Some(Box::new(frame))))?;
        need(text.is_none(), "CONTROL_BODY")?;
        pending.finish(name, &control, &reply)?;
        if let Some(session) = &mut self.managed {
            session.host_proof(seq, &reply)?;
        }
        self.decoded = Some((seq, reply["checked"].clone()));
        self.receipt(seq)?;
        Ok((control, reply))
    }

    pub(crate) fn open_common(&mut self, cfg: &Settings, seq: u64) -> Check<()> {
        if self.control_target().is_none() {
            // Earlier services sent their own open commands during attachment.
            return Ok(());
        }
        if seq > 1 {
            let prior = self.receipt(seq - 1)?;
            need(
                prior["operation"] == 4
                    && prior["code"] == 101
                    && prior["sourceWrites"] == 0
                    && prior["objectUuid"].as_str() == self.control_target(),
                "CONTROL_NOT_READY",
            )?;
            std::thread::sleep(Duration::from_millis(350));
            need(self.receipt(seq - 1)? == prior, "CONTROL_DRIFT")?;
        }
        self.verify(cfg)?;
        self.lifecycle(wire::Lifecycle::Open, seq)?;
        self.verify(cfg)
    }
    pub fn call(
        &mut self,
        name: &str,
        args: &Value,
        cfg: &Settings,
        seq: u64,
        dirty: bool,
    ) -> Check<Value> {
        need(self.source.is_none(), "WIRE_UNCONSUMED")?;
        if let Some(session) = &mut self.managed {
            session.resolve_dispatch(cfg, name)?;
        }
        let body = if name == crate::editor::DETACH && self.control_target().is_some() {
            let (control, result) = self.lifecycle(wire::Lifecycle::Detach, seq)?;
            driver::answer(name, args, cfg, dirty, &control, &result)?
        } else if let Some(nonce) = &self.nonce {
            let mut control = driver::control(
                name,
                args,
                seq,
                self.claim.as_ref().map(|(i, _)| i),
                self.dispatch.as_ref(),
            )?;
            let mut plan =
                wire::Expected::for_call(nonce, seq, name, args, cfg, self.claim.take())?;
            if name == crate::editor::EDIT {
                self.witness("reserve")?;
            }
            let pending = if self.managed.as_ref().is_some_and(|s| s.outbound()) {
                plan.as_mut()
                    .map(|p| p.begin(&self.stage, &mut control))
                    .transpose()?
            } else {
                None
            };
            self.counter += 1;
            let request = json!({"id":self.counter,"name":name,"arguments":control});
            let (result, source) = self.dispatch(Job::Direct(request, plan.map(Box::new)))?;
            need(
                (name == crate::editor::READ) == source.is_some(),
                "WIRE_CAPTURE",
            )?;
            self.source = source.map(|s| (seq, s));
            if matches!(
                name,
                crate::editor::READ | crate::editor::EDIT | crate::editor::COMPILE
            ) {
                need(result["checked"].is_object(), "WIRE_REQUIRED")?;
                if let Some(command) = pending {
                    command.finish(name, &control, &result)?;
                    if let Some(session) = &mut self.managed {
                        session.host_proof(seq, &result)?;
                    }
                }
                self.decoded = Some((seq, result["checked"].clone()));
                self.receipt(seq)?;
            }
            if name == crate::editor::EDIT {
                self.witness("ack")?;
            }
            driver::answer(name, args, cfg, dirty, &control, &result)?
        } else {
            let result = self.rpc("tools/call", json!({"name":name,"arguments":args}))?;
            need(
                result["structuredContent"].is_object()
                    && result.get("isError").is_none_or(|v| v == false),
                "OWNER_UNVERIFIED",
            )?;
            result["structuredContent"].clone()
        };
        if let Some(session) = &mut self.managed {
            session.received(name, args, &body, seq)?;
        }
        Ok(body)
    }
    pub fn confirm_disconnect(&mut self) -> Check<()> {
        if let Some(session) = &mut self.managed {
            session.confirm_disconnect()?;
        }
        Ok(())
    }
    pub fn receipt(&self, index: u64) -> Check<Value> {
        let path = self.stage.join(format!("command-{index:06}.json"));
        let v = parse(&bounded(&path, 65536)?)?;
        need(
            v["sequence"] == index
                && v["state"] == "completed"
                && v["sourceBodyPersisted"] == false,
            "COMMAND",
        )?;
        if let Some((seq, checked)) = &self.decoded {
            if *seq == index {
                need(
                    checked.as_object().is_some_and(|m| {
                        m.len() == 6 && m.iter().all(|(k, x)| v.get(k) == Some(x))
                    }),
                    "WIRE_RECEIPT",
                )?;
            }
        }
        Ok(v)
    }
    pub fn journal(&self, key: &str, result: &Value) -> Check<String> {
        need(hex(key, 32), "KEY")?;
        let raw = bounded(&self.stage.join(format!("edit-{key}.json")), 65536)?;
        let file = parse(&raw)?;
        need(
            file["state"] == "completed"
                && file["operationId"] == result["operation_id"]
                && file["result"].as_object().is_some_and(|m| {
                    !m.is_empty() && m.iter().all(|(k, v)| result.get(k) == Some(v))
                }),
            "LEDGER",
        )?;
        Ok(sha256(&raw))
    }
}
