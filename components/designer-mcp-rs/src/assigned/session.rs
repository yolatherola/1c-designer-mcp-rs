//! Ordered supervision of a single, independently verified editor session.
//! The caller owns the server, the local workspace and the helper factory.
mod prepared;
mod restoration;
pub use restoration::Restoration;
use super::{Broker, Error, Result, alive, birth, canonical, hex, require};
use crate::sha256;
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::windows::{fs::{MetadataExt, OpenOptionsExt}, io::AsRawHandle},
    path::{Component, Path, PathBuf, Prefix},
    process::{self, Child},
    time::{Duration, Instant},
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    GetDriveTypeW, GetFileInformationByHandle,
};

const MAX_PROFILE: u64 = 65_536;
const MAX_CONNECTIONS: usize = 3;

fn directory(path: &Path) -> Result<()> {
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else { return Err(Error::Record) };
    let Prefix::Disk(letter) = prefix.kind() else { return Err(Error::Record) };
    let drive = [letter as u16, 58, 92, 0];
    require(parts.next() == Some(Component::RootDir) && path.parent().is_some(), Error::Record)?;
    // SAFETY: drive is a NUL-terminated drive root, live for this call.
    require(unsafe { GetDriveTypeW(drive.as_ptr()) } == 3, Error::Record)?;
    for part in parts {
        require(matches!(part, Component::Normal(s) if s.to_str().is_some_and(|p|
            !p.ends_with(['.', ' ']) && !p.contains(':'))), Error::Record)?;
    }
    for parent in path.ancestors() {
        let attr = fs::symlink_metadata(parent).map_err(|_| Error::Record)?;
        require(attr.is_dir() && attr.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            Error::Record)?;
    }
    Ok(())
}

// Keep the immutable records open without write or delete sharing while the
// factory runs. The caller must exclusively own the fixed workspace directory.
struct Record {
    _file: File,
    bytes: Vec<u8>,
}

impl Record {
    fn open(path: &Path, max: u64) -> Result<Self> {
        directory(path.parent().ok_or(Error::Record)?)?;
        let mut file = OpenOptions::new().read(true).share_mode(1)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path).map_err(|_| Error::Record)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the file remains open, info is a writable output structure.
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
        let len = file.metadata().map_err(|_| Error::Record)?.len();
        require(ok != 0 && info.nNumberOfLinks == 1 && len > 0 && len <= max
            && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0, Error::Record)?;
        let mut bytes = Vec::new();
        (&mut file).take(max + 1).read_to_end(&mut bytes).map_err(|_| Error::Record)?;
        require(bytes.len() as u64 == len, Error::Record)?;
        Ok(Self { _file: file, bytes })
    }

    fn pinned(path: &Path, pin: &str, max: u64) -> Result<Self> {
        let record = Self::open(path, max)?;
        require(sha256(&record.bytes) == pin, Error::Record)?;
        Ok(record)
    }

    fn profile(&self) -> Result<Value> {
        let value: Value = serde_json::from_slice(&self.bytes).map_err(|_| Error::Record)?;
        require(value.is_object() && value.to_string().as_bytes() == self.bytes, Error::Record)?;
        Ok(value)
    }
}

fn present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::Record),
    }
}

fn until(limit: Instant, mut ready: impl FnMut() -> Result<bool>) -> Result<()> {
    loop {
        require(Instant::now() < limit, Error::Timeout)?;
        if ready()? { return Ok(()) }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A confirmed channel handoff and a successful helper exit. This is not a
/// receipt for editing, saving, updating a database or closing an editor.
#[derive(Debug, PartialEq, Eq)]
pub struct Handoff {
    pub index: usize,
    pub pid: u32,
    pub birth: String,
    pub request: String,
}

/// Single-use owner of all three grants. Run on a separate thread from MCP
/// traffic. Any failure ends the series. Retain the session for diagnostics.
pub struct Session<'a> {
    broker: Broker<'a>,
    root: PathBuf,
    launch: String,
    session: String,
    editor: Value,
    _inputs: Vec<Record>,
    confirmed: Vec<Handoff>,
    stopped: bool,
}

impl<'a> Session<'a> {
    /// Consume a fresh broker after independently verifying launch.json and
    /// rust-session.json, including their owners, source scope and processes.
    /// Both digests must come from the trusted owner, never from a grant.
    pub fn bind(broker: Broker<'a>, root: &Path, launch: &str, session: &str) -> Result<Self> {
        require(!broker.stopped && broker.sent.is_empty() && broker.last.is_none(), Error::Order)?;
        alive(broker.server)?;
        directory(root)?;
        let run = Record::pinned(&root.join("launch.json"), launch, MAX_PROFILE)?.profile()?;
        let live = Record::pinned(&root.join("rust-session.json"), session, MAX_PROFILE)?.profile()?;
        let controller = Record::pinned(&root.join("rust-controller.json"),
            &broker.controller_pin, 4096)?.profile()?;
        let pid = live["pid"].as_u64().and_then(|n| u32::try_from(n).ok()).ok_or(Error::Record)?;
        let service = run["service_pid"].as_u64().and_then(|n| u32::try_from(n).ok()).ok_or(Error::Record)?;
        let mut ids = [process::id(), broker.server.id(), service, pid];
        ids.sort_unstable();
        require(ids[0] != 0 && ids.windows(2).all(|p| p[0] != p[1])
            && run["root"].as_str() == root.to_str() && run["rust_coordinator"] == true
            && run["seal"] == controller["seal"] && run["prepared"] == controller["prepared"]
            && ["owner","library"].iter().all(|k| run[k].as_str().is_some_and(|v| hex(v,64)))
            && run["targets"].as_object().is_some_and(|targets| targets.len() == 13)
            && ["root","seal","owner","library","targets","service_pid","service_birth"]
                .iter().all(|k| live[k] == run[k])
            && [&run["service_birth"], &live["birth"]].iter().all(|v|
                v.as_str().is_some_and(|b| hex(b,16) && b != "0000000000000000")), Error::Record)?;
        let result = Self {
            broker, root: root.into(), launch: launch.into(), session: session.into(),
            editor: json!({"pid":pid,"birth":live["birth"]}), _inputs: vec![],
            confirmed: vec![], stopped: false,
        };
        result.records()?;
        Ok(result)
    }

    /// The retained helper may be present even after a lost response.
    pub fn helper(&self) -> Option<&Child> { self.broker.helper() }

    /// Only handoffs with both matching server receipts and clean exits.
    pub fn confirmed(&self) -> &[Handoff] { &self.confirmed }

    fn records(&self) -> Result<Vec<Record>> {
        let mut records = vec![];
        for (name, pin, size) in [
            ("rust-controller.json", &self.broker.controller_pin, 4096),
            ("rust-channels.json", &self.broker.channels_pin, 4096),
            ("launch.json", &self.launch, MAX_PROFILE),
            ("rust-session.json", &self.session, MAX_PROFILE),
        ] {
            records.push(Record::pinned(&self.root.join(name), pin, size)?);
        }
        for previous in &self.confirmed {
            let n = previous.index;
            let dir = self.root.join("rust-supervisor");
            records.push(Record::pinned(&dir.join(format!("open-{n}.json")), &previous.request, 4096)?);
            let permit = Record::open(&self.root.join(format!("rust-permit-{n}.json")), 512)?;
            require(canonical(&permit.bytes)? == json!({"index":n,"request":previous.request}),
                Error::Permit)?;
            records.push(permit);
            records.push(previous.receipt(&dir.join(format!("host-{n}.json")))?);
        }
        Ok(records)
    }

    /// Wait for one grant, call the fixed local factory once, match the
    /// server receipt and await helper exit. The factory must recheck the
    /// installation and owner and return promptly. Limits cover the grant
    /// wait and the helper lifetime respectively. Never retry an error.
    pub fn serve_next(&mut self, grant_wait: Duration, helper_wait: Duration,
        factory: impl FnOnce(File, File) -> io::Result<Child>) -> Result<&Handoff> {
        require(!self.stopped && self.confirmed.len() < MAX_CONNECTIONS, Error::Order)?;
        self.stopped = true;
        let n = self.confirmed.len() + 1;
        let start = Instant::now().checked_add(grant_wait).ok_or(Error::Timeout)?;
        require(!helper_wait.is_zero() && Instant::now().checked_add(helper_wait).is_some(), Error::Timeout)?;
        let permit_path = self.root.join(format!("rust-permit-{n}.json"));
        until(start, || { alive(self.broker.server)?; present(&permit_path) })?;
        let _records = self.records()?;
        let dir = self.root.join("rust-supervisor");
        directory(&dir)?;
        let path = dir.join(format!("host-{n}.json"));
        require(!present(&path)?, Error::Order)?;
        let request = Record::open(&dir.join(format!("open-{n}.json")), 4096)?;
        let permit = Record::open(&permit_path, 512)?;
        require(canonical(&request.bytes)?["state"] == self.editor, Error::Permit)?;
        self.broker.assign(&self.launch, &request.bytes, &permit.bytes, factory)?;
        let host = self.broker.helper().ok_or(Error::Unknown)?;
        let proof = Handoff {
            index: n, pid: host.id(), request: sha256(&request.bytes),
            birth: birth(host.as_raw_handle()).map_err(|_| Error::Unknown)?,
        };
        let end = Instant::now().checked_add(helper_wait).ok_or(Error::Unknown)?;
        let ack = end.min(Instant::now() + Duration::from_secs(10));
        until(ack, || {
            if present(&path)? { return Ok(true); }
            alive(self.broker.server)?;
            Ok(false)
        }).map_err(|_| Error::Unknown)?;
        let _receipt = proof.receipt(&path).map_err(|_| Error::Unknown)?;
        until(end, || self.broker.helper_finished()).map_err(|_| Error::Unknown)?;
        self.confirmed.push(proof);
        self.stopped = false;
        Ok(&self.confirmed[n - 1])
    }
}

impl Handoff {
    fn receipt(&self, path: &Path) -> Result<Record> {
        let record = Record::open(path, 512)?;
        require(canonical(&record.bytes)? == json!({
            "request":self.request,"host":{"pid":self.pid,"birth":self.birth}
        }), Error::Record)?;
        Ok(record)
    }
}
