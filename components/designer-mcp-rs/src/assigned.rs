//! Windows client for the sealed editor's --assigned-stdio handshake.
//! This library never chooses a helper executable or opens an editor.
//! The caller owns the server Child and supplies its trusted helper factory.
use crate::sha256;
mod preflight;
pub use preflight::{Expected, Preflight};
mod session;
pub use session::{Handoff, Restoration, Session};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    process::{self, Child},
    ptr::null_mut,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, GetHandleInformation, HANDLE_FLAG_INHERIT, HANDLE, WAIT_TIMEOUT},
    Storage::FileSystem::{SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT},
    System::{
        Pipes::{GetNamedPipeServerProcessId, PeekNamedPipe},
        Threading::{GetCurrentProcess, GetProcessTimes, WaitForSingleObject},
    },
};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Error {
    Process, Record, Peer, Timeout, Frame, Permit, Order, Factory, Unknown,
}

type Result<T> = std::result::Result<T, Error>;

/// Digests from the trusted installation, not from either signal file.
pub struct Pins<'a> {
    pub executable: &'a str,
    pub installation: &'a str,
    pub prepared: &'a str,
}

fn require(condition: bool, error: Error) -> Result<()> {
    if condition { Ok(()) } else { Err(error) }
}

fn hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn birth(handle: HANDLE) -> Result<String> {
    let [mut t, mut e, mut k, mut u] = [FILETIME::default(); 4];
    // SAFETY: the caller holds the child or current process handle and the four outputs are distinct.
    require(unsafe { GetProcessTimes(handle, &mut t, &mut e, &mut k, &mut u) } != 0, Error::Process)?;
    Ok(format!("{:08x}{:08x}", t.dwHighDateTime, t.dwLowDateTime))
}

/// The value to pass to the child server immediately after --assigned-stdio.
pub fn broker_birth() -> Result<String> {
    // SAFETY: this pseudo-handle always refers to the current process.
    birth(unsafe { GetCurrentProcess() })
}

fn alive(child: &Child) -> Result<()> {
    // SAFETY: Child retains its process handle throughout the nonblocking poll.
    require(unsafe { WaitForSingleObject(child.as_raw_handle(), 0) } == WAIT_TIMEOUT, Error::Process)
}

fn canonical(raw: &[u8]) -> Result<Value> {
    require(!raw.is_empty() && raw.len() <= 4096, Error::Record)?;
    let v: Value = serde_json::from_slice(raw).map_err(|_| Error::Record)?;
    require(v.is_object() && v.to_string().as_bytes() == raw, Error::Record)?;
    Ok(v)
}

fn manifest(server: u32, started: &str, broker: u32, own: &str,
    pins: Pins<'_>, controller: &[u8], signal: &[u8]) -> Result<String> {
    for pin in [pins.executable, pins.installation, pins.prepared] {
        require(hex(pin, 64) && pin.bytes().any(|b| b != b'0'), Error::Record)?;
    }
    require(canonical(controller)? == json!({
        "guard":pins.executable, "server":server, "serverBirth":started,
        "seal":pins.installation, "prepared":pins.prepared, "automaticRetry":false
    }), Error::Record)?;
    let record = canonical(signal)?;
    let id = record["nonce"].as_str().ok_or(Error::Record)?;
    require(hex(id, 32) && record == json!({
        "server":server, "serverBirth":started, "broker":broker, "brokerBirth":own,
        "controller":sha256(controller), "nonce":id, "pairs":3,
        "assignment":"rust-v1", "automaticRetry":false
    }), Error::Record)?;
    Ok(id.into())
}

fn endpoint(id: &str, n: usize, server: &Child) -> Result<File> {
    let path = format!(r"\\.\pipe\designer-mcp-{id}-{n}");
    let file = OpenOptions::new().read(n % 2 == 1).write(n % 2 == 0).share_mode(0)
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS)
        .open(path).map_err(|_| Error::Peer)?;
    let (mut owner, mut flags) = (0, 0);
    // SAFETY: the local file owns the pipe and both output buffers are valid.
    let ok = unsafe {
        GetNamedPipeServerProcessId(file.as_raw_handle(), &mut owner) != 0
            && GetHandleInformation(file.as_raw_handle(), &mut flags) != 0
    };
    require(ok && owner == server.id() && flags & HANDLE_FLAG_INHERIT == 0, Error::Peer)?;
    alive(server)?;
    Ok(file)
}

fn line(input: &mut File, server: &Child, deadline: Instant, max: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    loop {
        alive(server)?;
        require(Instant::now() < deadline, Error::Timeout)?;
        let mut count = 0;
        // SAFETY: only query the byte count. We are the only reader before handoff.
        let ok = unsafe {
            PeekNamedPipe(input.as_raw_handle(), null_mut(), 0, null_mut(), &mut count, null_mut())
        };
        require(ok != 0 && count as usize <= max - bytes.len(), Error::Frame)?;
        if count == 0 {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        let offset = bytes.len();
        bytes.resize(offset + count as usize, 0);
        input.read_exact(&mut bytes[offset..]).map_err(|_| Error::Frame)?;
        if let Some(pos) = bytes.iter().position(|b| *b == b'\n') {
            require(pos + 1 == bytes.len(), Error::Frame)?;
            bytes.pop();
            return Ok(bytes);
        }
        require(bytes.len() < max, Error::Frame)?;
    }
}

fn check_probe(raw: &[u8], index: usize, prior: &[Vec<u8>]) -> Result<()> {
    require(raw.len() == 33 && raw[0] == b'0' + index as u8
        && std::str::from_utf8(&raw[1..]).is_ok_and(|s| hex(s, 32))
        && !prior.iter().any(|p| p[1..] == raw[1..]), Error::Frame)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Opening {
    index: usize,
    launch: String,
    state: Editor,
    previous: u32,
    lease: String,
}

#[derive(serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Editor {
    pid: u32,
    birth: String,
}

fn grant(prior: &[Opening], launch: &str, request: &[u8], permit: &[u8], frame: &[u8])
    -> Result<Opening> {
    let value = canonical(request)?;
    let next: Opening = serde_json::from_value(value).map_err(|_| Error::Permit)?;
    let index = prior.len() + 1;
    require(index <= 3 && next.index == index && next.launch == launch && hex(launch, 64)
        && next.state.pid != 0 && hex(&next.state.birth, 16) && hex(&next.lease, 64)
        && prior.iter().all(|p| p.lease != next.lease && p.state == next.state
            && p.launch == next.launch && p.previous < next.previous)
        && (index == 1) == (next.previous == 0) && frame == permit
        && frame == json!({"index":index, "request":sha256(request)}).to_string().as_bytes(),
        Error::Permit)?;
    Ok(next)
}

/// One broker per newly launched server. A failed assignment consumes the
/// remaining attempts. The caller must retain the broker for diagnostics.
pub struct Broker<'a> {
    controller_pin: String,
    channels_pin: String,
    server: &'a Child,
    pairs: std::collections::VecDeque<(File, File)>,
    last: Option<Child>,
    stopped: bool,
    sent: Vec<Opening>,
}

impl<'a> Broker<'a> {
    /// Pass the exact rust-controller.json and rust-channels.json bytes from
    /// the dedicated workspace. The parent must have created both stdio pipes.
    pub fn connect(server: &'a Child, pins: Pins<'_>, controller: &[u8], signal: &[u8]) -> Result<Self> {
        alive(server)?;
        let id = manifest(server.id(), &birth(server.as_raw_handle())?, process::id(),
            &broker_birth()?, pins, controller, signal)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut pairs = std::collections::VecDeque::new();
        for n in 0..3 {
            let tx = endpoint(&id, 2*n, server)?;
            let rx = endpoint(&id, 2*n+1, server)?;
            pairs.push_back((rx, tx));
        }
        let mut probes = vec![];
        for (i, (rx, tx)) in pairs.iter_mut().enumerate() {
            let mut probe = line(rx, server, deadline, 34)?;
            check_probe(&probe, i, &probes)?;
            probe.push(b'\n');
            tx.write_all(&probe).map_err(|_| Error::Frame)?;
            probe.pop();
            probes.push(probe);
        }
        alive(server)?;
        Ok(Self { server, pairs, last:None, stopped:false, sent:vec![],
            controller_pin:sha256(controller), channels_pin:sha256(signal) })
    }

    /// The caller can inspect the most recent helper even if its reply was lost.
    pub fn helper(&self) -> Option<&Child> { self.last.as_ref() }

    /// A count of replies written, not proof of any editor action.
    pub fn replies_sent(&self) -> usize { self.sent.len() }

    /// Poll the retained child without killing, detaching or retrying it.
    pub fn helper_finished(&mut self) -> Result<bool> {
        let child = self.last.as_mut().ok_or(Error::Order)?;
        match child.try_wait().map_err(|_| Error::Unknown)? {
            Some(status) if status.success() => Ok(true),
            None => Ok(false),
            Some(_) => Err(Error::Unknown),
        }
    }

    /// Call once after the server publishes the next open-N.json and
    /// rust-permit-N.json. Pass the independently checked launch.json digest.
    /// The factory receives only the data reader and
    /// writer. It must recheck the owned installation and use the pre-approved
    /// local helper. No executable, path or arguments come from the peer.
    pub fn assign(&mut self, launch: &str, request: &[u8], permit: &[u8],
        factory: impl FnOnce(File, File) -> io::Result<Child>) -> Result<()> {
        require(!self.stopped && self.sent.len() < 3, Error::Order)?;
        self.stopped = true;
        if self.last.is_some() {
            require(self.helper_finished()?, Error::Order)?;
        }
        let (mut reader, writer) = self.pairs.pop_front().ok_or(Error::Order)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let wire = line(&mut reader, self.server, deadline, 192)?;
        let next = grant(&self.sent, launch, request, permit, &wire)?;
        require(next.state.pid != process::id() && next.state.pid != self.server.id(), Error::Permit)?;
        let request = sha256(request);
        let mut reply = writer.try_clone().map_err(|_| Error::Factory)?;
        alive(self.server)?;
        self.last = Some(factory(reader, writer).map_err(|_| Error::Unknown)?);
        let child = self.last.as_ref().ok_or(Error::Unknown)?;
        let pid = child.id();
        let started = birth(child.as_raw_handle()).map_err(|_| Error::Unknown)?;
        require(pid != next.state.pid && pid != self.server.id() && pid != process::id() && Instant::now() < deadline,
            Error::Unknown)?;
        alive(child).and_then(|_| alive(self.server)).map_err(|_| Error::Unknown)?;
        let answer = json!({"request":request,"host":{"pid":pid,"birth":started}});
        let data = format!("{answer}\n");
        reply.write_all(data.as_bytes()).map_err(|_| Error::Unknown)?;
        self.sent.push(next);
        self.stopped = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_controller_and_peer_before_any_open() {
        let (a,b,c) = ("a".repeat(64),"b".repeat(64),"c".repeat(64));
        let pins = || Pins { executable:&a, installation:&b, prepared:&c };
        let controller = json!({"guard":a,"server":1,"serverBirth":"1","seal":b,
            "prepared":c,"automaticRetry":false}).to_string();
        let data = controller.as_bytes();
        let nonce = "e".repeat(32);
        let record = json!({"server":1,"serverBirth":"1","broker":2,"brokerBirth":"2",
            "nonce":nonce,"controller":sha256(data),"pairs":3,
            "assignment":"rust-v1","automaticRetry":false});
        let check = |v:&Value| manifest(1,"1",2,"2",pins(),data,v.to_string().as_bytes());
        assert_eq!(check(&record),Ok(nonce));
        for (key,value) in [("server",json!(5)),("broker",json!(3)),("brokerBirth",json!("3")),
            ("serverBirth",json!("0")),("assignment",json!("other")),("pairs",json!(2)),
            ("controller",json!(a)),("nonce",json!("../x")),("automaticRetry",json!(true)),
            ("path",json!("other"))] {
            let mut bad = record.clone();
            bad[key] = value;
            assert_eq!(check(&bad),Err(Error::Record));
        }
        let line = record.to_string();
        assert_eq!(manifest(1,"1",2,"2",pins(),b"{}",line.as_bytes()),Err(Error::Record));
        assert!(canonical(br#"{"a":1,"a":1}"#).is_err());
    }

    #[test]
    fn challenge_is_indexed_unique_and_exact() {
        let a = format!("0{}", "a".repeat(32)).into_bytes();
        check_probe(&a,0,&[]).unwrap();
        assert_eq!(check_probe(&a,1,&[]),Err(Error::Frame));
        assert_eq!(check_probe(&a[..32],0,&[]),Err(Error::Frame));
        let mut b = a.clone();
        b[0] = b'1';
        assert_eq!(check_probe(&b,1,&[a]),Err(Error::Frame));
        b[9] = b'G';
        assert_eq!(check_probe(&b,1,&[]),Err(Error::Frame));
    }

    #[test]
    fn no_replay_or_retarget_with_an_internally_consistent_permit() {
        let launch = "a".repeat(64);
        let first = json!({"index":1,"launch":launch,"previous":0,"lease":"c".repeat(64),
            "state":{"pid":45,"birth":"d".repeat(16)}});
        let mut prior = vec![serde_json::from_value(first.clone()).unwrap()];
        let next = json!({"index":2,"launch":launch,"previous":55,"lease":"e".repeat(64),
            "state":first["state"]});
        let check = |v:&Value| {
            let request = v.to_string();
            let wire = json!({"index":v["index"],"request":sha256(request.as_bytes())}).to_string();
            grant(&prior,&launch,request.as_bytes(),wire.as_bytes(),wire.as_bytes())
        };
        assert!(check(&first).is_err());
        for (key,value) in [("index",json!(3)),("previous",json!(0)),("lease",first["lease"].clone()),
            ("launch",json!("f".repeat(64))),("command",json!("unexpected")),
            ("state",json!({"pid":46,"birth":"d".repeat(16)}))] {
            let mut bad = next.clone();
            bad[key] = value;
            assert!(check(&bad).is_err());
        }
        let req = next.to_string();
        assert!(grant(&prior,&launch,req.as_bytes(),b"{}",b"other").is_err());
        let approved = check(&next).unwrap();
        prior.push(approved);
        assert!(grant(&prior,&launch,req.as_bytes(),b"{}",b"{}").is_err());
    }
}
