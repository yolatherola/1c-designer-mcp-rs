//! Single-use IPC for the prepared editor. Both standard streams and all
//! six new endpoints must belong to one live, locally identified broker.
use super::*;
use std::io::Read;
use std::ptr::null;
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GetLastError, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX},
    System::{
        Console::{GetStdHandle, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
            GetNamedPipeServerProcessId, PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_WAIT, PeekNamedPipe, SetNamedPipeHandleState,
        },
    },
};

pub(crate) type Pairs = [(File, File); 3];

pub(crate) struct Broker {
    assigned: bool,
    pid: u32,
    birth: String,
    process: Process,
}

pub(super) struct Lease {
    _signal: File,
    _broker: Broker,
}

fn stdio_owner(stream: u32) -> Check<u32> {
    let (mut client, mut server) = (0, 0);
    // SAFETY: the standard handle is borrowed, both outputs are live.
    let ok = unsafe {
        let handle = GetStdHandle(stream);
        GetNamedPipeServerProcessId(handle, &mut server) != 0
            && GetNamedPipeClientProcessId(handle, &mut client) != 0
    };
    need(ok && client != 0 && client == server && client != std::process::id(), "CHANNEL_STDIO")?;
    Ok(client)
}

fn nonce() -> Check<String> {
    Ok(format!("{:032x}", windows::core::GUID::new().map_err(|_| "CHANNEL_ID")?.to_u128()))
}

fn name(id: &str, index: usize) -> String {
    format!(r"\\.\pipe\designer-mcp-{id}-{index}")
}

fn create(id: &str, index: usize) -> Check<File> {
    let path = wide(&name(id, index))?;
    // Both server endpoints need write attributes to leave nonblocking mode.
    // The client opens only one direction per endpoint.
    // SAFETY: NUL-terminated name and default non-inheritable security.
    let h = unsafe {
        CreateNamedPipeW(path.as_ptr(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, null())
    };
    need(h != INVALID_HANDLE_VALUE, "CHANNEL_CREATE")?;
    // SAFETY: this is the only owner of the newly created pipe.
    Ok(unsafe { File::from_raw_handle(h) })
}

fn pair(id: &str, n: usize) -> Check<(File, File)> {
    Ok((create(id, n * 2)?, create(id, n * 2 + 1)?))
}

fn wait(until: Instant) -> Check<()> {
    need(Instant::now() < until, "CHANNEL_TIMEOUT")?;
    std::thread::sleep(Duration::from_millis(10));
    Ok(())
}

fn accept(file: &File, pid: u32, until: Instant) -> Check<()> {
    let h = file.as_raw_handle();
    loop {
        need(Instant::now() < until, "CHANNEL_TIMEOUT")?;
        // SAFETY: the file owns a non-overlapped, nonblocking pipe. The
        // initial successful call may only put it into listening state.
        if unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) } == 0 {
            match unsafe { GetLastError() } {
                ERROR_PIPE_CONNECTED => break,
                ERROR_PIPE_LISTENING => (),
                _ => return Err("CHANNEL_CONNECT"),
            }
        }
        wait(until)?;
    }
    let mut peer = 0;
    // SAFETY: h stays open and peer is a writable u32.
    need(unsafe { GetNamedPipeClientProcessId(h, &mut peer) } != 0 && peer == pid, "CHANNEL_PEER")?;
    // SAFETY: restore blocking byte streams for the existing framed transport.
    need(unsafe { SetNamedPipeHandleState(h, &PIPE_WAIT, null(), null()) } != 0, "CHANNEL_MODE")
}

fn challenge((input, output): &mut (File, File), index: usize, until: Instant) -> Check<()> {
    let token = format!("{index}{}\n", nonce()?);
    output.write_all(token.as_bytes()).map_err(|_| "CHANNEL_PROBE")?;
    let mut response = [0; 34];
    loop {
        let mut count = 0;
        // SAFETY: query only the available byte count on our retained reader.
        let ok = unsafe {
            PeekNamedPipe(input.as_raw_handle(), std::ptr::null_mut(), 0,
                std::ptr::null_mut(), &mut count, std::ptr::null_mut())
        };
        need(ok != 0 && count <= 34, "CHANNEL_PROBE")?;
        if count == 34 {
            break;
        }
        wait(until)?;
    }
    input.read_exact(&mut response).map_err(|_| "CHANNEL_PROBE")?;
    need(response == token.as_bytes(), "CHANNEL_PROBE")
}

impl Broker {
    pub(crate) fn assignments(&self) -> Check<Option<dispatch::supervisor::Assignments>> {
        if self.assigned {
            let owner = Process::open(self.pid, &self.birth, None)?;
            Ok(Some(dispatch::supervisor::Assignments::new(self.pid, owner)))
        } else {
            Ok(None)
        }
    }

    pub(crate) fn parse(extra: &[OsString]) -> Check<Option<Self>> {
        let assigned = extra.first().is_some_and(|s| s == "--assigned-stdio");
        if !assigned && !extra.first().is_some_and(|s| s == "--local-stdio") {
            return Ok(None);
        }
        let [_, birth] = extra else { return Err("CHANNEL_ARGS") };
        let birth = birth.to_str().filter(|s| hex(s, 16)).ok_or("CHANNEL_ARGS")?;
        let pid = stdio_owner(STD_INPUT_HANDLE)?;
        need(pid == stdio_owner(STD_OUTPUT_HANDLE)?, "CHANNEL_STDIO")?;
        Ok(Some(Self { assigned, pid, birth: birth.into(), process: Process::open(pid, birth, None)? }))
    }

    pub(super) fn connect(self, root: &Path, controller: &str) -> Check<(Pairs, Lease)> {
        self.process.verify()?;
        let id = nonce()?;
        let mut pairs = [pair(&id, 0)?, pair(&id, 1)?, pair(&id, 2)?];
        let path = root.join("rust-channels.json");
        let mut record = json!({
            "server":std::process::id(), "serverBirth":server_birth()?,
            "broker":self.pid, "brokerBirth":self.birth, "controller":controller,
            "nonce":id, "pairs":3, "automaticRetry":false
        });
        if self.assigned {
            record["assignment"] = json!("rust-v1");
        }
        let digest = publish_signal(&path, record)?;
        let signal = lock(&path, &digest)?;
        let until = Instant::now() + Duration::from_secs(10);
        for (input, output) in &pairs {
            self.process.verify()?;
            accept(input, self.pid, until)?;
            accept(output, self.pid, until)?;
        }
        for (index, pair) in pairs.iter_mut().enumerate() {
            challenge(pair, index, until)?;
        }
        self.process.verify()?;
        Ok((pairs, Lease { _signal: signal, _broker: self }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(id: &str, i: usize) -> File {
        OpenOptions::new().read(i % 2 != 0).write(i % 2 == 0).open(name(id, i)).unwrap()
    }

    #[test]
    fn rejects_mixed_or_malformed_arguments() {
        for args in [vec!["--local-stdio"], vec!["--local-stdio", "ABCDEF0123456789"],
            vec!["--local-stdio", "123", "--direct-stdio"]] {
            assert!(matches!(Broker::parse(&args.into_iter().map(OsString::from).collect::<Vec<_>>()),
                Err("CHANNEL_ARGS")));
        }
        assert!(Broker::parse(&["--direct-stdio".into()]).unwrap().is_none());
    }

    #[test]
    fn refuses_duplicate_missing_or_wrong_peer() {
        let id = nonce().unwrap();
        let file = create(&id, 0).unwrap();
        assert!(create(&id, 0).is_err());
        assert_eq!(accept(&file, 0, Instant::now() + Duration::from_millis(20)), Err("CHANNEL_TIMEOUT"));
        let _peer = client(&id, 0);
        assert_eq!(accept(&file, 0, Instant::now() + Duration::from_secs(1)), Err("CHANNEL_PEER"));
    }

    #[test]
    fn rejects_bad_pair_echo() {
        let id = nonce().unwrap();
        let mut pipes = pair(&id, 0).unwrap();
        let mut tx = client(&id, 0);
        let _rx = client(&id, 1);
        let until = Instant::now() + Duration::from_secs(2);
        accept(&pipes.0, std::process::id(), until).unwrap();
        accept(&pipes.1, std::process::id(), until).unwrap();
        tx.write_all(&[0; 34]).unwrap();
        assert_eq!(challenge(&mut pipes, 0, until), Err("CHANNEL_PROBE"));
    }

    #[test]
    fn negotiates_three_pairs_once_before_relay() {
        let pid = std::process::id();
        let birth = server_birth().unwrap();
        let broker = Broker { assigned: false, process: Process::open(pid, &birth, None).unwrap(), pid, birth };
        let root = std::env::temp_dir().join(nonce().unwrap());
        fs::create_dir(&root).unwrap();
        let dir = root.clone();
        let server = std::thread::spawn(move || broker.connect(&dir, &"a".repeat(64)));
        let signal = root.join("rust-channels.json");
        let until = Instant::now() + Duration::from_secs(3);
        while !signal.exists() {
            wait(until).unwrap();
        }
        let record = parse(&bounded(&signal, 4096).unwrap()).unwrap();
        let id = field(&record, "nonce").unwrap();
        let mut peers: Vec<_> = (0..3).map(|i| (client(id, 2*i), client(id, 2*i+1))).collect();
        for (i, (tx, rx)) in peers.iter_mut().enumerate() {
            let mut probe = [0; 34];
            rx.read_exact(&mut probe).unwrap();
            assert_eq!(probe[0], b'0' + i as u8);
            tx.write_all(&probe).unwrap();
        }
        let (mut pipes, lease) = server.join().unwrap().unwrap();
        assert!(fs::remove_file(&signal).is_err());
        for (i, (input, output)) in pipes.iter_mut().enumerate() {
            peers[i].0.write_all(&[i as u8]).unwrap();
            let mut b = [0];
            input.read_exact(&mut b).unwrap();
            assert_eq!(b, [i as u8]);
            output.write_all(&b).unwrap();
            peers[i].1.read_exact(&mut b).unwrap();
            assert_eq!(b, [i as u8]);
        }
        drop(lease);
        assert!(unused(&root).is_err());
        fs::remove_file(signal).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
