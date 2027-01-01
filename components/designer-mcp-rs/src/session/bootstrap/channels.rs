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
mod assigned_client {
    use super::*;
    use designer_mcp::assigned::{self, Error, Pins};
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    const CASE: &str = "session::bootstrap::channels::assigned_client::";
    const PARENT: &str = "MCP_TEST_ASSIGNED_PARENT";
    const PROBE: &str = "MCP_TEST_ASSIGNED_PROBE";

    fn child(name: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.env_clear().env("SystemRoot", std::env::var_os("SystemRoot").unwrap())
            .env("TEMP",std::env::temp_dir()).env("TMP",std::env::temp_dir())
            .env("DOTNET_ADD_GLOBAL_TOOLS_TO_PATH","false").env("PATH","")
            .args(["--exact",&format!("{CASE}{name}"),"--nocapture"])
            .creation_flags(CREATE_NO_WINDOW);
        cmd
    }

    fn request(n: usize) -> Value {
        json!({"launch":"d".repeat(64),"lease":format!("{n:064x}"),"index":n,
            "state":{"pid":u32::MAX,"birth":"e".repeat(16)},"previous":(n-1)*7})
    }

    // Child test binaries communicate only with their direct test parent.
    #[test]
    fn echo_child() {
        let Ok(value) = std::env::var(PROBE) else { return };
        let mut data = [0];
        std::io::stdin().read_exact(&mut data).unwrap();
        assert_eq!(data[0],value.parse::<u8>().unwrap());
        std::io::stderr().write_all(&data).unwrap();
    }

    #[test]
    fn channel_child() {
        let Ok(birth) = std::env::var(PARENT) else { return };
        let server = Broker::parse(&["--assigned-stdio".into(), birth.into()]).unwrap().unwrap();
        let mut assignments = server.assignments().unwrap().unwrap();
        let root = std::env::temp_dir().join(nonce().unwrap());
        fs::create_dir(&root).unwrap();
        let controller = super::super::intent(&"a".repeat(64),&"b".repeat(64),&"c".repeat(64)).unwrap();
        let marker = root.join("rust-controller.json");
        let digest = publish_signal(&marker, controller).unwrap();
        println!("WORK {}",root.display());
        std::io::stdout().flush().unwrap();
        let (mut pairs, lease) = server.connect(&root, &digest).unwrap();
        let mode = std::env::var("MCP_TEST_MODE").unwrap();
        if mode.starts_with("session-") {
            let dir = root.join("rust-supervisor");
            fs::create_dir(&dir).unwrap();
            let mut approve = [0];
            std::io::stdin().read_exact(&mut approve).unwrap();
            assert_eq!(approve,[1]);
            let launch = sha256(&bounded(&root.join("launch.json"),65536).unwrap());
            for (i,pair) in pairs.iter_mut().enumerate() {
                let n = i + 1;
                let mut req = request(n);
                req["launch"] = json!(launch);
                if mode == "session-foreign" { req["state"]["pid"] = json!(77); }
                let digest = publish_signal(&dir.join(format!("open-{n}.json")),req.clone()).unwrap();
                publish_signal(&root.join(format!("rust-permit-{n}.json")),
                    json!({"index":n,"request":digest})).unwrap();
                if mode == "session-foreign" || mode == "session-drift" { break; }
                let mut receipt = assignments.test_exchange(pair,&req).unwrap();
                if mode == "session-wrong" { receipt["host"]["birth"] = json!("f".repeat(16)); }
                publish_signal(&dir.join(format!("host-{n}.json")),receipt).unwrap();
                pair.1.write_all(&[n as u8]).unwrap();
                let mut echo = [0];
                pair.0.read_exact(&mut echo).unwrap();
                assert_eq!(echo,[n as u8]);
                if mode == "session-wrong" { break; }
            }
            // Keep records available until the independent client finished its audit.
            std::io::stdin().read_exact(&mut approve).unwrap();
            assert_eq!(approve,[2]);
            for n in 1..=3 {
                for path in [root.join(format!("rust-permit-{n}.json")),
                    dir.join(format!("open-{n}.json")), dir.join(format!("host-{n}.json"))] {
                    if path.exists() { fs::remove_file(path).unwrap(); }
                }
            }
            fs::remove_dir(dir).unwrap();
            fs::remove_file(root.join("launch.json")).unwrap();
            fs::remove_file(root.join("rust-session.json")).unwrap();
        } else if mode == "lost" {
            let digest = sha256(request(1).to_string().as_bytes());
            // Close only our receipt reader. The grant remains readable.
            let [(rx, mut tx), _, _] = pairs;
            drop(rx);
            writeln!(tx,"{}",json!({"index":1,"request":digest})).unwrap();
            let mut release = [0];
            std::io::stdin().read_exact(&mut release).unwrap();
        } else if mode == "refuse" {
            writeln!(pairs[0].1,"{}",json!({"index":1,"request":"1".repeat(64)})).unwrap();
            let mut end = [0];
            assert_eq!(pairs[0].0.read(&mut end).unwrap_or(0),0);
        } else {
            for (i,pair) in pairs.iter_mut().enumerate() {
                assignments.test_exchange(pair,&request(i+1)).unwrap();
                if mode == "busy" {
                    let mut release = [0];
                    std::io::stdin().read_exact(&mut release).unwrap();
                    pair.1.write_all(&[1]).unwrap();
                    let mut echo = [0];
                    pair.0.read_exact(&mut echo).unwrap();
                    assert_eq!(echo,[1]);
                    break;
                }
                pair.1.write_all(&[i as u8+1]).unwrap();
                let mut echo = [0];
                pair.0.read_exact(&mut echo).unwrap();
                assert_eq!(echo[0],i as u8+1);
            }
        }
        drop(lease);
        fs::remove_file(root.join("rust-channels.json")).unwrap();
        fs::remove_file(marker).unwrap();
        fs::remove_dir(root).unwrap();
    }

    fn exercise(mode: &str) {
        let mut cmd = child("channel_child");
        cmd.env("MCP_TEST_MODE",mode);
        let mut server = cmd.env(PARENT,assigned::broker_birth().unwrap())
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let mut release = server.stdin.take().unwrap();
        let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
        let root = PathBuf::from(lines.by_ref().map(|line| line.unwrap()).find_map(|line|
            line.strip_prefix("WORK ").map(str::to_owned)).expect("server did not start"));
        assert_eq!(root.parent(),Some(std::env::temp_dir().as_path()));
        let path = root.join("rust-channels.json");
        let until = Instant::now()+Duration::from_secs(10);
        while !path.exists() {
            assert!(server.try_wait().unwrap().is_none());
            wait(until).unwrap();
        }
        let marker = bounded(&root.join("rust-controller.json"),4096).unwrap();
        let signal = bounded(&path,4096).unwrap();
        let mut client = assigned::Broker::connect(&server, Pins {
            executable:&"a".repeat(64),installation:&"b".repeat(64),prepared:&"c".repeat(64)
        },&marker,&signal).unwrap();
        if mode.starts_with("session-") {
            let targets: serde_json::Map<String,Value> = (0..13).map(|i|(i.to_string(),json!(i))).collect();
            let launch = json!({"root":root,"seal":"b".repeat(64),"prepared":"c".repeat(64),
                "service_pid":u32::MAX-1,"service_birth":"1".repeat(16),"rust_coordinator":true,
                "owner":"4".repeat(64),"library":"5".repeat(64),"targets":targets});
            let mut live = launch.clone();
            live["pid"] = json!(u32::MAX);
            live["birth"] = json!("e".repeat(16));
            let launch_pin = publish_signal(&root.join("launch.json"),launch).unwrap();
            let session_file = root.join("rust-session.json");
            let session_pin = publish_signal(&session_file,live.clone()).unwrap();
            let mut session = assigned::Session::bind(client,&root,&launch_pin,&session_pin).unwrap();
            if mode == "session-drift" {
                live["service_pid"] = json!(7);
                fs::write(&session_file,live.to_string()).unwrap();
            }
            release.write_all(&[1]).unwrap();
            let limit = Duration::from_secs(10);
            for n in 1..=3 {
                let sent = session.serve_next(limit,limit,|input,output| {
                    assert!(matches!(mode,"session-ok" | "session-wrong"));
                    child("echo_child").env(PROBE,n.to_string()).stdin(input).stderr(output)
                        .stdout(Stdio::null()).spawn()
                });
                if mode == "session-ok" {
                    let handoff = sent.unwrap();
                    assert_eq!(handoff.index,n);
                    let pid = handoff.pid;
                    assert_eq!(session.helper().unwrap().id(),pid);
                    assert_eq!(session.confirmed().len(),n);
                } else {
                    let expected = match mode {
                        "session-foreign" => Error::Permit,
                        "session-drift" => Error::Record,
                        "session-wrong" => Error::Unknown,
                        _ => unreachable!(),
                    };
                    assert_eq!(sent,Err(expected));
                    assert_eq!(session.helper().is_some(),mode=="session-wrong");
                    assert!(session.confirmed().is_empty());
                    break;
                }
            }
            assert_eq!(session.serve_next(limit,limit,|_,_| unreachable!()),Err(Error::Order));
            release.write_all(&[2]).unwrap();
            drop(session);
            assert!(server.wait().unwrap().success());
            assert!(!root.exists());
            return;
        }
        for n in 1..=3 {
            let req = request(n).to_string();
            let permit = json!({"index":n,"request":sha256(req.as_bytes())}).to_string();
            let mut hold = None;
            let sent = client.assign(&"d".repeat(64),req.as_bytes(),permit.as_bytes(),|input,output| {
                assert_ne!(mode,"refuse");
                if mode == "lost" {
                    let mut host = child("echo_child").env(PROBE,"1").stdin(Stdio::piped())
                        .stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
                    hold = host.stdin.take();
                    return Ok(host);
                }
                child("echo_child").env(PROBE,n.to_string()).stdin(input).stderr(output)
                    .stdout(Stdio::null()).spawn()
            });
            if mode == "refuse" {
                assert_eq!(sent,Err(Error::Permit));
                assert_eq!(client.replies_sent(),0);
                assert!(client.helper().is_none());
                break;
            }
            if mode == "lost" {
                assert_eq!(sent,Err(Error::Unknown));
                assert!(client.helper().is_some());
                assert_eq!(client.replies_sent(),0);
                assert_eq!(client.assign("",b"",b"",|_,_| unreachable!()),Err(Error::Order));
                hold.unwrap().write_all(&[1]).unwrap();
                release.write_all(&[1]).unwrap();
            } else {
                sent.unwrap();
                if mode == "busy" {
                    assert!(!client.helper_finished().unwrap());
                    assert_eq!(client.assign("",b"",b"",|_,_| unreachable!()),Err(Error::Order));
                    release.write_all(&[1]).unwrap();
                }
            }
            let until = Instant::now()+Duration::from_secs(10);
            while !client.helper_finished().unwrap() {
                wait(until).unwrap();
            }
            if mode == "lost" || mode == "busy" { break; }
            assert_eq!(client.replies_sent(),n);
        }
        assert_eq!(client.assign("",b"",b"",|_,_| unreachable!()),Err(Error::Order));
        drop(client);
        assert!(server.wait().unwrap().success());
        drop(lines);
        assert!(!root.exists());
    }

    #[test]
    fn three_assigned_pairs_across_five_processes() {
        exercise("ok");
    }

    #[test]
    fn session_confirms_three_ordered_exits() { exercise("session-ok"); }

    #[test]
    fn session_rejects_foreign_editor_before_launch() { exercise("session-foreign"); }

    #[test]
    fn session_rejects_profile_drift_before_launch() { exercise("session-drift"); }

    #[test]
    fn session_retains_helper_and_blocks_retry_after_wrong_receipt() { exercise("session-wrong"); }

    #[test]
    fn wrong_grant_consumes_connection_without_starting_helper() {
        exercise("refuse");
    }

    #[test]
    fn cannot_skip_a_running_helper() {
        exercise("busy");
    }

    #[test]
    fn lost_receipt_retains_child_and_stops_replay() {
        exercise("lost");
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
