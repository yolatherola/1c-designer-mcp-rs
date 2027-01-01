//! Single-use helper assignments for a sealed laboratory session. This
//! channel carries no command, script, path, source code or editor request.
use super::*;
use windows_sys::Win32::System::Pipes::PeekNamedPipe;

pub(crate) struct Assignments {
    broker: u32,
    owner: Process,
    hosts: Vec<Value>,
    issued: usize,
}

pub(super) fn review_permit(root: &Path, n: usize, request: &Value, assigned: bool) -> Check<()> {
    let permit = root.join(format!("rust-permit-{n}.json"));
    if !assigned {
        return no_file(&permit);
    }
    let expected = json!({"index":n,"request":digest(request)?});
    need(bounded(&permit,512)? == expected.to_string().as_bytes(), "ASSIGNMENT_PERMIT")
}

fn next(total: usize, issued: usize, confirmed: usize, previous: u32) -> Check<()> {
    need(
        (1..=3).contains(&total) && total == issued + 1 && issued == confirmed
            && (total == 1) == (previous == 0),
        "ASSIGNMENT_ORDER",
    )
}

fn previous_end(state: &Value, host: &Value, sequence: u32, receipt: &Value) -> Check<()> {
    let mut expected = state.clone();
    expected["sequence"] = json!(sequence);
    expected["hostPid"] = host["pid"].clone();
    expected["hostBirth"] = host["birth"].clone();
    expected["status"] = json!("disconnected");
    expected["originalProcessClosed"] = json!(false);
    expected["nativeBindingsRetainedUntilOriginalExit"] = json!(true);
    need(sequence != 0 && receipt == &expected, "ASSIGNMENT_PREVIOUS")
}

fn response(raw: &[u8], request: &Value, reserved: &[u32], prior: &[Value]) -> Check<Value> {
    let body = raw.strip_suffix(b"\n").ok_or("ASSIGNMENT_FRAME")?;
    let reply = parse(body)?;
    let host = &reply["host"];
    let pid = number(&host["pid"])?;
    let birth = field(host, "birth")?;
    // The pinned broker emits a single canonical JSON line. Reject duplicate
    // keys, trailing frames, extra parameters and assignments for other jobs.
    need(
        pid != 0 && !reserved.contains(&pid) && !prior.contains(host)
            && hex(birth, 16) && host == &json!({"pid":pid,"birth":birth})
            && body == answer(request, host)?.to_string().as_bytes(),
        "ASSIGNMENT_HOST",
    )?;
    Ok(reply)
}

fn receive(input: &mut File, broker: &Process, deadline: Instant) -> Check<Vec<u8>> {
    let mut bytes = Vec::new();
    loop {
        broker.verify()?;
        need(Instant::now() < deadline, "ASSIGNMENT_TIMEOUT")?;
        let mut available = 0;
        // SAFETY: this pair has exactly one reader, the transport is started
        // only after assignment. No blocking read without available bytes.
        let ok = unsafe {
            PeekNamedPipe(input.as_raw_handle(), std::ptr::null_mut(), 0,
                std::ptr::null_mut(), &mut available, std::ptr::null_mut())
        };
        need(ok != 0 && available as usize <= 384 - bytes.len(), "ASSIGNMENT_FRAME")?;
        if available == 0 {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        let offset = bytes.len();
        bytes.resize(offset + available as usize, 0);
        input.read_exact(&mut bytes[offset..]).map_err(|_| "ASSIGNMENT_IO")?;
        if bytes.contains(&b'\n') {
            return Ok(bytes);
        }
        need(bytes.len() < 384, "ASSIGNMENT_FRAME")?;
    }
}

impl Assignments {
    pub(crate) fn new(broker: u32, owner: Process) -> Self {
        Self { broker, owner, hosts: Vec::new(), issued: 0 }
    }

    fn verify(&self, g: &Gate, signal: &Path, request: &Value, result: &Path) -> Check<()> {
        self.owner.verify()?;
        g.editor.verify()?;
        let scope = &g.scope;
        let c = &scope.config;
        scope.observe(false)?;
        bootstrap::check_controller(scope)?;
        let start = read(&c.root.join("rust-start.json"))?;
        let intent = scope.dir.join("process-intent.json");
        let image = scope.supervisor.as_deref().ok_or("ASSIGNMENT_MODE")?;
        need(
            scope.direct_stdio && c.targets.len() == 13 && scope.files.len() == 30
                && start["serverImage"] == image && start["monitor"] == 1
                && start["automaticRetry"] == false && start["database_id"] == json!(scope.identity)
                && start["server"] == std::process::id() && start["server"] == g.server
                && start["serverBirth"] == server_birth()? && start["profile"] == scope.pin
                && read(&scope.dir.join("process.json"))? == g.state
                && read(&intent)? == json!({"args":scope.args()?})
                && read(&c.root.join("rust-born.json"))? == json!({
                    "state":g.state,"start":digest(&start)?,"intent":sha256(&bounded(&intent,8192)?)})
                && request["lease"] == g.checked_owner(true)?
                && read(signal)? == *request && digest(request)? == sha256(&bounded(signal,4096)?),
            "ASSIGNMENT_DRIFT",
        )?;
        let end = scope.stage.join("disconnect.json");
        if let Some(host) = self.hosts.last() {
            previous_end(&g.state, host, g.sequence, &read(&end)?)?;
            after::gone(host)?;
        } else {
            no_file(&end)?;
        }
        no_file(result)?;
        no_file(&result.with_extension("publishing"))
    }

    pub(crate) fn issue(&mut self, g: &Gate, pair: &mut (File, File)) -> Check<(Value, Process)> {
        let n = g.leases.len();
        next(n, self.issued, self.hosts.len(), g.sequence)?;
        let lease = g.lease.as_deref().ok_or("ASSIGNMENT_LEASE")?;
        let dir = g.scope.config.root.join(DIR);
        let signal = dir.join(format!("open-{n}.json"));
        let result = dir.join(format!("host-{n}.json"));
        let req = opening(&g.scope.pin, &g.state, lease, n, g.sequence);
        need(wait(&signal, 10)? == req, "ASSIGNMENT_REQUEST")?;
        self.verify(g, &signal, &req, &result)?;
        let grant = json!({"index":n,"request":digest(&req)?});
        let permit = g.scope.config.root.join(format!("rust-permit-{n}.json"));
        // A supervising client may observe the name before reading the wire.
        // Publish only after the exclusive writer is flushed and closed.
        let pin = publish_signal(&permit, grant.clone())?;
        // Never issue a second grant after an interrupted or ambiguous reply.
        self.issued = n;
        let deadline = Instant::now() + Duration::from_secs(10);
        send(&mut pair.1, grant)?;
        let raw = receive(&mut pair.0, &self.owner, deadline)?;
        let ids = [g.server, g.scope.config.service_pid, number(&g.state["pid"])?, self.broker];
        let reply = response(&raw, &req, &ids, &self.hosts)?;
        let host = &reply["host"];
        let process = helper_process(number(&host["pid"])?, field(host,"birth")?)?;
        self.verify(g, &signal, &req, &result)?;
        pinned(&permit, &pin, 512)?;
        process.verify()?;
        publish_signal(&result, reply.clone())?;
        self.hosts.push(host.clone());
        Ok((host.clone(), process))
    }
}

#[cfg(test)]
impl Assignments {
    // Exercise the same compact grant, process-bound receipt and response
    // parser as issue(), without creating an editor, lease or write request.
    pub(crate) fn test_exchange(&mut self, pair: &mut (File, File), request: &Value) -> Check<Value> {
        let n = self.hosts.len() + 1;
        send(&mut pair.1, json!({"index":n,"request":digest(request)?}))?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let raw = receive(&mut pair.0, &self.owner, deadline)?;
        let reply = response(&raw, request, &[self.broker,std::process::id()], &self.hosts)?;
        let host = &reply["host"];
        Process::open(number(&host["pid"])?,field(host,"birth")?,None)?.verify()?;
        self.hosts.push(host.clone());
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_grant_against_the_reconstructed_connection() {
        let dir = std::env::temp_dir().join(format!("{:032x}", windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir(&dir).unwrap();
        let req = opening(&"a".repeat(64), &json!({"pid":1}), &"b".repeat(64), 1, 0);
        review_permit(&dir, 1, &req, false).unwrap();
        assert!(review_permit(&dir, 1, &req, true).is_err());
        let path = dir.join("rust-permit-1.json");
        persist(&path, json!({"index":1,"request":digest(&req).unwrap()})).unwrap();
        review_permit(&dir, 1, &req, true).unwrap();
        assert!(review_permit(&dir, 1, &req, false).is_err());
        assert!(review_permit(&dir, 1, &json!({"index":1}), true).is_err());
        assert!(review_permit(&dir, 2, &req, true).is_err());
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn refuses_pending_replay_and_skipped_connection() {
        for (total, issued, confirmed, seq) in [(1,1,0,0),(2,1,0,55),(2,1,1,0),
            (3,1,1,55),(4,3,3,109),(1,0,0,55)] {
            assert_eq!(next(total, issued, confirmed, seq), Err("ASSIGNMENT_ORDER"));
        }
        next(1,0,0,0).unwrap();
        next(2,1,1,55).unwrap();
        next(3,2,2,82).unwrap();
    }

    #[test]
    fn accepts_only_the_exact_reply_and_a_fresh_identity() {
        let req = opening(&"a".repeat(64), &json!({"pid":1}), &"b".repeat(64), 1, 0);
        let host = json!({"pid":11,"birth":"1234567890abcdef"});
        let reply = answer(&req, &host).unwrap();
        let line = format!("{reply}\n");
        assert_eq!(response(line.as_bytes(), &req, &[1,2], &[]).unwrap(), reply);
        assert!(response(line.as_bytes(), &req, &[11], &[]).is_err());
        assert!(response(line.as_bytes(), &req, &[], &[host]).is_err());
        assert!(response(line.as_bytes(), &json!({"index":2}), &[], &[]).is_err());
        for malformed in [line.repeat(2), line.replace("\"pid\":11", "\"pid\":3,\"pid\":11"),
            line.replace("\"pid\":11", "\"pid\":11,\"args\":[]"), line.trim().to_owned()] {
            assert!(response(malformed.as_bytes(), &req, &[], &[]).is_err());
        }
    }

    #[test]
    fn refuses_incomplete_or_substituted_disconnect() {
        let state = json!({"pid":1,"birth":"a"});
        let host = json!({"pid":2,"birth":"b"});
        let row = json!({"pid":1,"birth":"a","hostPid":2,"hostBirth":"b","sequence":55,
            "originalProcessClosed":false,"status":"disconnected",
            "nativeBindingsRetainedUntilOriginalExit":true});
        previous_end(&state,&host,55,&row).unwrap();
        assert!(previous_end(&state,&host,56,&row).is_err());
        for key in ["hostPid","birth","hostBirth","originalProcessClosed",
            "nativeBindingsRetainedUntilOriginalExit","sequence","status"] {
            let mut other = row.clone();
            other[key] = Value::Null;
            assert!(previous_end(&state,&host,55,&other).is_err());
        }
    }
}
