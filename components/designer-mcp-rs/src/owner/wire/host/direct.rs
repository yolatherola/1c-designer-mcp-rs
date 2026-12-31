//! Three single-use stdio pairs inherited or created locally. The service
//! launches the existing helper but never handles a source-bearing frame.
use super::*;
use crate::session::dispatch::{FrameProof, Gate};
use crate::session::dispatch::supervisor::Assignments;
use std::collections::{BTreeSet, VecDeque};

pub(in crate::owner) struct Direct {
    available: VecDeque<(File, File)>,
    assignments: Option<Assignments>,
    active: Option<Connected>,
}
struct Connected {
    process: Process,
    host: Value,
    frames: Vec<FrameProof>,
    tx: SyncSender<(Vec<u8>, u64)>,
    rx: Receiver<Check<Vec<u8>>>,
}

fn validate(flag: &OsString, read: &OsString, write: &OsString, extra: &[OsString]) -> Check<()> {
    need(flag == "--owned-editor", "DIRECT_PIPES")?;
    validate_handles(&[read, write], extra)
}

fn validate_handles(control: &[&OsString], extra: &[OsString]) -> Check<()> {
    let mut seen = BTreeSet::new();
    need(
        extra.len() == 7
            && extra[0] == "--direct-stdio"
            && control.iter().copied().chain(extra[1..].iter()).all(|v| {
                v.to_str()
                    .and_then(|s| s.parse::<usize>().ok())
                    .is_some_and(|h| h != 0 && h != usize::MAX && seen.insert(h))
            }),
        "DIRECT_PIPES",
    )
}
fn relay(
    input: &mut BufReader<impl Read>,
    output: &mut impl Write,
    body: &[u8],
    limit: u64,
) -> Check<Vec<u8>> {
    need(input.buffer().is_empty(), "DIRECT_EXTRA")?;
    output
        .write_all(body)
        .and_then(|_| output.flush())
        .map_err(|_| "DIRECT_WRITE")?;
    let raw = line(input, limit)?;
    need(input.buffer().is_empty(), "DIRECT_EXTRA")?;
    Ok(raw)
}

fn check_status(raw: &[u8], connected: bool) -> Check<()> {
    let expected = if connected {
        br#"{"status":"connected"}"#.as_slice()
    } else {
        br#"{"status":"disconnected","originalProcessClosed":false}"#.as_slice()
    };
    need(raw.strip_suffix(b"\r\n") == Some(expected), "DIRECT_STATUS")
}
impl Connected {
    fn start(pair: (File, File), process: Process, host: Value) -> Check<Self> {
        let (tx, work) = mpsc::sync_channel::<(Vec<u8>, u64)>(1);
        let (send, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("helper-stdio".into())
            .spawn(move || {
                let mut input = BufReader::new(pair.0);
                let mut output = pair.1;
                for (body, limit) in work {
                    let result = relay(&mut input, &mut output, &body, limit);
                    let stop = result.is_err();
                    if send.send(result).is_err() || stop {
                        break;
                    }
                }
            })
            .map_err(|_| "DIRECT_THREAD")?;
        Ok(Self {
            process,
            host,
            tx,
            rx,
            frames: Vec::new(),
        })
    }
    fn roundtrip(&mut self, bytes: Vec<u8>, limit: u64, seconds: u64) -> Check<Vec<u8>> {
        self.process.verify()?;
        self.tx.send((bytes, limit)).map_err(|_| "DIRECT_STOPPED")?;
        self.rx
            .recv_timeout(Duration::from_secs(seconds))
            .map_err(|_| "DIRECT_UNKNOWN")?
    }
}

impl Direct {
    pub(in crate::owner) fn local(pairs: [(File, File); 3], assignments: Option<Assignments>) -> Self {
        Self { available: pairs.into(), assignments, active: None }
    }

    // The managed launcher owns the control channel. Only the six external
    // helper endpoints cross the process boundary, each exactly once.
    pub(in crate::owner) fn private(extra: &[OsString]) -> Check<Self> {
        validate_handles(&[], extra)?;
        Self::pairs(extra, crate::owner::private_pipe)
    }

    fn pairs(extra: &[OsString], take: fn(&OsString) -> Check<File>) -> Check<Self> {
        let mut available = VecDeque::new();
        for pair in extra[1..].chunks_exact(2) {
            available.push_back((take(&pair[0])?, take(&pair[1])?));
        }
        Ok(Self { available, assignments: None, active: None })
    }

    pub(in crate::owner) fn open(
        flag: &OsString,
        read: &OsString,
        write: &OsString,
        extra: &[OsString],
    ) -> Check<Option<Self>> {
        if extra.is_empty() {
            return Ok(None);
        }
        validate(flag, read, write, extra)?;
        Ok(Some(Self::pairs(extra, pipe)?))
    }
    pub(in crate::owner) fn connect(
        &mut self,
        input: &mut impl BufRead,
        output: &mut impl Write,
        job: &Value,
        g: &Gate,
    ) -> Check<Reply> {
        need(
            self.active.is_none() && job["name"] == ATTACH,
            "DIRECT_CONNECTED",
        )?;
        let mut pair = self.available.pop_front().ok_or("DIRECT_USED")?;
        let id = job["id"].as_u64().ok_or("DIRECT_ID")?;
        send(output, job)?;
        let assigned = self.assignments.as_mut().map(|a| a.issue(g, &mut pair)).transpose()?;
        let ready = parse(&line(input, 512)?)?;
        let host = &ready["host"];
        need(ready == json!({"id":id,"host":host}), "DIRECT_READY")?;
        if let Some((expected, handle)) = &assigned {
            need(host == expected, "ASSIGNMENT_CHANGED")?;
            handle.verify()?;
        }
        let (process, hello) = g.verify_helper(host)?;
        let mut link = Connected::start(pair, process, host.clone())?;
        let mut body = serde_json::to_vec(&hello).map_err(|_| "DIRECT_HELLO")?;
        body.push(b'\n');
        check_status(&link.roundtrip(body, 128, 25)?, true)?;
        link.process.verify()?;
        send(output, &json!({"id":id,"connected":host}))?;
        let ack: Final =
            serde_json::from_slice(&line(input, 512)?).map_err(|_| "DIRECT_CONNECT")?;
        need(ack.id == id, "DIRECT_CONNECT")?;
        driver::check_ack(ATTACH, &job["arguments"], &ack.result)?;
        self.active = Some(link);
        Ok((json!({"body":ack.result,"checked":Value::Null}), None))
    }
    pub(super) fn exchange(
        &mut self,
        input: &mut impl BufRead,
        job: &Value,
        sent: &str,
        request: Vec<u8>,
    ) -> Check<Vec<u8>> {
        let link = self.active.as_mut().ok_or("DIRECT_INACTIVE")?;
        let ready = parse(&line(input, 512)?)?;
        need(
            ready == json!({"id":job["id"],"ready":job["permit"],"request":sent,"host":link.host}),
            "DIRECT_PERMIT",
        )?;
        let raw = link.roundtrip(request, (RESPONSE_LEN + 1) as u64, 28)?;
        need(
            raw.len() == RESPONSE_LEN + 1 && raw.ends_with(b"\r\n"),
            "DIRECT_SIZE",
        )?;
        Ok(raw)
    }
    pub(super) fn completed(&mut self, proof: &Value, detach: bool, g: &Gate) -> Check<()> {
        let link = self.active.as_mut().ok_or("DIRECT_INACTIVE")?;
        link.process.verify()?;
        need(link.frames.len() < 63, "STDIO_COUNT")?;
        link.frames.push(FrameProof::parse(proof)?);
        if detach {
            check_status(
                &link.roundtrip(b"{\"action\":\"dispose\"}\n".to_vec(), 128, 10)?,
                false,
            )?;
            need(link.process.wait(10000)?, "DIRECT_EXIT")?;
            g.record_direct(&link.host, &link.frames)?;
            self.active = None;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bootstrap_only_inherits_distinct_helper_pairs() {
        let mut args = ["--direct-stdio", "3", "4", "5", "6", "7", "8"].map(OsString::from);
        assert!(validate_handles(&[], &args).is_ok());
        assert!(validate_handles(&[], &args[..6]).is_err());
        for bad in ["0", "03", "4", "invalid"] {
            args[6] = bad.into();
            assert!(validate_handles(&[], &args).is_err());
        }
    }
    #[test]
    fn six_separate_endpoints_are_required() {
        let flag = OsString::from("--owned-editor");
        let mut args = ["--direct-stdio", "3", "4", "5", "6", "7", "8"].map(OsString::from);
        let check =
            |flag: &OsString, args: &[OsString]| validate(flag, &"1".into(), &"2".into(), args);
        assert!(check(&flag, &args).is_ok());
        assert!(check(&"--editor".into(), &args).is_err());
        assert!(check(&flag, &args[..6]).is_err());
        for bad in ["0", "02", "4", "invalid"] {
            args[6] = bad.into();
            assert!(check(&flag, &args).is_err());
        }
    }
    #[test]
    fn isolated_lines_do_not_accept_eof_or_excess() {
        let mut out = Vec::new();
        for bad in [b"abc".as_slice(), b"abcd\n", b"ok\nextra"] {
            let mut input = BufReader::new(bad);
            assert!(relay(&mut input, &mut out, b"request\n", 4).is_err());
        }
        let mut input = BufReader::new(b"ok\n".as_slice());
        assert_eq!(
            relay(&mut input, &mut out, b"request\n", 4).unwrap(),
            b"ok\n"
        );
        assert!(check_status(b"{\"status\":\"connected\"}\r\n", true).is_ok());
        assert!(check_status(b"{\"status\":\"connected\"}\r\n", false).is_err());
        assert!(
            check_status(
                b"{\"status\":\"disconnected\",\"originalProcessClosed\":true}\r\n",
                false
            )
            .is_err()
        );
    }
}
