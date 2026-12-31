//! One RAM-only change in a pre-existing, controller-owned artificial session.
//! The private owner executes a sealed plan. No tool arguments select a process,
//! path, replacement or host operation. The native writer still enforces its CAS.
use super::*;
use crate::{owner, profile::{bounded as bytes, pinned, uuid}, repository::observation};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, SyncSender},
    time::{Duration, Instant},
};
pub(crate) use super::schema::APPLY;
pub(crate) mod witness;
mod control;
mod coordinate;
pub(crate) mod inspect;

const METHODS: [&str; 8] = [HEALTH, OPEN_EDITOR, OBSERVE_EDITOR, EDITOR_PAGE,
                            SEARCH_EDITOR, EDITOR_CONTEXT, APPLY, CLOSE_EDITOR];

fn methods(syntax: bool) -> impl Iterator<Item=&'static str> {
    METHODS.into_iter().chain(syntax.then_some(ANALYZE))
}

pub(crate) fn tool(name: &str, syntax: bool) -> Option<Tool> {
    methods(syntax).any(|s| s == name).then(|| change_tool(name)).flatten()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    observation: String,
    baseline: String,
    process: String,
    stage_pin: String,
    manifest: String,
    registry: PathBuf,
    registry_pin: String,
    lease: String,
    controller_pid: u32,
    controller_birth: String,
    initial_sequence: u64,
    wire: Value,
    expected: String,
    candidate: String,
    start: usize,
    end: usize,
    replacement: String,
    approved: bool,
    #[serde(default)]
    control: control::Mode,
    #[serde(default)]
    coordination: Option<coordinate::Binding>,
    #[serde(default)]
    syntax_sha256: Option<String>,
}

fn json_bytes(raw: &[u8]) -> Check<Value> {
    serde_json::from_slice(raw).map_err(|_| "CHANGE_JSON")
}
fn file(path: &Path, pin: &str) -> Check<Value> {
    json_bytes(&pinned(path, pin, 65536)?)
}

struct Bound<T = owner::Process> {
    plan: Plan,
    root: PathBuf,
    stage: PathBuf,
    pin: String,
    uid: String,
    root_uuid: String,
    version: u64,
    controller: T,
}

impl<T> Bound<T> {
    fn load(path: &Path, pin: &str, bind: impl FnOnce(&Plan) -> Check<T>) -> Check<Self> {
        need(path.file_name().is_some_and(|s| s == "editor-change.json"), BAD)?;
        let root = path.parent().ok_or(BAD)?.to_owned();
        let p: Plan = serde_json::from_slice(&pinned(path, pin, 65536)?).map_err(|_| BAD)?;
        let profile = file(&root.join("capture-profile.json"), &p.observation)?;
        let stage_info = file(&root.join("rust-stage.json"), &p.stage_pin)?;
        let stage = PathBuf::from(field(&stage_info, "stage")?);
        let uid = field(&profile["target"], "objectUuid")?.to_owned();
        let version = profile["target"]["version"].as_u64().ok_or(BAD)?;
        let root_uuid = field(&profile["binding"], "rootUuid")?.to_owned();
        need(
            profile["root"] == json!(root) && uuid(&uid) && uuid(&root_uuid) && version > 0
                && p.wire["class_uuid"] == profile["target"]["classUuid"]
                && uuid(field(&p.wire, "property_uuid")?)
                && p.wire["adapter_id"] == 2
                && p.wire["parent_uuid"] == "00000000-0000-0000-0000-000000000000"
                && p.wire.as_object().is_some_and(|o| o.len() == 4)
                && stage.parent() == root.parent()
                && stage.file_name().and_then(|s| s.to_str())
                    .is_some_and(|s| owner::component(s, "designer-v43-"))
                && (1..=11).contains(&p.initial_sequence)
                && hex(&p.expected, 64) && hex(&p.candidate, 64)
                && p.expected != p.candidate && p.start <= p.end && p.end <= 524288,
            "CHANGE_SCOPE",
        )?;
        let controller = bind(&p)?;
        Ok(Self { plan:p, root, stage, pin:pin.into(), uid, root_uuid, version, controller })
    }
}

impl Bound {
    fn open(path: &Path, pin: &str) -> Check<Self> {
        Self::load(path, pin, |p| owner::Process::open(p.controller_pid, &p.controller_birth, None))
    }

    fn observe(&self) -> Check<bool> {
        Ok(self.sample()?["capture"] == "owned")
    }

    fn sample(&self) -> Check<Value> {
        self.controller.verify()?;
        let p = &self.plan;
        pinned(&self.root.join("editor-change.json"), &self.pin, 65536)?;
        pinned(&self.root.join("rust-stage.json"), &p.stage_pin, 65536)?;
        let m = file(&self.stage.join("manifest.json"), &p.manifest)?;
        need(m["wireVersion"] == 2 && m["artificial"] == true, BAD)?;
        let adapters = file(&self.stage.join("existing_module_adapters.json"),
                            field(&m["assets"], "existing_module_adapters.json")?)?;
        witness::adapter(&adapters, &p.wire)?;
        crate::platform::pilot_pair(
            Path::new(field(&file(&self.root.join("capture-profile.json"), &p.observation)?, "platformExe")?),
            &self.stage.join("rustpilot.dll"), field(&m["assets"], "rustpilot.dll")?,
        )?;
        let info = file(&self.root.join("process.json"), &p.process)?;
        let registry = file(&p.registry, &p.registry_pin)?;
        let lease = file(&p.registry.with_extension("lease"), &p.lease)?;
        need(
            registry["phase"] == "connected" && registry["root"] == json!(self.stage)
                && registry["pid"] == info["pid"] && registry["birth"] == info["birth"]
                && info["pid"] != p.controller_pid
                && lease["clientPid"] == p.controller_pid && hex(field(&lease,"owner")?, 32),
            "CHANGE_OWNER",
        )?;
        let row = observation::run(&[
            "--observe-editor-capture".into(), self.root.join("capture-profile.json").into(),
            "--sha256".into(), p.observation.clone().into(),
            "--process-sha256".into(), p.process.clone().into(),
            "--baseline-sha256".into(), p.baseline.clone().into(),
        ])?;
        need(row["objectUuid"] == self.uid && row["version"] == self.version
             && row["writeAuthorized"] == false && row["databaseRead"].is_null(),
             "CHANGE_CAPTURE")?;
        self.controller.verify()?;
        Ok(row)
    }

}

impl<T> Bound<T> {
    fn path(&self, sequence: u64) -> PathBuf {
        self.stage.join(format!("command-{sequence:06}.json"))
    }

    fn receipt(&self, sequence: u64, op: u32) -> Check<Value> {
        let v = json_bytes(&bytes(&self.path(sequence), 65536)?)?;
        need(v["sequence"] == sequence && v["operation"] == op
             && v["state"] == "completed" && v["objectUuid"] == self.uid
             && v["sourceBodyPersisted"] == false && v["sourceWrites"] == u32::from(op == 2)
             && v["code"] == if sequence < self.plan.initial_sequence { 101 } else { 0 }
             && (op == 4 || v["target"] == self.plan.wire), "CHANGE_RECEIPT")?;
        Ok(v)
    }
}

// One outstanding request. The worker owns both private pipes and stops on
// disconnect, oversized response or malformed data. Never reconnect on timeout.
type Response = (Value, Option<Vec<u8>>);
struct Link {
    send: SyncSender<Value>,
    receive: Receiver<Check<Response>>,
}
impl Link {
    fn open(input: File, mut output: File, binary: bool) -> Check<Self> {
        let (send, queue) = mpsc::sync_channel::<Value>(1);
        let (results, receive) = mpsc::sync_channel(1);
        std::thread::Builder::new().name("approved-change".into()).spawn(move || {
            let mut reader = BufReader::new(input);
            for job in queue {
                let answer = (|| {
                    writeln!(output, "{job}").and_then(|_| output.flush()).map_err(|_| "CHANGE_SEND")?;
                    let mut line = Vec::new();
                    (&mut reader).take(1048576).read_until(b'\n', &mut line).map_err(|_| "CHANGE_READ")?;
                    need(line.last() == Some(&b'\n'), "CHANGE_INCOMPLETE")?;
                    let frame = binary && job["step"] == "apply";
                    let row = if frame { coordinate::header(&line)? } else { json_bytes(&line)? };
                    need(row["challenge"] == job["challenge"] && row["sequence"] == job["sequence"]
                         && row["step"] == job["step"], "CHANGE_RESPONSE")?;
                    let packet = if frame {
                        Some(owner::read_edit_frame(&mut reader, field(&row, "packetSha256")?)?)
                    } else { None };
                    Ok((row, packet))
                })();
                let stop = answer.is_err();
                if results.send(answer).is_err() || stop { break; }
            }
        }).map_err(|_| "CHANGE_THREAD")?;
        Ok(Self { send, receive })
    }

    fn request(&self, step: &str, sequence: u64, pin: &str) -> Check<Value> {
        Ok(self.bound_request(step, sequence, pin, None)?.0)
    }

    fn bound_request(&self, step: &str, sequence: u64, pin: &str, ticket: Option<&str>) -> Check<Response> {
        let challenge = crate::saved::token()?;
        let mut job = json!({"step":step,"sequence":sequence,"profile":pin,"challenge":challenge});
        if let Some(ticket) = ticket {
            job["intentSha256"] = json!(ticket);
        }
        self.send.try_send(job).map_err(|_| "CHANGE_SEND")?;
        self.receive.recv_timeout(Duration::from_secs(20)).map_err(|_| "CHANGE_TIMEOUT")?
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase { New, Reading, Ready, Checking, Sent, Applied, Closed, Retired, Unknown }

pub(crate) struct Session {
    owner: Bound,
    link: Link,
    log: Journal,
    history: Vec<String>,
    phase: Phase,
    entry: Option<Entry>,
    started: Instant,
    control_ack: Option<String>,
    analyzer: Option<syntax::Parser>,
}

impl Session {
    pub(crate) fn open(args: &[OsString]) -> Check<Self> {
        let [flag, path, tag, digest, read, write] = args else { return Err(BAD) };
        let pin = digest.to_str().ok_or(BAD)?;
        need(flag == "--live-change" && tag == "--sha256" && hex(pin,64) && read != write, BAD)?;
        let owner = Bound::open(Path::new(path), pin)?;
        let analyzer = owner.plan.syntax_sha256.as_deref().map(syntax::Parser::new).transpose()?;
        let owned = owner.observe()?;
        need(!owner.plan.approved || owned, "OWN_REQUIRED")?;
        control::initial(&owner, owned)?;
        coordinate::initial(&owner)?;
        let binary = coordinate::live_protocol(owner.plan.coordination.as_ref())?;
        let mut history = Vec::new();
        for seq in 1..=owner.plan.initial_sequence {
            let row = owner.receipt(seq, 4)?;
            history.push(sha256(row.to_string().as_bytes()));
        }
        owner::no_file(&owner.path(owner.plan.initial_sequence + 1))?;
        let link = Link::open(owner::private_pipe(read)?, owner::private_pipe(write)?, binary)?;
        let log = Journal::create(&owner.root, pin)?;
        Ok(Self { owner, link, log, history, phase:Phase::New, entry:None, started:Instant::now(),
                  control_ack:None, analyzer })
    }

    pub(crate) fn syntax_enabled(&self) -> bool { self.analyzer.is_some() }

    fn verify(&mut self) -> Check<bool> {
        self.log.verify()?;
        let owned = self.owner.observe()?;
        for (i, pin) in self.history.iter().enumerate() {
            let row = json_bytes(&bytes(&self.owner.path(i as u64 + 1), 65536)?)?;
            need(sha256(row.to_string().as_bytes()) == *pin, "CHANGE_HISTORY")?;
        }
        owner::no_file(&self.owner.path(self.history.len() as u64 + 1))?;
        Ok(owned)
    }

    fn exchange(&mut self, step: &str, op: u32) -> Check<(Value, Value)> {
        let ((reply, _), row) = self.bound_exchange(step, op, None)?;
        Ok((reply, row))
    }

    fn bound_exchange(&mut self, step: &str, op: u32, ticket: Option<&str>) -> Check<(Response, Value)> {
        let sequence = self.history.len() as u64 + 1;
        let reply = self.link.bound_request(step, sequence, &self.owner.pin, ticket)?;
        let row = self.owner.receipt(sequence, op)?;
        self.history.push(sha256(row.to_string().as_bytes()));
        Ok((reply, row))
    }

    fn read(&mut self, step: &str, after: bool) -> Check<Snapshot> {
        let owned = self.verify()?;
        need(step == "open" || owned, "OWN_REQUIRED")?;
        let (reply, row) = self.exchange(step, 1)?;
        need(self.verify()? == owned, "CHANGE_CAPTURE")?;
        let p = &self.owner.plan;
        let expected = if after { &p.candidate } else { &p.expected };
        let flags = if after { 36 } else if owned { 32 } else { 16 };
        let version = if after { 2 } else { 1 };
        witness::check_read(&row, expected, version, flags)?;
        let body = field(&reply, "text")?;
        need(body.chars().count() <= 131072, TOO_LONG)?;
        let text = Capture::from_verified_reply(body.into(), expected, version, flags)
            .map_err(|_| "CHANGE_SOURCE")?;
        if control::server(p) && p.approved && owned && matches!(step, "open" | "confirm") {
            control::archive(&self.owner.root, step, body, expected)?;
        }
        Ok(Snapshot { uid:self.owner.uid.clone(), source:expected.clone(), text, version,
                      sequence:self.history.len() as u64, flags })
    }

    fn publish(&mut self, snap: Snapshot, applied: bool) -> Check<Value> {
        let at = now()?;
        let id = crate::saved::token()?;
        let p = &self.owner.plan;
        let grant = if !applied && p.approved && snap.text.writable() {
            proposal(&snap, p)?;
            Some(crate::saved::token()?)
        } else { None };
        let meta = json!({
            "status":if applied {"APPLIED_READ_ONLY"} else {"READY"},
            "operation_id":&self.owner.pin[..32],"root_uuid":self.owner.root_uuid,
            "object_uuid":snap.uid,"property_uuid":p.wire["property_uuid"],
            "metadata_class_id":p.wire["class_uuid"],"source_domain":DOMAIN,"capture_id":id,
            "source_sha256":snap.source,"revision":snap.sequence,"native_capture_version":snap.version,
            "owner_version":self.owner.version,"change_id":grant,"writer_authorized":grant.is_some(),
            "read_only":grant.is_none(),"approved_edits":u32::from(p.approved),
            "attempted_edits":u32::from(applied),"completed_edits":u32::from(applied),
            "remaining_edits":u32::from(grant.is_some()),"applied":applied,
            "native_connection_closed":false,"current_editor_unchanged_verified":false,
            "captured_at":at,"valid_until":at+60.0,"body_retained":true,
            "source_body_included":false,"retry_authorized":false,"native_read_performed":true,
            "configuration_saves_authorized":false,"database_updates_authorized":false,
            "repository_mutations_authorized":false,"index_status":"INDEXED"
        });
        let index = LiveIndex::build(&meta, snap.text.snapshot_text().map_err(|_| EXPIRED)?, snap.sequence)?;
        self.entry = Some(Entry { common_name:None, meta:meta.clone(), snapshot:Some(snap), index:Some(index),
                                  deadline:at+60., common:false });
        Ok(meta)
    }

    fn apply(&mut self, args: &Value) -> Check<Value> {
        let old = self.entry.as_ref().ok_or(EXPIRED)?;
        authorize(&old.meta, args)?;
        self.phase = Phase::Checking;
        let old = self.entry.take().ok_or(EXPIRED)?;
        let original = old.snapshot.ok_or(EXPIRED)?;
        let fresh = self.read("refresh", false)?;
        need(fresh.sequence == original.sequence + 1 && fresh.version == original.version
             && fresh.flags == original.flags && fresh.source == original.source
             && fresh.text.snapshot_text().map_err(|_| EXPIRED)? ==
                original.text.snapshot_text().map_err(|_| EXPIRED)?, "CHANGE_STALE")?;
        let replacement = proposal(&fresh, &self.owner.plan)?;
        need(self.verify()? && self.started.elapsed() < Duration::from_secs(60)
             && original.text.fresh() && now()? < old.deadline, "CHANGE_STALE")?;
        let key = field(args,"change_id")?.to_owned();
        let sequence = fresh.sequence + 1;
        let p = &self.owner.plan;
        let intent = Intent {
            key:key.clone(), fingerprint:sha256(args.to_string().as_bytes()),
            uid:fresh.uid, sequence, version:fresh.version, flags:fresh.flags,
            expected:fresh.source, candidate:p.candidate.clone(), start:p.start, stop:p.end,
            replacement,
        };
        let pending = control::prepare(&self.owner, &self.link, &intent)?;
        if let Some(reservation) = &pending {
            reservation.verify()?;
            need(self.verify()? && self.started.elapsed() < Duration::from_secs(60)
                 && original.text.fresh() && now()? < old.deadline, "CHANGE_STALE")?;
        }
        self.log.reserve(intent.clone())?;
        self.phase = Phase::Sent;
        // After the journal reservation any failure fences this session. A pending
        // SQLite claim must survive even a lost acknowledgement or failed readback.
        let claim = coordinate::claim(&self.owner, &intent)?;
        if let Some(ref claim) = claim {
            pending.as_ref().ok_or(BAD)?.verify()?;
            claim.verify()?;
            self.log.verify()?;
            need(self.verify()? && self.started.elapsed() < Duration::from_secs(60)
                 && original.text.fresh() && now()? < old.deadline, "CHANGE_STALE")?;
        }
        let ((reply, packet), row) = self.bound_exchange("apply", 2, pending.as_ref().map(|p| p.pin()))?;
        let edit_key = field(&reply, "key")?;
        need(hex(edit_key,32), "CHANGE_ACK")?;
        let proof_path = self.owner.stage.join(format!("edit-{edit_key}.json"));
        if let Some(ref claim) = claim {
            self.log.verify()?;
            need(self.verify()?, "OWN_REQUIRED")?;
            let reservation = pending.as_ref().ok_or(BAD)?;
            reservation.verify()?;
            coordinate::ack(&self.owner, claim, &intent, &reply, &row, reservation.pin(),
                            packet.as_deref().ok_or("COORD_FRAME")?)?;
        }
        drop(packet);
        let raw_proof = bytes(&proof_path, 65536)?;
        let proof = json_bytes(&raw_proof)?;
        verify_ack(&intent, &row, &proof)?;
        need(self.verify()?, "OWN_REQUIRED")?;
        let ack = pending.as_ref().map(|p| p.acknowledge(&reply, &row, &proof)).transpose()?;
        self.log.acknowledge(&key, sequence, field(&proof, "operationId")?,
            &sha256(proof.to_string().as_bytes()), &sha256(row.to_string().as_bytes()), None)?;
        let confirmed = self.read("confirm", true)?;
        if let (Some(reservation), Some(pin)) = (&pending, &ack) {
            reservation.verify_ack(pin)?;
            pinned(&proof_path, &sha256(&raw_proof), 65536)?;
        }
        self.log.confirm(confirmed.sequence, &confirmed.uid, &confirmed.source,
                         self.history.last().ok_or(BAD)?)?;
        let response = self.publish(confirmed, true)?;
        if let Some(claim) = claim {
            let reservation = pending.as_ref().ok_or(BAD)?;
            let pin = ack.as_deref().ok_or(BAD)?;
            claim.complete(&proof, || {
                self.log.verify()?;
                need(self.verify()?, "OWN_REQUIRED")?;
                reservation.verify_ack(pin)?;
                coordinate::confirm(&self.owner, &intent, &proof, &row)
            })?;
        }
        self.control_ack = ack;
        self.phase = Phase::Applied;
        Ok(response)
    }

    fn execute(&mut self, name: &str, args: &Value) -> Check<Value> {
        need(methods(self.syntax_enabled()).any(|s| s == name), BAD)?;
        validate(name, args)?;
        if name == HEALTH {
            return health(self.phase, self.entry.as_mut(), now()?);
        }
        if name == OPEN_EDITOR {
            need(self.phase == Phase::New && args["object_uuid"] == self.owner.uid
                 && args["property_uuid"] == self.owner.plan.wire["property_uuid"], BAD)?;
            self.phase = Phase::Reading;
            self.started = Instant::now();
            let first = self.read("open", false)?;
            let reply = self.publish(first, false)?;
            self.phase = Phase::Ready;
            return Ok(reply);
        }
        need(matches!(self.phase, Phase::Ready | Phase::Applied), "CHANGE_RETIRED")?;
        let entry = self.entry.as_mut().ok_or(EXPIRED)?;
        need(entry.meta["capture_id"] == args["capture_id"], BAD)?;
        if name == CLOSE_EDITOR {
            self.entry = None;
            self.phase = Phase::Closed;
            return Ok(json!({"status":"CAPTURE_CLOSED","source_domain":DOMAIN,
                             "writer_authorized":false,"body_retained":false,
                             "native_connection_closed":false,"retry_authorized":false}));
        }
        let at = now()?;
        entry.expire(at);
        need(entry.snapshot.is_some() && entry.meta["captured_at"].as_f64().is_some_and(|t| t <= at), EXPIRED)?;
        if name == APPLY {
            need(self.phase == Phase::Ready, "CHANGE_RETIRED")?;
            self.apply(args)
        } else {
            let reply = inspect_snapshot(entry, name, args, at, self.analyzer.as_ref())?;
            // A slow parser or context lookup must not publish expired text.
            let end = now()?;
            entry.expire(end);
            need(end >= at && entry.snapshot.is_some(), EXPIRED)?;
            Ok(reply)
        }
    }

    pub(crate) fn status(&self) -> Value {
        json!({"configured":true,"artificialFileDB":true,"automaticRetry":false,
               "needs_review":self.phase == Phase::Unknown,"journal":self.log.status(),
               "control_ack_sha256":self.control_ack,
               "server_archive_enabled":control::server(&self.owner.plan) && self.owner.plan.approved,
               "server_coordination":self.owner.plan.coordination.is_some(),
               "server_wire_v2":self.owner.plan.coordination.is_some(),
               "applied":self.log.status()["confirmed"] == 1,
               "tools":methods(self.syntax_enabled()).collect::<Vec<_>>()})
    }

    pub(crate) fn call(&mut self, name: &str, args: Value) -> Result<Value,Value> {
        let result = self.execute(name, &args);
        result.map_err(|code| {
            self.phase = failure_phase(self.phase);
            let held = self.phase == Phase::Unknown;
            json!({"code":if held {"EDITOR_RESULT_UNKNOWN"} else {code},
                "resultKnown":!held,"retry_authorized":false,"automaticRetry":false,
                "needs_review":held})
        })
    }
}

fn health(phase: Phase, entry: Option<&mut Entry>, at: f64) -> Check<Value> {
    need(matches!(phase, Phase::New | Phase::Ready | Phase::Applied | Phase::Closed),
         "CHANGE_RETIRED")?;
    let mut captures = Vec::new();
    if let Some(e) = entry {
        e.expire(at);
        need(e.meta["captured_at"].as_f64().is_some_and(|t| t <= at), EXPIRED)?;
        if e.snapshot.is_some() {
            let mut meta = e.meta.clone();
            meta["change_id"] = Value::Null;
            meta["native_read_performed"] = json!(false);
            captures.push(meta);
        }
    }
    let status = match phase {
        Phase::Closed => "CAPTURE_CLOSED",
        Phase::Ready | Phase::Applied if captures.is_empty() => "CAPTURE_EXPIRED",
        _ => "READY",
    };
    bounded(json!({"status":status,"source_domain":DOMAIN,"attached":true,
        "native_connection_closed":false,"source_body_included":false,
        "writer_authorized":captures.first().is_some_and(|m| m["writer_authorized"] == true),
        "retry_authorized":false,"native_read_performed":false,
        "body_retained":!captures.is_empty(),"captures":captures}))
}

fn inspect_snapshot(entry: &Entry, name: &str, args: &Value, at: f64,
                    parser: Option<&syntax::Parser>) -> Check<Value> {
    need(entry.meta["capture_id"] == args["capture_id"], BAD)?;
    let mut row = match name {
        ANALYZE => parser.ok_or("LIVE_SYNTAX_DISABLED")?.report_change(entry, args)?,
        OBSERVE_EDITOR | EDITOR_PAGE | SEARCH_EDITOR | EDITOR_CONTEXT =>
            entry.cached(name, args, at)?,
        _ => return Err(BAD),
    };
    // Only the original open reply carries the single-use grant.
    row["change_id"] = Value::Null;
    Ok(row)
}

fn failure_phase(phase: Phase) -> Phase {
    match phase {
        Phase::Sent | Phase::Unknown => Phase::Unknown,
        Phase::Reading | Phase::Checking => Phase::Retired,
        other => other,
    }
}

fn authorize(meta: &Value, args: &Value) -> Check<()> {
    need(meta["writer_authorized"] == true && meta["change_id"].is_string()
         && meta["change_id"] == args["change_id"] && meta["capture_id"] == args["capture_id"]
         && meta["source_sha256"] == args["expected_sha256"], "CHANGE_ID_OR_SOURCE")
}

fn proposal(snap: &Snapshot, p: &Plan) -> Check<String> {
    need(p.approved && snap.source == p.expected && snap.version == 1 && snap.flags == 32, BAD)?;
    let change = snap.text.propose(&p.expected, snap.version, p.start, p.end, &p.replacement)
        .map_err(|_| "CHANGE_RANGE")?;
    need(change.candidate_sha256 == p.candidate && change.replacement == p.replacement,
         "CHANGE_CANDIDATE")?;
    Ok(sha256(change.replacement.as_bytes()))
}

fn verify_ack(i: &Intent, row: &Value, proof: &Value) -> Check<()> {
    let result = &proof["result"];
    need(row["sequence"] == i.sequence && row["objectUuid"] == i.uid
         && row["captureVersion"] == i.version && row["beforeFlags"] == i.flags
         && row["afterFlags"] == 36 && row["sourceWrites"] == 1
         && row["expectedSha256"] == i.expected && row["sourceSha256"] == i.candidate
         && row["startUtf16"] == i.start && row["endUtf16"] == i.stop
         && row["replacementSha256"] == i.replacement && proof["state"] == "completed"
         && proof["sourceBodyPersisted"] == false && proof["expected"] == i.expected
         && proof["candidate"] == i.candidate && result["status"] == "applied"
         && result["operation_id"] == proof["operationId"] && result["resultKnown"] == true
         && result["native_code"] == 0 && result["sha256"] == i.candidate
         && result["sourceWrites"] == 1 && result["configurationSaves"] == 0
         && result["databaseUpdates"] == 0, "CHANGE_ACK")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> Entry {
        let body = "// 😀\nПроцедура Проверка() Экспорт\nКонецПроцедуры\n";
        let digest = sha256(body.as_bytes());
        let object = "11111111-2222-3333-4444-555555555555";
        let prop = "55555555-4444-3333-2222-111111111111";
        let meta = json!({"capture_id":"c".repeat(32),"change_id":"d".repeat(32),
            "source_domain":DOMAIN,"object_uuid":object,"property_uuid":prop,
            "source_sha256":digest,"native_capture_version":1,"revision":7,
            "source_body_included":false,"writer_authorized":true,"body_retained":true,
            "captured_at":10.0,"valid_until":70.0,"native_read_performed":true});
        let index = LiveIndex::build(&meta, body, 7).unwrap();
        let text = Capture::from_verified_reply(body.into(), &digest, 1, 32).unwrap();
        let snapshot = Snapshot {uid:object.into(), source:digest, text, version:1,
                                 sequence:7, flags:32};
        Entry {common_name:None, meta, snapshot:Some(snapshot), index:Some(index), deadline:70., common:false}
    }

    #[test]
    fn cached_tools_cannot_issue_or_consume_the_grant() {
        let mut entry = ready();
        let mut args = json!({"source_domain":DOMAIN,"capture_id":entry.meta["capture_id"]});
        let initial = entry.meta.clone();
        for name in [OBSERVE_EDITOR, EDITOR_PAGE, SEARCH_EDITOR, EDITOR_CONTEXT] {
            if name == EDITOR_CONTEXT { args["method_name"] = json!("Проверка"); }
            validate(name, &args).unwrap();
            let answer = inspect_snapshot(&entry, name, &args, 11., None).unwrap();
            assert!(answer["change_id"].is_null());
            assert_eq!(answer["native_read_performed"], false);
            assert_eq!(answer["source_sha256"], initial["source_sha256"]);
            if name == SEARCH_EDITOR { assert_eq!(answer["symbols"][0]["start_line"], 2); }
            if name == EDITOR_CONTEXT { assert_eq!(answer["context"]["status"], "FOUND"); }
            let mut stale = args.clone();
            stale["capture_id"] = json!("0".repeat(32));
            assert_eq!(inspect_snapshot(&entry, name, &stale, 11., None), Err(BAD));
        }
        let summary = health(Phase::Ready, Some(&mut entry), 11.).unwrap();
        assert!(summary["captures"][0]["change_id"].is_null());
        assert_eq!(summary["captures"][0]["native_read_performed"], false);
        assert_eq!(entry.meta, initial);
        assert_eq!(inspect_snapshot(&entry, APPLY, &args, 11., None), Err(BAD));
        assert_eq!(inspect_snapshot(&entry, ANALYZE, &args, 11., None), Err("LIVE_SYNTAX_DISABLED"));
    }

    #[test]
    fn expired_closed_and_unknown_sessions_never_advertise_a_reusable_snapshot() {
        let mut entry = ready();
        for phase in [Phase::Unknown, Phase::Sent, Phase::Checking, Phase::Retired] {
            assert_eq!(health(phase, Some(&mut entry), 11.), Err("CHANGE_RETIRED"));
        }
        for time in [70., 71.] {
            let row = health(Phase::Ready, Some(&mut entry), time).unwrap();
            assert_eq!(row["status"], "CAPTURE_EXPIRED");
            assert_eq!(row["writer_authorized"], false);
            assert_eq!(row["captures"], json!([]));
            assert!(entry.snapshot.is_none() && entry.index.is_none());
        }
        assert_eq!(health(Phase::Closed, None, 12.).unwrap()["status"], "CAPTURE_CLOSED");
    }

    #[test]
    #[ignore = "requires a reviewed ../syntax/designer-bsl.exe and DESIGNER_BSL_SHA256"]
    fn syntax_worker_on_bound_editor_capture() {
        let parser = syntax::Parser::new(&std::env::var("DESIGNER_BSL_SHA256").unwrap()).unwrap();
        let mut e = ready();
        let a = json!({"source_domain":DOMAIN,"capture_id":e.meta["capture_id"],
            "object_uuid":e.meta["object_uuid"],"property_uuid":e.meta["property_uuid"],
            "expected_sha256":e.meta["source_sha256"]});
        validate(ANALYZE, &a).unwrap();
        for key in ["capture_id", "object_uuid", "property_uuid", "expected_sha256"] {
            let mut bad = a.clone();
            bad[key] = json!("0".repeat(a[key].as_str().unwrap().len()));
            assert!(inspect_snapshot(&e, ANALYZE, &bad, 11., Some(&parser)).is_err());
        }
        let row = inspect_snapshot(&e, ANALYZE, &a, 11., Some(&parser)).unwrap();
        assert_eq!(row["syntax_valid"], true);
        assert_eq!(row["native_read_performed"], false);
        assert!(row["change_id"].is_null());
        assert!(parser.report(&e, &a).is_err());
        e.meta["revision"] = json!(8);
        assert_eq!(parser.report_change(&e, &a), Err("LIVE_SOURCE_HASH"));
        e.expire(70.);
        assert_eq!(parser.report_change(&e, &a), Err(EXPIRED));
    }

    #[test]
    fn only_a_bound_change_session_publishes_the_writer() {
        assert!(super::super::tool(APPLY).is_none());
        assert!(!Bank::default().enabled(APPLY));
        assert!(tool(APPLY, false).is_some());
        assert!(tool(ANALYZE, false).is_none());
        assert!(tool(ANALYZE, true).is_some());
        for read in [HEALTH, SEARCH_EDITOR, EDITOR_CONTEXT, ANALYZE] {
            let spec = serde_json::to_value(tool(read, true).unwrap()).unwrap();
            assert_eq!(spec["annotations"]["readOnlyHint"], true);
        }
        for excluded in [crate::editor::EDIT, END_EDITOR, OPEN, "save_configuration"] {
            assert!(tool(excluded, true).is_none());
        }
    }

    #[test]
    fn only_the_approved_identifiers_and_digest_are_accepted() {
        let args = json!({"capture_id":"a".repeat(32),"change_id":"b".repeat(32),
                          "expected_sha256":"c".repeat(64),"source_domain":DOMAIN,"nocache":true});
        let meta = json!({"writer_authorized":true,"capture_id":args["capture_id"],
                          "change_id":args["change_id"],"source_sha256":args["expected_sha256"]});
        validate(APPLY, &args).unwrap();
        authorize(&meta, &args).unwrap();
        for (key, value) in [("capture_id",json!("e".repeat(32))),
                             ("change_id",json!("a".repeat(32))),
                             ("expected_sha256",json!("f".repeat(64)))] {
            let mut changed = args.clone();
            changed[key] = value;
            assert!(authorize(&meta, &changed).is_err());
        }
        for (key, value) in [("expected_sha256",Value::Null), ("replacement",json!("unsafe")),
                             ("source_domain", json!("saved")), ("nocache", json!(false)),
                             ("change_id",json!("bad")), ("start_utf16",json!(0))] {
            let mut bad = args.clone();
            bad[key] = value;
            assert!(validate(APPLY, &bad).is_err());
        }
    }

    #[test]
    fn an_unanswered_edit_is_never_rearmed() {
        assert!(failure_phase(Phase::Checking) == Phase::Retired);
        let mut phase = failure_phase(Phase::Sent);
        for _ in 0..3 {
            assert!(phase == Phase::Unknown);
            phase = failure_phase(phase);
        }
        assert!(failure_phase(Phase::Applied) == Phase::Applied);
    }

    #[test]
    fn lost_owner_response_leaves_a_single_durable_reservation() {
        let dir = std::env::temp_dir().join(format!("live-{}", crate::saved::token().unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let pin = "f".repeat(64);
        let mut log = Journal::create(&dir, &pin).unwrap();
        let intent = Intent {
            key:"0".repeat(32), fingerprint:"1".repeat(64),
            uid:"00000000-0000-0000-0000-000000000001".into(),
            sequence:5, version:1, flags:32, expected:"b".repeat(64),
            candidate:"c".repeat(64), start:0, stop:0, replacement:"d".repeat(64)
        };
        let (send, requests) = mpsc::sync_channel(1);
        let (response, receive) = mpsc::sync_channel(1);
        let link = Link { send, receive };
        log.reserve(intent.clone()).unwrap();
        let host = std::thread::spawn(move || {
            let request = requests.recv().unwrap();
            assert_eq!(request["sequence"],5);
            assert_eq!(request["step"],"apply");
            drop(response);
            assert!(requests.recv().is_err());
        });
        assert_eq!(link.request("apply",5,&pin), Err("CHANGE_TIMEOUT"));
        assert!(failure_phase(Phase::Sent) == Phase::Unknown);
        assert_eq!(log.status()["phase"],"reserved");
        assert!(log.reserve(intent).is_err());
        drop(link);
        host.join().unwrap();
        drop(log);
        assert!(Journal::create(&dir,&pin).is_err());
        std::fs::remove_file(dir.join(crate::journal::NAME)).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn contradictory_save_or_native_ack_is_not_success() {
        let i = Intent {
            key:"0".repeat(32), fingerprint:"1".repeat(64), uid:"module".into(),
            sequence:4, version:1, flags:32, expected:"b".repeat(64),
            candidate:"c".repeat(64), start:0, stop:0, replacement:"d".repeat(64)
        };
        let row = json!({"sequence":4,"objectUuid":"module","captureVersion":1,"beforeFlags":32,
            "afterFlags":36,"sourceWrites":1,"expectedSha256":i.expected,"sourceSha256":i.candidate,
            "startUtf16":0,"endUtf16":0,"replacementSha256":i.replacement});
        let proof = json!({"operationId":"op","state":"completed","sourceBodyPersisted":false,
            "expected":i.expected,"candidate":i.candidate,"result":{"status":"applied","operation_id":"op",
            "resultKnown":true,"native_code":0,"sha256":i.candidate,"sourceWrites":1,
            "configurationSaves":0,"databaseUpdates":0}});
        verify_ack(&i,&row,&proof).unwrap();
        for name in ["configurationSaves","databaseUpdates","native_code","sourceWrites","resultKnown"] {
            let mut wrong = proof.clone();
            wrong["result"][name] = json!(2);
            assert!(verify_ack(&i,&row,&wrong).is_err());
        }
        for name in ["sourceWrites","replacementSha256","captureVersion","sourceSha256","beforeFlags"] {
            let mut wrong = row.clone();
            wrong[name] = Value::Null;
            assert!(verify_ack(&i,&wrong,&proof).is_err());
        }
    }
}
