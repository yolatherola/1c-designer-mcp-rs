//! Single owner for each attachment to our own synthetic editor.
//! Dropping the owner on an error deliberately leaves the on-disk lease intact.
use super::*;
use super::dispatch::{FrameDigest, FrameProof};
use std::io::{Read, Seek};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_DISPOSITION_INFO, FILE_SHARE_READ, FileDispositionInfo, SetFileInformationByHandle,
};

pub(super) const FILE: &str = "rust-client.json";
const MAX: u64 = 8192;

struct Held {
    file: File,
    path: PathBuf,
    id: [u64; 2],
    digest: String,
}

impl Held {
    fn create(path: PathBuf, data: Value) -> Check<Self> {
        local(path.parent().ok_or("CLIENT_PARENT")?)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .map_err(|_| "CLIENT_BUSY")?;
        single_file(&file)?;
        let id = database_id(&file)?;
        let mut this = Self {
            file,
            path,
            id,
            digest: String::new(),
        };
        this.write(data)?;
        Ok(this)
    }

    fn verify(&self) -> Check<()> {
        single_file(&self.file)?;
        need(database_id(&self.file)? == self.id, "CLIENT_ID")?;
        pinned(&self.path, &self.digest, MAX)?;
        Ok(())
    }

    fn write(&mut self, data: Value) -> Check<()> {
        if !self.digest.is_empty() {
            self.verify()?;
        }
        let bytes = serde_json::to_vec(&data).map_err(|_| "CLIENT_ENCODE")?;
        need(bytes.len() <= MAX as usize, "CLIENT_LIMIT")?;
        self.file
            .rewind()
            .and_then(|_| self.file.write_all(&bytes))
            .and_then(|_| self.file.set_len(bytes.len() as u64))
            .and_then(|_| self.file.sync_all())
            .map_err(|_| "CLIENT_SYNC")?;
        self.digest = sha256(&bytes);
        self.verify()
    }

    fn release(self) -> Check<()> {
        self.verify()?;
        let Self {
            file,
            path,
            id,
            digest,
        } = self;
        drop(file);
        // Reopening with DELETE permits ordinary readers during the session.
        // Match file identity and bytes again under exclusive access. Never
        // remove by pathname after the check, even on an error.
        local(&path)?;
        let mut locked = OpenOptions::new()
            .access_mode(0x80000000 | DELETE)
            .read(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .map_err(|_| "CLIENT_REOPEN")?;
        single_file(&locked)?;
        need(database_id(&locked)? == id, "CLIENT_REPLACED")?;
        let mut raw = Vec::new();
        (&mut locked)
            .take(MAX + 1)
            .read_to_end(&mut raw)
            .map_err(|_| "CLIENT_READ")?;
        need(sha256(&raw) == digest, "CLIENT_DRIFT")?;
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: the exclusively held and verified lease is the only target.
        // The input is an initialized structure of exactly the supplied size.
        let ok = unsafe {
            SetFileInformationByHandle(
                locked.as_raw_handle(),
                FileDispositionInfo,
                (&info as *const FILE_DISPOSITION_INFO).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        need(ok != 0, "CLIENT_RELEASE")?;
        drop(locked);
        no_file(&path)
    }
}

fn root_dir(root: &Path) -> Check<PathBuf> {
    local(root)?;
    let mut dir = root.to_owned();
    for component in ["artifacts", "designer-bridge", "existing-editor"] {
        dir.push(component);
        if let Err(e) = fs::create_dir(&dir) {
            need(
                e.kind() == std::io::ErrorKind::AlreadyExists,
                "CLIENT_DIRECTORY",
            )?;
        }
        local(&dir)?;
        need(dir.is_dir(), "CLIENT_DIRECTORY")?;
    }
    Ok(dir)
}

fn check_end(stage: &Path, state: &Value, seq: u64, end: &Value) -> Check<()> {
    let host = json!({"pid":end["hostPid"],"birth":end["hostBirth"]});
    let pid = host["pid"].as_u64().ok_or("CLIENT_HOST")?;
    let birth = field(&host, "birth")?;
    need(
        (1..=u32::MAX as u64).contains(&pid)
            && hex(birth, 16)
            && host != *state
            && end
                == &json!({"pid":state["pid"],"birth":state["birth"],"sequence":seq,
            "hostPid":pid,"hostBirth":birth,"originalProcessClosed":false,
            "nativeBindingsRetainedUntilOriginalExit":true,"status":"disconnected"}),
        "CLIENT_DETACH",
    )?;
    let command = parse(&bounded(
        &stage.join(format!("command-{seq:06}.json")),
        MAX,
    )?)?;
    need(
        command["sequence"] == seq
            && command["operation"] == 3
            && command["state"] == "completed"
            && command["code"] == 0
            && command["sourceWrites"] == 0
            && command["sourceBodyPersisted"] == false,
        "CLIENT_COMMAND",
    )?;
    let path = stage.join(format!("host-{pid}-{birth}.json"));
    need(parse(&bounded(&path, MAX)?)? == host, "CLIENT_HOST")?;
    after::gone(&host)
}

pub(super) struct Client {
    registry: PathBuf,
    stage: PathBuf,
    state: Value,
    current: Option<Held>,
    lease: Option<Held>,
    entries: Vec<Value>,
    frames: Vec<FrameProof>,
}

impl Client {
    // A close request may arrive at any time. Reject an early request before
    // it reaches the transport, using the same fixed schedule as the gate.
    pub(super) fn can_disconnect(
        &self,
        scope: &Scope,
        n: u64,
        opens: u64,
        connection: usize,
    ) -> Check<()> {
        self.verify()?;
        let common = scope.control_target.as_deref().ok_or("DISPATCH_COMMON")?;
        let plan = roundtrip::schedule(&scope.config.targets, common, scope.compiler);
        let end = (plan.len() as u64)
            .checked_add(opens)
            .ok_or("CLIENT_BOUNDARY")?;
        let boundaries = roundtrip::boundaries(scope.compiler, end)?;
        need(
            self.lease.is_some()
                && self.current.is_some()
                && self.frames.len() as u64 == n
                && connection == self.entries.len() + 1
                && boundaries.get(self.entries.len()) == n.checked_add(1).as_ref()
                && self.entries.len() < 3,
            "LIVE_TERMINAL_BOUNDARY",
        )
    }

    // Direct::completed publishes this exact frame digest only after the
    // helper handle signalled exit code zero. check_end verifies the native ACK
    // separately. An absent PID or a disconnected flag alone is insufficient.
    pub(super) fn terminal_receipt(
        &self,
        scope: &Scope,
        n: u64,
        connection: usize,
    ) -> Check<String> {
        self.verify()?;
        need(
            self.lease.is_none()
                && self.current.is_some()
                && (1..=3).contains(&connection)
                && connection == self.entries.len()
                && self.frames.len() as u64 == n,
            "LIVE_TERMINAL",
        )?;
        let entry = self.entries.last().ok_or("LIVE_TERMINAL")?;
        let end = &entry["end"];
        need(
            *end == parse(&bounded(&self.stage.join("disconnect.json"), MAX)?)?,
            "LIVE_TERMINAL",
        )?;
        check_end(&self.stage, &self.state, n, end)?;
        let host = json!({"pid":end["hostPid"],"birth":end["hostBirth"]});
        let first = if connection == 1 {
            0
        } else {
            usize::try_from(
                self.entries[connection - 2]["end"]["sequence"]
                    .as_u64()
                    .ok_or("LIVE_TERMINAL")?,
            )
            .map_err(|_| "LIVE_TERMINAL")?
        };
        let record = dispatch::transport_record(
            &scope.pin,
            field(entry, "lease")?,
            &host,
            self.frames.get(first..).ok_or("LIVE_TERMINAL")?,
        )?;
        let digest = sha256(&serde_json::to_vec(&record).map_err(|_| "LIVE_TERMINAL")?);
        let path = scope
            .config
            .root
            .join(dispatch::STDIO)
            .join(format!("{connection}.json"));
        pinned(&path, &digest, MAX)?;
        Ok(digest)
    }

    pub(super) fn new(scope: &Scope, pid: u32, birth: &str) -> Check<Self> {
        let dir = root_dir(&scope.config.root)?;
        let registry = dir.join(format!("{pid}-{birth}.json"));
        no_file(&registry)?;
        no_file(&registry.with_extension("lease"))?;
        Ok(Self {
            registry,
            stage: scope.stage.clone(),
            state: json!({"pid":pid,"birth":birth}),
            current: None,
            lease: None,
            entries: Vec::new(),
            frames: Vec::new(),
        })
    }

    fn record(&self, phase: &str) -> Value {
        let mut v = self.state.clone();
        v["phase"] = json!(phase);
        v["root"] = json!(self.stage);
        if let Some(lease) = &self.lease {
            v["leaseSha256"] = json!(lease.digest);
        }
        v
    }

    pub(super) fn verify(&self) -> Check<()> {
        match &self.current {
            Some(reg) => reg.verify()?,
            None => no_file(&self.registry)?,
        }
        match &self.lease {
            Some(lease) => lease.verify(),
            None => no_file(&self.registry.with_extension("lease")),
        }
    }

    pub(super) fn begin(&mut self, name: &str) -> Check<()> {
        self.verify()?;
        if name != crate::editor::ATTACH {
            return need(self.lease.is_some(), "CLIENT_INACTIVE");
        }
        need(
            self.lease.is_none() && self.entries.len() < 3,
            "CLIENT_ACTIVE",
        )?;
        if let Some(last) = self.entries.last() {
            need(
                last["end"] == parse(&bounded(&self.stage.join("disconnect.json"), MAX)?)?,
                "CLIENT_RECONNECT",
            )?;
        }
        let token = windows::core::GUID::new()
            .map_err(|_| "CLIENT_TOKEN")?
            .to_u128();
        self.lease = Some(Held::create(
            self.registry.with_extension("lease"),
            json!({"owner":format!("{token:032x}"),"clientPid":std::process::id()}),
        )?);
        let v = self.record("attaching");
        match &mut self.current {
            Some(reg) => reg.write(v)?,
            None => self.current = Some(Held::create(self.registry.clone(), v)?),
        }
        self.verify()
    }

    // Append only after a verified command and its independent acknowledgement.
    pub(super) fn frame(&mut self, seq: u64, row: &Value) -> Check<()> {
        need(
            self.lease.is_some()
                && self.frames.len() < 117
                && seq == 1 + self.frames.len() as u64
                && row["sequence"] == seq,
            "HOST_ORDER",
        )?;
        self.frames.push(FrameProof::parse(row)?);
        Ok(())
    }

    // Stage the last receipt before roundtrip::finish while the lease is held.
    pub(super) fn observe(&mut self, scope: &Scope, name: &str, seq: u64) -> Check<()> {
        self.verify()?;
        let lease = self.lease.as_ref().ok_or("CLIENT_INACTIVE")?;
        if name == crate::editor::DETACH {
            let end = parse(&bounded(&self.stage.join("disconnect.json"), MAX)?)?;
            check_end(&self.stage, &self.state, seq, &end)?;
            let previous = self
                .entries
                .last()
                .map(|r| r["end"]["sequence"].as_u64().unwrap_or(0));
            let valid = roundtrip::boundary(scope.compiler, self.entries.len(), seq, previous);
            need(valid, "CLIENT_BOUNDARY")?;
            if scope.host_codec {
                verify_frames(&self.stage, &self.frames, seq)?;
            }
            self.entries.push(json!({"lease":lease.digest,"end":end}));
            if self.entries.len() == 3 {
                let mut record = json!({"launch":scope.pin,
                    "server":std::process::id(),"sessions":self.entries});
                if scope.host_codec {
                    record["frames"] = json!(self.frames);
                }
                persist(&scope.config.root.join(FILE), record)?;
            }
        }
        Ok(())
    }

    pub(super) fn acknowledge(&mut self, name: &str) -> Check<()> {
        self.verify()?;
        match name {
            crate::editor::ATTACH => {
                let v = self.record("connected");
                self.current.as_mut().ok_or("CLIENT_REGISTRY")?.write(v)?;
            }
            crate::editor::DETACH => {
                let mut v = self.record("disconnected");
                v.as_object_mut()
                    .ok_or("CLIENT_REGISTRY")?
                    .remove("leaseSha256");
                self.current.as_mut().ok_or("CLIENT_REGISTRY")?.write(v)?;
                self.lease.take().ok_or("CLIENT_INACTIVE")?.release()?;
            }
            _ => {}
        }
        self.verify()
    }
}

// Rebuild the dispatched intent from each immutable completed command. Private
// message IDs also count the attachment and the confirmation after each edit.
fn verify_frames(stage: &Path, frames: &[FrameProof], seq: u64) -> Check<()> {
    need(seq <= 117 && seq == frames.len() as u64, "HOST_COUNT")?;
    let mut extra = 1;
    let mut unique = BTreeSet::new();
    for (offset, frame) in frames.iter().enumerate() {
        let n = offset as u64 + 1;
        need(
            frame.id == n + extra && frame.sequence == n,
            "HOST_ORDER",
        )?;
        for (key, hash) in [frame.request, frame.response, frame.frame, frame.pending]
            .into_iter()
            .enumerate()
        {
            need(unique.insert((key, hash)), "HOST_DUPLICATE")?;
        }
        let mut row = parse(&bounded(&stage.join(format!("command-{n:06}.json")), MAX)?)?;
        need(
            row["sequence"] == n && row["state"] == "completed",
            "HOST_RECEIPT",
        )?;
        if row["operation"] == 2 || row["operation"] == 3 {
            extra += 1;
        }
        row["state"] = json!("dispatched");
        let map = row.as_object_mut().ok_or("HOST_RECEIPT")?;
        for k in [
            "code",
            "sourceSha256",
            "sourceWrites",
            "captureVersion",
            "beforeFlags",
            "afterFlags",
        ] {
            map.remove(k).ok_or("HOST_RECEIPT")?;
        }
        let bytes = serde_json::to_vec(&row).map_err(|_| "HOST_RECEIPT")?;
        need(frame.pending == FrameDigest::parse(&sha256(&bytes))?, "HOST_INTENT")?;
    }
    Ok(())
}

pub(super) fn receipt(scope: &Scope) -> Check<String> {
    let root = &scope.config.root;
    let bytes = bounded(&root.join(FILE), if scope.host_codec { 65536 } else { MAX })?;
    let record = parse(&bytes)?;
    let start = parse(&bounded(&root.join("rust-start.json"), MAX)?)?;
    let state = parse(&bounded(&scope.dir.join("process.json"), MAX)?)?;
    let end = parse(&bounded(&scope.stage.join("disconnect.json"), MAX)?)?;
    let seq = end["sequence"].as_u64().ok_or("CLIENT_END")?;
    let rows = record["sessions"].as_array().ok_or("CLIENT_SESSIONS")?;
    let mut expected = json!({"launch":scope.pin,"server":start["server"],"sessions":rows});
    if scope.host_codec {
        verify_frames(&scope.stage, &FrameProof::list(&record["frames"])?, seq)?;
        expected["frames"] = record["frames"].clone();
    }
    need(
        (108..=117).contains(&seq)
            && rows.len() == 3
            && rows[2]["end"] == end
            && record == expected,
        "CLIENT_BINDING",
    )?;
    let mut leases = BTreeSet::new();
    let mut hosts = BTreeSet::new();
    for (row, n) in rows.iter().zip(roundtrip::boundaries(scope.compiler, seq)?) {
        let lease = field(row, "lease")?;
        need(
            hex(lease, 64) && leases.insert(lease) && row.as_object().is_some_and(|o| o.len() == 2),
            "CLIENT_LEASE",
        )?;
        let d = &row["end"];
        check_end(&scope.stage, &state, n, d)?;
        need(
            hosts.insert((d["hostPid"].as_u64(), d["hostBirth"].as_str())),
            "CLIENT_HOST_REPEAT",
        )?;
    }
    if scope.dispatch_gate {
        dispatch::review(scope, &record)?;
        if scope.direct_stdio {
            dispatch::review_stdio(scope, &record)?;
        }
    }
    Ok(sha256(&bytes))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "owned-client-{:032x}",
            windows::core::GUID::new().unwrap().to_u128()
        ));
        fs::create_dir(&d).unwrap();
        d
    }
    #[test]
    fn frame_proofs_check_order_duplicates_and_original_intent() {
        let d = dir();
        let mut rows = Vec::new();
        for n in 1..=2 {
            let mut action = json!({"sequence":n,"operation":1,"state":"dispatched"});
            let pending = sha256(&serde_json::to_vec(&action).unwrap());
            action["state"] = json!("completed");
            for k in [
                "code", "sourceSha256", "sourceWrites", "captureVersion", "beforeFlags", "afterFlags",
            ] {
                action[k] = json!(0);
            }
            persist(&d.join(format!("command-{n:06}.json")), action).unwrap();
            rows.push(json!({"id":n+1,"sequence":n,"request":format!("{n:064x}"),
                "response":format!("{:064x}",n+1),"frame":format!("{:064x}",n+2),"pending":pending}));
        }
        let verify = |rows: &[Value]| {
            verify_frames(&d, &FrameProof::list(&json!(rows))?, 2)
        };
        // Same digest in two different roles is legal. Within one role it is not.
        verify(&rows).unwrap();
        for k in ["request", "response", "frame", "pending"] {
            let mut damaged = rows.clone();
            damaged[1][k] = rows[0][k].clone();
            assert_eq!(verify(&damaged), Err("HOST_DUPLICATE"));
        }
        let mut changed = rows.clone();
        changed[0]["pending"] = json!("a".repeat(64));
        assert_eq!(verify(&changed), Err("HOST_INTENT"));
        assert_eq!(verify(&rows[0..1]), Err("HOST_COUNT"));
        rows.swap(0, 1);
        assert_eq!(verify(&rows), Err("HOST_ORDER"));
        for n in 1..=2 {
            fs::remove_file(d.join(format!("command-{n:06}.json"))).unwrap();
        }
        fs::remove_dir(d).unwrap();
    }

    #[test]
    fn foreign_and_unfinished_leases_are_never_removed() {
        let d = dir();
        let path = d.join("owner.lease");
        let lease = Held::create(path.clone(), json!({"owner":"one"})).unwrap();
        assert!(matches!(
            Held::create(path.clone(), json!({})),
            Err("CLIENT_BUSY")
        ));
        assert!(fs::write(&path, b"foreign").is_err());
        assert!(fs::remove_file(&path).is_err());
        lease.verify().unwrap();
        drop(lease);
        assert!(matches!(
            Held::create(path.clone(), json!({})),
            Err("CLIENT_BUSY")
        ));
        assert_eq!(
            parse(&fs::read(&path).unwrap()).unwrap(),
            json!({"owner":"one"})
        );
        fs::remove_file(&path).unwrap();
        fs::remove_dir(&d).unwrap();
    }
    #[test]
    fn drift_and_an_extra_link_stop_release() {
        let d = dir();
        let path = d.join("owner.lease");
        let mut lease = Held::create(path.clone(), json!({"owner":"me"})).unwrap();
        lease.digest = sha256(b"foreign");
        assert!(lease.release().is_err());
        assert!(path.exists());
        fs::remove_file(&path).unwrap();
        let lease = Held::create(path.clone(), json!({"owner":"me"})).unwrap();
        let alias = d.join("other");
        if fs::hard_link(&path, &alias).is_ok() {
            assert!(lease.release().is_err());
            assert!(path.exists());
            fs::remove_file(&alias).unwrap();
        } else {
            drop(lease);
        }
        fs::remove_file(&path).unwrap();
        fs::remove_dir(&d).unwrap();
    }
    #[test]
    fn release_is_bound_to_physical_identity_and_content() {
        let d = dir();
        let path = d.join("owner.lease");
        let mut lease = Held::create(path.clone(), json!({"owner":"me"})).unwrap();
        lease.id[1] ^= 1;
        assert_eq!(lease.release(), Err("CLIENT_ID"));
        fs::remove_file(&path).unwrap();
        let mut lease = Held::create(path.clone(), json!({"owner":"me"})).unwrap();
        lease.write(json!({"owner":"same"})).unwrap();
        lease.release().unwrap();
        assert!(!path.exists());
        fs::remove_dir(&d).unwrap();
    }
}
