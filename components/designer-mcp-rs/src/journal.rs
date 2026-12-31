//! Write-ahead log for a single, freshly bound synthetic installation.
//! No resume and no automatic recovery on an ambiguous or torn record.
use crate::{
    profile::{hex, local, single_file, uuid},
    resource::{Check, need},
};
use designer_mcp::sha256;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs::{File, OpenOptions},
    io::{Read, Seek, Write},
    os::windows::fs::OpenOptionsExt,
    path::Path,
};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

const LIMIT: usize = 4 * 1024 * 1024;
pub const NAME: &str = "editor-journal.jsonl";

/// Only identifiers, bounds and digests can be encoded here. No module text.
#[derive(Serialize, serde::Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub key: String,
    pub fingerprint: String,
    pub uid: String,
    pub sequence: u64,
    pub version: u32,
    pub flags: u32,
    pub expected: String,
    pub candidate: String,
    pub start: usize,
    pub stop: usize,
    pub replacement: String,
}
struct Pending {
    intent: Intent,
    operation: Option<String>,
}
pub struct Journal {
    file: File,
    bytes: Vec<u8>,
    head: String,
    pending: Option<Pending>,
    keys: HashSet<String>,
    ops: HashSet<String>,
    last: u64,
    failed: bool,
}
impl Journal {
    pub fn create(root: &Path, profile: &str) -> Check<Self> {
        need(hex(profile, 64), "LOG_PROFILE")?;
        local(root)?;
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(root.join(NAME))
            .map_err(|_| "LOG_NEW_INSTALL_REQUIRED")?;
        single_file(&file)?;
        let mut log = Self {
            file,
            bytes: Vec::new(),
            head: profile.into(),
            pending: None,
            keys: HashSet::new(),
            ops: HashSet::new(),
            last: 0,
            failed: false,
        };
        log.append("bound", json!({"version":1,"profile":profile}))?;
        Ok(log)
    }
    pub fn verify(&mut self) -> Check<()> {
        need(!self.failed, "LOG_HELD")?;
        self.failed = true;
        self.check_storage()?;
        self.failed = false;
        Ok(())
    }
    fn check_storage(&mut self) -> Check<()> {
        single_file(&self.file)?;
        let n = self.bytes.len();
        let mut actual = Vec::with_capacity(n);
        self.file.rewind().map_err(|_| "LOG_SEEK")?;
        (&mut self.file)
            .take(n as u64 + 1)
            .read_to_end(&mut actual)
            .map_err(|_| "LOG_READ")?;
        need(actual == self.bytes, "LOG_DRIFT")
    }
    fn append(&mut self, phase: &str, record: Value) -> Check<()> {
        self.verify()?;
        self.failed = true;
        let mut row =
            serde_json::to_vec(&json!({"previous":self.head,"phase":phase,"data":record}))
                .map_err(|_| "LOG_ENCODE")?;
        row.push(b'\n');
        need(
            row.len() <= 4096 && self.bytes.len() + row.len() <= LIMIT,
            "LOG_SIZE",
        )?;
        self.file
            .write_all(&row)
            .and_then(|_| self.file.sync_all())
            .map_err(|_| "LOG_PERSIST")?;
        self.bytes.extend_from_slice(&row);
        self.check_storage()?;
        self.head = sha256(&row);
        self.failed = false;
        Ok(())
    }
    pub fn reserve(&mut self, edit: Intent) -> Check<()> {
        need(
            self.pending.is_none()
                && self.keys.len() < 1024
                && !self.keys.contains(&edit.key)
                && hex(&edit.key, 32)
                && uuid(&edit.uid)
                && edit.sequence > self.last
                && edit.sequence <= u32::MAX as u64
                && matches!(edit.flags, 32 | 36)
                && edit.start <= edit.stop
                && edit.stop <= 524288
                && edit.expected != edit.candidate
                && [
                    &edit.fingerprint,
                    &edit.expected,
                    &edit.candidate,
                    &edit.replacement,
                ]
                .iter()
                .all(|v| hex(v, 64)),
            "LOG_SCOPE",
        )?;
        self.append("reserved", json!(edit))?;
        self.keys.insert(edit.key.clone());
        self.pending = Some(Pending {
            intent: edit,
            operation: None,
        });
        Ok(())
    }
    pub fn acknowledge(
        &mut self,
        key: &str,
        seq: u64,
        operation: &str,
        owner: &str,
        native: &str,
        audit: Option<(usize, String)>,
    ) -> Check<()> {
        let pending = self.pending.as_ref().ok_or("LOG_NO_INTENT")?;
        need(
            pending.intent.key == key
                && pending.intent.sequence == seq
                && pending.operation.is_none()
                && operation
                    .strip_prefix("existingedit")
                    .is_some_and(|id| hex(id, 32))
                && !self.ops.contains(operation)
                && hex(owner, 64)
                && hex(native, 64),
            "LOG_ACK",
        )?;
        let mut data =
            json!({"key":key,"sequence":seq,"operation":operation,"owner":owner,"native":native});
        if let Some((index, pin)) = audit {
            need((2..256).contains(&index) && hex(&pin, 64), "LOG_AUDIT")?;
            data["audit"] = json!({"index":index,"sha256":pin});
        }
        self.append("acknowledged", data)?;
        self.pending.as_mut().ok_or("LOG_NO_INTENT")?.operation = Some(operation.to_string());
        self.ops.insert(operation.to_string());
        Ok(())
    }
    pub fn confirm(&mut self, seq: u64, uid: &str, source: &str, native: &str) -> Check<()> {
        let pending = self.pending.as_ref().ok_or("LOG_NO_INTENT")?;
        let edit = &pending.intent;
        need(
            pending.operation.is_some()
                && seq == edit.sequence + 1
                && uid == edit.uid
                && source == edit.candidate
                && hex(native, 64),
            "LOG_READBACK",
        )?;
        self.append(
            "confirmed",
            json!({"key":edit.key,"operation":pending.operation,
                    "sequence":seq,"uid":uid,"source":source,"native":native}),
        )?;
        self.last = seq;
        self.pending = None;
        Ok(())
    }
    pub fn status(&self) -> Value {
        let phase = match &self.pending {
            None => "idle",
            Some(p) if p.operation.is_none() => "reserved",
            Some(_) => "acknowledged",
        };
        json!({"phase":phase,"confirmed":self.keys.len()-usize::from(self.pending.is_some()),
               "head":self.head,"failed":self.failed})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    struct Lab(PathBuf);
    impl Lab {
        fn new() -> Self {
            let id = COUNT.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("rust-editor-log-{}-{id}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn open(&self) -> Check<Journal> {
            Journal::create(&self.0, &sha256(b"owner"))
        }
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.join(NAME));
            let _ = fs::remove_dir(&self.0);
        }
    }
    fn example() -> Intent {
        Intent {
            uid: "00000000-0000-0000-0000-000000000001".into(),
            key: "1".repeat(32),
            fingerprint: sha256(b"request"),
            version: 8,
            sequence: 45,
            flags: 32,
            expected: sha256(b"before"),
            candidate: sha256(b"private candidate"),
            replacement: sha256(b"private replacement"),
            start: 1,
            stop: 3,
        }
    }
    fn ack(j: &mut Journal, edit: &Intent) -> Check<()> {
        j.acknowledge(
            &edit.key,
            edit.sequence,
            &format!("existingedit{}", "2".repeat(32)),
            &sha256(b"owner"),
            &sha256(b"native"),
            None,
        )
    }
    #[test]
    fn lost_reply_never_reopens_a_writer() {
        for acknowledged in [false, true] {
            let dir = Lab::new();
            let edit = example();
            let mut j = dir.open().unwrap();
            j.reserve(edit.clone()).unwrap();
            if acknowledged {
                ack(&mut j, &edit).unwrap();
            }
            assert!(dir.open().is_err());
            assert!(j.reserve(edit.clone()).is_err());
            drop(j);
            let prior = fs::read_to_string(dir.0.join(NAME)).unwrap();
            assert_eq!(prior.lines().count(), 2 + usize::from(acknowledged));
            assert!(!prior.contains("private") && !prior.contains("confirmed"));
            assert!(dir.open().is_err());
            assert_eq!(fs::read_to_string(dir.0.join(NAME)).unwrap(), prior);
        }
    }
    #[test]
    fn confirm_requires_ack_and_exact_next_read() {
        let dir = Lab::new();
        let mut j = dir.open().unwrap();
        let edit = example();
        let pin = sha256(b"receipt");
        j.reserve(edit.clone()).unwrap();
        assert!(j.confirm(46, &edit.uid, &edit.candidate, &pin).is_err());
        assert!(
            j.acknowledge("wrong", 45, "wrong", &pin, &pin, None)
                .is_err()
        );
        ack(&mut j, &edit).unwrap();
        assert!(ack(&mut j, &edit).is_err());
        assert!(j.confirm(47, &edit.uid, &edit.candidate, &pin).is_err());
        assert!(j.confirm(46, &edit.uid, &edit.expected, &pin).is_err());
        assert!(j.confirm(46, "foreign", &edit.candidate, &pin).is_err());
        j.confirm(46, &edit.uid, &edit.candidate, &pin).unwrap();
        assert_eq!(j.status()["confirmed"], 1);
        assert_eq!(j.status()["phase"], "idle");
        let mut repeat = edit;
        repeat.sequence = 48;
        assert!(j.reserve(repeat.clone()).is_err());
        repeat.key = "3".repeat(32);
        j.reserve(repeat.clone()).unwrap();
        assert!(ack(&mut j, &repeat).is_err());
    }
    #[test]
    fn torn_log_blocks_remaining_edits() {
        let dir = Lab::new();
        let mut j = dir.open().unwrap();
        j.file.set_len(11).unwrap();
        assert_eq!(j.reserve(example()).unwrap_err(), "LOG_DRIFT");
        assert_eq!(j.verify().unwrap_err(), "LOG_HELD");
        assert_eq!(j.status()["failed"], true);
        drop(j);
        assert!(dir.open().is_err());
        assert_eq!(fs::metadata(dir.0.join(NAME)).unwrap().len(), 11);
    }
}
