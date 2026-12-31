//! Check the operation ledger before and after each live edit and at handoff.
//! Only the opt-in coordinator can write. Keep a share-read lock across close.
use super::*;
use std::ffi::{CStr, CString, c_char, c_void};
use windows_sys::Win32::{
    Foundation::FreeLibrary,
    System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
};

type Callback = unsafe extern "C" fn(*mut c_void, i32, *mut *mut c_char, *mut *mut c_char) -> i32;
type Open = unsafe extern "C" fn(*const c_char, *mut *mut c_void, i32, *const c_char) -> i32;
type Exec = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    Callback,
    *mut c_void,
    *mut *mut c_char,
) -> i32;
type Close = unsafe extern "C" fn(*mut c_void) -> i32;
type Rows = Vec<Vec<String>>;

unsafe extern "C" fn collect(
    ctx: *mut c_void,
    n: i32,
    cols: *mut *mut c_char,
    _: *mut *mut c_char,
) -> i32 {
    if n != 6 || cols.is_null() || ctx.is_null() {
        return 1;
    }
    // SAFETY: sqlite3_exec provides six nullable C strings for this callback
    // and invokes it synchronously with the unique Rows pointer passed below.
    unsafe {
        let rows = &mut *ctx.cast::<Rows>();
        if rows.len() >= 26 {
            return 1;
        }
        let mut row = Vec::new();
        for p in std::slice::from_raw_parts(cols, 6) {
            if p.is_null() {
                return 1;
            }
            let Ok(s) = CStr::from_ptr(*p).to_str() else {
                return 1;
            };
            if s.len() > 8192 {
                return 1;
            }
            row.push(s.to_owned());
        }
        rows.push(row);
    }
    0
}

struct Library(*mut c_void);
impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: one successful LoadLibraryExW, after closing the connection.
        unsafe {
            FreeLibrary(self.0);
        }
    }
}

pub(super) mod observer;
mod writer;
pub(crate) use writer::SingleEdit;

struct Database {
    handle: *mut c_void,
    exec: Exec,
    close: Close,
    _lib: Library,
}
impl Drop for Database {
    fn drop(&mut self) {
        // SAFETY: sqlite3_exec finalizes each statement, library is still held.
        if !self.handle.is_null() {
            unsafe {
                (self.close)(self.handle);
            }
        }
    }
}
impl Database {
    fn open(path: &Path, mode: i32) -> Check<Self> {
        let path = CString::new(path.to_str().ok_or("LEDGER_PATH")?).map_err(|_| "LEDGER_PATH")?;
        let dll = wide("winsqlite3.dll")?;
        // SAFETY: Windows system library, fixed cdecl exports. Neither mode
        // allows SQLite to create a file. Only writer may request read/write.
        unsafe {
            let h = LoadLibraryExW(
                dll.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            need(!h.is_null(), "LEDGER_SYSTEM_LIBRARY")?;
            let lib = Library(h);
            let symbol =
                |name: &CStr| GetProcAddress(h, name.as_ptr().cast()).ok_or("LEDGER_EXPORT");
            let open: Open = std::mem::transmute(symbol(c"sqlite3_open_v2")?);
            let exec: Exec = std::mem::transmute(symbol(c"sqlite3_exec")?);
            let close: Close = std::mem::transmute(symbol(c"sqlite3_close")?);
            let mut handle = std::ptr::null_mut();
            let rc = open(path.as_ptr(), &mut handle, mode, std::ptr::null());
            let db = Self {
                handle,
                exec,
                close,
                _lib: lib,
            };
            need(!handle.is_null() && rc == 0, "LEDGER_OPEN")?;
            Ok(db)
        }
    }
    fn query(&self, sql: &str) -> Check<Rows> {
        let stmt = CString::new(sql).map_err(|_| "LEDGER_QUERY")?;
        let mut result = Rows::new();
        // SAFETY: SQLite uses the unique Rows pointer only during this call.
        let rc = unsafe {
            (self.exec)(
                self.handle,
                stmt.as_ptr(),
                collect,
                (&mut result as *mut Rows).cast(),
                std::ptr::null_mut(),
            )
        };
        need(rc == 0, "LEDGER_UNSETTLED")?;
        Ok(result)
    }
    fn finish(mut self) -> Check<()> {
        // SAFETY: handle owned until sqlite3_close succeeds.
        need(unsafe { (self.close)(self.handle) } == 0, "LEDGER_CLOSE")?;
        self.handle = std::ptr::null_mut();
        Ok(())
    }
}

fn rows(path: &Path, owner: &str, generation: usize) -> Check<Rows> {
    need(generation <= 26 && hex(owner, 64), "LEDGER_ID")?;
    // Generation zero must also return an affirmative authority row. An empty
    // result must never authorize the first write.
    let select = if generation == 0 {
        "SELECT 0,'','','','','' FROM authority"
    } else {
        "SELECT generation, operation_id, request_key, target, intent, result FROM operations"
    };
    let query = format!(
        "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;
        {select}
        WHERE NOT EXISTS (SELECT 1 FROM execution_leases)
        AND (SELECT count(*) FROM authority)=1
        AND EXISTS (SELECT 1 FROM authority WHERE owner='{owner}' AND generation={generation})
        AND (SELECT count(*) FROM operations)={generation} ORDER BY 1 LIMIT 27"
    );

    let db = Database::open(path, 1)?;
    let mut result = db.query(&query)?;
    db.finish()?;
    need(result.len() == generation.max(1), "LEDGER_UNSETTLED")?;
    if generation == 0 {
        result.clear();
    }
    Ok(result)
}

fn read(p: &Path) -> Check<Value> {
    parse(&bounded(p, M)?)
}
fn hash(data: Value) -> String {
    sha256(data.to_string().as_bytes())
}
fn descriptors(scope: &Scope) -> Check<BTreeMap<String, Value>> {
    let list = read(&scope.dir.join("targets.json"))?;
    let mut out = BTreeMap::new();
    for row in list.as_array().ok_or("LEDGER_TARGETS")? {
        let uid = field(row, "uuid")?;
        let t = scope.config.targets.get(uid).ok_or("LEDGER_TARGET")?;
        let name = format!(
            "{}.{}",
            t.kind.split('.').next().ok_or("LEDGER_KIND")?,
            field(row, "name")?
        );
        let wire = &t.wire;
        need(
            name.is_ascii()
                && t.changes.len() == 2
                && t.changes[1].candidate == t.initial
                && t.changes[0].candidate != t.initial,
            "LEDGER_GRANTS",
        )?;
        let meta = hash(
            json!({"name":name,"wire":wire,"initial":t.initial,"changed":t.changes[0].candidate}),
        );
        out.insert(uid.to_owned(),json!({"uid":uid,"name":name,"adapter":wire["adapter_id"],
            "class_id":wire["class_uuid"],"property_id":wire["property_uuid"],"parent":wire["parent_uuid"],
            "source":t.initial,"metadata":meta}));
    }
    need(out.len() == 13, "LEDGER_SCOPE")?;
    Ok(out)
}

fn lock(scope: &Scope) -> Check<(File, PathBuf, String)> {
    lock_at(&scope.dir)
}

fn lock_at(root: &Path) -> Check<(File, PathBuf, String)> {
    let path = root.join("coordination/state.db");
    local(&path)?;
    let held = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
        .map_err(|_| "LEDGER_BUSY")?;
    single_file(&held)?;
    for ext in ["db-wal", "db-journal", "db-shm"] {
        no_file(&path.with_extension(ext))?;
    }
    let content = bounded(&path, 2 * M)?;
    need(content.starts_with(b"SQLite format 3\0"), "LEDGER_FILE")?;
    Ok((held, path, sha256(&content)))
}

fn context(scope: &Scope, state: &Value) -> Check<(String, BTreeMap<String, Value>)> {
    let manifest = read(&scope.stage.join("manifest.json"))?;
    need(
        manifest["artificial"] == true
            && manifest["wireVersion"] == 2
            && hex(field(&manifest, "nonce")?, 32),
        "LEDGER_TEST",
    )?;
    let desc = descriptors(scope)?;
    let owner = hash(
        json!({"pid":state["pid"],"birth":state["birth"],"nonce":manifest["nonce"],
        "seal":scope.config.seal,"targets":desc.values().collect::<Vec<_>>(),"artificial":true}),
    );
    Ok((owner, desc))
}
fn verify_rows(
    scope: &Scope,
    desc: &BTreeMap<String, Value>,
    data: &Rows,
    operations: &[String],
) -> Check<()> {
    need(operations.len() == data.len(), "LEDGER_COUNT")?;
    let mut counts = BTreeMap::<String, usize>::new();
    let mut last = 0;
    for (i, row) in data.iter().enumerate() {
        let [gen_id, op, key, uid, intent, result] = row.as_slice() else {
            return Err("LEDGER_ROW");
        };
        let grant = scope.config.targets.get(uid).ok_or("LEDGER_FOREIGN")?;
        let count = counts.entry(uid.clone()).or_default();
        let change = grant.changes.get(*count).ok_or("LEDGER_EXTRA")?;
        let expected = if *count == 0 {
            &grant.initial
        } else {
            &grant.changes[0].candidate
        };
        *count += 1;
        let item = parse(intent.as_bytes())?;
        let sequence = item["sequence"].as_u64().ok_or("LEDGER_SEQUENCE")?;
        need(
            *gen_id == (i + 1).to_string()
                && sequence > last
                && sequence <= 4096
                && hex(key, 32)
                && operations.get(i) == Some(op)
                && item["key"] == *key
                && item["target"] == desc[uid]
                && item["candidate"] == change.candidate
                && item["expected"] == *expected
                && item["start"] == change.start
                && item["stop"] == change.stop,
            "LEDGER_INTENT",
        )?;
        last = sequence;
        let ack = read(&scope.stage.join(format!("command-{sequence:06}.json")))?;
        let edit = read(&scope.stage.join(format!("edit-{key}.json")))?;
        need(
            ack["operation"] == 2
                && ack["objectUuid"] == *uid
                && ack["target"] == grant.wire
                && ack["expectedSha256"] == *expected
                && ack["sourceSha256"] == change.candidate
                && ack["startUtf16"] == change.start
                && ack["endUtf16"] == change.stop
                && ack["replacementSha256"] == change.replacement
                && ack["captureVersion"] == item["version"]
                && edit["operationId"] == *op
                && edit["state"] == "completed"
                && edit["sourceBodyPersisted"] == false
                && edit["result"] == parse(result.as_bytes())?
                && edit["result"]
                    == json!({"status":"applied","operation_id":op,"sha256":change.candidate,
                "sourceWrites":1,"configurationSaves":0,"databaseUpdates":0,"resultKnown":true,"native_code":0}),
            "LEDGER_RESULT",
        )?;
    }
    if operations.len() == 26 {
        need(
            counts.len() == 13 && counts.values().all(|n| *n == 2),
            "LEDGER_RESTORE",
        )?;
    }
    Ok(())
}

pub(super) fn guard(scope: &Scope, state: &Value) -> Check<(File, String)> {
    let (held, path, digest) = lock(scope)?;
    let (owner, desc) = context(scope, state)?;
    let plan = read(&scope.config.root.join("proof.json"))?;
    need(
        plan["refusals"] == 39
            && plan["replays"] == 13
            && scope.config.targets.iter().all(|(uid, t)| {
                t.changes[0].candidate == plan["changed"][uid]
                    && matches!(plan["flags"][uid].as_u64(), Some(32 | 36))
            }),
        "LEDGER_TEST",
    )?;
    let ids: Vec<String> =
        serde_json::from_value(plan["operations"].clone()).map_err(|_| "LEDGER_IDS")?;
    let data = rows(&path, &owner, 26)?;
    verify_rows(scope, &desc, &data, &ids)?;
    if scope.observed() {
        observer::review(scope, &owner, &data)?;
    }
    Ok((held, digest))
}

// Rust holds a read-attributes handle without delete sharing across the
// session. The independent coordinator may commit, but cannot swap its DB.
pub(super) struct Live {
    pending: Option<Vec<String>>,
    identity: File,
    owner: String,
    desc: BTreeMap<String, Value>,
    data: Rows,
    operations: Vec<String>,
    digest: String,
}
fn identity(f: &File) -> Check<(u64, [u8; 16])> {
    let mut id = FILE_ID_INFO::default();
    // SAFETY: the handle stays open and the output is a valid, sized FILE_ID_INFO.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            f.as_raw_handle(),
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    need(ok != 0, "LEDGER_IDENTITY")?;
    Ok((id.VolumeSerialNumber, id.FileId.Identifier))
}
impl Live {
    pub(super) fn bind(scope: &Scope, state: &Value) -> Check<Self> {
        if scope.config.rust_coordinator {
            writer::initialize(scope, state)?;
        }
        let (_held, path, digest) = lock(scope)?;
        let identity = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(3)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .map_err(|_| "LEDGER_BIND")?;
        single_file(&identity)?;
        let (owner, desc) = context(scope, state)?;
        let data = rows(&path, &owner, 0)?;
        Ok(Self {
            pending: None,
            identity,
            owner,
            desc,
            data,
            operations: vec![],
            digest,
        })
    }
    pub(super) fn digest(&self) -> &str {
        &self.digest
    }
    pub(super) fn verify(&self, scope: &Scope) -> Check<()> {
        let (held, _, current) = lock(scope)?;
        need(
            current == self.digest && identity(&held)? == identity(&self.identity)?,
            "LEDGER_DRIFT",
        )
    }
    pub(super) fn advance(&mut self, scope: &Scope, key: &str, operation: &str) -> Check<()> {
        let (held, path, digest) = lock(scope)?;
        need(
            identity(&held)? == identity(&self.identity)?,
            "LEDGER_DRIFT",
        )?;
        let data = rows(&path, &self.owner, self.data.len() + 1)?;
        require_append(&self.data, &data, key, operation)?;
        let mut operations = self.operations.clone();
        operations.push(operation.to_owned());
        verify_rows(scope, &self.desc, &data, &operations)?;
        self.operations = operations;
        self.data = data;
        self.digest = digest;
        Ok(())
    }
}
fn require_append(prior: &Rows, next: &Rows, key: &str, operation: &str) -> Check<()> {
    let (row, prefix) = next.split_last().ok_or("LEDGER_EMPTY")?;
    need(
        prefix == prior && row.len() == 6 && row[1] == operation && row[2] == key,
        "LEDGER_APPEND",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_single_append_only() {
        let row = vec!["1", "op", "key", "uid", "intent", "result"]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let old = vec![row.clone()];
        let mut second = row.clone();
        second[1] = "next".into();
        second[2] = "new".into();
        let mut next = vec![row, second];
        assert!(require_append(&old, &next, "new", "next").is_ok());
        assert!(require_append(&old, &old, "key", "op").is_err());
        assert!(require_append(&old, &next, "new", "op").is_err());
        assert!(require_append(&old, &next, "key", "next").is_err());
        next[0][5] = "changed".into();
        assert!(require_append(&old, &next, "new", "next").is_err());
    }
    #[test]
    fn null_outcome_and_extra_generations_are_rejected() {
        let mut rows = Rows::new();
        let mut values = [c"known".as_ptr().cast_mut(); 6];
        let ctx = (&mut rows as *mut Rows).cast();
        // SAFETY: all six entries are live strings or the explicitly tested NULL.
        unsafe {
            values[5] = std::ptr::null_mut();
            assert_ne!(
                collect(ctx, 6, values.as_mut_ptr(), std::ptr::null_mut()),
                0
            );
            assert!(rows.is_empty());
            values[5] = c"result".as_ptr().cast_mut();
            for _ in 0..26 {
                assert_eq!(
                    collect(ctx, 6, values.as_mut_ptr(), std::ptr::null_mut()),
                    0
                );
            }
            assert_ne!(
                collect(ctx, 6, values.as_mut_ptr(), std::ptr::null_mut()),
                0
            );
        }
    }
    #[test]
    #[ignore = "requires a sealed, disconnected synthetic launch"]
    fn read_only_owner_roundtrip() {
        let path = PathBuf::from(std::env::var_os("DESIGNER_TEST_LAUNCH").unwrap());
        let scope =
            Scope::sealed(&path, &std::env::var("DESIGNER_TEST_LAUNCH_PIN").unwrap()).unwrap();
        let state = read(&scope.dir.join("process.json")).unwrap();
        let start = Instant::now();
        for _ in 0..10 {
            scope.sources(true).unwrap();
        }
        eprintln!(
            "10 checks of {} assets and {} files took {:?}",
            scope.assets.len(),
            scope.files.len(),
            start.elapsed()
        );
        let (held, digest) = guard(&scope, &state).unwrap();
        assert!(hex(&digest, 64));
        let other = json!({"pid":1,"birth":state["birth"]});
        assert_eq!(guard(&scope, &other).unwrap_err(), "LEDGER_UNSETTLED");
        drop(held);
    }
}
