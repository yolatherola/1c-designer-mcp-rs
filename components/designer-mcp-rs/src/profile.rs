//! Explicit, pinned, local, closed synthetic workspaces only.
pub(crate) mod review;
use crate::{
    resource::{Check, need},
    storage::{self, hash},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::Read,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, IntoRawHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
};
pub(crate) const PLATFORM: &str =
    "c49e36e4e1ca2f6db2c1b51228161297fd79b42d3d0c6dd046551e06d0a51e12";
const SMALL: u64 = 65536;

pub(crate) fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
pub fn uuid(s: &str) -> bool {
    s.len() == 36
        && s != "00000000-0000-0000-0000-000000000000"
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
            }
        })
}

use windows_sys::Win32::{
    Foundation::CloseHandle,
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        GetDriveTypeW, GetFileInformationByHandle,
    },
};

pub(crate) fn single_file(f: &File) -> Check<()> {
    single_len(f).map(|_| ())
}

fn single_len(f: &File) -> Check<u64> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the File remains borrowed and the output structure is writable.
    let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) };
    need(
        ok != 0
            && info.nNumberOfLinks == 1
            && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "FILE_IDENTITY",
    )?;
    Ok((u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow))
}

pub(crate) fn local(path: &Path) -> Check<()> {
    if let Some(result) = review::local_entry(path) {
        return result;
    }
    local_direct(path)
}

fn local_direct(path: &Path) -> Check<()> {
    let mut parts = path.components();
    let Some(Component::Prefix(p)) = parts.next() else {
        return Err("LOCAL_PATH");
    };
    let Prefix::Disk(letter) = p.kind() else {
        return Err("LOCAL_PATH");
    };
    need(parts.next()==Some(Component::RootDir) && parts.all(|part|
        matches!(part,Component::Normal(n) if n.to_str().is_some_and(|s|!s.contains(':') && !s.ends_with(['.',' '])))),"LOCAL_PATH")?;
    let root = [letter as u16, 58, 92, 0];
    // SAFETY: root is a NUL-terminated drive root, live throughout this call.
    need(
        unsafe { GetDriveTypeW(root.as_ptr()) } == 3,
        "FIXED_DISK_REQUIRED",
    )?;
    let mut prefix = PathBuf::new();
    for part in path.components() {
        prefix.push(part);
        if matches!(part, Component::Normal(_)) {
            let attr = fs::symlink_metadata(&prefix)
                .map_err(|_| "PROFILE_PATH")?
                .file_attributes();
            need(attr & 0x400 == 0, "REPARSE_POINT")?;
        }
    }
    Ok(())
}
pub(crate) fn bounded(path: &Path, max: u64) -> Check<Vec<u8>> {
    if let Some(result) = review::read_entry(path, max) {
        return result;
    }
    local(path)?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| "PROFILE_FILE")?;
    single_file(&f)?;
    let metadata = f.metadata().map_err(|_| "PROFILE_FILE")?;
    need(metadata.is_file() && metadata.len() <= max, "PROFILE_SIZE")?;
    let mut data = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut data)
        .map_err(|_| "PROFILE_READ")?;
    need(data.len() as u64 == metadata.len(), "PROFILE_DRIFT")?;
    Ok(data)
}
pub(crate) fn pinned(path: &Path, digest: &str, max: u64) -> Check<Vec<u8>> {
    let data = bounded(path, max)?;
    need(hash(&data) == digest, "PROFILE_DRIFT")?;
    Ok(data)
}
fn json_file(path: &Path, pin: &str) -> Check<Value> {
    serde_json::from_slice(&pinned(path, pin, SMALL)?).map_err(|_| "PROFILE_JSON")
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Settings {
    root: PathBuf,
    platform_exe: PathBuf,
    object_uuid: String,
    object_name: String,
    job: String,
    owner_sha256: String,
    scope_sha256: String,
    terminal_sha256: String,
    lab_sha256: String,
    live_terminal_sha256: String,
    expected_source_sha256: String,
}
pub struct Profile {
    path: PathBuf,
    pin: String,
    settings: Settings,
}
impl Profile {
    pub fn load(args: Vec<OsString>) -> Check<Option<Self>> {
        if args.is_empty() {
            return Ok(None);
        }
        let [flag, path, tag, pin] = args.as_slice() else {
            return Err("ARGUMENTS");
        };
        let pin = pin.to_str().ok_or("PROFILE_PIN")?.to_owned();
        need(
            flag == "--profile" && tag == "--sha256" && hex(&pin, 64),
            "ARGUMENTS",
        )?;
        let path = PathBuf::from(path);
        let settings: Settings =
            serde_json::from_slice(&pinned(&path, &pin, SMALL)?).map_err(|_| "PROFILE_SCHEMA")?;
        need(
            uuid(&settings.object_uuid)
                && hex(&settings.job, 32)
                && hex(&settings.expected_source_sha256, 64)
                && settings.object_name.starts_with("CommonModule."),
            "PROFILE_SCOPE",
        )?;
        let p = Self {
            path,
            pin,
            settings,
        };
        p.check()?;
        Ok(Some(p))
    }
    fn check(&self) -> Check<PathBuf> {
        pinned(&self.path, &self.pin, SMALL)?;
        let p = &self.settings;
        let root = &p.root;
        local(root)?;
        crate::platform::pilot_image(&p.platform_exe)?;
        let db = root.join("database");
        let owner = json_file(&root.join("owner.json"), &p.owner_sha256)?;
        need(
            owner["artificial"] == true
                && owner["root"] == json!(root)
                && owner["database"] == json!(db),
            "OWNER",
        )?;
        let scope = json_file(&root.join("scope.json"), &p.scope_sha256)?;
        let lab = json_file(&root.join("lab.json"), &p.lab_sha256)?;
        let live = json_file(&root.join("live-terminal.json"), &p.live_terminal_sha256)?;
        need(
            lab["exe"] == json!(p.platform_exe)
                && lab["assets"]["owner"].as_str().is_some_and(|s| hex(s, 64))
                && scope["direct"]["owner"] == lab["assets"]["owner"],
            "OWNER_BINDING",
        )?;
        need(
            live["hostExitCode"] == 0
                && live["workerResult"] == 0
                && live["disconnect"]["status"] == "disconnected",
            "LIVE_PENDING",
        )?;
        need(
            scope["direct"]["key"] == p.job && scope["direct"]["liveWorkspace"] == true,
            "JOB",
        )?;
        need(
            json_file(&root.join("terminal.json"), &p.terminal_sha256)? == json!({"exit":0}),
            "TERMINAL",
        )?;
        for marker in ["review.json", "phase-in-progress", "phase-in-progress.json"] {
            need(
                matches!(fs::symlink_metadata(root.join(marker)),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
                "WORKSPACE_PENDING",
            )?;
        }
        let path = db.join("1Cv8.1CD");
        local(&path)?;
        Ok(path)
    }
    pub fn read(&self, id: &str) -> Check<Value> {
        need(id == self.settings.object_uuid, "APPLIED_SCOPE")?;
        let path = self.check()?;
        let f = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .map_err(|_| "APPLIED_EXCLUSIVE_READ")?;
        let body = read_held(
            f,
            id,
            &self.settings.object_name,
            &self.settings.expected_source_sha256,
        )?;
        self.check()?;
        Ok(body)
    }
}

pub(crate) fn with_held(mut f: File, read: impl FnOnce(&mut File) -> Check<Value>) -> Check<Value> {
    let result = single_file(&f).and_then(|_| read(&mut f));
    // SAFETY: consume the sole owning File, then close its handle exactly once.
    let closed = unsafe { CloseHandle(f.into_raw_handle()) };
    need(closed != 0, "APPLIED_COMMON_MODULE_CLOSE_UNKNOWN")?;
    result
}

pub(crate) fn read_held(f: File, id: &str, name: &str, expected: &str) -> Check<Value> {
    let mut body = with_held(f, |file| storage::read(file, id, PLATFORM))?;
    need(
        body["objectName"] == name && body["sourceSha256"] == expected,
        "APPLIED_SOURCE_DRIFT",
    )?;
    body.as_object_mut().ok_or("RESPONSE")?.remove("objectName");
    Ok(body)
}
