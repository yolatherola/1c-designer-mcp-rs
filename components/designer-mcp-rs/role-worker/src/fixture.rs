use super::{Grant, mark};
use crate::{Result, need};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Read,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    process,
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::FileSystem::*,
    System::{Diagnostics::ToolHelp::*, Threading::*},
};

fn digest(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn plain(p: &Path) -> Result<()> {
    for a in p.ancestors() {
        let m = a.symlink_metadata().map_err(|_| "PATH")?;
        need(
            m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "LINK",
        )?;
    }
    Ok(())
}
fn sealed(path: &Path, hash: &str) -> Result<(File, Vec<u8>)> {
    plain(path)?;
    let mut f = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|_| "OPEN")?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    need(
        unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } != 0
            && info.nNumberOfLinks == 1,
        "FILE_LINK",
    )?;
    need(
        info.nFileSizeHigh == 0 && info.nFileSizeLow > 0 && info.nFileSizeLow < 67_108_864,
        "FILE_SIZE",
    )?;
    let mut b = Vec::new();
    f.read_to_end(&mut b).map_err(|_| "READ")?;
    need(digest(&b) == hash, "SOURCE_DRIFT")?;
    Ok((f, b))
}
pub(crate) fn owner(pid: u32, birth: u64) -> Result<()> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        need(snap != INVALID_HANDLE_VALUE, "PID_SNAPSHOT")?;
        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = std::mem::size_of_val(&entry) as u32;
        let mut more = Process32FirstW(snap, &mut entry);
        while more != 0 && entry.th32ProcessID != process::id() {
            more = Process32NextW(snap, &mut entry);
        }
        need(
            CloseHandle(snap) != 0 && more != 0 && entry.th32ParentProcessID == pid,
            "OWNER_PID",
        )?;
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | 0x100000, 0, pid);
        need(!h.is_null(), "OWNER_HANDLE")?;
        let mut t = [FILETIME::default(); 4];
        let ok = GetProcessTimes(h, &mut t[0], &mut t[1], &mut t[2], &mut t[3]) != 0
            && WaitForSingleObject(h, 0) == WAIT_TIMEOUT
            && ((t[0].dwHighDateTime as u64) << 32 | t[0].dwLowDateTime as u64) == birth;
        need(CloseHandle(h) != 0 && ok, "OWNER_TIME")
    }
}
fn check_env(root: &Path) -> Result<()> {
    let p = root.join("profile");
    for (n, item) in [
        ("USERPROFILE", ""),
        ("APPDATA", "AppData/Roaming"),
        ("LOCALAPPDATA", "AppData/Local"),
        ("TEMP", "AppData/Local/Temp"),
        ("TMP", "AppData/Local/Temp"),
    ] {
        let path = p.join(item);
        plain(&path)?;
        need(
            std::env::var_os(n).map(PathBuf::from).as_ref() == Some(&path),
            "PRIVATE_ENV",
        )?;
    }
    let cfg = p.join("AppData/Roaming/1C/1CEStart/1CEStart.cfg");
    plain(&cfg)?;
    let expected: Vec<u8> = "\u{FEFF}UseHWLicenses=1\r\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    need(
        fs::read(cfg).map_err(|_| "CONFIG")? == expected,
        "CONFIG_MISMATCH",
    )
}
fn check(root: &Path, job: &Grant) -> Result<()> {
    owner(job.pid, job.birth)?;
    let db = root.join("database/1Cv8.1CD");
    plain(&db)?;
    let file = File::options()
        .read(true)
        .share_mode(0)
        .open(db)
        .map_err(|_| "BUSY")?;
    let mut info = FILE_ID_INFO::default();
    need(
        unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileIdInfo,
                (&mut info as *mut FILE_ID_INFO).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        } != 0
            && info.VolumeSerialNumber == job.database[0]
            && u128::from_le_bytes(info.FileId.Identifier) == job.database[1] as u128,
        "FILE_ID",
    )?;
    let mut handles = BY_HANDLE_FILE_INFORMATION::default();
    need(
        unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut handles) } != 0
            && handles.nNumberOfLinks == 1,
        "FILE_LINK",
    )
}
pub(super) fn run(pin: &str) -> Result<()> {
    let exe = std::env::current_exe().map_err(|_| "EXE")?;
    let dir = exe.parent().ok_or("DIRECTORY")?;
    let root = dir.parent().ok_or("ROOT")?;
    let key = root.file_name().and_then(|n| n.to_str()).ok_or("KEY")?;
    let hex = |s: &str, n: usize| {
        s.len() == n
            && s.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    };
    need(
        plain_drive(root)
            && usize::BITS == 32
            && root.parent().and_then(Path::file_name).is_some_and(|p| {
                p == "role-application" || p == "event-application" || p == "schedule-application"
            })
            && hex(key, 32)
            && exe == dir.join("worker.exe"),
        "SCOPE",
    )?;
    let (_seal, data) = sealed(&dir.join("job.json"), pin)?;
    let job: Grant = serde_json::from_slice(&data).map_err(|_| "JOB")?;
    let (slot, domain, claim, intent) = match (
        job.allowed,
        job.event_step.as_deref(),
        job.schedule_step.as_deref(),
    ) {
        (Some(allowed), None, None) => (
            if allowed { "allowed" } else { "denied" },
            "role-application",
            "role.claim",
            "role-operation/intent.json",
        ),
        (None, Some(step @ ("control" | "check-control" | "trigger" | "check-trigger")), None) => (
            step,
            "event-application",
            "event.claim",
            "event-operation/intent.json",
        ),
        (None, None, Some(step @ ("pre-client" | "post-client"))) => (
            step,
            "schedule-application",
            "schedule.claim",
            "schedule-operation/intent.json",
        ),
        _ => return Err("WORKER_SCOPE"),
    };
    need(
        job.artificial
            && job.root == root.to_str().ok_or("ROOT")?
            && dir == root.join(slot)
            && root
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|s| s == domain)
            && hex(&job.request, 64)
            && hex(&job.authority, 64)
            && hex(&job.operation, 32),
        "GRANT",
    )?;
    let mut held = Vec::new();
    held.push(sealed(&exe, &job.worker)?.0);
    let (grant, raw) = sealed(&root.join("grant.json"), &job.authority)?;
    held.push(grant);
    let auth: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| "GRANT")?;
    need(
        auth["artificial"] == true
            && auth["root"] == job.root
            && if job.allowed.is_some() {
                auth["allowReadUsers"] == true
                    && auth["schemaVersion"] == 1
                    && job.initial_counter.is_none()
                    && auth.get("initialCounter").is_none()
            } else if job.schedule_step.is_some() {
                auth["schemaVersion"] == 4
                    && auth["initialCounter"] == 0
                    && job.initial_counter == Some(0)
                    && auth["allowScheduledClient"] == true
                    && auth.get("allowControlWrite").is_none()
                    && auth.get("allowTriggerWrite").is_none()
                    && auth.get("allowReadUsers").is_none()
            } else {
                auth["allowControlWrite"] == true
                    && auth["allowTriggerWrite"] == true
                    && match job.initial_counter {
                        None => auth["schemaVersion"] == 2 && auth.get("initialCounter").is_none(),
                        Some(0) => auth["schemaVersion"] == 3 && auth["initialCounter"] == 0,
                        _ => false,
                    }
            }
            && auth["operationId"] == job.operation
            && auth["workerSha256"] == job.worker
            && auth["databaseId"] == serde_json::json!(job.database)
            && auth["runtimeSha256"] == job.runtime
            && auth["allowUpdate"] == true
            && auth["allowLoad"] == true,
        "AUTHORITY",
    )?;
    held.push(sealed(&root.join(claim), &digest(job.authority.as_bytes()))?.0);
    held.push(sealed(&root.join(intent), &job.request)?.0);
    let (runtime, raw) = sealed(&root.join("runtime.json"), &job.runtime)?;
    held.push(runtime);
    let rt: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| "RUNTIME")?;
    let path = Path::new(rt["platformExe"].as_str().ok_or("RUNTIME")?);
    let bin = path.parent().ok_or("BIN")?;
    let dll = bin.join("comcntr.dll");
    need(
        rt["version"] == "8.3.18.1208"
            && rt["platformExe"] == auth["platformExe"]
            && rt["comConnectorDll"] == dll.to_str().ok_or("DLL")?
            && path == bin.join("1cv8.exe")
            && rt["hashes"]["1cv8.exe"]
                == "c49e36e4e1ca2f6db2c1b51228161297fd79b42d3d0c6dd046551e06d0a51e12"
            && rt["hashes"]["comcntr.dll"]
                == "24b3c144abd072bea555adeffeece6f12eb2157fa914cacc80fc7f82b6dcb7df"
            && plain_drive(bin),
        "RUNTIME_SCOPE",
    )?;
    for name in ["1cv8.exe", "techsys.dll", "comcntr.dll"] {
        let pin = rt["hashes"][name].as_str().ok_or("RUNTIME_HASH")?;
        held.push(sealed(&bin.join(name), pin)?.0);
    }
    let hashes = rt["hashes"].as_object().ok_or("RUNTIME_HASHES")?;
    need(hashes.len() <= 16, "RUNTIME_SIZE")?;
    for (name, pin) in hashes {
        if ["1cv8.exe", "techsys.dll", "comcntr.dll"].contains(&name.as_str()) {
            continue;
        }
        need(
            name.len() <= 64
                && !name.starts_with('.')
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                && (name.ends_with(".dll") || name.ends_with(".exe")),
            "RUNTIME_NAME",
        )?;
        held.push(sealed(&bin.join(name), pin.as_str().ok_or("RUNTIME_HASH")?)?.0);
    }
    check_env(dir)?;
    check(root, &job)?;
    mark(root, "intent", pin)?;

    let value = super::profile::run(dir, || {
        check_env(dir)?;
        check(root, &job)?;
        super::dispatch::witness(root, dll.to_str().ok_or("DLL")?, &job)
    })?;
    check(root, &job)?;
    let response = serde_json::json!({"pid":process::id(),"request":pin,"operation":job.operation,
            "profileClosed":true,"regFreeCom":true,"witness":value});
    mark(root, "verified", &digest(response.to_string().as_bytes()))?;
    super::save(&dir.join("result.json"), &response.to_string())
}
fn plain_drive(p: &Path) -> bool {
    use std::path::{Component, Prefix};
    let mut parts = p.components();
    let Some(Component::Prefix(drive)) = parts.next() else {
        return false;
    };
    let Prefix::Disk(letter) = drive.kind() else {
        return false;
    };
    let drive = [letter as u16, 58, 92, 0];
    matches!(parts.next(), Some(Component::RootDir))
        && parts.all(|part| matches!(part, Component::Normal(_)))
        && p.to_str()
            .is_some_and(|s| !s.contains(['"', ';', '\n', '\r', '%']) && !s[2..].contains(':'))
        && unsafe { GetDriveTypeW(drive.as_ptr()) } == 3
}
