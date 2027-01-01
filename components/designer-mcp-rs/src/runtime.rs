//! Optional executable pin for the stdio server. No profile or client paths.
use crate::template::capabilities::catalogue;
use crate::{
    profile::{hex, local, single_file},
    resource::{Check, need},
    session::{database_id, server_birth},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io::Read,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, SYSTEMTIME},
    Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ},
    System::Time::FileTimeToSystemTime,
};

pub(super) const TOOL: &str = "runtime_identity";
const SWITCH: &str = "--require-runtime-sha256";
const INVALID: &str = "RUNTIME_PIN_ARGUMENTS";
const IMAGE: &str = "RUNTIME_IMAGE_UNAVAILABLE";
const DRIFT: &str = "RUNTIME_IMAGE_DRIFT";
const LIMIT: u64 = 128 * 1024 * 1024;

pub(super) struct Identity {
    path: PathBuf,
    file: File,
    id: [u64; 2],
    hash: String,
    birth: String,
    registry: String,
}

fn open(path: &Path) -> Check<File> {
    local(path).map_err(|_| IMAGE)?;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| IMAGE)?;
    single_file(&file).map_err(|_| IMAGE)?;
    Ok(file)
}

fn digest(file: &File) -> Check<String> {
    let len = file.metadata().map_err(|_| IMAGE)?.len();
    need((1..=LIMIT).contains(&len), IMAGE)?;
    let mut sha = Sha256::new();
    let mut stream = file.take(LIMIT + 1);
    let mut buffer = [0; 32768];
    let mut bytes = 0u64;
    loop {
        let n = stream.read(&mut buffer).map_err(|_| IMAGE)?;
        if n == 0 { break; }
        sha.update(&buffer[..n]);
        bytes += n as u64;
    }
    need(bytes == len, DRIFT)?;
    Ok(format!("{:x}", sha.finalize()))
}

pub(crate) fn utc(value: &str) -> Check<String> {
    need(hex(value, 16), IMAGE)?;
    let ticks = u64::from_str_radix(value, 16).map_err(|_| IMAGE)?;
    let time = FILETIME {
        dwHighDateTime: (ticks >> 32) as u32,
        dwLowDateTime: ticks as u32,
    };
    let mut t = SYSTEMTIME::default();
    // SAFETY: two separate fixed-size stack values valid throughout this call.
    need(unsafe { FileTimeToSystemTime(&time, &mut t) } != 0, IMAGE)?;
    Ok(format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, ticks % 10_000_000))
}

impl Identity {
    pub(super) fn take(args: &mut Vec<OsString>) -> Check<Option<Self>> {
        if !args.first().is_some_and(|s| s == SWITCH) {
            return Ok(None);
        }
        let hash = args.get(1).and_then(|v| v.to_str()).ok_or(INVALID)?;
        need(hex(hash, 64) && hash.bytes().any(|b| b != b'0')
            && !args[2..].iter().any(|a| a == SWITCH), INVALID)?;
        let path = std::env::current_exe().map_err(|_| IMAGE)?;
        let file = open(&path)?;
        let id = database_id(&file).map_err(|_| IMAGE)?;
        need(digest(&file)? == hash, DRIFT)?;
        let registry = catalogue()["registrySha256"].as_str().ok_or(DRIFT)?.to_owned();
        let result = Self { path, file, id, hash: hash.into(), birth: server_birth()?, registry };
        args.drain(..2);
        Ok(Some(result))
    }

    fn checked_catalogue(&self) -> Check<Value> {
        let current = open(&self.path)?;
        need(std::env::current_exe().map_err(|_| IMAGE)? == self.path
            && database_id(&self.file).map_err(|_| IMAGE)? == self.id
            && database_id(&current).map_err(|_| IMAGE)? == self.id
            && server_birth()? == self.birth && digest(&current)? == self.hash, DRIFT)?;
        let current = catalogue();
        need(current["registrySha256"] == self.registry, "PREPARED_CAPABILITIES_DRIFT")?;
        Ok(current)
    }

    pub(super) fn capabilities(&self, args: &Value) -> Check<Value> {
        need(args.as_object().is_some_and(|o| o.is_empty()), "PREPARED_CAPABILITIES_ARGUMENTS")?;
        self.checked_catalogue()
    }

    pub(super) fn report(&self, args: &Value) -> Check<Value> {
        need(args.as_object().is_some_and(|o| o.is_empty()), "RUNTIME_IDENTITY_ARGUMENTS")?;
        self.checked_catalogue()?;
        Ok(json!({
            "schemaVersion": 1, "scope":"rust-server-executable", "complete":true,
            "preparedCapabilitiesSha256":self.registry, "preparedCapabilitiesMatch":true,
            "runtime":"rust", "process":{"processId":std::process::id(),
                "startedUtc":utc(&self.birth)?, "creationFiletime":self.birth},
            "executable":{"sha256":self.hash, "version":crate::VERSION, "matchesPin":true,
                "architecture":std::env::consts::ARCH},
            "runtimeFingerprint":self.hash, "writeAuthorized":false,
            "automaticRetry":false
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_filetime_precision() {
        assert_eq!(utc("019db1ded53e8001").unwrap(), "1970-01-01T00:00:00.0000001Z");
        assert!(utc("not-a-time").is_err());
    }

    #[test]
    fn only_a_single_leading_pin_is_consumed() {
        let mut plain = vec!["--saved-modules".into()];
        assert!(Identity::take(&mut plain).unwrap().is_none());
        assert_eq!(plain.len(), 1);
        for tail in [vec![], vec!["abc"], vec![&"0".repeat(64)], vec![&"A".repeat(64)],
            vec![&"1".repeat(64), SWITCH, "more"]] {
            let mut args = vec![SWITCH.into()];
            args.extend(tail.into_iter().map(OsString::from));
            let original = args.clone();
            assert!(matches!(Identity::take(&mut args), Err(INVALID)));
            assert_eq!(args, original);
        }
    }

    #[test]
    fn wrong_rechecked_identity_is_not_reported() {
        let path = std::env::current_exe().unwrap();
        let file = open(&path).unwrap();
        let id = database_id(&file).unwrap();
        let mut value = Identity { path, file, id, birth:server_birth().unwrap(), hash:"1".repeat(64),
            registry:catalogue()["registrySha256"].as_str().unwrap().into() };
        assert_eq!(value.report(&json!({})), Err(DRIFT));
        assert_eq!(value.capabilities(&json!({})), Err(DRIFT));
        value.id[0] ^= 1;
        assert_eq!(value.report(&json!({})), Err(DRIFT));
    }

    #[test]
    fn a_changed_registry_refuses_both_calls() {
        let path = std::env::current_exe().unwrap();
        let file = open(&path).unwrap();
        let value = Identity { path, id:database_id(&file).unwrap(), hash:digest(&file).unwrap(),
            file, birth:server_birth().unwrap(), registry:"0".repeat(64) };
        assert_eq!(value.report(&json!({})), Err("PREPARED_CAPABILITIES_DRIFT"));
        assert_eq!(value.capabilities(&json!({})), Err("PREPARED_CAPABILITIES_DRIFT"));
    }
}
