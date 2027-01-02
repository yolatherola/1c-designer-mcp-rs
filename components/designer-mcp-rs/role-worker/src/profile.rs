//! Single-use process. Redirect only this worker's HKCU and attest both shell APIs.
use crate::{Result, mark, need};
use std::{
    path::Path,
    process,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        System::{Com::CoTaskMemFree, Registry::*},
        UI::Shell::{
            FOLDERID_LocalAppData, FOLDERID_RoamingAppData, SHFlushSFCache, SHGetFolderPathW,
            SHGetKnownFolderPath,
        },
    },
    core::GUID,
};

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn set(key: HKEY, name: &str, value: &str, ty: u32) -> Result<()> {
    let v = w(value);
    need(
        unsafe {
            RegSetValueExW(
                key,
                w(name).as_ptr(),
                0,
                ty,
                v.as_ptr().cast(),
                (v.len() * 2) as u32,
            )
        } == 0,
        "PROFILE_VALUE",
    )
}
fn matches_key(key: HKEY, name: &str, expected: &str) -> bool {
    let mut buffer = [0u16; 128];
    let mut bytes = 256;
    let mut ty = 0;
    let code = unsafe {
        RegQueryValueExW(
            key,
            w(name).as_ptr(),
            null(),
            &mut ty,
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    code == 0
        && ty == REG_SZ
        && bytes <= 256
        && bytes % 2 == 0
        && buffer[..bytes as usize / 2] == w(expected)
}
fn create(key: HKEY, name: &str) -> Result<HKEY> {
    let mut child = null_mut();
    let mut disposition = 0;
    let rc = unsafe {
        RegCreateKeyExW(
            key,
            w(name).as_ptr(),
            0,
            null(),
            REG_OPTION_VOLATILE,
            KEY_ALL_ACCESS,
            null(),
            &mut child,
            &mut disposition,
        )
    };
    need(rc == 0, "PROFILE_CREATE")?;
    if disposition != REG_CREATED_NEW_KEY {
        unsafe { RegCloseKey(child) };
        return Err("PROFILE_EXISTS");
    }
    Ok(child)
}
fn folders(key: HKEY, roam: &str, local: &str, expand: bool) -> Result<()> {
    let leaf = if expand {
        "User Shell Folders"
    } else {
        "Shell Folders"
    };
    let path = format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\{leaf}");
    let sub = create(key, &path)?;
    let result = (|| {
        let ty = if expand { REG_EXPAND_SZ } else { REG_SZ };
        set(sub, "AppData", roam, ty)?;
        set(sub, "Local AppData", local, ty)?;
        if expand {
            set(sub, "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}", roam, ty)?;
            set(sub, "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}", local, ty)?;
        }
        Ok(())
    })();
    need(unsafe { RegCloseKey(sub) } == 0, "PROFILE_SUB_CLOSE")?;
    result
}
fn attest(folder: &GUID, id: i32, expected: &str) -> Result<()> {
    let mut value = null_mut();
    let hr = unsafe { SHGetKnownFolderPath(folder, 0, null_mut(), &mut value) };
    need(hr >= 0 && !value.is_null(), "PROFILE_KNOWN_API")?;
    // The shell allocates a terminated PWSTR on success.
    let actual = unsafe { windows::core::PCWSTR(value).to_string() };
    unsafe { CoTaskMemFree(value.cast()) };
    need(
        actual.ok().as_deref() == Some(expected),
        "PROFILE_KNOWN_PATH",
    )?;
    let mut buf = [0u16; 260];
    need(
        unsafe { SHGetFolderPathW(null_mut(), id, null_mut(), 0, buf.as_mut_ptr()) } >= 0
            && buf.starts_with(&w(expected)),
        "PROFILE_LEGACY_PATH",
    )
}

struct View {
    original: HKEY,
    private: HKEY,
    key: String,
    nonce: String,
    mapped: bool,
    closed: bool,
}
impl View {
    fn start(&mut self, roaming: &str, local: &str) -> Result<()> {
        need(
            unsafe { RegOpenCurrentUser(KEY_ALL_ACCESS, &mut self.original) } == 0,
            "PROFILE_OPEN",
        )?;
        self.private = create(self.original, &self.key)?;
        set(self.private, "DesignerMcpOwnerNonce", &self.nonce, REG_SZ)?;
        set(
            self.private,
            "DesignerMcpOwnerPid",
            &process::id().to_string(),
            REG_SZ,
        )?;
        folders(self.private, roaming, local, true)?;
        folders(self.private, roaming, local, false)?;
        need(
            unsafe { RegOverridePredefKey(HKEY_CURRENT_USER, self.private) } == 0,
            "PROFILE_MAP",
        )?;
        self.mapped = true;
        unsafe { SHFlushSFCache() };
        attest(&FOLDERID_RoamingAppData, 0x1a, roaming)?;
        attest(&FOLDERID_LocalAppData, 0x1c, local)
    }
    fn close(&mut self) -> Result<()> {
        if self.closed {
            return Err("PROFILE_DOUBLE_CLOSE");
        }
        self.closed = true;
        let mut ok = true;
        if self.mapped {
            need(
                unsafe { RegOverridePredefKey(HKEY_CURRENT_USER, null_mut()) } == 0,
                "PROFILE_RESTORE",
            )?;
            self.mapped = false;
            unsafe { SHFlushSFCache() };
        }
        if !self.private.is_null() {
            // The key name and both markers are generated by this process, never read from a job.
            let name = w(&self.key);
            ok &= matches_key(self.private, "DesignerMcpOwnerNonce", &self.nonce)
                && matches_key(
                    self.private,
                    "DesignerMcpOwnerPid",
                    &process::id().to_string(),
                )
                && unsafe { RegDeleteTreeW(self.original, name.as_ptr()) } == 0;
            ok &= unsafe { RegCloseKey(self.private) } == 0;
            let mut remains = null_mut();
            let rc =
                unsafe { RegOpenKeyExW(self.original, name.as_ptr(), 0, KEY_READ, &mut remains) };
            ok &= rc == 2;
            if rc == 0 {
                unsafe { RegCloseKey(remains) };
            }
        }
        if !self.original.is_null() {
            ok &= unsafe { RegCloseKey(self.original) } == 0;
        }
        need(ok, "PROFILE_CLOSURE_UNVERIFIED")
    }
}
impl Drop for View {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.close();
        }
    }
}
pub fn run<T>(root: &Path, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let nonce = windows::core::GUID::new()
        .map_err(|_| "PROFILE_NONCE")?
        .to_u128();
    let nonce = format!("{nonce:032x}");
    let key = format!(
        r"Software\1CDesignerMcp.OwnedFileDbProfile.{}.{nonce}",
        process::id()
    );
    let mut view = View {
        original: null_mut(),
        private: null_mut(),
        key,
        nonce,
        mapped: false,
        closed: false,
    };
    mark(root, "profile-intent", &view.nonce)?;
    let roaming = std::env::var("APPDATA").map_err(|_| "PROFILE_ENV")?;
    let local = std::env::var("LOCALAPPDATA").map_err(|_| "PROFILE_ENV")?;
    let result = view.start(&roaming, &local).and_then(|_| {
        mark(root, "profile-verified", &view.nonce)?;
        f()
    });
    view.close()?;
    mark(root, "profile-closed", &view.nonce)?;
    result
}
