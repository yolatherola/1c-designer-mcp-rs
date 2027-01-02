//! Local .1859 x64 qualification. No process attachment, activation, UI, or writes.
//! Called synchronously by the qualified owner, never from a network request.
#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
compile_error!("The 1C 8.3.27.1859 form reader requires Windows x64");

use sha2::{Digest,Sha256};
use std::{ffi::c_void, path::PathBuf, ptr::NonNull};
use windows_sys::Win32::System::{
    LibraryLoader::{GetModuleFileNameW, GetModuleHandleW, GetProcAddress},
    Threading::{GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, GetProcessTimes},
};
use windows_sys::Win32::Foundation::FILETIME;

pub const BUILD: [u16;4] = [8,3,27,1859];
pub const EXE: &str = "4b8f077912626359cf943a85b2fe3fe4bd088d1a512a904db2994e883c25083d";
pub const CORE: &str = "7c34a3f8dba124113238573761fa81eb77eba37f4bfe10eb14c2abb11a249864";
const SERIALIZE: &std::ffi::CStr = c"?save@TextManager@core@@QEAA_NAEAV?$BasicString@_S$0A@$0A@Vallocator@std@@@ale@@@Z";
const MODIFIED: &std::ffi::CStr = c"?isModified@TextManager@core@@QEAA_NXZ";
const CONFIG: u128 = 0x3328663e_b799_5b56_b8ef_7d8f0445d00f;
const PARENT: u128 = 0x11554ecd_544a_53ef_9e7a_f3694348c457;
const FORM: u128 = 0x6837d1d0_041c_5f01_aa54_f7465ac553b8;
const PROPERTY: u128 = 0x32e087ab_1491_49b6_aba7_43571b41ac2b;
const LIMIT: usize = 524288;
type Check<T> = Result<T, &'static str>;

mod sealed { pub trait Verified { fn retire(&mut self); } }
mod selection;
pub use selection::{Active, ActiveOwner, Source};

// The IDs below are UUIDs in display order. Owner must derive the chain from
// the selected document, not from captions, names, profiles or XML.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    pub pid: u32, pub birth: u64, pub thread: u32,
    pub version: [u16;4], pub lease: [u8;32], pub database: [u8;32],
    pub config: u128, pub parent: u128, pub form: u128, pub property: u128,
    pub revision: u64, pub document: u64, pub buffer: u64,
    pub dirty: bool, pub artificial: bool, pub pending: bool,
}
impl Selection {
    fn check(&self) -> Check<()> {
        if self.version != BUILD || !self.artificial || self.pending ||
           self.database == [0;32] || self.lease == [0;32] ||
           self.revision == 0 || self.document == 0 || self.buffer == 0 ||
           self.pid == 0 || self.thread == 0 || self.birth == 0 {
            return Err("OWNER")
        }
        if (self.config,self.parent,self.form,self.property) != (CONFIG,PARENT,FORM,PROPERTY) {
            return Err("SELECTION")
        }
        Ok(())
    }
}

pub struct Snapshot {
    pub selection: Selection,
    pub text: String,
    pub sha256: [u8;32],
}

// Borrowed 24-byte BasicString only. No allocator crossing: the owner creates
// two empty platform strings and destroys them in its own scope, even on error.
#[repr(C, align(8))]
pub struct Scratch([u64;3]);
const _: () = assert!(size_of::<Scratch>()==24);

impl Scratch {
    fn empty(&self) -> bool {
        self.0[0] as u16 == 0 && self.0[2] >> 48 == 11
    }

    // SAFETY: a live platform string owned by the caller for the entire call.
    unsafe fn copy(&self) -> Check<String> {
        let tag = self.0[2] >> 48;
        let (p, len) = if tag <= 11 {
            (self.0.as_ptr().cast::<u16>(), 11-tag as usize)
        } else {
            let n = self.0[1] as usize;
            let cap = self.0[2] & 0x7fff_ffff_ffff_ffff;
            let addr = self.0[0] as usize;
            if tag & 0x8000 == 0 || n > LIMIT || n as u64 > cap || addr == 0 ||
               addr % 4 != 0 || addr.checked_add(6 + n * 2).is_none() {
                return Err("STRING_LAYOUT")
            }
            // The first four bytes are the platform's reference counter.
            (std::ptr::with_exposed_provenance::<u16>(addr+4), n)
        };
        let units = unsafe { std::slice::from_raw_parts(p, len+1) };
        if units[len] != 0 || units[..len].contains(&0) { return Err("STRING_LENGTH") }
        String::from_utf16(&units[..len]).map_err(|_| "UTF16")
    }
}

type Serialize = unsafe extern "system" fn(*mut c_void, *mut Scratch) -> u8;
type Modified = unsafe extern "system" fn(*mut c_void) -> u8;
struct Api { serialize: Serialize, modified: Modified }

fn path(handle: *mut c_void) -> Check<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut name = vec![0u16;32768];
    let len = unsafe { GetModuleFileNameW(handle, name.as_mut_ptr(), name.len() as u32) } as usize;
    if len == 0 || len >= name.len() { return Err("IMAGE") }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&name[..len])))
}

fn verify_image(path: &std::path::Path, pin: &str) -> Check<()> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|_| "IMAGE")?;
    let mut bytes = vec![];
    file.take(32 << 20).read_to_end(&mut bytes).map_err(|_| "IMAGE")?;
    if format!("{:x}",Sha256::digest(&bytes)) != pin { return Err("IMAGE_PIN") }
    Ok(())
}

fn process(s: Selection) -> Check<()> {
    unsafe {
        let mut start = FILETIME::default();
        let mut end = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        if s.pid != GetCurrentProcessId() || s.thread != GetCurrentThreadId() ||
           GetProcessTimes(GetCurrentProcess(), &mut start, &mut end, &mut kernel, &mut user) == 0 ||
           s.birth != ((start.dwHighDateTime as u64) << 32 | start.dwLowDateTime as u64) {
            return Err("PROCESS")
        }
    }
    Ok(())
}

fn api(bin: &std::path::Path, grant: Selection) -> Check<Api> {
    grant.check()?;
    process(grant)?;
    let exe = path(std::ptr::null_mut())?;
    if !bin.is_absolute() || exe != bin.join("1cv8.exe") { return Err("DESIGNER") }
    verify_image(&exe, EXE)?;
    let name: Vec<_> = "core83.dll\0".encode_utf16().collect();
    let core = unsafe { GetModuleHandleW(name.as_ptr()) };
    if core.is_null() || path(core)? != bin.join("core83.dll") { return Err("CORE") }
    verify_image(&bin.join("core83.dll"), CORE)?;
    // Only the two typed, read-only exports in the already loaded pinned DLL.
    unsafe {
        let save = GetProcAddress(core, SERIALIZE.as_ptr().cast()).ok_or("TEXT_API")?;
        let modified = GetProcAddress(core, MODIFIED.as_ptr().cast()).ok_or("TEXT_API")?;
        Ok(Api { serialize: std::mem::transmute::<_,Serialize>(save), modified: std::mem::transmute::<_,Modified>(modified) })
    }
}

/// # Safety
/// Implement only inside the authorized isolated FileDB owner. Supply fresh
/// selection evidence, validate the original ownership seal, ensure no unknown
/// operation, and hold the document and its text manager on the editor thread.
/// The pointer must be the selected form's TextManager, not an ITextManager.
/// Never derive pointers from untrusted input or a different process.
pub unsafe trait Owner: sealed::Verified {
    fn current(&mut self) -> Check<(Selection, NonNull<c_void>)>;
}

/// # Safety
/// Supply two distinct initialized, empty, platform-owned BasicString objects
/// in fully initialized storage (zero the backing storage before construction)
/// and a live owner as described above. All object lifetimes must span this call.
/// The qualified bin and grant are pinned independently by the owner at launch.
pub unsafe fn read_form(owner: &mut impl Owner, bin: &std::path::Path, grant: Selection,
                        scratch: &mut [Scratch;2]) -> Check<Snapshot> {
    let platform = api(bin, grant).inspect_err(|_| owner.retire())?;
    unsafe { capture(owner, grant, scratch, &platform) }
}

unsafe fn capture(owner: &mut impl Owner, grant: Selection, scratch: &mut [Scratch;2], api: &Api) -> Check<Snapshot> {
    // Never recover from a broken read by silently sampling the same binding.
    unsafe { capture_pair(owner, grant, scratch, api) }.inspect_err(|_| owner.retire())
}

unsafe fn capture_pair(owner: &mut impl Owner, grant: Selection, scratch: &mut [Scratch;2], api: &Api) -> Check<Snapshot> {
    grant.check()?;
    process(grant)?;
    if !scratch.iter().all(Scratch::empty) { return Err("SCRATCH") }
    let mut active = None;
    let mut check = |owner: &mut dyn Owner| -> Check<NonNull<c_void>> {
        let (seen, ptr) = owner.current()?;
        if seen != grant || active.is_some_and(|p| p!=ptr) { return Err("SELECTION_DRIFT") }
        if unsafe { (api.modified)(ptr.as_ptr()) } != u8::from(grant.dirty) { return Err("DIRTY_DRIFT") }
        active = Some(ptr);
        Ok(ptr)
    };
    let mut text = None;
    for dst in scratch {
        let manager = check(owner)?;
        if unsafe { (api.serialize)(manager.as_ptr(), dst) } != 1 { return Err("READ") }
        let current = unsafe { dst.copy()? };
        check(owner)?;
        if text.as_ref().is_some_and(|old| old != &current) { return Err("TEXT_DRIFT") }
        text = Some(current);
    }
    let text = text.ok_or("READ")?;
    Ok(Snapshot { selection:grant, sha256:Sha256::digest(text.as_bytes()).into(), text })
}

#[cfg(test)]
#[path="reader_tests.rs"]
mod tests;
