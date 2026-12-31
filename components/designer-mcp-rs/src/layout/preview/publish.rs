//! Publish a complete file in the granted directory. Keep source and
//! directory handles open until the artifact is verified. Never replace.
use super::*;
use crate::{profile::single_file, session::prepare::directory};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    sync::atomic::{AtomicU64, Ordering},
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
    FILE_RENAME_INFO, FileDispositionInfo, FileRenameInfo, SetFileInformationByHandle,
};
const DIR: &str = "FORM_PREVIEW_DIRECTORY_REJECTED";
const ART: &str = "FORM_PREVIEW_ARTIFACT_REJECTED";
static SEQ: AtomicU64 = AtomicU64::new(0);

pub(in crate::layout) struct Directory {
    path: PathBuf,
    _locks: Vec<File>,
}
fn lock_dirs(dir: &Path) -> Check<Vec<File>> {
    local(dir)?;
    let mut locks = Vec::new();
    for ancestor in dir
        .ancestors()
        .filter(|a| a.parent().is_some())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        locks.push(directory(ancestor)?);
    }
    need(!locks.is_empty(), DIR)?;
    Ok(locks)
}
fn protect(inputs: &[(&Path, &str)]) -> Check<Vec<File>> {
    let mut locks = Vec::new();
    for &(path, digest) in inputs {
        locks.extend(lock_dirs(path.parent().ok_or(DRIFT)?)?);
        local(path)?;
        let file = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|_| DRIFT)?;
        single_file(&file)?;
        pinned(path, digest, SIZE)?;
        locks.push(file);
    }
    Ok(locks)
}
fn verify(target: &Path, data: &[u8]) -> Check<()> {
    let bytes = bounded(target, data.len() as u64).map_err(|_| ART)?;
    need(bytes == data, ART)
}
struct Staging(File);
impl Staging {
    fn install(self, target: &Path) -> Check<()> {
        let name = target
            .to_str()
            .ok_or(ART)?
            .replace('/', "\\")
            .encode_utf16()
            .collect::<Vec<_>>();
        let count = name.len() * 2;
        let size = size_of::<FILE_RENAME_INFO>() + count;
        // The extra tail stores the UTF-16 destination. Zeroed flags forbid
        // replacement. Rename the held file, never re-open a temporary name.
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: storage is pointer-aligned and includes the entire tail.
        // FileNameLength is measured in bytes. Both handles stay live.
        let ok = unsafe {
            (*info).FileNameLength = count as u32;
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                std::ptr::addr_of_mut!((*info).FileName).cast(),
                name.len(),
            );
            SetFileInformationByHandle(
                self.0.as_raw_handle(),
                FileRenameInfo,
                info.cast(),
                size as u32,
            )
        };
        if ok == 0 {
            self.discard()?;
        }
        Ok(())
    }
    fn discard(&self) -> Check<()> {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: only the newly created, unpublished file is marked. No
        // path-based cleanup can delete another writer's artifact.
        let ok = unsafe {
            SetFileInformationByHandle(
                self.0.as_raw_handle(),
                FileDispositionInfo,
                std::ptr::from_ref(&info).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        need(ok != 0, ART)
    }
}
impl Directory {
    pub(in crate::layout) fn open(path: PathBuf) -> Check<Self> {
        let locks = lock_dirs(&path).map_err(|_| DIR)?;
        Ok(Self {
            path,
            _locks: locks,
        })
    }
    pub(super) fn publish(
        &self,
        data: &[u8],
        digest: &str,
        inputs: &[(&Path, &str)],
    ) -> Check<PathBuf> {
        need(data.len() <= SIZE as usize, LARGE)?;
        need(hex(digest, 64) && sha256(data) == digest, ART)?;
        let _inputs = protect(inputs).map_err(|_| DRIFT)?;
        local(&self.path).map_err(|_| DIR)?;
        let target = self.path.join(format!("{digest}.html"));
        match fs::symlink_metadata(&target) {
            Ok(_) => {
                verify(&target, data)?;
                return Ok(target);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err(ART),
        }
        let tmp = self.path.join(format!(
            ".{}-{}-{}.tmp",
            &digest[..16],
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let file = OpenOptions::new()
            .access_mode(FILE_GENERIC_WRITE | DELETE)
            .write(true)
            .share_mode(1)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(tmp)
            .map_err(|_| ART)?;
        let mut staged = Staging(file);
        if single_file(&staged.0).is_err()
            || staged
                .0
                .write_all(data)
                .and_then(|_| staged.0.sync_all())
                .is_err()
        {
            staged.discard()?;
            return Err(ART);
        }
        staged.install(&target)?;
        // An identical concurrent writer may already have published it.
        verify(&target, data)?;
        Ok(target)
    }
}
