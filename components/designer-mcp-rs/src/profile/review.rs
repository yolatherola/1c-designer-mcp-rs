//! Synchronous file handles for one source check or closed-session review.
//! No content, hashes, process observations or directory listings are cached.
//! Never span editor I/O, a second check or the exit writer.
use super::*;
use std::{cell::RefCell, collections::BTreeMap, os::windows::fs::FileExt};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

const DRIFT: &str = "EXIT_DRIFT";
const LIMIT: usize = 2048;

struct Batch {
    root: PathBuf,
    dirs: BTreeMap<PathBuf, File>,
    files: BTreeMap<PathBuf, File>,
}

thread_local! {
    static ACTIVE: RefCell<Option<Batch>> = const { RefCell::new(None) };
}

// Scope is synchronous. Do not retain the guard across an await or dispatch
// callbacks to other threads. A nested review cannot replace its caller.
struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        ACTIVE.with(|slot| drop(slot.take()));
    }
}

pub(crate) fn scoped<T>(root: &Path, work: impl FnOnce() -> Check<T>) -> Check<T> {
    run(root, work, release)
}

fn release(file: File) -> bool {
    // SAFETY: each owning File is consumed exactly once, after its last use.
    unsafe { CloseHandle(file.into_raw_handle()) != 0 }
}

fn run<T>(
    root: &Path,
    work: impl FnOnce() -> Check<T>,
    mut close: impl FnMut(File) -> bool,
) -> Check<T> {
    local_direct(root)?;
    ACTIVE.with(|slot| {
        let mut current = slot.borrow_mut();
        need(current.is_none(), "EXIT_NESTED")?;
        *current = Some(Batch {
            root: root.to_owned(),
            dirs: BTreeMap::new(),
            files: BTreeMap::new(),
        });
        Ok(())
    })?;
    let _reset = Reset;
    let result = work();
    let batch = ACTIVE.with(|slot| slot.take()).ok_or(DRIFT)?;
    let checked = result.and_then(|out| batch.verify_names(&mut close).map(|()| out));
    // The checked result is not observable if releasing any lock failed.
    let mut closed = true;
    for file in batch
        .files
        .into_values()
        .chain(batch.dirs.into_values().rev())
    {
        closed &= close(file);
    }
    need(closed, "APPLIED_COMMON_MODULE_CLOSE_UNKNOWN")?;
    checked
}

fn within<T>(path: &Path, f: impl FnOnce(&mut Batch) -> Check<T>) -> Option<Check<T>> {
    ACTIVE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let batch = guard.as_mut()?;
        if path == batch.root || !path.starts_with(&batch.root) {
            return None;
        }
        Some(f(batch))
    })
}

pub(super) fn local_entry(path: &Path) -> Option<Check<()>> {
    within(path, |batch| {
        batch.parents(path)?;
        let attr = fs::symlink_metadata(path)
            .map_err(|_| "PROFILE_PATH")?
            .file_attributes();
        need(attr & FILE_ATTRIBUTE_REPARSE_POINT == 0, "REPARSE_POINT")
    })
}

pub(super) fn read_entry(path: &Path, max: u64) -> Option<Check<Vec<u8>>> {
    within(path, |batch| {
        if !batch.files.contains_key(path) {
            batch.parents(path)?;
            batch.capacity()?;
            let file = open(path, false)?;
            batch.files.insert(path.to_owned(), file);
        }
        let file = batch.files.get(path).ok_or(DRIFT)?;
        // open() has established the type. Check links, attributes and size
        // together on the held file, even on a repeated read with a lower cap.
        let len = single_len(file)?;
        need(len <= max, "PROFILE_SIZE")?;
        let mut data = vec![0; usize::try_from(len).map_err(|_| "PROFILE_SIZE")?];
        let mut offset = 0;
        while offset < data.len() {
            let n = file
                .seek_read(&mut data[offset..], offset as u64)
                .map_err(|_| "PROFILE_READ")?;
            need(n != 0, "PROFILE_DRIFT")?;
            offset += n;
        }
        need(single_len(file)? == len, "PROFILE_DRIFT")?;
        Ok(data)
    })
}

fn open(path: &Path, dir: bool) -> Check<File> {
    let mut options = OpenOptions::new();
    if dir {
        options
            .access_mode(FILE_LIST_DIRECTORY)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    } else {
        options
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(|_| "PROFILE_FILE")?;
    let m = file.metadata().map_err(|_| DRIFT)?;
    need(
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "REPARSE_POINT",
    )?;
    need(if dir { m.is_dir() } else { m.is_file() }, "PROFILE_SIZE")?;
    Ok(file)
}

impl Batch {
    fn capacity(&self) -> Check<()> {
        need(self.files.len() + self.dirs.len() < LIMIT, "SESSION_BUDGET")
    }

    fn parents(&mut self, path: &Path) -> Check<()> {
        let tail = path.strip_prefix(&self.root).map_err(|_| "LOCAL_PATH")?;
        need(tail.components().all(|part|
            matches!(part, Component::Normal(n) if n.to_str().is_some_and(|s| !s.contains(':') && !s.ends_with(['.', ' '])))),
            "LOCAL_PATH")?;
        let mut dir = self.root.clone();
        let parent = tail.parent().ok_or("LOCAL_PATH")?;
        for next in std::iter::once(None).chain(parent.components().map(Some)) {
            if let Some(part) = next {
                dir.push(part);
            }
            if !self.dirs.contains_key(&dir) {
                self.capacity()?;
                self.dirs.insert(dir.clone(), open(&dir, true)?);
            }
            let m = self.dirs[&dir].metadata().map_err(|_| DRIFT)?;
            need(
                m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                DRIFT,
            )?;
        }
        Ok(())
    }

    fn verify_names(&self, close: &mut impl FnMut(File) -> bool) -> Check<()> {
        local_direct(&self.root)?;
        // Re-resolve every name from the pinned root, parents before children.
        for (dir, map) in [(true, &self.dirs), (false, &self.files)] {
            for (path, held) in map {
                let current = open(path, dir)?;
                let identity = (|| {
                    if !dir {
                        single_file(&current)?;
                    }
                    need(
                        crate::session::database_id(held)? == crate::session::database_id(&current)?,
                        DRIFT,
                    )
                })();
                need(close(current), "APPLIED_COMMON_MODULE_CLOSE_UNKNOWN")?;
                identity?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(run: impl FnOnce(&Path, &Path)) {
        let root = std::env::temp_dir().join(format!(
            "proof-{:032x}",
            windows::core::GUID::new().unwrap().to_u128()
        ));
        fs::create_dir(&root).unwrap();
        let dir = root.join("evidence");
        fs::create_dir(&dir).unwrap();
        let path = dir.join("proof.json");
        fs::write(&path, b"one").unwrap();
        run(&root, &path);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn live_sources_resist_competing_writes_and_renames_until_return() {
        fixture(|root, path| {
            let parent = path.parent().unwrap();
            let alternate = root.join("alternate");
            let moved = root.join("moved");
            fs::write(&alternate, b"two").unwrap();
            scoped(root, || {
                pinned(path, &hash(b"one"), 3)?;
                std::thread::scope(|s| {
                    s.spawn(|| {
                        assert!(fs::write(path, b"two").is_err());
                        assert!(fs::rename(&alternate, path).is_err());
                        assert!(fs::rename(parent, &moved).is_err());
                    })
                    .join()
                    .unwrap()
                });
                pinned(path, &hash(b"one"), 3)?;
                Ok(())
            })
            .unwrap();
            fs::rename(parent, &moved).unwrap();
            fs::rename(&moved, parent).unwrap();
            fs::rename(&alternate, path).unwrap();
            assert_eq!(scoped(root, || pinned(path, &hash(b"one"), 3)), Err("PROFILE_DRIFT"));
        });
    }

    #[test]
    fn live_sources_reject_parent_substitution_at_final_check() {
        fixture(|root, path| {
            let other = root.join("other");
            fs::create_dir(&other).unwrap();
            let result = scoped(root, || {
                bounded(path, 3)?;
                ACTIVE.with(|s| {
                    s.borrow_mut()
                        .as_mut()
                        .unwrap()
                        .dirs
                        .insert(path.parent().unwrap().to_owned(), open(&other, true).unwrap());
                });
                Ok(())
            });
            assert_eq!(result, Err(DRIFT));
            fs::remove_dir(other).unwrap();
        });
    }

    #[test]
    fn live_sources_never_reuse_the_previous_directory_listing() {
        fixture(|root, path| {
            let dir = path.parent().unwrap();
            let pins = BTreeMap::from([("proof.json".to_string(), hash(b"one"))]);
            let extra = dir.join("extra");
            let verify = || crate::session::exact_files(dir, &pins);
            scoped(root, verify).unwrap();
            fs::write(&extra, b"new").unwrap();
            assert_eq!(scoped(root, verify), Err("SAVED_EXTRA"));
            fs::remove_file(extra).unwrap();
            scoped(root, verify).unwrap();
        });
    }

    #[test]
    fn live_sources_surface_close_failure_and_release_remaining_handles() {
        fixture(|root, path| {
            // Report one failure after actually closing the handle. Test both
            // re-opened names and the original locks, including a failed read.
            for (fail, drift, expected) in [(1, false, 4), (4, false, 6), (1, true, 3)] {
                let mut count = 0;
                let result = run(
                    root,
                    || pinned(path, &hash(if drift { b"two" } else { b"one" }), 3),
                    |file| {
                        assert!(release(file));
                        count += 1;
                        count != fail
                    },
                );
                assert_eq!(result, Err("APPLIED_COMMON_MODULE_CLOSE_UNKNOWN"));
                assert_eq!(count, expected);
                fs::write(path, b"one").unwrap();
            }
        });
    }

    #[test]
    fn repeated_reads_reapply_budget_pin_and_membership() {
        fixture(|root, path| {
            let pin = hash(b"one");
            let dir = path.parent().unwrap();
            let pins = BTreeMap::from([("proof.json".to_string(), pin.clone())]);
            scoped(root, || {
                crate::session::exact_files(dir, &pins)?;
                assert_eq!(pinned(path, &pin, 3)?, b"one");
                assert_eq!(bounded(path, 2), Err("PROFILE_SIZE"));
                assert_eq!(pinned(path, &hash(b"two"), 3), Err("PROFILE_DRIFT"));
                assert_eq!(
                    bounded(&dir.join("../evidence/proof.json"), 3),
                    Err("LOCAL_PATH")
                );
                assert_eq!(bounded(&dir.join("proof.json:other"), 3), Err("LOCAL_PATH"));
                assert!(fs::write(path, b"two").is_err());
                assert!(fs::rename(path, dir.join("replacement")).is_err());
                assert!(fs::rename(dir, root.join("other")).is_err());
                let extra = dir.join("unexpected");
                fs::write(&extra, b"x").unwrap();
                assert_eq!(crate::session::exact_files(dir, &pins), Err("SAVED_EXTRA"));
                fs::remove_file(extra).unwrap();
                ACTIVE.with(|s| assert_eq!(s.borrow().as_ref().unwrap().files.len(), 1));
                Ok(())
            })
            .unwrap();
            fs::write(path, b"two").unwrap();
            assert_eq!(scoped(root, || pinned(path, &pin, 3)), Err("PROFILE_DRIFT"));
            assert_eq!(scoped(root, || bounded(path, 3)).unwrap(), b"two");
        })
    }

    #[test]
    fn conflict_link_and_unwind_release_everything() {
        fixture(|root, path| {
            let writer = OpenOptions::new().write(true).open(path).unwrap();
            assert_eq!(scoped(root, || bounded(path, 3)), Err("PROFILE_FILE"));
            drop(writer);
            let link = root.join("link");
            fs::hard_link(path, &link).unwrap();
            assert_eq!(scoped(root, || bounded(path, 3)), Err("FILE_IDENTITY"));
            fs::remove_file(&link).unwrap();
            let interrupted = std::panic::catch_unwind(|| {
                scoped(root, || -> Check<()> {
                    bounded(path, 3)?;
                    assert_eq!(scoped(root, || Ok(())), Err("EXIT_NESTED"));
                    panic!("interrupted read");
                })
            });
            assert!(interrupted.is_err());
            fs::write(path, b"two").unwrap();
            assert_eq!(scoped(root, || bounded(path, 3)).unwrap(), b"two");
        });
    }

    #[test]
    fn same_bytes_cannot_replace_the_original_physical_file() {
        fixture(|root, path| {
            let other = root.join("copy.json");
            fs::copy(path, &other).unwrap();
            let result = scoped(root, || {
                bounded(path, 3)?;
                ACTIVE.with(|s| {
                    s.borrow_mut()
                        .as_mut()
                        .unwrap()
                        .files
                        .insert(path.to_owned(), open(&other, false).unwrap());
                });
                Ok(())
            });
            assert_eq!(result, Err(DRIFT));
            fs::remove_file(other).unwrap();
        });
    }

    #[test]
    fn outside_paths_and_other_threads_do_not_join_a_review() {
        fixture(|root, path| {
            fixture(|_, external| {
                scoped(root, || {
                    bounded(external, 3)?;
                    fs::write(external, b"two").unwrap();
                    bounded(path, 3)?;
                    std::thread::scope(|s| {
                        s.spawn(|| {
                            assert!(read_entry(path, 3).is_none());
                            assert_eq!(bounded(path, 3).unwrap(), b"one");
                        })
                        .join()
                        .unwrap()
                    });
                    assert_eq!(bounded(external, 3)?, b"two");
                    Ok(())
                })
                .unwrap();
            })
        })
    }
}
