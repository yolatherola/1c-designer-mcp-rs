//! Request-local source protection for prepared saved readers only.
//! The complete preparation proof has already been checked on construction
//! and binding. Re-read every sealed byte before and after the database read,
//! but don't resolve each common ancestor or parse identical XML repeatedly.
use super::*;
use std::os::windows::fs::{FileExt, MetadataExt};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

const DRIFT: &str = "PREPARED_SAVED_DRIFT";

pub(super) struct Inputs {
    files: Vec<(File, String, bool)>,
    dirs: Vec<(PathBuf, File)>,
    exact: BTreeMap<PathBuf, BTreeSet<OsString>>,
}
fn folder(path: &Path) -> Check<File> {
    let f = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(3)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| DRIFT)?;
    let m = f.metadata().map_err(|_| DRIFT)?;
    need(
        m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        DRIFT,
    )?;
    Ok(f)
}
impl Inputs {
    fn open(root: &Path, pins: &Pins, strict: &[PathBuf], processes: &[String]) -> Check<Self> {
        local(root)?;
        need(processes.iter().all(|n| pins.contains_key(n)), DRIFT)?;
        let mut dirs = BTreeSet::from([root.to_owned()]);
        let mut exact: BTreeMap<PathBuf, BTreeSet<OsString>> = BTreeMap::new();
        let mut names = BTreeSet::new();
        for name in pins.keys() {
            checked_name(name)?;
            need(names.insert(name.to_lowercase()), DRIFT)?;
            let mut dir = root.to_owned();
            let mut parts = name.split('/').peekable();
            while let Some(part) = parts.next() {
                if strict.iter().any(|base| dir.starts_with(base)) {
                    exact.entry(dir.clone()).or_default().insert(part.into());
                }
                if parts.peek().is_some() {
                    dir.push(part);
                    dirs.insert(dir.clone());
                    need(dirs.len() <= 1024, DRIFT)?;
                }
            }
        }
        need(strict.iter().all(|base| exact.contains_key(base)), DRIFT)?;
        // Parents before children. Handles don't share delete. Directory
        // contents may change, so check exact names at both boundaries.
        let mut held = Vec::new();
        for path in dirs {
            let f = folder(&path)?;
            held.push((path, f));
        }
        let mut files = Vec::new();
        for (name, pin) in pins {
            let f = OpenOptions::new()
                .read(true)
                .share_mode(1)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(root.join(name))
                .map_err(|_| DRIFT)?;
            files.push((f, pin.clone(), processes.contains(name)));
        }
        Ok(Self {
            files,
            dirs: held,
            exact,
        })
    }
    pub(super) fn check(&self, root: &Path) -> Check<()> {
        local(root)?;
        for (path, dir) in &self.dirs {
            let m = dir.metadata().map_err(|_| DRIFT)?;
            need(
                m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                DRIFT,
            )?;
            if let Some(expected) = self.exact.get(path) {
                let mut left = expected.clone();
                for item in fs::read_dir(path).map_err(|_| DRIFT)? {
                    let item = item.map_err(|_| DRIFT)?;
                    need(left.remove(&item.file_name()), "SAVED_EXTRA")?;
                }
                need(left.is_empty(), "SAVED_MISSING")?;
            }
        }
        let mut total = 0;
        let mut data = Vec::new();
        for (f, pin, process) in &self.files {
            single_file(f)?;
            let m = f.metadata().map_err(|_| DRIFT)?;
            total += m.len().min(8 * M + 1);
            need(
                m.is_file() && m.len() <= 8 * M && total <= 128 * M,
                "SESSION_BUDGET",
            )?;
            data.resize(m.len() as usize, 0);
            let mut off = 0;
            while off < data.len() {
                let n = f
                    .seek_read(&mut data[off..], off as u64)
                    .map_err(|_| DRIFT)?;
                need(n > 0, DRIFT)?;
                off += n;
            }
            need(sha256(&data) == *pin, "PROFILE_DRIFT")?;
            if *process {
                // Validate the live process state from these exact pinned bytes.
                after::gone(&serde_json::from_slice(&data).map_err(|_| DRIFT)?)?;
            }
        }
        Ok(())
    }
}

impl Reader {
    pub(super) fn saved_inputs(&self, ready: &Value) -> Check<Inputs> {
        let f = &self.fixture;
        let seed = &f.seed;
        let root = &f.root;
        let stand = field(&seed.install, "stand")?;
        let mut pins = seed.assets.clone();
        extend(&mut pins, stand, ready)?;
        for (key, value) in manifest(&ready["files"], 30)? {
            need(
                pins.insert(format!("build/{stand}/baseline/{key}"), value)
                    .is_none(),
                DRIFT,
            )?;
        }
        need(
            pins.insert("install.json".into(), f.seal.clone()).is_none()
                && pins.insert(PREPARED.into(), self.pin.clone()).is_none(),
            DRIFT,
        )?;
        Inputs::open(
            root,
            &pins,
            &[seed.dir.join("seed"), seed.dir.join("baseline")],
            &STEPS.map(|step| format!("build/{stand}/{step}.json")),
        )
    }

    pub(super) fn saved_page(&self, id: &str, main: bool) -> Check<Value> {
        let f = &self.fixture;
        let seed = &f.seed;
        need(
            self.modules && seed.grants.get(id).is_some(),
            "APPLIED_SCOPE",
        )?;
        let root = &f.root;
        let ready = pin_json(&root.join(PREPARED), &self.pin)?;
        let batch = self.saved_inputs(&ready)?;
        let _dir = directory(&seed.dir.join("database"))?;
        let verify = || -> Check<()> {
            batch.check(root)?;
            idle(root, &seed.dir)?;
            if seed.install.get("metadata").is_some() {
                metadata::verify_root(&seed.dir, &ready)?;
            }
            Ok(())
        };
        let db = serde_json::from_value(ready["db"].clone()).map_err(|_| "PREPARE_ID")?;
        verify()?;
        seed.module_with_check(db, id, Some(main), |_| verify())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rechecks_content_membership_and_single_link_without_idle_locks() {
        let dir = std::env::temp_dir().join(format!(
            "saved-guard-{:032x}",
            windows::core::GUID::new().unwrap().to_u128()
        ));
        fs::create_dir(&dir).unwrap();
        let base = dir.join("seed");
        fs::create_dir(&base).unwrap();
        let item = base.join("m.bsl");
        let extra = base.join("extra.bsl");
        fs::write(&item, b"one").unwrap();
        let mut pins = BTreeMap::from([("seed/m.bsl".into(), sha256(b"one"))]);
        let open = |p: &Pins| Inputs::open(&dir, p, std::slice::from_ref(&base), &[]);
        let held = open(&pins).unwrap();
        held.check(&dir).unwrap();
        assert!(OpenOptions::new().write(true).open(&item).is_err());
        fs::write(&extra, b"x").unwrap();
        assert_eq!(held.check(&dir), Err("SAVED_EXTRA"));
        fs::remove_file(&extra).unwrap();
        drop(held);
        fs::write(&item, b"two").unwrap();
        assert_eq!(open(&pins).unwrap().check(&dir), Err("PROFILE_DRIFT"));
        fs::hard_link(&item, dir.join("link")).unwrap();
        assert_eq!(open(&pins).unwrap().check(&dir), Err("FILE_IDENTITY"));
        fs::remove_file(dir.join("link")).unwrap();
        pins.insert("seed/../m.bsl".into(), sha256(b"two"));
        assert!(open(&pins).is_err());
        fs::remove_file(item).unwrap();
        fs::remove_dir(base).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
