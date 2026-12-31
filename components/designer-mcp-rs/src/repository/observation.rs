//! One read-only sample for an artificial editor. The controller seals the
//! profile before launch. The open database is queried for file identity only.
//! Even matching samples neither prove uninterrupted ownership nor permit writes.
use super::*;
use crate::{owner, platform, storage::hash};
use std::fs::File;
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Profile {
    root: PathBuf,
    owner_sha256: String,
    lab_sha256: String,
    platform_exe: PathBuf,
    database_id: [u64; 2],
    repository_id: [u64; 2],
    binding: repository::Binding,
    target: Target,
}

struct Live<'a> {
    process: &'a str,
    baseline: &'a str,
}

fn options(args: &[OsString]) -> Check<(&Path, &str, Option<Live<'_>>)> {
    need(
        matches!(args.len(), 4 | 8)
            && args[0] == "--observe-editor-capture" && args[2] == "--sha256",
        "OBSERVATION_OPTIONS",
    )?;
    let pin = |i: usize| {
        args[i].to_str().filter(|s| hex(s, 64)).ok_or("OBSERVATION_PIN")
    };
    let live = if args.len() == 8 {
        need(
            args[4] == "--process-sha256" && args[6] == "--baseline-sha256",
            "OBSERVATION_OPTIONS",
        )?;
        Some(Live { process: pin(5)?, baseline: pin(7)? })
    } else {
        None
    };
    Ok((Path::new(&args[1]), pin(3)?, live))
}

fn open(path: &Path, active: bool, database: bool) -> Check<File> {
    local(path)?;
    let mut options = OpenOptions::new();
    if active && database {
        options.access_mode(0);
    } else {
        options.read(true);
    }
    options
        .share_mode(if active { FILE_SHARE_READ | FILE_SHARE_WRITE } else { 0 })
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| "OBSERVATION_BUSY")
}

fn correlate(profile: &str, record: &str, baseline: Option<&str>) -> Check<String> {
    need(hex(profile, 64) && hex(record, 64), "OBSERVATION_HASH")?;
    let current = hash(format!("capture-v1/{profile}/{record}").as_bytes());
    need(baseline.is_none_or(|b| b == current), "EDITOR_CAPTURE_DRIFT")?;
    Ok(current)
}

impl Profile {
    fn check(&self) -> Check<()> {
        let root = &self.root;
        local(root)?;
        let owner = checked(&root.join("owner.json"), &self.owner_sha256)?;
        let lab = checked(&root.join("lab.json"), &self.lab_sha256)?;
        let t = &self.target;
        need(
            root.file_name().and_then(|s| s.to_str())
                .is_some_and(|s| owner::component(s, "owned-existing-designer-"))
                && owner["artificial"] == true
                && owner["root"] == json!(root)
                && owner["database"] == json!(root.join("database"))
                && lab["exe"] == json!(self.platform_exe)
                && self.database_id != self.repository_id
                && uuid(&t.object_uuid) && uuid(&t.class_uuid)
                && t.object_uuid != t.class_uuid && (1..=9999999999).contains(&t.version),
            "OBSERVATION_PROFILE",
        )?;
        for name in ["review.json", "phase-in-progress", "phase-in-progress.json", "retained.json"] {
            owner::no_file(&root.join(name))?;
        }
        Ok(())
    }

    fn sample(&self, active: bool) -> Check<Value> {
        let db_path = self.root.join("database/1Cv8.1CD");
        let index = self.root.join("repository/1cv8ddb.1CD");
        with_held(open(&db_path, active, true)?, |db| {
            need(database_id(db)? == self.database_id, "OBSERVATION_DATABASE")?;
            with_held(open(&index, active, false)?, |repo| {
                need(database_id(repo)? == self.repository_id, "OBSERVATION_REPOSITORY")?;
                let db_read = if active { Value::Null } else { self.binding.confirm_client(db)? };
                let mut sample = self.binding.observe(repo, &self.target)?;
                sample["databaseRead"] = db_read;
                Ok(sample)
            })
        })
    }
}

pub(crate) fn run(args: &[OsString]) -> Check<Value> {
    let (path, pin, live) = options(args)?;
    let cfg: Profile = serde_json::from_slice(&pinned(path, pin, 65536)?)
        .map_err(|_| "OBSERVATION_PROFILE")?;
    cfg.check()?;
    platform::pilot_image(&cfg.platform_exe)?;
    let process_path = cfg.root.join("process.json");
    let process = if let Some(ref live) = live {
        let info = checked(&process_path, live.process)?;
        let pid = info["pid"].as_u64().and_then(|n| u32::try_from(n).ok())
            .ok_or("OBSERVATION_PID")?;
        let birth = info["birth"].as_str().ok_or("OBSERVATION_BIRTH")?;
        let p = owner::Process::open(pid, birth, Some(&cfg.platform_exe))?;
        p.verify()?;
        Some(p)
    } else {
        None
    };
    let mut result = cfg.sample(live.is_some())?;
    cfg.check()?;
    pinned(path, pin, 65536)?;
    if let (Some(p), Some(live)) = (process, &live) {
        checked(&process_path, live.process)?;
        p.verify()?;
    }
    let record = result["recordSha256"].as_str().ok_or("OBSERVATION_HASH")?;
    result["sampleSha256"] = correlate(pin, record, live.as_ref().map(|l| l.baseline))?.into();
    result["processSha256"] = json!(live.map(|l| l.process));
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn record_or_profile_drift_blocks_correlation() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let base = correlate(&a, &b, None).unwrap();
        assert_eq!(correlate(&a, &b, Some(&base)).unwrap(), base);
        assert!(correlate(&b, &b, Some(&base)).is_err());
        assert!(correlate(&a, &a, Some(&base)).is_err());
        assert!(correlate(&a, "", None).is_err());
    }

    #[test]
    fn live_needs_both_controller_pins_and_no_other_options() {
        let pin = "a".repeat(64);
        let mut a = ["--observe-editor-capture", "file", "--sha256", &pin,
            "--process-sha256", &pin, "--baseline-sha256", &pin].map(OsString::from);
        assert!(options(&a).unwrap().2.is_some());
        assert!(options(&a[..4]).unwrap().2.is_none());
        for len in [0, 1, 2, 3, 5, 6, 7] {
            assert!(options(&a[..len]).is_err());
        }
        a[4] = "--write".into();
        assert!(options(&a).is_err());
    }
}
