//! Optional local bundle only. A fixed directory name is reserved once.
//! Verification never creates, repairs or removes an entry.
use super::{DRIFT, PROFILE, Package, Profile, SIZE, batch::Target, locked};
use crate::{
    profile::{hex, local, single_file},
    resource::{Check, need},
    session::prepare::directory,
};
use designer_mcp::sha256;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::Write,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

const EXISTS: &str = "TEMPLATE_DESTINATION_UNAVAILABLE";
const REVIEW: &str = "TEMPLATE_BUNDLE_MISMATCH";
const UNKNOWN: &str = "TEMPLATE_BUNDLE_OUTCOME_UNKNOWN";

#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Grant {
    directory: PathBuf,
    change_id: String,
}

pub(super) struct Destination {
    root: PathBuf,
    pub change: String,
    pub review: bool,
    attempted: AtomicBool,
    _held: Vec<File>,
}

pub(super) fn protect(dirs: &mut BTreeSet<PathBuf>, path: &Path) -> Check<()> {
    local(path)?;
    for item in path.ancestors().filter(|a| a.parent().is_some()) {
        dirs.insert(item.to_owned());
    }
    Ok(())
}

pub(super) fn lock_inputs(profile: &Path, list: &[Profile]) -> Check<Vec<File>> {
    let mut dirs = BTreeSet::new();
    let collect = || -> Check<Vec<File>> {
        protect(&mut dirs, profile.parent().ok_or(DRIFT)?)?;
        for entry in list {
            let item = Target::parse(&entry.object_name)?;
            for base in [&entry.source_root, &entry.saved_root] {
                protect(&mut dirs, &base.join(&item.base).join("Ext"))?;
            }
        }
        dirs.into_iter().map(|dir| directory(&dir)).collect()
    };
    collect().map_err(|_| DRIFT)
}

fn canonical(path: &Path) -> Check<PathBuf> {
    let full = path.canonicalize().map_err(|_| PROFILE)?;
    Ok(PathBuf::from(full.to_str().ok_or(PROFILE)?.to_uppercase()))
}

fn create(path: &Path, bytes: &[u8]) -> Check<()> {
    let mut f = OpenOptions::new().create_new(true).write(true).share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path).map_err(|_| UNKNOWN)?;
    single_file(&f)?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|_| UNKNOWN)
}

impl Destination {
    pub fn open(grant: Grant, profile: &Profile, review: bool) -> Check<Self> {
        Self::for_roots(grant, &profile.source_root, &profile.saved_root, review)
    }

    pub fn for_roots(grant: Grant, source: &Path, saved: &Path, review: bool) -> Check<Self> {
        need(hex(&grant.change_id, 32) && grant.change_id != "0".repeat(32), PROFILE)?;
        let mut paths = BTreeSet::new();
        protect(&mut paths, &grant.directory)?;
        need(!paths.is_empty(), PROFILE)?;
        let held = paths.iter().map(|dir| directory(dir)).collect::<Check<Vec<_>>>()?;
        let dst = canonical(&grant.directory)?;
        for input in [saved, source] {
            let src = canonical(input)?;
            need(!src.starts_with(&dst) && !dst.starts_with(src), PROFILE)?;
        }
        Ok(Self {
            root: grant.directory.join(&grant.change_id), change: grant.change_id, review,
            attempted: AtomicBool::new(false), _held: held,
        })
    }

    fn process(&self, entries: &[(&Value, &[u8])], manifest: &[u8], write: bool) -> Check<()> {
        let mut dirs = BTreeSet::new();
        let mut files = Vec::new();
        for &(entry, data) in entries {
            // All names were constructed from validated identifiers, never RPC paths.
            let path = self.root.join("source").join(entry["path"].as_str().ok_or(REVIEW)?);
            for parent in path.ancestors().skip(1).take_while(|a| *a != self.root) {
                dirs.insert(parent.to_owned());
            }
            files.push((path, data));
        }
        // The manifest is always last. Consumers must verify it and every payload.
        files.push((self.root.join("bundle.json"), manifest));
        let mut held = vec![directory(&self.root)?];
        for dir in &dirs {
            if write {
                fs::create_dir(dir).map_err(|_| UNKNOWN)?;
            }
            held.push(directory(dir)?);
        }
        for (path, data) in &files {
            if write {
                create(path, data)?;
            }
            let actual = locked(path, &sha256(data), SIZE, &mut held)?;
            need(actual.as_slice() == *data, REVIEW)?;
        }
        let mut expected = dirs.clone();
        expected.extend(files.iter().map(|(p,_)| p.clone()));
        for dir in std::iter::once(&self.root).chain(dirs.iter()) {
            for entry in fs::read_dir(dir).map_err(|_| REVIEW)? {
                let found = entry.map_err(|_| REVIEW)?.path();
                need(expected.remove(&found), REVIEW)?;
            }
        }
        need(expected.is_empty(), REVIEW)
    }

    pub fn finish(&self, reply: &mut Value, profile: &Profile, packages: &[Package], ready: bool) -> Check<()> {
        let manifest = json!({"schemaVersion":7,"sourceRoot":profile.source_root,
            "changeId":self.change,"members":reply["members"],"payload":reply["payload"],
            "fingerprint":reply["fingerprint"]});
        self.finish_manifest(reply, packages, ready, &manifest)
    }

    // The pinned output parent stays locked for this Destination's lifetime.
    // Keep the plan outside the batch so the payload contract stays unchanged.
    pub(super) fn form_plan_path(&self) -> PathBuf {
        self.root.with_file_name(format!("{}.plan.json", self.change))
    }

    pub(super) fn create_form_plan(&self, bytes: &[u8]) -> Check<()> {
        need(!self.review, REVIEW)?;
        create(&self.form_plan_path(), bytes)
    }

    pub(super) fn form_intent_path(&self) -> PathBuf {
        self.root.with_file_name(format!("{}.intent", self.change))
    }

    pub(super) fn reserve_form(&self, bytes: &[u8]) -> Check<()> {
        need(!self.review, REVIEW)?;
        create(&self.form_intent_path(), bytes)
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.root.join("bundle.json")
    }

    pub fn finish_manifest(&self, reply: &mut Value, packages: &[Package], ready: bool, manifest: &Value) -> Check<()> {
        let files = packages.iter().flat_map(|p| p.payload.iter()
            .zip([p.descriptor.as_slice(), p.body.as_slice()])).collect::<Vec<_>>();
        self.finish_files(reply, &files, ready, manifest)
    }

    pub fn finish_files(&self, reply: &mut Value, packages: &[(&Value, &[u8])], ready: bool, manifest: &Value) -> Check<()> {
        let data = serde_json::to_vec(manifest).map_err(|_| PROFILE)?;
        if self.review || ready {
            self.process(packages, &data, false).map_err(|_| REVIEW)?;
        } else {
            // No second reservation even if the first attempt failed partway through.
            need(!self.attempted.swap(true, Ordering::SeqCst), UNKNOWN)?;
            fs::create_dir(&self.root).map_err(|_| EXISTS)?;
            self.process(packages, &data, true).map_err(|_| UNKNOWN)?;
        }
        reply["inMemoryOnly"] = json!(false);
        reply["bundleSha256"] = json!(sha256(&data));
        reply["relativeBundlePath"] = json!(format!("{}/bundle.json", self.change));
        reply["reviewOnly"] = json!(self.review);
        if self.review {
            reply["status"] = json!("verified");
        }
        Ok(())
    }
}
