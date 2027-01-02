//! Own one new Designer session in a prepared, artificial local FileDB.
//! The caller can pin a profile, never supply an executable command or a PID
//! for Designer. Normal close is a separate, one-shot fixture operation.
pub(crate) mod after;
pub(crate) mod bootstrap;
pub(crate) mod environment;
mod audit;
mod client;
mod close;
pub(crate) mod compiler;
pub(crate) mod dispatch;
mod ledger;
pub(crate) mod prepare;
pub(crate) mod qualify;
mod roundtrip;
pub(crate) mod sources;
pub(crate) fn server_birth() -> crate::resource::Check<String> {
    dispatch::supervisor::birth()
}
use crate::{
    owner::{Process, Settings, Target, component, no_file, validate_targets},
    profile::{PLATFORM, bounded, hex, local, pinned, single_file},
    resource::{Check, need},
};
use designer_mcp::sha256;
pub(crate) use ledger::observer::observe_edit;
pub(crate) use ledger::SingleEdit;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::Write,
    mem::size_of,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::FILETIME,
    Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FileIdInfo,
        GetFileInformationByHandleEx, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    },
    System::Threading::{
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, GetExitCodeProcess,
        GetProcessTimes, PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
        WaitForSingleObject,
    },
};

const M: u64 = 1024 * 1024;
const RUNTIME: &str = "tools/1c/filedb-runtime.json";
const SESSION: &str = "rust-session.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    #[serde(default)]
    rust_coordinator: bool,
    root: PathBuf,
    seal: String,
    prepared: String,
    owner: String,
    library: String,
    service_pid: u32,
    service_birth: String,
    targets: BTreeMap<String, Target>,
}
struct Scope {
    compiler: Option<compiler::Revision>,
    outbound: bool,
    rust_resolver: bool,
    rust_handoff: bool,
    rust_client: bool,
    host_codec: bool,
    dispatch_gate: bool,
    direct_stdio: bool,
    supervisor: Option<String>,
    control_target: Option<String>,
    path: PathBuf,
    pin: String,
    config: Launch,
    dir: PathBuf,
    stage: PathBuf,
    platform: PathBuf,
    assets: BTreeMap<String, String>,
    files: BTreeMap<String, String>,
    identity: [u64; 2],
    service: Option<Process>,
}
fn parse(raw: &[u8]) -> Check<Value> {
    serde_json::from_slice(raw).map_err(|_| "SESSION_JSON")
}
fn field<'a>(data: &'a Value, k: &str) -> Check<&'a str> {
    data[k].as_str().ok_or("SESSION_FIELD")
}
fn checked_name(name: &str) -> Check<()> {
    need(
        !name.is_empty()
            && name.len() < 1024
            && name.split('/').all(|c| {
                !c.is_empty()
                    && c != "."
                    && c != ".."
                    && !c.ends_with(['.', ' '])
                    && !c.contains(['\\', ':', '\0', '"', '*', '?', '<', '>', '|'])
            }),
        "SESSION_NAME",
    )
}
fn manifest(v: &Value, max: usize) -> Check<BTreeMap<String, String>> {
    let m: BTreeMap<String, String> =
        serde_json::from_value(v.clone()).map_err(|_| "SESSION_MANIFEST")?;
    need((1..=max).contains(&m.len()), "SESSION_COUNT")?;
    let mut names = BTreeSet::new();
    for (name, hash) in &m {
        checked_name(name)?;
        need(
            hex(hash, 64) && names.insert(name.to_lowercase()),
            "SESSION_PIN",
        )?;
    }
    Ok(m)
}
fn verify_files(root: &Path, files: &BTreeMap<String, String>) -> Check<()> {
    let mut total = 0usize;
    for (name, digest) in files {
        total += pinned(&root.join(name), digest, 8 * M)?.len();
        need(total <= 64 * M as usize, "SESSION_BUDGET")?;
    }
    Ok(())
}
pub(crate) fn exact_files(base: &Path, files: &BTreeMap<String, String>) -> Check<()> {
    exact_names(base, files)?;
    verify_files(base, files)
}
fn exact_names(base: &Path, files: &BTreeMap<String, String>) -> Check<()> {
    let mut dirs = vec![base.to_path_buf()];
    let mut count = 0usize;
    let mut seen = 0usize;
    while let Some(dir) = dirs.pop() {
        local(&dir)?;
        for entry in fs::read_dir(&dir).map_err(|_| "SAVED_DIR")? {
            seen += 1;
            need(seen <= 512, "SAVED_BOUND")?;
            let p = entry.map_err(|_| "SAVED_ENTRY")?.path();
            local(&p)?;
            let name = p
                .strip_prefix(base)
                .map_err(|_| "SAVED_PATH")?
                .to_str()
                .ok_or("SAVED_NAME")?
                .replace('\\', "/");
            if p.is_dir() {
                need(
                    files.keys().any(|k| k.starts_with(&format!("{name}/"))),
                    "SAVED_EXTRA",
                )?;
                dirs.push(p);
            } else {
                need(files.contains_key(&name), "SAVED_EXTRA")?;
                count += 1;
            }
        }
    }
    need(count == files.len(), "SAVED_MISSING")
}
fn database(path: &Path, expected: [u64; 2], exclusive: bool) -> Check<File> {
    let f = open_database(path, exclusive)?;
    need(database_id(&f)? == expected, "SESSION_DATABASE_CHANGED")?;
    Ok(f)
}
fn open_database(path: &Path, exclusive: bool) -> Check<File> {
    local(path)?;
    let mut opts = OpenOptions::new();
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    if exclusive {
        opts.read(true).share_mode(0);
    } else {
        opts.access_mode(FILE_READ_ATTRIBUTES).share_mode(7);
    }
    let f = opts.open(path).map_err(|_| "SESSION_DATABASE_ACCESS")?;
    single_file(&f)?;
    need(
        f.metadata().is_ok_and(|m| m.is_file() && m.len() > 0),
        "SESSION_DATABASE",
    )?;
    Ok(f)
}
pub(crate) fn database_id(f: &File) -> Check<[u64; 2]> {
    let mut id = FILE_ID_INFO::default();
    // SAFETY: the owned file is held throughout this fixed-size metadata query.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            f.as_raw_handle(),
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    need(ok != 0, "SESSION_DATABASE_CHANGED")?;
    let number = u64::try_from(u128::from_le_bytes(id.FileId.Identifier))
        .map_err(|_| "SESSION_DATABASE_CHANGED")?;
    Ok([id.VolumeSerialNumber, number])
}
const RETIRED_RESOLVERS: [&str; 2] = [
    "tools/1c-designer-mcp/isolated_runtime_paths.py",
    "tools/1c/designer-bridge/research/existing_module_adapters.py",
];
const RETIRED_CLIENT: &str = "tools/1c-designer-mcp/existing_editor.py";
const RETIRED_SUPERVISOR: [&str; 2] = [
    "detached_host.py",
    "tools/1c/designer-bridge/tests/process_identity.py",
];
const RETIRED_CHANNEL: &str = "tools/1c/designer-bridge/research/existing_designer.py";
const RETIRED_DRIVER: &str = "editor_transport.py";
const RETIRED_RELAY: &str = "wire_relay.py";
const RESOLVED_SERVICE: [&str; 8] = [
    "detached_host.py",
    RETIRED_DRIVER,
    RETIRED_RELAY,
    RETIRED_CLIENT,
    RETIRED_CHANNEL,
    "tools/1c/designer-bridge/research/existing_module_adapters.json",
    "tools/1c/designer-bridge/tests/process_identity.py",
    RUNTIME,
];

fn resolver(install: &Value, assets: &BTreeMap<String, String>) -> Check<bool> {
    let current = install["outbound"] == "rust-v2-all";
    let client = install.get("clientRegistry").is_some();
    let codec = install.get("hostCodec").is_some();
    let gated = install.get("dispatchGate").is_some();
    let direct = install.get("directStdio").is_some();
    let supervised = install.get("supervisor").is_some();
    need(
        !supervised
            || (direct
                && install["supervisor"] == "rust-v1"
                && install["guard"].as_str().is_some_and(|pin| hex(pin, 64))
                && RETIRED_SUPERVISOR.iter().all(|n| !assets.contains_key(*n))),
        "SESSION_SUPERVISOR",
    )?;
    need(
        !direct
            || (gated
                && install["directStdio"] == "rust-v1"
                && !assets.contains_key(RETIRED_CHANNEL)),
        "SESSION_STDIO",
    )?;
    need(
        !gated
            || (codec
                && install["dispatchGate"] == "rust-v1"
                && !assets.contains_key(RETIRED_DRIVER)
                && (supervised
                    || assets
                        .get("detached_host.py")
                        .is_some_and(|p| install["guard"] == p.as_str()))),
        "SESSION_DISPATCH",
    )?;
    need(
        !codec
            || (client && install["hostCodec"] == "rust-v1" && !assets.contains_key(RETIRED_RELAY)),
        "SESSION_CODEC",
    )?;
    need(
        !client
            || (install["clientRegistry"] == "rust-v1"
                && install["resolver"] == "rust-v1"
                && install["handoff"] == "rust-v1"
                && !assets.contains_key(RETIRED_CLIENT)),
        "SESSION_CLIENT",
    )?;
    let Some(mode) = install.get("resolver") else {
        need(
            !current || RETIRED_RESOLVERS.iter().all(|n| assets.contains_key(*n)),
            "SESSION_RESOLVER",
        )?;
        return Ok(false);
    };
    let service = &install["session"];
    need(
        mode == "rust-v1"
            && current
            && service["kind"] == "rustSources"
            && service["site"] == false,
        "SESSION_RESOLVER",
    )?;
    let files = manifest(&service["files"], RESOLVED_SERVICE.len())?;
    need(
        files.len()
            == RESOLVED_SERVICE.len()
                - usize::from(client)
                - usize::from(codec)
                - usize::from(gated)
                - usize::from(direct)
                - 2 * usize::from(supervised)
            && RESOLVED_SERVICE
                .iter()
                .filter(|n| !client || **n != RETIRED_CLIENT)
                .filter(|n| !codec || **n != RETIRED_RELAY)
                .filter(|n| !gated || **n != RETIRED_DRIVER)
                .filter(|n| !direct || **n != RETIRED_CHANNEL)
                .filter(|n| !supervised || !RETIRED_SUPERVISOR.contains(n))
                .all(|n| files.get(*n).is_some_and(|pin| assets.get(*n) == Some(pin)))
            && assets.keys().all(|name| {
                !name.to_ascii_lowercase().ends_with(".py") || files.contains_key(name)
            }),
        "SESSION_RESOLVER_FILES",
    )?;
    Ok(true)
}

fn runtime(root: &Path, assets: &BTreeMap<String, String>) -> Check<PathBuf> {
    approved_runtime(&pinned(
        &root.join(RUNTIME),
        assets.get(RUNTIME).ok_or("RUNTIME_PIN")?,
        16384,
    )?)
}

pub(crate) fn approved_runtime(bytes: &[u8]) -> Check<PathBuf> {
    let profile = parse(bytes)?;
    need(
        profile.as_object().is_some_and(|m| m.len() == 5)
            && profile["schemaVersion"] == 1
            && profile["purpose"] == "owned-artificial-filedb"
            && profile["version"] == "8.3.18.1208"
            && profile["hashes"]["1cv8.exe"] == PLATFORM,
        "RUNTIME_PROFILE",
    )?;
    let dir = PathBuf::from(field(&profile, "bin")?);
    let hashes = manifest(&profile["hashes"], 5)?;
    need(
        [
            "1cv8.exe",
            "1cv8c.exe",
            "comcntr.dll",
            "techsys.dll",
            "techsys_1.dll",
        ]
        .iter()
        .all(|n| hashes.contains_key(*n)),
        "RUNTIME_IMAGES",
    )?;
    verify_files(&dir, &hashes)?;
    Ok(dir.join("1cv8.exe"))
}
fn pin_json(path: &Path, digest: &str) -> Check<Value> {
    need(hex(digest, 64), "SESSION_DIGEST")?;
    parse(&pinned(path, digest, M)?)
}

impl Scope {
    fn observed(&self) -> bool {
        self.dispatch_gate || self.assets.contains_key(RETIRED_DRIVER)
    }
    fn open(path: &Path, pin: &str) -> Check<Self> {
        let mut scope = Self::sealed(path, pin)?;
        // Historical packages remain reviewable offline, but a new Rust
        // coordinator must use the direct, binary response path.
        need(
            scope.config.rust_coordinator
                == (scope.host_codec || scope.assets.contains_key(RETIRED_RELAY))
                && scope.config.rust_coordinator == scope.observed(),
            "SESSION_WIRE",
        )?;
        scope.service = Some(Process::open(
            scope.config.service_pid,
            &scope.config.service_birth,
            None,
        )?);
        scope.fresh()?;
        bootstrap::check_controller(&scope)?;
        scope.observe(true)?;
        if scope.config.rust_coordinator {
            sources::check(&scope)?;
        }
        Ok(scope)
    }
    fn sealed(path: &Path, pin: &str) -> Check<Self> {
        need(hex(pin, 64), "SESSION_DIGEST")?;
        let c: Launch =
            serde_json::from_slice(&pinned(path, pin, M)?).map_err(|_| "SESSION_PROFILE")?;
        let root = &c.root;
        let install = pin_json(&root.join("install.json"), &c.seal)?;
        let prepared = pin_json(&root.join("prepared.json"), &c.prepared)?;
        let stand = field(&install, "stand")?;
        let stage_name = field(&install, "stage")?;
        need(
            install["version"] == 2
                && install.get("metadata").is_none()
                && install["platform"] == PLATFORM
                && prepared["install"] == c.seal
                && component(stand, "owned-existing-designer-")
                && component(stage_name, "designer-v43-"),
            "SESSION_INSTALL",
        )?;
        let dir = root.join("build").join(stand);
        let stage = root.join("build").join(stage_name);
        let owner = pin_json(&dir.join("owner.json"), &c.owner)?;
        need(
            owner["artificial"] == true
                && owner["root"] == json!(dir)
                && owner["database"] == json!(dir.join("database")),
            "SESSION_OWNER",
        )?;
        let mut assets = manifest(&install["assets"], 512)?;
        let dispatch_gate = install.get("dispatchGate").is_some();
        let observed = dispatch_gate || assets.contains_key(RETIRED_DRIVER);
        if observed {
            let native = install["session"]["kind"] == "rustSources";
            need(
                assets.contains_key("roundtrip.py") != native
                    && assets.contains_key("form_reader.py") != native,
                "SESSION_SOURCE_MODE",
            )?;
        }
        need(
            c.rust_coordinator == (assets.contains_key("writer_observer.py") || observed)
                && (!observed
                    || [
                        "session_transport.py",
                        "writer_observer.py",
                        "guard_host.py",
                        "edit_guard.py",
                    ]
                    .iter()
                    .all(|k| !assets.contains_key(*k))),
            "SESSION_COORDINATOR",
        )?;
        let outbound = install.get("outbound").is_some();
        let lifecycle = install["outbound"] == "rust-v2-all";
        if outbound {
            need(
                (install["outbound"] == "rust-v2" || lifecycle)
                    && install["preparation"] == "rust-fixture-v1"
                    && install["session"]["kind"] == "rustSources"
                    && c.rust_coordinator
                    && observed
                    && (install.get("hostCodec").is_some() || assets.contains_key(RETIRED_RELAY)),
                "SESSION_OUTBOUND",
            )?;
        }
        need(
            assets.get(&format!("build/{stand}/owner.json")) == Some(&c.owner)
                && assets.get(&format!("build/{stage_name}/rustpilot.dll")) == Some(&c.library),
            "SESSION_ASSETS",
        )?;
        let targets = pin_json(
            &dir.join("targets.json"),
            assets
                .get(&format!("build/{stand}/targets.json"))
                .ok_or("SESSION_TARGETS")?,
        )?;
        let mut ready = serde_json::Map::new();
        let mut names = vec![];
        for item in targets.as_array().ok_or("SESSION_TARGETS")? {
            let uid = field(item, "uuid")?;
            let kind = field(item, "kind")?;
            need(
                matches!(
                    kind,
                    "WebService"
                        | "CommonModule"
                        | "Document"
                        | "Document.Form"
                        | "DataProcessor"
                        | "DataProcessor.Form"
                        | "Report"
                        | "Report.Form"
                        | "CommonForm"
                ),
                "SESSION_KIND",
            )?;
            let target = c.targets.get(uid).ok_or("SESSION_TARGET")?;
            need(
                ready.insert(uid.into(), json!(kind)).is_none()
                    && target.form_type == item["model"],
                "SESSION_DUPLICATE",
            )?;
            let name = field(item, "name")?;
            need(
                name.split('.').all(|part| {
                    !part.is_empty() && part.chars().all(|v| v.is_alphanumeric() || v == '_')
                }),
                "SESSION_TARGET_NAME",
            )?;
            names.push(format!(
                "{}.{}",
                kind.split('.').next().ok_or("SESSION_KIND")?,
                name
            ));
        }
        validate_targets(&c.targets, &Value::Object(ready), &install["pins"])?;
        let selected = pinned(
            &dir.join("selection.txt"),
            assets
                .get(&format!("build/{stand}/selection.txt"))
                .ok_or("SESSION_SELECTION")?,
            65536,
        )?;
        let list = std::str::from_utf8(&selected)
            .map_err(|_| "SESSION_ENCODING")?
            .trim_start_matches('\u{feff}');
        need(
            list.lines().eq(names.iter().map(String::as_str)),
            "SESSION_SELECTION",
        )?;
        let files = manifest(&prepared["files"], 256)?;
        let identity = serde_json::from_value(prepared["db"].clone()).map_err(|_| "SESSION_ID")?;
        if install.get("preparation").is_some() {
            prepare::receipts(&dir, &install, &prepared)?;
            // Recheck the request and all command receipts on live source checks too.
            prepare::extend(&mut assets, stand, &prepared)?;
        }
        let platform = runtime(root, &assets)?;
        crate::platform::pilot_pair(&platform, &stage.join("rustpilot.dll"), &c.library)?;
        let control_target = if lifecycle {
            let id = field(&install, "syntax")?;
            need(
                c.targets
                    .get(id)
                    .is_some_and(|t| t.kind == "CommonModule" && t.initial == install["saved"]),
                "SESSION_COMMON",
            )?;
            Some(id.to_owned())
        } else {
            None
        };
        let rust_resolver = resolver(&install, &assets)?;
        let rust_handoff = install.get("handoff").is_some();
        need(
            !rust_handoff || (rust_resolver && install["handoff"] == "rust-v1"),
            "SESSION_HANDOFF",
        )?;
        let compiler = compiler::Revision::profile(&install)?;
        if compiler.is_some() {
            need(
                install["supervisor"] == "rust-v1"
                    && rust_resolver
                    && control_target.is_some()
                    && dispatch_gate
                    && install["hostCodec"] == "rust-v1"
                    && install["clientRegistry"] == "rust-v1"
                    && outbound,
                "COMPILER_PROFILE",
            )?;
        }
        let scope = Self {
            compiler,
            dispatch_gate,
            direct_stdio: install.get("directStdio").is_some(),
            supervisor: if install.get("supervisor").is_some() {
                Some(field(&install, "guard")?.to_owned())
            } else {
                None
            },
            host_codec: install.get("hostCodec").is_some(),
            rust_client: install.get("clientRegistry").is_some(),
            rust_resolver,
            rust_handoff,
            outbound,
            control_target,
            path: path.to_owned(),
            pin: pin.into(),
            config: c,
            dir,
            stage,
            platform,
            assets,
            files,
            identity,
            service: None,
        };
        Ok(scope)
    }
    fn observe(&self, exclusive: bool) -> Check<()> {
        self.service.as_ref().ok_or("SESSION_INACTIVE")?.verify()?;
        no_file(&self.config.root.join("handoff.json"))?;
        self.sources(exclusive)
    }
    fn sources(&self, exclusive: bool) -> Check<()> {
        self.checked_sources(exclusive, None)
    }
    fn checked_sources(&self, exclusive: bool, held: Option<&File>) -> Check<()> {
        let c = &self.config;
        pinned(&self.path, &self.pin, M)?;
        pinned(&c.root.join("install.json"), &c.seal, M)?;
        pinned(&c.root.join("prepared.json"), &c.prepared, M)?;
        no_file(&c.root.join("retained.json"))?;
        if self.supervisor.is_some() {
            for name in RETIRED_SUPERVISOR {
                no_file(&c.root.join(name))?;
            }
        }
        if self.direct_stdio {
            no_file(&c.root.join(RETIRED_CHANNEL))?;
        }
        if self.dispatch_gate {
            no_file(&c.root.join(RETIRED_DRIVER))?;
        }
        if self.host_codec {
            no_file(&c.root.join(RETIRED_RELAY))?;
        }
        if self.rust_client {
            no_file(&c.root.join(RETIRED_CLIENT))?;
        }
        if self.rust_resolver {
            for name in RETIRED_RESOLVERS {
                no_file(&c.root.join(name))?;
            }
        }
        // Only a live, supervised check owns this batch. Release every handle
        // before checking the database or communicating with the editor.
        // Closed-session readers may already own a separate outer scope.
        if !exclusive && self.supervisor.is_some() && self.service.is_some() {
            crate::profile::review::scoped(&c.root, || self.source_files())?;
        } else {
            self.source_files()?;
        }
        let path = self.dir.join("database/1Cv8.1CD");
        if let Some(file) = held {
            // Only the verified reader can supply its still-exclusive FileDB.
            local(&path)?;
            single_file(file)?;
            need(
                exclusive && database_id(file)? == self.identity,
                "SESSION_DATABASE_CHANGED",
            )?;
            need(
                file.metadata().is_ok_and(|m| m.is_file() && m.len() > 0),
                "SESSION_DATABASE",
            )?;
        } else {
            drop(database(&path, self.identity, exclusive)?);
        }
        Ok(())
    }
    fn source_files(&self) -> Check<()> {
        verify_files(&self.config.root, &self.assets)?;
        if roundtrip::enabled(self) {
            let stand = self
                .dir
                .file_name()
                .and_then(|v| v.to_str())
                .ok_or("SOURCE_ROOT")?;
            let prefix = format!("build/{stand}/seed/");
            let pins = self
                .assets
                .iter()
                .filter_map(|(name, pin)| {
                    name.strip_prefix(&prefix)
                        .map(|p| (p.to_owned(), pin.clone()))
                })
                .collect();
            exact_names(&self.dir.join("seed"), &pins)?;
        }
        exact_files(&self.dir.join("baseline"), &self.files)
    }
    fn fresh(&self) -> Check<()> {
        for name in [
            client::FILE,
            dispatch::DIR,
            dispatch::STDIO,
            dispatch::supervisor::DIR,
            roundtrip::FILE,
            roundtrip::PENDING,
            "compiler-intent.json",
            "compiler-result.json",
            "ready.json",
            "ready.publishing",
            "rust-session.publishing",
            SESSION,
            "rust-start.json",
            "rust-born.json",
            "rust-exit.json",
            "images-cold.json",
            "images-in.json",
            "images-out.json",
            "rust-audit",
            "rust-close.json",
            "prompt.intent",
            "proof.json",
            "normal-intent.json",
            "closed.json",
            "verified.json",
            crate::journal::NAME,
        ] {
            no_file(&self.config.root.join(name))?;
        }
        for name in [
            "process.json",
            "process.publishing",
            "process-intent.json",
            "process.log",
            "coordination",
            "native-observer",
            "after",
        ] {
            no_file(&self.dir.join(name))?;
        }
        for name in [
            "attach-intent.json",
            "disconnect.json",
            "command-000001.json",
        ] {
            no_file(&self.stage.join(name))?;
        }
        for name in ["create", "seed-load", "baseline"] {
            need(
                parse(&bounded(&self.dir.join(format!("{name}-exit.json")), 4096)?)?
                    == json!({"exit":0}),
                "SESSION_PREPARATION",
            )?;
        }
        Ok(())
    }
    fn args(&self) -> Check<Vec<String>> {
        Self::args_for(&self.dir)
    }
    fn args_for(dir: &Path) -> Check<Vec<String>> {
        let db = dir.join("database");
        let log = dir.join("process.log");
        let list = [
            "DESIGNER",
            "/F",
            db.to_str().ok_or("DB_PATH")?,
            "/DisableStartupDialogs",
            "/DisableStartupMessages",
            "/DisableUnrecoverableErrorMessage",
            "/Out",
            log.to_str().ok_or("LOG_PATH")?,
            "/UseHwLicenses+",
        ];
        need(
            list.iter()
                .all(|s| !s.contains(['"', '\r', '\n', '\0']) && !s.ends_with('\\')),
            "SESSION_ARGUMENT",
        )?;
        Ok(list.into_iter().map(str::to_string).collect())
    }
}
pub fn check(args: &[OsString]) -> Check<Value> {
    let [_, path, tag, pin] = args else {
        return Err("SESSION_ARGS");
    };
    need(tag == "--sha256", "SESSION_ARGS")?;
    let scope = Scope::open(Path::new(path), pin.to_str().ok_or("SESSION_PIN")?)?;
    Ok(
        json!({"status":"checked","targets":scope.config.targets.len(),"saved_files":scope.files.len(),
        "command_digest":sha256(json!(scope.args()?).to_string().as_bytes()),"started":false}),
    )
}

pub(crate) fn persist(path: &Path, data: Value) -> Check<String> {
    let bytes = serde_json::to_vec(&data).map_err(|_| "SESSION_ENCODE")?;
    persist_bytes(path, &bytes)
}

pub(crate) fn persist_bytes(path: &Path, bytes: &[u8]) -> Check<String> {
    need(bytes.len() <= M as usize, "SESSION_SIZE")?;
    local(path.parent().ok_or("SESSION_PARENT")?)?;
    let mut out = OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| "SESSION_USED")?;
    single_file(&out)?;
    out.write_all(bytes)
        .and_then(|_| out.sync_all())
        .map_err(|_| "SESSION_SYNC")?;
    drop(out);
    let digest = sha256(bytes);
    pinned(path, &digest, M)?;
    Ok(digest)
}

// A peer begins reading as soon as the name exists. Never expose a partially
// written or exclusively held signal. Keep competing files on any failure.
fn publish_signal(path: &Path, data: Value) -> Check<String> {
    let staging = path.with_extension("publishing");
    let from = wide(staging.to_str().ok_or("SESSION_PATH")?)?;
    let to = wide(path.to_str().ok_or("SESSION_PATH")?)?;
    let digest = persist(&staging, data)?;
    // SAFETY: both buffers are live NUL-terminated UTF-16 paths in one folder.
    // No REPLACE_EXISTING or cross-volume copying.
    need(
        unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } != 0,
        "SESSION_PUBLISH",
    )?;
    pinned(path, &digest, M)?;
    Ok(digest)
}

fn wide(text: &str) -> Check<Vec<u16>> {
    need(!text.contains('\0'), "SESSION_STRING")?;
    let units: Vec<_> = text.encode_utf16().chain([0]).collect();
    need(units.len() <= 32767, "SESSION_STRING")?;
    Ok(units)
}

fn command_line(image: &str, args: &[String]) -> Check<Vec<u16>> {
    let tokens = std::iter::once(image).chain(args.iter().map(String::as_str));
    let mut parts = Vec::new();
    for token in tokens {
        need(
            !token.is_empty() && !token.contains(['"', '\r', '\n', '\0']) && !token.ends_with('\\'),
            "SESSION_ARGUMENT",
        )?;
        // Designer reads its verb and slash switches literally. Keep them bare.
        parts.push(if token.contains([' ', '\t']) {
            format!("\"{token}\"")
        } else {
            token.to_owned()
        });
    }
    wide(&parts.join(" "))
}
fn launch(scope: &Scope, args: &[String]) -> Check<(OwnedHandle, u32, String)> {
    launch_platform(&scope.platform, &scope.config.root, args)
}
fn launch_platform(
    platform: &Path,
    root: &Path,
    args: &[String],
) -> Check<(OwnedHandle, u32, String)> {
    launch_in(platform, root, args, None)
}
pub(crate) fn launch_in(
    platform: &Path,
    root: &Path,
    args: &[String],
    private: Option<&Path>,
) -> Check<(OwnedHandle, u32, String)> {
    crate::platform::pilot_image(platform)?;
    launch_checked(platform, root, args, private)
}

pub(crate) const SCHEDULE_CLIENT: &str =
    "31552db16a409f7f201d8b7b3be9f3dc5a81df36eaa2d517343d180192892409";

/// Only the grant-bound fixture can start this client. Its executable is held
/// read-only by the caller through process exit. Never accept arbitrary switches.
pub(crate) fn scheduled_client(
    image: &Path,
    root: &Path,
) -> Check<(OwnedHandle, u32, String)> {
    let work = root.join("schedule-operation");
    need(
        image.file_name().is_some_and(|s| s == "1cv8c.exe")
            && root.parent().and_then(Path::file_name).is_some_and(|s| s == "schedule-application"),
        "SCHEDULE_CLIENT",
    )?;
    pinned(image, SCHEDULE_CLIENT, 64 * M)?;
    let path = |p: PathBuf| p.to_str().map(str::to_owned).ok_or("SCHEDULE_PATH");
    let args = [
        "ENTERPRISE".into(), "/F".into(), path(root.join("database"))?,
        "/AllowExecuteScheduledJobs".into(), "-On".into(),
        "/C".into(), path(work.join("client-owned"))?,
        "/UseHwLicenses+".into(), "/DisableStartupDialogs".into(),
        "/DisableStartupMessages".into(), "/DisableUnrecoverableErrorMessage".into(),
        "/Out".into(), path(work.join("client.private.log"))?,
    ];
    launch_checked(image, &work, &args, Some(&work))
}

fn launch_checked(
    platform: &Path,
    root: &Path,
    args: &[String],
    private: Option<&Path>,
) -> Check<(OwnedHandle, u32, String)> {
    let image = platform.to_str().ok_or("SESSION_IMAGE")?;
    let exe = wide(image)?;
    let dir = wide(root.to_str().ok_or("SESSION_ROOT")?)?;
    need(!image.contains(['"', '\r', '\n']), "SESSION_IMAGE")?;
    let mut command = command_line(image, args)?;
    let env = environment::block(private)?;
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESHOWWINDOW,
        wShowWindow: 0,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: explicit locally pinned executable, fixed /F arguments, hidden
    // startup, no handle inheritance, NUL-terminated buffers live for this call.
    let process = unsafe {
        let ok = CreateProcessW(
            exe.as_ptr(),
            command.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr().cast(),
            dir.as_ptr(),
            &startup,
            &mut info,
        );
        need(ok != 0, "SESSION_LAUNCH")?;
        drop(OwnedHandle::from_raw_handle(info.hThread));
        OwnedHandle::from_raw_handle(info.hProcess)
    };
    let (mut birth, mut exit, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: the owned process handle is the child returned by CreateProcessW.
    let ok = unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &mut birth,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    need(ok != 0, "SESSION_BIRTH")?;
    Ok((
        process,
        info.dwProcessId,
        format!("{:08x}{:08x}", birth.dwHighDateTime, birth.dwLowDateTime),
    ))
}
pub(crate) struct Active {
    scope: Scope,
    client: Option<client::Client>,
    monitor: Option<audit::Monitor>,
    child: OwnedHandle,
    pid: u32,
    birth: String,
    start: String,
    intent: String,
    born: String,
}
fn identity_open(root: &Path, stand: &Path) -> Check<()> {
    for name in ["normal-intent.json", "rust-close.json", "closed.json",
        "rust-exit.json", "review.json", "prompt.intent"] {
        no_file(&root.join(name))?;
    }
    no_file(&stand.join("review.json"))
}

impl Active {
    pub(crate) fn terminal_supported(&self) -> bool {
        self.scope.direct_stdio
            && self.scope.supervisor.is_some()
            && self.scope.dispatch_gate
            && self.client.is_some()
            && self.monitor.is_some()
    }

    pub(crate) fn check_live_disconnect(&self, n: u64, opens: u64, connection: usize) -> Check<()> {
        need(self.terminal_supported(), "LIVE_TERMINAL_DISABLED")?;
        self.client
            .as_ref()
            .ok_or("CLIENT_INACTIVE")?
            .can_disconnect(&self.scope, n, opens, connection)
    }

    pub(crate) fn terminal_receipt(&self, n: u64, connection: usize) -> Check<String> {
        need(self.terminal_supported(), "LIVE_TERMINAL_DISABLED")?;
        self.client
            .as_ref()
            .ok_or("CLIENT_INACTIVE")?
            .terminal_receipt(&self.scope, n, connection)
    }

    pub(crate) fn control_target(&self) -> Option<&str> {
        self.scope.control_target.as_deref()
    }
    pub(crate) fn outbound(&self) -> bool {
        self.scope.outbound
    }
    pub(crate) fn host_codec(&self) -> bool {
        self.scope.host_codec
    }
    pub(crate) fn host_proof(&mut self, seq: u64, reply: &Value) -> Check<()> {
        if !self.host_codec() {
            return need(reply.get("host").is_none(), "HOST_UNEXPECTED");
        }
        self.client
            .as_mut()
            .ok_or("HOST_CLIENT")?
            .frame(seq, &reply["host"])
    }
    pub(crate) fn resolve_dispatch(&mut self, cfg: &Settings, name: &str) -> Check<()> {
        let scope = &self.scope;
        if !scope.rust_resolver {
            return Ok(());
        }
        self.running()?;
        // The wire encoder consumes Settings. Bind its entire grant map to the
        // one derived from the fixture, including form parents and undo ranges.
        need(
            json!(cfg.targets) == json!(scope.config.targets),
            "SOURCE_GRANTS",
        )?;
        if matches!(name, crate::editor::EDIT | crate::editor::COMPILE) {
            sources::check(scope)?;
            need(
                runtime(&scope.config.root, &scope.assets)? == scope.platform,
                "SESSION_PLATFORM",
            )?;
        }
        if let Some(client) = &mut self.client {
            client.begin(name)?;
        }
        self.running()
    }
    pub(crate) fn witness(&self, phase: &str, journal: &str) -> Check<()> {
        self.running()?;
        self.monitor
            .as_ref()
            .ok_or("AUDIT_REQUIRED")?
            .witness(&self.scope, phase, journal)?;
        self.running()
    }
    pub(crate) fn wire_nonce(&self) -> Check<Option<String>> {
        if !self.rust_coordinator() {
            return Ok(None);
        }
        let stage = &self.scope.stage;
        let name = stage
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("WIRE_STAGE")?;
        let pin = self
            .scope
            .assets
            .get(&format!("build/{name}/manifest.json"))
            .ok_or("WIRE_STAGE")?;
        let manifest = pin_json(&stage.join("manifest.json"), pin)?;
        let nonce = field(&manifest, "nonce")?;
        need(
            manifest["artificial"] == true && manifest["wireVersion"] == 2 && hex(nonce, 32),
            "WIRE_STAGE",
        )?;
        Ok(Some(nonce.to_owned()))
    }
    pub(crate) fn rust_coordinator(&self) -> bool {
        self.scope.config.rust_coordinator
    }
    pub(crate) fn claim(&mut self, edit: &crate::journal::Intent, units: usize) -> Check<String> {
        self.running()?;
        self.monitor
            .as_mut()
            .ok_or("AUDIT_REQUIRED")?
            .claim(&self.scope, edit, units)
    }
    pub(crate) fn complete(&mut self, key: &str, id: &str, receipt: &str) -> Check<()> {
        if self.rust_coordinator() {
            self.running()?;
            self.monitor.as_mut().ok_or("AUDIT_REQUIRED")?.complete(
                &self.scope,
                self.pid,
                key,
                id,
                receipt,
            )?;
        }
        Ok(())
    }
    pub(crate) fn audit_head(&self) -> Check<(usize, String)> {
        self.monitor.as_ref().ok_or("AUDIT_REQUIRED")?.head()
    }
    fn running(&self) -> Check<()> {
        self.check_running(true)
    }
    fn check_running(&self, record_exit: bool) -> Check<()> {
        // SAFETY: query only our retained process handle. Never signal or kill.
        match unsafe { WaitForSingleObject(self.child.as_raw_handle(), 0) } {
            258 => {}
            0 if !record_exit => return Err("SESSION_EXITED"),
            0 => {
                let mut code = 0;
                // SAFETY: this is the same signaled process handle retained above.
                if unsafe { GetExitCodeProcess(self.child.as_raw_handle(), &mut code) } != 0 {
                    eprintln!("Designer exited early ({code})");
                    persist(
                        &self.scope.config.root.join("rust-exit.json"),
                        json!({
                            "pid":self.pid,"birth":self.birth,"exit":code,"automaticRetry":false
                        }),
                    )?;
                }
                return Err("SESSION_EXITED");
            }
            _ => return Err("SESSION_UNAVAILABLE"),
        }
        self.scope
            .service
            .as_ref()
            .ok_or("SESSION_INACTIVE")?
            .verify()
    }
    pub fn verify(&self, cfg: &Settings) -> Check<()> {
        self.verify_binding(cfg, true)
    }
    pub(crate) fn verify_identity(&self, cfg: &Settings) -> Check<()> {
        let open = || identity_open(&self.scope.config.root, &self.scope.dir);
        open()?;
        self.verify_binding(cfg, false)?;
        open()
    }
    fn verify_binding(&self, cfg: &Settings, record_exit: bool) -> Check<()> {
        if let Some(client) = &self.client {
            client.verify()?;
        }
        self.check_running(record_exit)?;
        let root = &self.scope.config.root;
        need(
            cfg.pid == self.pid && cfg.birth == self.birth,
            "SESSION_PROCESS",
        )?;
        pinned(&root.join("rust-start.json"), &self.start, 4096)?;
        pinned(
            &self.scope.dir.join("process-intent.json"),
            &self.intent,
            8192,
        )?;
        pinned(&root.join("rust-born.json"), &self.born, 4096)?;
        self.scope.observe(false)?;
        self.monitor
            .as_ref()
            .ok_or("AUDIT_REQUIRED")?
            .verify(&self.scope, self.pid)?;
        self.check_running(record_exit)
    }
    pub(crate) fn confirm_disconnect(&mut self) -> Check<()> {
        if self.client.is_some() {
            self.running()?;
            if let Some(client) = &mut self.client {
                client.acknowledge(crate::editor::DETACH)?;
            }
        }
        Ok(())
    }
    pub(crate) fn received(
        &mut self,
        name: &str,
        args: &Value,
        result: &Value,
        seq: u64,
    ) -> Check<()> {
        self.running()?;
        if let Some(client) = &mut self.client {
            client.observe(&self.scope, name, seq)?;
        }
        self.monitor.as_mut().ok_or("AUDIT_REQUIRED")?.received(
            &self.scope,
            self.pid,
            name,
            args,
            result,
        )?;
        if name == crate::editor::ATTACH {
            if let Some(client) = &mut self.client {
                client.acknowledge(name)?;
            }
        }
        self.running()
    }
}

pub(crate) fn start(path: &Path, pin: &str, direct: bool) -> Check<(PathBuf, String, Active)> {
    let scope = Scope::open(path, pin)?;
    need(scope.direct_stdio == direct, "SESSION_STDIO")?;
    let args = scope.args()?;
    let root = &scope.config.root;
    // The persistent, create-new intent fences all racing and future launches.
    let mut launch_record = json!({"profile":pin,"server":std::process::id(),"monitor":1,
                "database_id":scope.identity,"automaticRetry":false});
    if let Some(image) = &scope.supervisor {
        let exe = dispatch::supervisor::image(image)?;
        Process::open(
            scope.config.service_pid,
            &scope.config.service_birth,
            Some(&exe),
        )?;
        launch_record["serverBirth"] = json!(dispatch::supervisor::birth()?);
        launch_record["serverImage"] = json!(image);
    }
    environment::check_inherited()?;
    let start = persist(&root.join("rust-start.json"), launch_record)?;
    let intent = persist(&scope.dir.join("process-intent.json"), json!({"args":args}))?;
    scope.observe(true)?;
    let image = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&scope.platform)
        .map_err(|_| "SESSION_IMAGE_LOCK")?;
    single_file(&image)?;
    need(
        runtime(root, &scope.assets)? == scope.platform,
        "SESSION_PLATFORM",
    )?;
    let (child, pid, birth) = launch(&scope, &args)?;
    drop(image);
    let state = json!({"pid":pid,"birth":birth});
    let born = persist(
        &root.join("rust-born.json"),
        json!({"state":state,"intent":intent,"start":start}),
    )?;
    let process = Process::open(pid, &birth, Some(&scope.platform))?;
    publish_signal(&scope.dir.join("process.json"), state)?;
    let mut active = Active {
        client: None,
        monitor: None,
        scope,
        child,
        pid,
        birth,
        start,
        intent,
        born,
    };
    let c = &active.scope.config;
    let ready = c.root.join("ready.json");
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        active.running()?;
        process.verify()?;
        no_file(&c.root.join("retained.json"))?;
        if ready.exists() {
            break;
        }
        need(Instant::now() < deadline, "SESSION_NOT_READY")?;
        std::thread::sleep(Duration::from_millis(100));
    }
    let ready = bounded(&ready, M)?;
    let record = parse(&ready)?;
    need(
        if c.rust_coordinator {
            record["coordinator"] == "rust"
                && record["wire"] == 2
                && record["session_owner"] == "rust"
                && record["observer"] == "rust"
        } else {
            record.get("coordinator").is_none()
        },
        "SESSION_COORDINATOR",
    )?;
    need(
        record["pid"] == pid && record["birth"] == active.birth && record["seal"] == c.seal,
        "SESSION_READY",
    )?;
    let profile = c.root.join(SESSION);
    if active.scope.rust_client {
        active.client = Some(client::Client::new(&active.scope, pid, &active.birth)?);
    }
    active.monitor = Some(audit::Monitor::start(&active.scope, pid, &active.birth)?);
    active.running()?;
    let raw = json!({"pid":pid,"birth":active.birth,"root":c.root,"platform":active.scope.platform,
        "service_pid":c.service_pid,"service_birth":c.service_birth,"library":c.library,"seal":c.seal,
        "ready":sha256(&ready),"owner":c.owner,"targets":c.targets});
    let pin = publish_signal(&profile, raw)?;
    Ok((profile, pin, active))
}

#[cfg(test)]
mod tests {
    #[test]
    fn identity_rejects_shutdown_and_review_markers_without_modifying_them() {
        use std::fs;
        let root = std::env::temp_dir().join(format!("identity-{:032x}", windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir(&root).unwrap();
        let stand = root.join("stand");
        fs::create_dir(&stand).unwrap();
        super::identity_open(&root,&stand).unwrap();
        for marker in ["normal-intent.json","closed.json","review.json","rust-close.json",
            "rust-exit.json","prompt.intent","stand/review.json"] {
            let path = root.join(marker);
            fs::write(&path, b"retained").unwrap();
            assert_eq!(super::identity_open(&root,&stand),Err("EDITOR_PENDING"));
            assert_eq!(fs::read(&path).unwrap(),b"retained");
            fs::remove_file(path).unwrap();
        }
        fs::remove_dir(stand).unwrap();
        fs::remove_dir(root).unwrap();
    }

    use super::*;
    #[test]
    fn published_signals_are_complete_and_do_not_replace_existing_files() {
        let dir = std::env::temp_dir().join(format!("owner-signal-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        for signal in ["process.json", SESSION] {
            let path = dir.join(signal);
            let staging = path.with_extension("publishing");
            let state = json!({"pid":42,"body":"x".repeat(65536)});
            File::create_new(&staging).unwrap().write_all(b"{").unwrap();
            assert_eq!(publish_signal(&path, state.clone()), Err("SESSION_USED"));
            assert!(!path.exists());
            assert_eq!(fs::read(&staging).unwrap(), b"{");
            fs::remove_file(&staging).unwrap();
            std::thread::scope(|s| {
                let reader = s.spawn(|| {
                    let start = Instant::now();
                    while !path.exists() {
                        assert!(start.elapsed() < Duration::from_secs(5));
                        std::thread::yield_now();
                    }
                    parse(&fs::read(&path).unwrap()).unwrap()
                });
                let pin = publish_signal(&path, state.clone()).unwrap();
                assert_eq!(reader.join().unwrap(), state);
                assert_eq!(pin_json(&path, &pin).unwrap(), state);
                assert!(!staging.exists());
            });
            let other = json!({"pid":43});
            assert_eq!(publish_signal(&path, other.clone()), Err("SESSION_PUBLISH"));
            assert_eq!(parse(&fs::read(&path).unwrap()).unwrap(), state);
            assert_eq!(parse(&fs::read(&staging).unwrap()).unwrap(), other);
            fs::remove_file(&staging).unwrap();
            fs::remove_file(&path).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn designer_flags_match_standard_local_cli() {
        let args = [
            "DESIGNER",
            "/F",
            "D:\\test space\\database",
            "/UseHwLicenses+",
        ]
        .map(String::from);
        let raw = command_line("D:\\test bin\\1cv8.exe", &args).unwrap();
        assert_eq!(
            String::from_utf16(&raw).unwrap(),
            "\"D:\\test bin\\1cv8.exe\" DESIGNER /F \"D:\\test space\\database\" /UseHwLicenses+\0"
        );
        for value in ["hello\"", "drive\\", "path\n", "text\0next"] {
            assert!(command_line("file", &[value.to_string()]).is_err());
        }
    }
    #[test]
    fn dispatch_requires_exact_service_and_guard() {
        let mut files: BTreeMap<_, _> = RESOLVED_SERVICE
            .into_iter()
            .filter(|n| ![RETIRED_CLIENT, RETIRED_RELAY, RETIRED_DRIVER].contains(n))
            .map(|n| (n.to_owned(), sha256(n.as_bytes())))
            .collect();
        let p = json!({"resolver":"rust-v1","outbound":"rust-v2-all",
            "handoff":"rust-v1","clientRegistry":"rust-v1","hostCodec":"rust-v1","dispatchGate":"rust-v1",
            "guard":files["detached_host.py"],"session":{"files":files,"kind":"rustSources","site":false}});
        assert_eq!(resolver(&p, &files), Ok(true));
        for key in [
            "guard",
            "hostCodec",
            "dispatchGate",
            "clientRegistry",
            "handoff",
            "resolver",
            "outbound",
        ] {
            let mut bad = p.clone();
            bad.as_object_mut().unwrap().remove(key);
            assert!(resolver(&bad, &files).is_err());
            bad[key] = json!("invalid");
            assert!(resolver(&bad, &files).is_err());
        }
        let mut direct = p.clone();
        direct["directStdio"] = json!("rust-v1");
        assert_eq!(resolver(&direct, &files), Err("SESSION_STDIO"));
        let mut minimal = files.clone();
        minimal.remove(RETIRED_CHANNEL);
        direct["session"]["files"] = json!(minimal);
        assert_eq!(resolver(&direct, &minimal), Ok(true));
        for key in [
            "directStdio",
            "dispatchGate",
            "hostCodec",
            "clientRegistry",
            "guard",
        ] {
            let mut other = direct.clone();
            other.as_object_mut().unwrap().remove(key);
            assert!(resolver(&other, &minimal).is_err());
            other[key] = json!("old");
            assert!(resolver(&other, &minimal).is_err());
        }
        let mut native = direct.clone();
        native["supervisor"] = json!("rust-v1");
        assert_eq!(resolver(&native, &minimal), Err("SESSION_SUPERVISOR"));
        for k in RETIRED_SUPERVISOR {
            minimal.remove(k);
        }
        native["session"]["files"] = json!(minimal);
        assert_eq!(resolver(&native, &minimal), Ok(true));
        for key in [
            "guard",
            "directStdio",
            "supervisor",
            "resolver",
            "dispatchGate",
        ] {
            let mut other = native.clone();
            other.as_object_mut().unwrap().remove(key);
            assert!(resolver(&other, &minimal).is_err());
            other[key] = json!("wrong");
            assert!(resolver(&other, &minimal).is_err());
        }
        files.insert(RETIRED_DRIVER.into(), sha256(b"old"));
        assert_eq!(resolver(&p, &files), Err("SESSION_DISPATCH"));
    }
    #[test]
    fn codec_requires_the_client_and_rejects_mixed_transport() {
        let mut files: BTreeMap<_, _> = RESOLVED_SERVICE
            .into_iter()
            .filter(|n| *n != RETIRED_CLIENT && *n != RETIRED_RELAY)
            .map(|n| (n.to_owned(), sha256(n.as_bytes())))
            .collect();
        let package = json!({"resolver":"rust-v1","outbound":"rust-v2-all",
            "handoff":"rust-v1","clientRegistry":"rust-v1","hostCodec":"rust-v1",
            "session":{"files":files,"kind":"rustSources","site":false}});
        assert_eq!(resolver(&package, &files), Ok(true));
        for field in [
            "clientRegistry",
            "hostCodec",
            "outbound",
            "resolver",
            "handoff",
        ] {
            let mut other = package.clone();
            other.as_object_mut().unwrap().remove(field);
            assert!(resolver(&other, &files).is_err());
            for wrong in [Value::Null, json!("rust-v2")] {
                other[field] = wrong;
                assert!(resolver(&other, &files).is_err());
            }
        }
        files.insert(RETIRED_RELAY.to_owned(), sha256(b"legacy"));
        assert_eq!(resolver(&package, &files), Err("SESSION_CODEC"));
    }
    #[test]
    fn client_requires_its_own_exact_service_and_handoff() {
        let mut files: BTreeMap<_, _> = RESOLVED_SERVICE
            .into_iter()
            .filter(|n| *n != RETIRED_CLIENT)
            .map(|n| (n.to_owned(), sha256(n.as_bytes())))
            .collect();
        let package = json!({"resolver":"rust-v1","outbound":"rust-v2-all",
            "handoff":"rust-v1","clientRegistry":"rust-v1",
            "session":{"files":files,"kind":"rustSources","site":false}});
        assert_eq!(resolver(&package, &files), Ok(true));
        for field in ["resolver", "handoff", "clientRegistry"] {
            for wrong in [Value::Null, json!("rust-v2")] {
                let mut other = package.clone();
                other[field] = wrong;
                assert_eq!(resolver(&other, &files), Err("SESSION_CLIENT"));
            }
        }
        let mut old = package.clone();
        old.as_object_mut().unwrap().remove("clientRegistry");
        assert_eq!(resolver(&old, &files), Err("SESSION_RESOLVER_FILES"));
        files.insert(RETIRED_CLIENT.to_owned(), sha256(b"legacy"));
        assert_eq!(resolver(&package, &files), Err("SESSION_CLIENT"));
    }
    #[test]
    fn resolver_cannot_downgrade_or_mix_service_files() {
        let mut files = BTreeMap::new();
        for path in RESOLVED_SERVICE {
            files.insert(path.to_owned(), sha256(path.as_bytes()));
        }
        let package = json!({"resolver":"rust-v1","outbound":"rust-v2-all",
            "session":{"files":files,"kind":"rustSources","site":false}});
        assert_eq!(resolver(&package, &files), Ok(true));
        for (field, wrong) in [
            ("resolver", Value::Null),
            ("resolver", json!("rust-v2")),
            ("outbound", json!("rust-v2")),
        ] {
            let mut other = package.clone();
            other[field] = wrong;
            assert_eq!(resolver(&other, &files), Err("SESSION_RESOLVER"));
        }
        let mut site = package.clone();
        site["session"]["site"] = json!(true);
        assert_eq!(resolver(&site, &files), Err("SESSION_RESOLVER"));
        for path in RESOLVED_SERVICE {
            let mut other = files.clone();
            other.insert(path.to_owned(), sha256(b"changed"));
            assert_eq!(resolver(&package, &other), Err("SESSION_RESOLVER_FILES"));
            other.remove(path);
            assert_eq!(resolver(&package, &other), Err("SESSION_RESOLVER_FILES"));
        }
        let mut old = package.clone();
        old.as_object_mut().unwrap().remove("resolver");
        for path in RETIRED_RESOLVERS {
            assert_eq!(resolver(&old, &files), Err("SESSION_RESOLVER"));
            files.insert(path.to_owned(), sha256(path.as_bytes()));
            assert_eq!(resolver(&package, &files), Err("SESSION_RESOLVER_FILES"));
        }
        assert_eq!(resolver(&old, &files), Ok(false));
    }
    #[test]
    fn rejects_manifest_escape_and_case_collision() {
        for name in [
            "..",
            "/a",
            "a/b/..",
            "sub\\dir",
            "dir./test",
            "C:/other",
            "a:stream",
            "./a",
            "b//c",
        ] {
            assert!(checked_name(name).is_err());
        }
        let pin = sha256(b"test");
        assert!(manifest(&json!({"Foo":pin,"foo":pin}), 4).is_err());
        assert!(manifest(&json!({"Foo":pin}), 1).is_ok());
    }
    #[test]
    fn database_is_bound_to_physical_file() {
        let p = std::env::temp_dir().join(format!("owner-check-{}.tmp", std::process::id()));
        let mut f = File::create_new(&p).unwrap();
        f.write_all(b"synthetic").unwrap();
        drop(f);
        assert_eq!(
            database(&p, [0, 0], true).unwrap_err(),
            "SESSION_DATABASE_CHANGED"
        );
        assert_eq!(
            database(&p, [0, 0], false).unwrap_err(),
            "SESSION_DATABASE_CHANGED"
        );
        fs::remove_file(p).unwrap();
    }
}
