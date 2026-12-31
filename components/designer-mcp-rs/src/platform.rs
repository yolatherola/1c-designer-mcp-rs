//! Windows server architecture and 1C target architecture are independent.
//! A profile grants explicit build/architecture pairs, never a search path.
use crate::{
    profile::{hex, local, pinned, single_file},
    resource::{Check, need},
};
use designer_mcp::sha256;
use rmcp::model::{Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{File, OpenOptions},
    io::Read,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

pub const RESOLVE: &str = "resolve_1c_client";
const BUILD: &str = "8.3.27.1859";
const SERVER: &str = if cfg!(target_arch = "x86_64") {
    "x64"
} else {
    std::env::consts::ARCH
};
const PROFILE: &str = "CLIENT_PROFILE";
const ARGS: &str = "CLIENT_ARGUMENTS";
const PE: &str = "CLIENT_PE_INVALID";
const MISMATCH: &str = "CLIENT_ARCHITECTURE_MISMATCH";
const DRIFT: &str = "CLIENT_IMAGE_DRIFT";
const NAMES: [&str; 7] = [
    "1cv8.exe",
    "1cv8c.exe",
    "config.dll",
    "comcntr.dll",
    "frntend.dll",
    "basicui.dll",
    "techsys.dll",
];

// SHA-256 of each original, signature-verified file. A build number alone
// cannot authorize an executable or a native editor adapter.
const X86: [&str; 7] = [
    "b392430e3efd8273953f8f226522e9c56262a4656885d93e3ae5677ab7f7f4c1", // 1cv8.exe
    "deb52c56a6d7cb816f24c451f0de3750041be68ea33b0bc47b2a6aed8764d83f", // 1cv8c.exe
    "efd6e227e1cba22547342e21dc10d74ef725e290554ae28f41141ec88de4208e", // config.dll
    "4ecc3c126f177559435d163d91241f5a1763350cc8ec70af96bf206ca768e97f", // comcntr.dll
    "3af119102290891d6c96eb3954e38eab145f12e07430789c1a66098679678281", // frntend.dll
    "791da9f6775511afc1a775b2c21d03abe20b4e7a09d955633917ca6a0b730125", // basicui.dll
    "9c117f0cfa07503ec007684b89851393277e5cd2edf49af0e1a58660ba09be6f", // techsys.dll
];
const X64: [&str; 7] = [
    "4b8f077912626359cf943a85b2fe3fe4bd088d1a512a904db2994e883c25083d", // 1cv8.exe
    "042b0d665f4f62c27b3f4808940cada9bf27d9405c927fc37c8f5ce64faef4dd", // 1cv8c.exe
    "8f72ba63ecf69824708e91bcb52c5ae5de3949a37a624e393971b0db4a2e4001", // config.dll
    "5957eb33b8b3e74c005dfadeb70d89df17854a2ee70fe1ed49811d11bc0c6791", // comcntr.dll
    "10cbe66251b48ba9b6af3757a215bf385386a11df7b20bc40d53b9a2dd0ca0cf", // frntend.dll
    "189d65a6a3dd49a5c177af1c6f83ea0cd7d0d6ae7b14877bbe371ab8193e4e8b", // basicui.dll
    "bd3bb6d44af49c323871652f63938fe9923898c758678a5d87de1ed00207416a", // techsys.dll
];

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum Arch {
    X86,
    X64,
}

impl Arch {
    fn name(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
        }
    }
    fn pins(self) -> &'static [&'static str; 7] {
        match self {
            Self::X86 => &X86,
            Self::X64 => &X64,
        }
    }
}

// Read only standard DOS, COFF and optional-header fields. No library is loaded.
fn architecture(data: &[u8], dll: bool) -> Check<Arch> {
    let u16at = |s: &[u8], i: usize| -> Check<u16> {
        Ok(u16::from_le_bytes(
            s.get(i..i + 2).ok_or(PE)?.try_into().map_err(|_| PE)?,
        ))
    };
    need(data.starts_with(b"MZ"), PE)?;
    let offset =
        u32::from_le_bytes(data.get(60..64).ok_or(PE)?.try_into().map_err(|_| PE)?) as usize;
    need(offset >= 64, PE)?;
    let nt = data.get(offset..).ok_or(PE)?;
    need(nt.starts_with(b"PE\0\0"), PE)?;
    let sections = u16at(nt, 6)? as usize;
    let size = u16at(nt, 20)? as usize;
    let flags = u16at(nt, 22)?;
    need(
        (1..=96).contains(&sections)
            && nt.len() >= 24 + size + 40 * sections
            && flags & 2 != 0
            && (flags & 0x2000 != 0) == dll,
        PE,
    )?;
    match (u16at(nt, 4)?, u16at(nt, 24)?) {
        (0x14c, 0x10b) if size >= 96 => Ok(Arch::X86),
        (0x8664, 0x20b) if size >= 112 => Ok(Arch::X64),
        _ => Err(PE),
    }
}

fn pair(exe: &[u8], dll: &[u8]) -> Check<Arch> {
    let target = architecture(exe, false)?;
    need(architecture(dll, true)? == target, MISMATCH)?;
    Ok(target)
}

pub(crate) fn pilot_image(path: &Path) -> Check<Vec<u8>> {
    need(
        path.file_name().is_some_and(|n| n == "1cv8.exe"),
        "PLATFORM",
    )?;
    let image = pinned(path, crate::profile::PLATFORM, 16 * 1024 * 1024)?;
    need(architecture(&image, false)? == Arch::X86, MISMATCH)?;
    Ok(image)
}

pub(crate) fn pilot_pair(exe: &Path, dll: &Path, pin: &str) -> Check<()> {
    let image = pilot_image(exe)?;
    let library = pinned(dll, pin, 16 * 1024 * 1024)?;
    need(pair(&image, &library)? == Arch::X86, MISMATCH)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    version: String,
    architecture: Arch,
    bin: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    clients: Vec<Entry>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: String,
    architecture: Arch,
    nocache: bool,
}

pub struct Clients {
    path: PathBuf,
    pin: String,
    dirs: BTreeMap<Arch, PathBuf>,
}

fn grants(m: Manifest) -> Check<BTreeMap<Arch, PathBuf>> {
    need(
        m.schema == "1c-client-platforms/1" && (1..=2).contains(&m.clients.len()),
        PROFILE,
    )?;
    let mut dirs = BTreeMap::new();
    for c in m.clients {
        need(
            c.version == BUILD
                && !dirs.values().any(|d| d == &c.bin)
                && dirs.insert(c.architecture, c.bin).is_none(),
            PROFILE,
        )?;
    }
    Ok(dirs)
}

fn hold(path: &Path) -> Check<File> {
    local(path)?;
    let f = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| "CLIENT_FILE")?;
    single_file(&f)?;
    need(f.metadata().is_ok_and(|m| m.is_file()), "CLIENT_FILE")?;
    Ok(f)
}

fn verify(mut f: &File, arch: Arch, i: usize) -> Check<()> {
    let mut data = Vec::new();
    const MAX: u64 = 32 * 1024 * 1024;
    need(f.metadata().is_ok_and(|m| m.len() <= MAX), DRIFT)?;
    (&mut f)
        .take(MAX + 1)
        .read_to_end(&mut data)
        .map_err(|_| DRIFT)?;
    need(data.len() as u64 <= MAX, DRIFT)?;
    need(architecture(&data, i >= 2)? == arch, MISMATCH)?;
    need(sha256(&data) == arch.pins()[i], DRIFT)
}

// An installed client grant never authorizes a launch. Only the complete,
// separately copied EN/RU client inventories are eligible for this trial.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Trial {
    schema_version: u32,
    purpose: String,
    architecture: Arch,
    version: String,
    bin: PathBuf,
    inventory_sha256: String,
}

impl Trial {
    fn check(&self, root: &Path) -> Check<()> {
        let digest = match self.architecture {
            Arch::X86 => "edcf60bd00fca3df9e988e10082435897069a0a46a38dc4991a896bba9d9cb00",
            Arch::X64 => "0d4404f5597332c5fa2b96dd4b263c527f4f5d2efac0e75af80dbd7955092d0e",
        };
        need(
            self.schema_version == 2
                && self.purpose == "owned-filedb-qualification"
                && self.version == BUILD
                && self.bin == root.join("bin")
                && self.inventory_sha256 == digest,
            "QUALIFICATION_PROFILE",
        )
    }
}

pub(crate) struct Candidate {
    trial: Trial,
    names: BTreeMap<String, PathBuf>,
    _guards: Vec<File>,
}

fn listing(dir: &Path) -> Check<BTreeMap<String, PathBuf>> {
    let bad = "QUALIFICATION_FILE";
    let mut names = BTreeMap::new();
    for entry in std::fs::read_dir(dir).map_err(|_| bad)? {
        let entry = entry.map_err(|_| bad)?;
        let name = entry.file_name().into_string().map_err(|_| bad)?;
        need(
            names.len() < 700
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"+._-".contains(&c))
                && names
                    .insert(name.to_ascii_lowercase(), entry.path())
                    .is_none(),
            bad,
        )?;
    }
    Ok(names)
}

impl Candidate {
    pub fn open(path: &Path, pin: &str) -> Check<Self> {
        use crate::session::prepare::directory;
        const BAD: &str = "QUALIFICATION_PATH";
        let root = path.parent().ok_or(BAD)?;
        need(
            path.file_name().is_some_and(|s| s == "runtime.json")
                && root
                    .parent()
                    .and_then(Path::file_name)
                    .is_some_and(|s| s == "build")
                && root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.strip_prefix("qualification-"))
                    .is_some_and(|s| hex(s, 32))
                && root
                    .to_str()
                    .is_some_and(|s| !s.contains([';', '=', '"', '\r', '\n', '\t', ','])),
            BAD,
        )?;
        let mut guards = vec![directory(root)?, hold(path)?];
        let trial: Trial =
            serde_json::from_slice(&pinned(path, pin, 16384)?).map_err(|_| PROFILE)?;
        trial.check(root)?;
        guards.push(directory(&trial.bin)?);
        let names = listing(&trial.bin)?;
        let mut total = 0;
        let mut inventory = String::new();
        for (name, file) in &names {
            let f = hold(file)?;
            let len = f.metadata().map_err(|_| DRIFT)?.len();
            need((1..=128 * 1024 * 1024).contains(&len), DRIFT)?;
            total += len;
            need(total <= 1024 * 1024 * 1024, DRIFT)?;
            let digest = if let Some(i) = NAMES.iter().position(|&n| n == name) {
                verify(&f, trial.architecture, i)?;
                trial.architecture.pins()[i].to_owned()
            } else {
                sha256(&crate::profile::bounded(file, len)?)
            };
            inventory.push_str(&format!("{name} {digest}\n"));
            guards.push(f);
        }
        need(
            sha256(inventory.as_bytes()) == trial.inventory_sha256,
            "QUALIFICATION_DRIFT",
        )?;
        Ok(Self {
            trial,
            names,
            _guards: guards,
        })
    }

    pub fn image(&self) -> Check<&Path> {
        need(
            listing(&self.trial.bin)? == self.names,
            "QUALIFICATION_DRIFT",
        )?;
        Ok(self.names.get("1cv8.exe").ok_or(DRIFT)?.as_path())
    }

    pub fn identity(&self) -> Value {
        json!({"architecture":self.trial.architecture.name(),"version":BUILD,
            "inventorySha256":self.trial.inventory_sha256,"files":self.names.len()})
    }
}

impl Clients {
    pub fn open(args: &[OsString]) -> Check<Self> {
        let [flag, path, tag, pin] = args else {
            return Err(PROFILE);
        };
        let pin = pin.to_str().ok_or(PROFILE)?.to_string();
        need(
            flag == "--client-platforms" && tag == "--sha256" && hex(&pin, 64),
            PROFILE,
        )?;
        let path = PathBuf::from(path);
        let raw = pinned(&path, &pin, 16384)?;
        let dirs = grants(serde_json::from_slice(&raw).map_err(|_| PROFILE)?)?;
        for dir in dirs.values() {
            local(dir)?;
            need(dir.is_dir(), PROFILE)?;
        }
        Ok(Self { path, pin, dirs })
    }
    pub fn status(&self) -> Value {
        json!({"configured":true,"readOnly":true,"serverArchitecture":SERVER,"version":BUILD,
        "configuredArchitectures":self.dirs.keys().map(|a|a.name()).collect::<Vec<_>>(),
        "nativeEditorEnabled":false,"tools":[RESOLVE]})
    }
    fn resolve(&self, name: &str, a: Value) -> Check<Value> {
        need(name == RESOLVE, ARGS)?;
        let request: Request = serde_json::from_value(a).map_err(|_| ARGS)?;
        need(request.nocache && request.version == BUILD, ARGS)?;
        let arch = request.architecture;
        let dir = self.dirs.get(&arch).ok_or("CLIENT_NOT_GRANTED")?;
        let _manifest = hold(&self.path)?;
        pinned(&self.path, &self.pin, 16384).map_err(|_| "CLIENT_PROFILE_DRIFT")?;
        // Keep parents and all seven files stable across the entire snapshot.
        let mut guards = vec![];
        let mut parents = dir
            .ancestors()
            .filter(|p| p.parent().is_some())
            .collect::<Vec<_>>();
        parents.reverse();
        for p in parents {
            guards.push(crate::session::prepare::directory(p)?);
        }
        let images = NAMES
            .iter()
            .map(|name| hold(&dir.join(name)))
            .collect::<Check<Vec<_>>>()?;
        let mut files = BTreeMap::new();
        for (i, file) in images.iter().enumerate() {
            verify(file, arch, i)?;
            files.insert(NAMES[i], arch.pins()[i]);
        }
        pinned(&self.path, &self.pin, 16384).map_err(|_| "CLIENT_PROFILE_DRIFT")?;
        Ok(
            json!({"status":"verified","version":BUILD,"architecture":arch.name(),
            "serverArchitecture":SERVER,"designer":dir.join(NAMES[0]),"thinClient":dir.join(NAMES[1]),
            "sha256":files,"nativeEditorEnabled":false,"processStarted":false,
            "licenseVerified":false,"databaseOpened":false}),
        )
    }
    pub fn call(&self, name: &str, a: Value) -> Result<Value, Value> {
        self.resolve(name, a)
            .map_err(|code| json!({"status":"refused","code":code,"processStarted":false}))
    }
}

pub fn tool(name: &str) -> Option<Tool> {
    if name != RESOLVE {
        return None;
    }
    let schema = json!({"type":"object","properties":{
        "version":{"type":"string","const":BUILD},
        "architecture":{"type":"string","enum":["x86","x64"]},
        "nocache":{"type":"boolean","const":true}},
        "required":["version","architecture","nocache"],"additionalProperties":false});
    Some(Tool::new(RESOLVE,"Verify a selected 1C client and its matching libraries. Returns local executable paths and fingerprints. Does not launch 1C or authorize an editor connection.",schema.as_object()?.clone())
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).idempotent(true).open_world(false)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trial_binds_architecture_directory_and_full_inventory() {
        let root = Path::new(r"C:\lab");
        let mut trial = Trial {
            schema_version: 2,
            purpose: "owned-filedb-qualification".into(),
            architecture: Arch::X64,
            version: BUILD.into(),
            bin: root.join("bin"),
            inventory_sha256: "0d4404f5597332c5fa2b96dd4b263c527f4f5d2efac0e75af80dbd7955092d0e"
                .into(),
        };
        trial.check(root).unwrap();
        assert!(trial.check(Path::new(r"C:\installed")).is_err());
        trial.architecture = Arch::X86;
        assert!(trial.check(root).is_err());
        trial.inventory_sha256 =
            "edcf60bd00fca3df9e988e10082435897069a0a46a38dc4991a896bba9d9cb00".into();
        trial.check(root).unwrap();
        trial.version = "8.3.27".into();
        assert!(trial.check(root).is_err());
    }

    fn pe(arch: Arch, dll: bool) -> Vec<u8> {
        let mut b = vec![0; 512];
        b[..2].copy_from_slice(b"MZ");
        b[60] = 64;
        b[64..68].copy_from_slice(b"PE\0\0");
        let (machine, magic, size): (u16, u16, u16) = match arch {
            Arch::X86 => (0x14c, 0x10b, 224),
            Arch::X64 => (0x8664, 0x20b, 240),
        };
        for (i, x) in [
            (68, machine),
            (70, 1),
            (84, size),
            (86, if dll { 0x2002 } else { 2 }),
            (88, magic),
        ] {
            b[i..i + 2].copy_from_slice(&x.to_le_bytes());
        }
        b
    }
    #[test]
    fn both_client_bitnesses_require_a_matching_library() {
        for target in [Arch::X86, Arch::X64] {
            let exe = pe(target, false);
            assert_eq!(pair(&exe, &pe(target, true)), Ok(target));
            assert_eq!(pair(&exe, &exe), Err(PE));
            assert_eq!(pair(&pe(target, true), &exe), Err(PE));
            for other in [Arch::X86, Arch::X64] {
                if other != target {
                    assert_eq!(pair(&exe, &pe(other, true)), Err(MISMATCH));
                }
            }
        }
    }
    #[test]
    fn machine_and_optional_header_must_agree() {
        for target in [Arch::X86, Arch::X64] {
            for i in [0, 60, 63, 64, 68, 70, 84, 86, 89] {
                let mut b = pe(target, false);
                b[i] ^= 0xff;
                assert_eq!(architecture(&b, false), Err(PE), "{i}");
            }
            let b = pe(target, false);
            for end in 0..340 {
                assert_eq!(architecture(&b[..end], false), Err(PE));
            }
        }
    }
    #[test]
    fn new_builds_are_not_implicitly_authorized() {
        let mut pins = std::collections::BTreeSet::new();
        for v in X86.into_iter().chain(X64) {
            assert!(hex(v, 64) && v != crate::profile::PLATFORM && pins.insert(v));
        }
        let entry = |bin: &str, architecture: Arch| Entry {
            version: BUILD.into(),
            architecture,
            bin: bin.into(),
        };
        let check = |clients| {
            grants(Manifest {
                schema: "1c-client-platforms/1".into(),
                clients,
            })
        };
        assert!(check(vec![]).is_err());
        assert!(check(vec![entry("a", Arch::X86), entry("b", Arch::X86)]).is_err());
        assert!(check(vec![entry("a", Arch::X86), entry("a", Arch::X64)]).is_err());
        assert_eq!(
            check(vec![entry("a", Arch::X86), entry("b", Arch::X64)])
                .unwrap()
                .len(),
            2
        );
        let mut wrong = entry("a", Arch::X86);
        wrong.version = "8.3.27.1936".into();
        assert_eq!(check(vec![wrong]), Err(PROFILE));
    }
    #[test]
    fn never_guess_a_client_or_accept_a_path_from_the_caller() {
        let clients = Clients {
            path: "missing".into(),
            pin: String::new(),
            dirs: BTreeMap::new(),
        };
        let args = json!({"version":BUILD,"architecture":"x86","nocache":true});
        assert_eq!(
            clients.resolve(RESOLVE, args.clone()),
            Err("CLIENT_NOT_GRANTED")
        );
        for (k, v) in [
            ("architecture", json!("auto")),
            ("version", json!("8.3")),
            ("nocache", json!(false)),
            ("bin", json!("x")),
            ("force", json!(true)),
            ("launch", json!(true)),
        ] {
            let mut bad = args.clone();
            bad[k] = v;
            assert_eq!(clients.resolve(RESOLVE, bad), Err(ARGS));
        }
        for k in ["version", "architecture", "nocache"] {
            let mut bad = args.clone();
            bad.as_object_mut().unwrap().remove(k);
            assert_eq!(clients.resolve(RESOLVE, bad), Err(ARGS));
        }
    }
}
