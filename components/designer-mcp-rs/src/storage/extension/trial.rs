//! One authorized transition of the GapsCfe lab. The launcher binds the FileDB
//! runtime independently of the stand. A claim survives every subsequent error.
use super::super::{Check, hash, need};
use super::{BAD, NAME, Probe, tool};
use crate::profile::{hex, local, pinned, single_file};
use crate::session::database_id;
use serde_json::{Value, json};
use std::{
    ffi::OsString, fs::OpenOptions, io::Read, os::windows::fs::OpenOptionsExt, path::PathBuf,
};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

const COMPARISON: &str = "ed8c84e84050e0a7117867d830e2a7c881eb3701e23eb59334967d1bf653dba9";
const PROFILE: &str = "CFE_TRIAL_PROFILE";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Permit {
    schema_version: u32,
    operation_id: String,
    stand_id: String,
    binding_sha256: String,
    previous_sha256: String,
    baseline_sha256: String,
    target_sha256: String,
    approve_load: bool,
    approve_update: bool,
    approve_client: bool,
}
impl Permit {
    fn validate(&self, id: &str) -> Check<()> {
        need(
            self.schema_version == 1
                && self.operation_id == id
                && hex(id, 32)
                && id != "00000000000000000000000000000000"
                && id != self.stand_id
                && hex(&self.stand_id, 32)
                && self.target_sha256 == TARGET
                && self.approve_load
                && self.approve_update
                && self.approve_client
                && [
                    &self.binding_sha256,
                    &self.previous_sha256,
                    &self.baseline_sha256,
                ]
                .into_iter()
                .all(|v| hex(v, 64)),
            PROFILE,
        )
    }
}
use crate::session::{after, environment, launch_in, persist, prepare::directory};
use crate::template::locked;
use rmcp::model::{Tool, ToolAnnotations};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    os::windows::io::{AsRawHandle, IntoRawHandle},
    sync::Mutex,
};
use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::Threading::{GetExitCodeProcess, WaitForSingleObject},
};

pub(crate) const APPLY: &str = "apply_configuration_extension";
const OP: &str = "operation_status";
const TARGET: &str = "17aa5fdd127f1fd55c48726f9a9bd376619ca287b2c60827a96c2f7b8ecbc55e";
const UNKNOWN: &str = "CFE_OUTCOME_UNKNOWN";
const DRIFT: &str = "CFE_BASELINE_DRIFT";
pub(crate) struct Trial {
    probe: Probe,
    permit: Permit,
    pin: String,
    runtime_path: PathBuf,
    runtime_pin: String,
    file_id: [u64; 2],
    busy: Mutex<()>,
}

impl Trial {
    fn arguments(&self, key: &str) -> Value {
        if key == OP {
            json!({"operationId":self.permit.operation_id.as_str()})
        } else {
            json!({"operationId":self.permit.operation_id.as_str(),"permitSha256":self.pin,"approveLoad":true,"approveUpdate":true,"approveClient":true,"expectedBaseline":self.permit.baseline_sha256.as_str(),"targetSha256":TARGET})
        }
    }

    pub(crate) fn trial_tool(&self, key: &str) -> Option<Tool> {
        if key == NAME {
            return Some(tool());
        }
        let (name, description) = match key {
            APPLY => (
                APPLY,
                "Load, apply and verify one approved GapsCfe update with a client to the owned training FileDB. Each permission is required.",
            ),
            OP => (OP, "Check local operation evidence. Never replays a write."),
            _ => return None,
        };
        let args = self.arguments(key);
        let mut fields = json!({});
        let mut required = vec![];
        for (k, v) in args.as_object()? {
            required.push(k);
            fields[k] = json!({"type":if v.is_string(){"string"}else{"boolean"},"const":v});
        }
        let schema = json!({"type":"object","properties":fields,"required":required,"additionalProperties":false});
        Some(
            Tool::new(name, description, schema.as_object()?.clone()).with_annotations(
                ToolAnnotations::new()
                    .read_only(key == OP)
                    .destructive(key == APPLY)
                    .idempotent(key == OP)
                    .open_world(false),
            ),
        )
    }
}
fn present(path: &std::path::Path) -> Check<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            local(path)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => Err(UNKNOWN),
    }
}
fn value(data: &[u8]) -> Check<Value> {
    serde_json::from_slice(data).map_err(|_| BAD)
}
fn json_hash(v: &Value) -> Check<String> {
    Ok(hash(&serde_json::to_vec(v).map_err(|_| BAD)?))
}
impl Trial {
    pub(crate) fn open(args: &[OsString]) -> Check<Self> {
        need(
            args.len() == 10
                && args[0] == "--extension-trial"
                && args[2] == "--sha256"
                && args[4] == "--one-operation"
                && args[6] == "--filedb-runtime"
                && args[8] == "--filedb-sha256",
            PROFILE,
        )?;
        let runtime_path = PathBuf::from(&args[7]);
        let runtime_pin = args[9].to_str().ok_or(PROFILE)?.to_string();
        need(runtime_path.is_absolute() && hex(&runtime_pin, 64), PROFILE)?;
        let path = PathBuf::from(&args[1]);
        let root = path.parent().ok_or(PROFILE)?;
        let task = root
            .parent()
            .and_then(|d| d.file_name())
            .and_then(|n| n.to_str())
            .ok_or(PROFILE)?;
        need(
            task.starts_with("extension-")
                && (11..=48).contains(&task.len())
                && task
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !runtime_path.starts_with(root)
                && path == root.join("permit.json"),
            PROFILE,
        )?;
        let pin = args[3].to_str().ok_or(PROFILE)?;
        need(hex(pin, 64), PROFILE)?;
        let permit: Permit =
            serde_json::from_slice(&pinned(&path, pin, 16384)?).map_err(|_| PROFILE)?;
        permit.validate(args[5].to_str().ok_or(PROFILE)?)?;
        let probe = Probe::open(&[
            "--extension-state".into(),
            root.join("binding.json").into_os_string(),
            "--sha256".into(),
            permit.binding_sha256.clone().into(),
        ])?;
        need(
            probe.binding.root == root
                && probe.binding.stand_id == permit.stand_id
                && probe.binding.comparison_sha256 == COMPARISON,
            PROFILE,
        )?;
        let mut file_id = [0; 2];
        for (num, s) in file_id.iter_mut().zip(&probe.binding.database_id) {
            *num = u64::from_str_radix(s, 16).map_err(|_| PROFILE)?;
        }
        let trial = Self {
            probe,
            permit,
            pin: pin.to_owned(),
            runtime_path,
            runtime_pin,
            file_id,
            busy: Mutex::new(()),
        };
        trial.pin_inputs(&mut Vec::new())?;
        Ok(trial)
    }
    fn check_root(&self) -> Check<()> {
        let root = &self.probe.binding.root;
        for entry in fs::read_dir(root).map_err(|_| DRIFT)? {
            let item = entry.map_err(|_| DRIFT)?;
            let name = item.file_name();
            let name = name.to_str().ok_or(DRIFT)?;
            need(
                matches!(
                    name,
                    "seed"
                        | "create"
                        | "database"
                        | "seed-load"
                        | "seed-update"
                        | "load-A"
                        | "update-A"
                        | "observe-A"
                        | "A.json"
                        | "A.cfe"
                        | "B.cfe"
                        | "grant.json"
                        | "owner.json"
                        | "binding.json"
                        | "permit.json"
                        | "operation.claim"
                ) || name == self.permit.operation_id,
                DRIFT,
            )?;
            local(&item.path())?;
        }
        Ok(())
    }
    fn claim(&self) -> PathBuf {
        self.probe.binding.root.join("operation.claim")
    }
    fn work(&self) -> PathBuf {
        self.probe
            .binding
            .root
            .join(self.permit.operation_id.as_str())
    }
    fn pin_inputs(&self, held: &mut Vec<File>) -> Check<PathBuf> {
        let root = &self.probe.binding.root;
        self.check_root()?;
        locked(&root.join("permit.json"), &self.pin, 16384, held)?;
        locked(
            &root.join("binding.json"),
            &self.permit.binding_sha256,
            16384,
            held,
        )?;
        let folder = directory(&root.join("database"))?;
        let folder_id = database_id(&folder)?;
        held.push(folder);
        for dir in [root.to_owned(), root.join("observe-A")] {
            held.push(directory(&dir)?);
        }
        let grant = value(&locked(
            &root.join("grant.json"),
            self.probe.binding.grant_sha256.as_str(),
            16384,
            held,
        )?)?;
        let owner = value(&locked(
            &root.join("owner.json"),
            self.probe.binding.owner_sha256.as_str(),
            16384,
            held,
        )?)?;
        let prior = value(&locked(
            &root.join("observe-A/verified.json"),
            self.permit.previous_sha256.as_str(),
            16384,
            held,
        )?)?;
        need(
            grant["ownerSha256"] == self.probe.binding.owner_sha256.as_str()
                && owner["artificial"] == true
                && owner["task"].as_str()
                    == root
                        .parent()
                        .and_then(|d| d.file_name())
                        .and_then(|n| n.to_str())
                && owner["folder"] == json!(folder_id)
                && owner["standId"] == grant["standId"]
                && owner["database"] == json!(root.join("database"))
                && owner["runtime"]["version"] == "8.3.18.1208"
                && prior["owner"] == self.probe.binding.owner_sha256.as_str()
                && prior["after"]["digest"] == self.permit.baseline_sha256.as_str()
                && prior["after"]["identity"] == json!(self.file_id)
                && prior["effect"] == json!({"name":"GapsCfe","version":"1.0.0","effect":"A"})
                && grant["after"]["sha256"] == TARGET
                && !present(&root.join("repository"))?,
            DRIFT,
        )?;
        locked(
            &root.join("A.cfe"),
            grant["before"]["sha256"].as_str().ok_or(BAD)?,
            65536,
            held,
        )?;
        locked(&root.join("B.cfe"), TARGET, 65536, held)?;
        let profile = locked(&self.runtime_path, &self.runtime_pin, 16384, held)?;
        let exe = crate::session::approved_runtime(&profile)?;
        let bin = exe.parent().ok_or(BAD)?;
        let runtime = value(&profile)?;
        need(
            owner["runtime"]
                == json!({
                    "version":runtime["version"],"hashes":runtime["hashes"],"platformExe":exe,
                    "thinClientExe":bin.join("1cv8c.exe"),"comConnectorDll":bin.join("comcntr.dll")
                }),
            DRIFT,
        )?;
        held.push(directory(bin)?);
        for name in ["1cv8.exe", "techsys.dll", "techsys_1.dll"] {
            let digest = owner["runtime"]["hashes"][name].as_str().ok_or(BAD)?;
            locked(&bin.join(name), digest, 128 * 1024 * 1024, held)?;
        }
        crate::platform::pilot_image(&exe)?;
        Ok(exe)
    }

    fn fingerprint(&self) -> Check<String> {
        let db = self.probe.binding.root.join("database/1Cv8.1CD");
        local(&db)?;
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&db)
            .map_err(|_| "CFE_DATABASE_BUSY_OR_MISSING")?;
        single_file(&file)?;
        need(database_id(&file)? == self.file_id, DRIFT)?;
        let mut hash = Sha256::new();
        let mut buf = [0; 32768];
        let mut total = 0;
        loop {
            let count = file.read(&mut buf).map_err(|_| DRIFT)?;
            if count == 0 {
                break;
            }
            total += count;
            need(total <= 2383872, DRIFT)?;
            hash.update(&buf[..count]);
        }
        need(
            total == 2383872 && database_id(&file)? == self.file_id,
            DRIFT,
        )?;
        Ok(format!("{:x}", hash.finalize()))
    }
    fn state(&self, expected: &str) -> Check<Value> {
        self.check_root()?;
        let v = self.probe.call(&json!({"nocache":true}))?;
        need(v["state"] == expected, DRIFT)?;
        Ok(v)
    }
    fn intent(&self) -> Value {
        json!({"operationId":self.permit.operation_id.as_str(),"grant":self.probe.binding.grant_sha256.as_str(),"owner":self.probe.binding.owner_sha256.as_str(),"previous":self.permit.previous_sha256.as_str(),"pin":self.pin,"arguments":self.arguments(APPLY),"automaticRetry":false})
    }
    fn note(&self, name: &str, v: Value) -> Check<String> {
        persist(&self.work().join(format!("{name}.json")), v)
    }

    fn run_child(&self, label: &str, exe: &std::path::Path, args: &[String]) -> Check<Value> {
        let work = self.work();
        let (child, pid, birth) = launch_in(exe, &work, &args, Some(&work))?;
        let info = json!({"pid":pid,"birth":birth,"stage":label});
        let noted = self.note(&format!("{label}-process"), info.clone());
        let mut code = 0;
        // SAFETY: this is the owned handle returned by launch_in, closed exactly once below.
        let known = unsafe {
            WaitForSingleObject(child.as_raw_handle(), 180000) == 0
                && GetExitCodeProcess(child.as_raw_handle(), &mut code) != 0
        };
        let closed = unsafe { CloseHandle(child.into_raw_handle()) } != 0;
        need(known && closed, UNKNOWN)?;
        after::gone(&info)?;
        noted?;
        self.note(
            &format!("{label}-exit"),
            json!({"process":info,"exitCode":code,"handleClosed":true}),
        )?;
        need(code == 0, UNKNOWN)?;
        Ok(info)
    }
    fn perform(
        &self,
        exe: &std::path::Path,
        load: bool,
        start: &Value,
        before: &str,
    ) -> Check<Value> {
        let (label, expected, next) = if load {
            ("load", "before", "loaded")
        } else {
            ("update", "loaded", "applied")
        };
        let path = |p: PathBuf| p.to_str().map(str::to_string).ok_or(BAD);
        let work = self.work();
        let db = self.probe.binding.root.join("database");
        let mut args = vec!["DESIGNER".into(), "/F".into(), path(db)?];
        if load {
            args.extend([
                "/LoadCfg".into(),
                path(self.probe.binding.root.join("B.cfe"))?,
            ]);
        } else {
            args.push("/UpdateDBCfg".into());
        }
        args.extend([
            "-Extension".into(),
            "GapsCfe".into(),
            "/UseHwLicenses+".into(),
            "/DisableStartupDialogs".into(),
            "/DisableStartupMessages".into(),
            "/DisableUnrecoverableErrorMessage".into(),
            "/Out".into(),
            path(work.join(format!("{label}.private.log")))?,
        ]);
        let intent = json!({"operationId":self.permit.operation_id.as_str(),"stage":label,"prior":start,"digest":before,"target":TARGET});
        self.note(&format!("{label}-intent"), intent)?;
        need(
            self.state(expected)? == *start && self.fingerprint()? == before,
            DRIFT,
        )?;
        let info = self.run_child(label, exe, &args)?;
        let state = self.state(next)?;
        let digest = self.fingerprint()?;
        need(digest != before, DRIFT)?;
        if load {
            need(
                start["activeStreams"] == state["activeStreams"]
                    && start["recordSha256"] == state["recordSha256"],
                DRIFT,
            )?;
        } else {
            need(
                start["pendingStreams"] == state["activeStreams"]
                    && state["pendingStreams"].is_null(),
                DRIFT,
            )?;
        }
        let receipt = json!({"process":info,"state":state,"digest":digest});
        self.note(&format!("{label}-verified"), receipt.clone())?;
        Ok(receipt)
    }
    fn execute(&self, exe: &std::path::Path, held: &mut Vec<File>, start: Value) -> Check<()> {
        let dir = self.work();
        fs::create_dir(&dir).map_err(|_| UNKNOWN)?;
        held.push(directory(&dir)?);
        for name in ["local", "roaming", "temp"] {
            let child = dir.join(name);
            fs::create_dir(&child).map_err(|_| UNKNOWN)?;
            held.push(directory(&child)?);
        }
        let saved = self.perform(exe, true, &start, self.permit.baseline_sha256.as_str())?;
        let end = self.perform(
            exe,
            false,
            &saved["state"],
            saved["digest"].as_str().ok_or(BAD)?,
        )?;
        let client = self.observe(exe, &end, held)?;
        self.note(
            "result",
            json!({"operationId":self.permit.operation_id.as_str(),"claim":json_hash(&self.intent())?,
            "initial":start,"loaded":saved,"applied":end,"client":client}),
        )?;
        Ok(())
    }
    fn review(&self) -> Check<Value> {
        let mut held = Vec::new();
        self.pin_inputs(&mut held)?;
        held.push(directory(&self.work())?);
        locked(&self.claim(), &json_hash(&self.intent())?, 16384, &mut held)?;
        let path = self.work().join("result.json");
        let raw = crate::profile::bounded(&path, 65536)?;
        let digest = hash(&raw);
        let record = value(&locked(&path, &digest, 65536, &mut held)?)?;
        need(
            record["operationId"] == self.permit.operation_id.as_str()
                && record["claim"] == json_hash(&self.intent())?,
            UNKNOWN,
        )?;
        let start = &record["initial"];
        let saved = &record["loaded"];
        let end = &record["applied"];
        let final_state = self.state("applied")?;
        need(
            start["state"] == "before"
                && saved["state"]["state"] == "loaded"
                && start["activeStreams"] == saved["state"]["activeStreams"]
                && start["recordSha256"] == saved["state"]["recordSha256"]
                && start["activeVersion"] == "1.0.0"
                && saved["state"]["stagedVersion"] == "2.0.0"
                && saved["state"]["pendingStreams"] == end["state"]["activeStreams"]
                && end["state"]["state"] == "applied"
                && end["state"]["activeStreams"] == final_state["activeStreams"]
                && end["state"]["recordSha256"] == final_state["recordSha256"],
            UNKNOWN,
        )?;
        for (stage, prior, before, row) in [
            (
                "load",
                start,
                json!(self.permit.baseline_sha256.as_str()),
                saved,
            ),
            ("update", &saved["state"], saved["digest"].clone(), end),
        ] {
            let process = &row["process"];
            need(
                process["stage"] == stage
                    && row["digest"] != before
                    && row["digest"]
                        .as_str()
                        .is_some_and(|s| crate::profile::hex(s, 64)),
                UNKNOWN,
            )?;
            let expected = json!({"operationId":self.permit.operation_id.as_str(),"stage":stage,"prior":prior,"digest":before,"target":TARGET});
            for (suffix, data) in [
                ("intent", expected),
                ("process", process.clone()),
                (
                    "exit",
                    json!({"process":process,"exitCode":0,"handleClosed":true}),
                ),
                ("verified", row.clone()),
            ] {
                locked(
                    &self.work().join(format!("{stage}-{suffix}.json")),
                    &json_hash(&data)?,
                    32768,
                    &mut held,
                )?;
            }
            after::gone(process)?;
        }
        self.review_client(&mut held, end, &record["client"])?;
        Ok(
            json!({"state":"Applied","operationId":self.permit.operation_id.as_str(),"receiptSha256":digest,"resultKnown":true,
            "automaticRetry":false,"resourcesReleased":true,"activeVersion":"2.0.0",
            "matchedStreams":4,"clientEffectVerified":true,"clientEffect":"B","extension":"GapsCfe"}),
        )
    }
    fn dispatch(&self, key: &str, args: Value) -> Check<Value> {
        let _guard = self.busy.try_lock().map_err(|_| "CFE_BUSY")?;
        if key == NAME {
            return self.probe.call(&args);
        }
        need(
            (key == APPLY || key == OP) && args == self.arguments(key),
            "CFE_AUTHORIZATION_REJECTED",
        )?;
        if present(&self.claim()).map_err(|_| UNKNOWN)?
            || present(&self.work()).map_err(|_| UNKNOWN)?
        {
            return self.review().map_err(|_| UNKNOWN);
        }
        if key == OP {
            // Missing receipts alone do not prove that the operation never ran.
            let mut held = Vec::new();
            self.pin_inputs(&mut held).map_err(|_| UNKNOWN)?;
            self.state("before").map_err(|_| UNKNOWN)?;
            need(
                self.fingerprint().map_err(|_| UNKNOWN)? == self.permit.baseline_sha256
                    && !present(&self.claim()).map_err(|_| UNKNOWN)?
                    && !present(&self.work()).map_err(|_| UNKNOWN)?,
                UNKNOWN,
            )?;
            return Ok(
                json!({"state":"NotStarted","operationId":self.permit.operation_id.as_str(),"automaticRetry":false}),
            );
        }
        environment::check_private()?;
        let mut held = Vec::new();
        let exe = self.pin_inputs(&mut held)?;
        let start = self.state("before")?;
        need(
            self.fingerprint()? == self.permit.baseline_sha256.as_str(),
            DRIFT,
        )?;
        self.check_root()?;
        persist(&self.claim(), self.intent()).map_err(|_| UNKNOWN)?;
        locked(
            &self.claim(),
            &json_hash(&self.intent()).map_err(|_| UNKNOWN)?,
            16384,
            &mut held,
        )
        .map_err(|_| UNKNOWN)?;
        self.execute(&exe, &mut held, start).map_err(|_| UNKNOWN)?;
        drop(held);
        self.review().map_err(|_| UNKNOWN)
    }
    pub(crate) fn invoke(&self, key: &str, args: Value) -> Result<Value, Value> {
        self.dispatch(key, args).map_err(|code| {
            let uncertain = code == UNKNOWN || code == "CFE_BUSY";
            json!({"code":code,"operationId":self.permit.operation_id.as_str(),"state":if uncertain{"UNKNOWN"}else{"refused"},
              "resultKnown":!uncertain,"automaticRetry":false})
        })
    }
}

// Independent effect check. A new process must prove that B ran.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientResult {
    name: String,
    version: String,
    effect: String,
}

fn accepted(bytes: &[u8]) -> Check<Value> {
    let reply: ClientResult = serde_json::from_slice(bytes).map_err(|_| UNKNOWN)?;
    need(
        reply.name == "GapsCfe" && reply.version == "2.0.0" && reply.effect == "B",
        UNKNOWN,
    )?;
    Ok(json!({"name":reply.name,"version":reply.version,"effect":reply.effect}))
}

impl Trial {
    fn client_intent(&self, end: &Value) -> Check<Value> {
        Ok(
            json!({"operationId":self.permit.operation_id.as_str(),"stage":"client","after":json_hash(end)?,
               "expected":{"name":"GapsCfe","version":"2.0.0","effect":"B"}}),
        )
    }
    fn observe(&self, exe: &std::path::Path, end: &Value, held: &mut Vec<File>) -> Check<Value> {
        let dir = self.work();
        let db = self.probe.binding.root.join("database");
        let output = dir.join("effect.json");
        let path = |p: &std::path::Path| p.to_str().map(str::to_owned).ok_or(BAD);
        let args = vec![
            "ENTERPRISE".into(),
            "/F".into(),
            path(&db)?,
            "/RunModeManagedApplication".into(),
            format!("/C{}", path(&output)?),
            "/UseHwLicenses+".into(),
            "/DisableStartupDialogs".into(),
            "/DisableStartupMessages".into(),
            "/DisableUnrecoverableErrorMessage".into(),
            "/Out".into(),
            path(&dir.join("client.private.log"))?,
        ];
        self.note("client-intent", self.client_intent(end)?)?;
        need(
            !present(&output)?
                && self.state("applied")? == end["state"]
                && self.fingerprint()? == end["digest"],
            DRIFT,
        )?;
        let info = self.run_child("client", exe, &args)?;
        let bytes = crate::profile::bounded(&output, 1024)?;
        let pin = hash(&bytes);
        let reply = accepted(&locked(&output, &pin, 1024, held)?)?;
        let state = self.state("applied")?;
        need(
            state["activeStreams"] == end["state"]["activeStreams"]
                && state["recordSha256"] == end["state"]["recordSha256"],
            UNKNOWN,
        )?;
        let data = json!({"process":info,"reply":reply,"fileSha256":pin,
            "state":state,"digest":self.fingerprint()?});
        self.note("client-verified", data.clone())?;
        Ok(data)
    }

    fn review_client(&self, held: &mut Vec<File>, end: &Value, client: &Value) -> Check<()> {
        let dir = self.work();
        let info = &client["process"];
        let reply = accepted(&locked(
            &dir.join("effect.json"),
            client["fileSha256"].as_str().ok_or(UNKNOWN)?,
            1024,
            held,
        )?)?;
        need(
            info["stage"] == "client"
                && client["reply"] == reply
                && client["state"]["activeStreams"] == end["state"]["activeStreams"]
                && client["state"]["recordSha256"] == end["state"]["recordSha256"]
                && client["state"] == self.state("applied")?
                && client["digest"] == self.fingerprint()?,
            UNKNOWN,
        )?;
        for (suffix, data) in [
            ("intent", self.client_intent(end)?),
            ("process", info.clone()),
            (
                "exit",
                json!({"process":info,"exitCode":0,"handleClosed":true}),
            ),
            ("verified", client.clone()),
        ] {
            locked(
                &dir.join(format!("client-{suffix}.json")),
                &json_hash(&data)?,
                32768,
                held,
            )?;
        }
        after::gone(info)
    }
}

#[cfg(test)]
mod effect_tests {
    use super::*;
    fn valid_permit() -> Value {
        json!({"schemaVersion":1,"operationId":"a".repeat(32),"standId":"b".repeat(32),
            "bindingSha256":"a".repeat(64),"previousSha256":"b".repeat(64),
            "baselineSha256":"c".repeat(64),"targetSha256":TARGET,
            "approveLoad":true,"approveUpdate":true,"approveClient":true})
    }

    #[test]
    fn extension_trial_ties_all_three_permissions_to_one_operation() {
        let valid = valid_permit();
        let id = "a".repeat(32);
        let p: Permit = serde_json::from_value(valid.clone()).unwrap();
        p.validate(&id).unwrap();
        assert_eq!(p.validate(&"d".repeat(32)), Err(PROFILE));
        for (k, v) in [
            ("schemaVersion", json!(2)),
            ("approveLoad", json!(false)),
            ("approveUpdate", json!(false)),
            ("approveClient", json!(false)),
            ("standId", json!(id)),
            ("bindingSha256", json!("bad")),
            ("previousSha256", json!("")),
            ("baselineSha256", json!("0".repeat(63))),
            ("targetSha256", json!("1".repeat(64))),
        ] {
            let mut bad = valid.clone();
            bad[k] = v;
            let p: Permit = serde_json::from_value(bad).unwrap();
            assert_eq!(p.validate(&id), Err(PROFILE), "{k}");
        }
        let mut bad = valid;
        bad["allowRetry"] = json!(true);
        assert!(serde_json::from_value::<Permit>(bad).is_err());
    }

    #[test]
    fn extension_trial_cannot_start_without_an_independent_runtime_profile() {
        let args: Vec<OsString> = [
            "--extension-trial",
            "permit.json",
            "--sha256",
            &"a".repeat(64),
            "--one-operation",
            &"b".repeat(32),
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        assert!(matches!(Trial::open(&args), Err(PROFILE)));
        let wrong: Vec<OsString> = args
            .into_iter()
            .chain(
                [
                    "--filedb-runtime",
                    "relative.json",
                    "--filedb-sha256",
                    &"a".repeat(64),
                ]
                .into_iter()
                .map(OsString::from),
            )
            .collect();
        assert!(matches!(Trial::open(&wrong), Err(PROFILE)));
    }
    #[test]
    fn extension_trial_exact_effect_only() {
        let good = br#"{"name":"GapsCfe","version":"2.0.0","effect":"B"}"#;
        assert!(accepted(good).is_ok());
        for bad in [
            r#"{"name":"Other","version":"2.0.0","effect":"B"}"#,
            r#"{"name":"GapsCfe","version":"1.0.0","effect":"B"}"#,
            r#"{"name":"GapsCfe","version":"2.0.0","effect":"A"}"#,
            r#"{"name":"GapsCfe","version":"2.0.0","effect":"B","other":1}"#,
            r#"{"name":"GapsCfe","version":"2.0.0","effect":"A","effect":"B"}"#,
            r#"{"name":"GapsCfe","version":"2.0.0"}"#,
            r#"{}"#,
        ] {
            assert_eq!(accepted(bad.as_bytes()), Err(UNKNOWN));
        }
    }
}
