//! Read-only identity of this server's owned artificial FileDB session.
//! The process filter never selects a system process or a different workspace.
use super::{Editor, Tool, ToolAnnotations, Value, json};
use crate::{resource::Check, runtime};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const TOOL: &str = "designer_session_identity";

pub(crate) fn tool() -> Tool {
    let schema = json!({"type":"object","properties":{
        "process_id":{"type":"integer","minimum":1,"maximum":2147483647},
        "nocache":{"type":"boolean","const":true,"default":true}
    },"additionalProperties":false});
    Tool::new(TOOL, "Recheck the Designer already started by this server on its artificial FileDB. Optional process_id only filters that child. No attach, editor read, cluster discovery or write permission.",
        schema.as_object().unwrap().clone()).with_annotations(
        ToolAnnotations::new().read_only(true).destructive(false).idempotent(true).open_world(false))
}

fn instant(ticks: u64) -> Check<String> {
    let value = runtime::utc(&format!("{ticks:016x}"))?;
    // The FileDB owner contract uses ISO 8601 with microsecond precision.
    let prefix = value.get(..26).ok_or("IDENTITY_TIME")?;
    Ok(format!("{prefix}+00:00"))
}

fn observed() -> Check<String> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "IDENTITY_TIME")?;
    let ticks = 116_444_736_000_000_000u128 + elapsed.as_nanos() / 100;
    instant(u64::try_from(ticks).map_err(|_| "IDENTITY_TIME")?)
}

fn answer(status: &str, reason: &str) -> Value {
    json!({"schemaVersion":1,"status":status,"reason":reason,
        "scope":"ownedArtificialFileDB","readOnly":true,"configurationWrites":0,
        "sessionTerminations":0,"applicationConnectionsOpened":0,
        "observedUtc":observed().ok(),"automaticRetry":false,"writeAuthorized":false})
}

fn identify(args: &Value, pid: u32, birth: &str, ready: bool,
    check: impl FnOnce() -> Check<()>) -> Result<Value, Value> {
    let valid = args.as_object().is_some_and(|o|
        o.keys().all(|k| matches!(k.as_str(), "process_id" | "nocache")))
        && args.get("nocache").is_none_or(|v| v == true)
        && args.get("process_id").is_none_or(|v| v.as_u64()
            .is_some_and(|n| (1..=i32::MAX as u64).contains(&n)));
    if !valid {
        let mut v = answer("unavailable", "IDENTITY_ARGUMENTS");
        v["code"] = json!("IDENTITY_ARGUMENTS");
        return Err(v);
    }
    if !ready {
        return Ok(answer("unavailable", "TASK_HOLD"));
    }
    if args.get("process_id").is_some_and(|id| id != pid) {
        return Ok(answer("not_found", "OUTSIDE_OWNED_FILEDB"));
    }
    let started = u64::from_str_radix(birth, 16).ok()
        .filter(|&t| t != 0 && crate::profile::hex(birth, 16) && (1..=i32::MAX as u32).contains(&pid))
        .and_then(|t| instant(t).ok());
    let Some(started) = started else {
        return Ok(answer("unavailable", "EVIDENCE_UNAVAILABLE"));
    };
    match check() {
        Ok(()) => {
            let mut v = answer("confirmed", "OWNED_FILEDB_PID_BIRTH_IMAGE");
            if !v["observedUtc"].is_string() {
                return Ok(answer("unavailable", "EVIDENCE_UNAVAILABLE"));
            }
            v["processId"] = json!(pid);
            v["processStable"] = json!(true);
            v["processBirthUtc"] = json!(started);
            v["processBirthFileTime"] = json!(birth);
            Ok(v)
        }
        Err("SESSION_EXITED") => Ok(answer("not_found", "OWNED_PROCESS_ENDED")),
        Err("PROCESS_CHANGED") => Ok(answer("unavailable", "PROCESS_CHANGED")),
        Err(_) => Ok(answer("unavailable", "EVIDENCE_UNAVAILABLE")),
    }
}

fn ready(managed: bool, state: &super::State, journal: &Value) -> bool {
    managed && !state.held && state.readback.is_none()
        && journal["phase"] == "idle" && journal["failed"] == false
}

impl Editor {
    pub(crate) fn identity_enabled(&self) -> bool {
        self.owner.managed()
    }

    pub(crate) fn session_identity(&mut self, args: &Value) -> Result<Value, Value> {
        let allowed = ready(self.identity_enabled(), &self.state, &self.log.status());
        identify(args, self.cfg.pid, &self.cfg.birth, allowed, || {
            self.log.verify()?;
            self.owner.verify_identity(&self.cfg)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const EPOCH: &str = "019db1ded53e8000";

    #[test]
    fn unrelated_pid_and_invalid_filters_do_not_probe() {
        let no_probe = || -> Check<()> { panic!("unexpected probe") };
        for a in [json!({"process_id":true}),json!({"process_id":null}),json!({"process_id":-1}),
            json!({"process_id":0}),json!({"process_id":1.5}),json!({"process_id":"1"}),
            json!({"process_id":2147483648u64}),json!({"nocache":false}),json!({"nocache":null}),
            json!({"command":"untrusted"}),json!([])] {
            let e = identify(&a, 31, EPOCH, true, no_probe).unwrap_err();
            assert_eq!(e["code"], "IDENTITY_ARGUMENTS");
            assert!(e.get("processId").is_none());
        }
        let v = identify(&json!({"process_id":32}),31,EPOCH,true,no_probe).unwrap();
        assert_eq!(v["status"], "not_found");
        assert_eq!(v["reason"], "OUTSIDE_OWNED_FILEDB");
        assert!(!v.to_string().contains(EPOCH));
        assert!(v.get("processId").is_none());
    }

    #[test]
    fn no_stale_confirmation_or_private_diagnostics() {
        let args = json!({"nocache":true,"process_id":31});
        let v = identify(&args,31,EPOCH,true,|| Ok(())).unwrap();
        assert_eq!(v["processBirthUtc"], "1970-01-01T00:00:00.000000+00:00");
        assert_eq!(v["processBirthFileTime"], EPOCH);
        assert_eq!(v["status"], "confirmed");
        assert_eq!(v["processId"], 31);
        for (error,status) in [("SESSION_EXITED","not_found"),("PROCESS_CHANGED","unavailable"),
            ("SESSION_DATABASE_CHANGED","unavailable"),("private detail","unavailable")] {
            let v = identify(&args,31,EPOCH,true,|| Err(error)).unwrap();
            assert_eq!(v["status"], status);
            assert!(v.get("processId").is_none() && v.get("processBirthFileTime").is_none());
            assert!(!v.to_string().contains("private detail"));
        }
    }

    #[test]
    fn pending_or_invalid_owner_never_confirms() {
        for (pid,birth,ready) in [(31,EPOCH,false),(0,EPOCH,true),(31,"bad",true),
            (31,"0000000000000000",true),(31,"FFFFFFFFFFFFFFFF",true)] {
            let result = identify(&json!({}),pid,birth,ready,|| panic!("held")).unwrap();
            assert_eq!(result["status"], "unavailable");
        }
    }

    #[test]
    fn identity_does_not_consume_readback_or_clear_a_hold() {
        let idle = json!({"phase":"idle","failed":false});
        let mut state = super::super::State::default();
        assert!(!ready(false, &state, &idle));
        assert!(ready(true, &state, &idle));
        state.dirty = true;
        state.readback = Some("awaiting confirmation".into());
        assert!(!ready(true, &state, &idle));
        assert!(state.dirty && state.readback.is_some());
        state.readback = None;
        assert!(ready(true, &state, &idle));
        for record in [json!({"phase":"reserved","failed":false}),
            json!({"phase":"acknowledged","failed":false}),
            json!({"phase":"idle","failed":true}),json!({})] {
            assert!(!ready(true, &state, &record));
        }
        state.held = true;
        assert!(!ready(true, &state, &idle));
        assert!(state.held && state.dirty);
    }

    #[test]
    fn local_process_fixture_checks_birth_without_any_designer() {
        let pid = std::process::id();
        let birth = crate::session::server_birth().unwrap();
        let exe = std::env::current_exe().unwrap();
        let owner = crate::owner::Process::open(pid, &birth, Some(&exe)).unwrap();
        for args in [json!({}),json!({"process_id":pid,"nocache":true})] {
            let result = identify(&args,pid,&birth,true,|| owner.verify()).unwrap();
            assert_eq!(result["status"], "confirmed");
            assert_eq!(result["processId"], pid);
            assert_eq!(result["processBirthFileTime"], birth);
            assert_eq!(result["readOnly"], true);
            assert_eq!(result["writeAuthorized"], false);
            assert_eq!(result["automaticRetry"], false);
            for key in ["configurationWrites","sessionTerminations","applicationConnectionsOpened"] {
                assert_eq!(result[key], 0);
            }
            assert!(result["observedUtc"].is_string());
            assert!(!result.to_string().contains(exe.file_name().unwrap().to_str().unwrap()));
        }
    }

    #[test]
    fn only_a_filter_and_a_fresh_read_are_advertised() {
        let t = serde_json::to_value(tool()).unwrap();
        assert_eq!(t["name"], TOOL);
        assert_eq!(t["inputSchema"]["additionalProperties"], false);
        assert_eq!(t["inputSchema"]["properties"].as_object().unwrap().len(),2);
        assert_eq!(t["annotations"]["readOnlyHint"], true);
        assert_eq!(t["annotations"]["destructiveHint"], false);
        assert_eq!(t["annotations"]["openWorldHint"], false);
    }
}
