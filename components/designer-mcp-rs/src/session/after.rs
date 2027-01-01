//! Independent, narrow saved-source check after verified normal exit.
//! Never closes the live process or decides what to do with an open prompt.
use super::*;
use windows_sys::Win32::{
    Foundation::{ERROR_INVALID_PARAMETER, GetLastError},
    System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
};

fn read(path: &Path) -> Check<Value> {
    parse(&bounded(path, M)?)
}
pub(crate) fn gone(state: &Value) -> Check<()> {
    let pid: u32 = state["pid"]
        .as_u64()
        .and_then(|v| v.try_into().ok())
        .ok_or("EXIT_PID")?;
    let birth = field(state, "birth")?;
    need(pid != 0 && hex(birth, 16), "EXIT_IDENTITY")?;
    // SAFETY: query this recorded identity only. Access denied is inconclusive.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return need(GetLastError() == ERROR_INVALID_PARAMETER, "EXIT_UNVERIFIED");
        }
        let handle = OwnedHandle::from_raw_handle(handle);
        let (mut start, mut exit, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        let ok = GetProcessTimes(
            handle.as_raw_handle(),
            &mut start,
            &mut exit,
            &mut kernel,
            &mut user,
        );
        need(
            ok != 0
                && (format!("{:08x}{:08x}", start.dwHighDateTime, start.dwLowDateTime) != birth
                    || exit.dwHighDateTime != 0
                    || exit.dwLowDateTime != 0),
            "EXIT_RUNNING",
        )
    }
}
fn number(v: &Value, key: &str) -> Check<u64> {
    v[key].as_u64().ok_or("EXIT_NUMBER")
}

fn history(scope: &Scope, session: &str, head: &str) -> Check<Value> {
    let (report, state, handoff) = restored(scope, session, head)?;
    let root = &scope.config.root;
    let proof = &handoff["proof"];
    gone(&state)?;
    need(
        read(&root.join("normal-intent.json"))?
            == json!({"pid":state["pid"],"birth":state["birth"],
           "method":"WM_CLOSE","proof":proof})
            && read(&root.join("normal-outcome.json"))?
                == json!({"wait":0,"process":{"pid":state["pid"],
           "birth":state["birth"],"wait":0,"exit":0}})
            && read(&root.join("closed.json"))? == json!({"exit":0,"denied":[]}),
        "EXIT_NOT_CLOSED",
    )?;
    if root
        .join("rust-close.json")
        .try_exists()
        .map_err(|_| "EXIT_CLOSE_ACCESS")?
    {
        super::close::review(scope, &state, &report)?;
    } else {
        // Historical transport receipts require the original close audit.
        need(
            read(&root.join("close-modules.json"))? == read(&root.join("serve-modules.json"))?,
            "EXIT_CLOSE_AUDIT",
        )?;
    }
    Ok(report)
}

pub(super) fn transport_history(
    entries: &[(String, Value)],
    count: usize,
    end: &Value,
) -> Check<()> {
    let mut seen = BTreeSet::new();
    need(count > 0 && entries.len() == count, "EXIT_HOST_COUNT")?;
    for (name, row) in entries {
        let pid = number(row, "pid")?;
        let birth = field(row, "birth")?;
        need(
            (1..=u32::MAX as u64).contains(&pid)
                && hex(birth, 16)
                && (name == &format!("host-{pid}-{birth}.json")
                    || name == &format!("host-{pid}.json"))
                && seen.insert((pid, birth)),
            "EXIT_HOST_IDENTITY",
        )?;
    }
    need(
        seen.contains(&(number(end, "hostPid")?, field(end, "hostBirth")?)),
        "EXIT_LAST_HOST",
    )
}
pub(super) fn restored(scope: &Scope, session: &str, head: &str) -> Check<(Value, Value, Value)> {
    let c = &scope.config;
    let root = &c.root;
    let path = root.join(SESSION);
    let args = [
        "--inspect-editor".into(),
        path.clone().into_os_string(),
        "--sha256".into(),
        session.into(),
        "--head".into(),
        head.into(),
    ];
    let report = crate::inspect::run(&args)?;
    need(
        report["status"] == "verified_history" && report["needs_review"] == false,
        "EXIT_REVIEW",
    )?;
    let profile = pin_json(&path, session)?;
    let start = read(&root.join("rust-start.json"))?;
    let state = read(&scope.dir.join("process.json"))?;
    let intent = scope.dir.join("process-intent.json");
    need(
        read(&intent)? == json!({"args":scope.args()?})
            && start["profile"] == scope.pin
            && start["database_id"] == json!(scope.identity)
            && start["automaticRetry"] == false
            && read(&root.join("rust-born.json"))?
                == json!({"state":state,
            "start":sha256(&bounded(&root.join("rust-start.json"),4096)?),
            "intent":sha256(&bounded(&intent,8192)?)})
            && profile
                == json!({"root":root,"pid":state["pid"],"birth":state["birth"],"platform":scope.platform,
            "seal":c.seal,"owner":c.owner,"library":c.library,"targets":c.targets,
            "service_pid":c.service_pid,"service_birth":c.service_birth,
            "ready":sha256(&bounded(&root.join("ready.json"),M)?) }),
        "EXIT_BINDING",
    )?;
    let handoff = read(&root.join("handoff.json"))?;
    let proof = &handoff["proof"];
    let plan = read(&root.join("proof.json"))?;
    if scope.observed() {
        super::roundtrip::review(scope, &handoff)?;
    }
    let initial: BTreeMap<_, _> = c.targets.iter().map(|(k, t)| (k, &t.initial)).collect();
    let registry = root
        .join("artifacts/designer-bridge/existing-editor")
        .join(format!(
            "{}-{}.json",
            number(&state, "pid")?,
            field(&state, "birth")?
        ));
    no_file(&root.join("rust-exit.json"))?;
    no_file(&registry.with_extension("lease"))?;
    need(
        read(&registry)?
            == json!({"phase":"disconnected","root":scope.stage,
             "pid":state["pid"],"birth":state["birth"]})
            && handoff["state"] == state
            && proof["seal"] == c.seal
            && plan["initial"] == json!(initial)
            && plan["final"] == plan["initial"]
            && proof["restored"] == plan["final"]
            && proof["flags"] == plan["flags"]
            && proof["operations"] == plan["operations"]
            && plan["gateway"]["exitCode"] == 0
            && plan["gateway"]["forcedFrontendExit"] == false,
        "EXIT_HANDOFF",
    )?;
    let trace = manifest(&handoff["trace"], 4096)?;
    exact_files(&scope.stage, &trace)?;
    let disconnect = read(&scope.stage.join("disconnect.json"))?;
    let end = number(&disconnect, "sequence")?;
    need(
        disconnect["pid"] == state["pid"]
            && disconnect["birth"] == state["birth"]
            && disconnect["status"] == "disconnected"
            && (1..=4096).contains(&end)
            && trace.keys().filter(|n| n.starts_with("command-")).count() as u64 == end,
        "EXIT_DISCONNECT",
    )?;
    let (records, final_head) =
        crate::inspect::records(&bounded(&root.join(crate::journal::NAME), 4 * M)?, session)?;
    need(final_head == head, "EXIT_JOURNAL")?;
    let mut ack = records.iter().filter(|r| r["phase"] == "acknowledged");
    let mut operations = vec![];
    let mut disconnects = vec![];
    let mut final_reads = BTreeSet::new();
    for seq in 1..=end {
        let row = read(&scope.stage.join(format!("command-{seq:06}.json")))?;
        let op = number(&row, "operation")?;
        if op == 3 {
            disconnects.push(operations.len());
        }
        let uid = field(&row, "objectUuid")?;
        let target = c.targets.get(uid).ok_or("EXIT_FOREIGN")?;
        need(
            ((1..=4).contains(&op) || scope.compiler.is_some() && op == 5)
                && row["sequence"] == seq
                && row["state"] == "completed"
                && row["sourceWrites"] == u64::from(op == 2)
                && row["sourceBodyPersisted"] == false
                && (row["code"] == 0 || (op == 4 && row["code"] == 101))
                && (seq != end || op == 3),
            "EXIT_TRACE",
        )?;
        if op == 2 {
            let event = &ack.next().ok_or("EXIT_EXTRA_EDIT")?["data"];
            need(event["sequence"] == seq, "EXIT_EDIT_SEQUENCE")?;
            operations.push(event["operation"].clone());
            final_reads.clear();
        } else if op == 1 {
            if row["sourceSha256"] == target.initial
                && row["target"] == target.wire
                && row["afterFlags"] == proof["flags"][uid]
                && row["afterFlags"] == row["beforeFlags"]
            {
                final_reads.insert(uid.to_owned());
            } else {
                final_reads.remove(uid);
            }
        }
    }
    need(
        final_reads.len() == c.targets.len()
            && ack.next().is_none()
            && proof["operations"] == json!(operations)
            && report["matching_readbacks"] == operations.len()
            && trace.keys().filter(|n| n.starts_with("edit-")).count() == operations.len(),
        "EXIT_RESTORE",
    )?;
    if scope.assets.contains_key("session_transport.py") || scope.observed() {
        let hosts = trace
            .iter()
            .filter(|(n, _)| n.starts_with("host-") && n.ends_with(".json"))
            .map(|(name, pin)| Ok((name.clone(), pin_json(&scope.stage.join(name), pin)?)))
            .collect::<Check<Vec<_>>>()?;
        transport_history(&hosts, disconnects.len(), &disconnect)?;
    }
    if start.get("monitor").is_some() {
        need(start["monitor"] == 1, "AUDIT_VERSION")?;
        let head = audit::review(scope, &state, &records, &disconnects)?;
        if root
            .join("rust-close.json")
            .try_exists()
            .map_err(|_| "AUDIT_ACCESS")?
        {
            need(
                read(&root.join("rust-close.json"))?["audit"] == head,
                "AUDIT_HEAD",
            )?;
        }
    } else {
        no_file(&root.join("rust-audit"))?;
        no_file(&root.join("images-cold.json"))?;
    }
    Ok((
        json!({"head":head,"profile":session,"launch":scope.pin,"confirmed":operations.len(),
        "restored":final_reads.len(),"saved_files":scope.files.len(),"automaticRetry":false}),
        state,
        handoff,
    ))
}

fn selection(scope: &Scope) -> Check<Vec<String>> {
    let mut args = scope.args()?;
    let path = |name: &str| {
        scope
            .dir
            .join(name)
            .into_os_string()
            .into_string()
            .map_err(|_| "EXIT_PATH")
    };
    need(
        args.len() == 9 && args[6] == "/Out" && args.pop().as_deref() == Some("/UseHwLicenses+"),
        "EXIT_CLI",
    )?;
    args[7] = path("after.log")?;
    args.extend([
        "/DumpConfigToFiles".into(),
        path("after")?,
        "-Format".into(),
        "Hierarchical".into(),
        "-ListFile".into(),
        path("selection.txt")?,
        "/UseHwLicenses+".into(),
    ]);
    Ok(args)
}
fn execute(scope: &Scope, args: &[String], report: &Value) -> Check<()> {
    let root = &scope.config.root;
    let dir = &scope.dir;
    for name in [
        "after",
        "after.log",
        "after-intent.json",
        "after.json",
        "after-exit.json",
    ] {
        no_file(&dir.join(name))?;
    }
    no_file(&root.join("verified.json"))?;
    environment::check_inherited()?;
    persist(&root.join("rust-after.json"), report.clone())?;
    fs::create_dir(dir.join("after")).map_err(|_| "EXIT_DIRECTORY")?;
    persist(&dir.join("after-intent.json"), json!({"args":args}))?;
    scope.sources(true)?;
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
    let (child, pid, birth) = launch(scope, args)?;
    drop(image);
    let state = json!({"pid":pid,"birth":birth});
    persist(&dir.join("after.json"), state.clone())?;
    let _identity = Process::open(pid, &birth, Some(&scope.platform))?;
    let mut code = 0;
    // SAFETY: wait for our own CLI process, never terminate or signal it.
    let ok = unsafe {
        WaitForSingleObject(child.as_raw_handle(), 120000) == 0
            && GetExitCodeProcess(child.as_raw_handle(), &mut code) != 0
    };
    need(ok, "EXIT_CLI_UNKNOWN")?;
    persist(&dir.join("after-exit.json"), json!({"exit":code}))?;
    need(code == 0, "EXIT_CLI_FAILED")?;
    gone(&state)
}

pub(crate) fn run(args: &[OsString]) -> Check<Value> {
    run_checked(args, None)
}

fn run_checked(args: &[OsString], held: Option<&File>) -> Check<Value> {
    let (args, receipt) = match args {
        [flag, .., tag, digest] if flag == "--answer-owned-prompt" && tag == "--receipt" => {
            let pin = digest
                .to_str()
                .filter(|s| hex(s, 64))
                .ok_or("EXIT_DIGEST")?;
            (&args[..args.len() - 2], Some(pin))
        }
        _ => (args, None),
    };
    let [flag, path, tag, pin, profile, session, tail, head] = args else {
        return Err("EXIT_ARGS");
    };
    let write = flag == "--verify-owned-exit";
    need(held.is_none() || flag == "--review-owned-exit", "EXIT_ARGS")?;
    need(
        (write
            || flag == "--review-owned-exit"
            || flag == "--close-owned-editor"
            || receipt.is_some())
            && tag == "--sha256"
            && profile == "--session"
            && tail == "--head",
        "EXIT_ARGS",
    )?;
    let as_str = |p: &OsString| p.clone().into_string().map_err(|_| "EXIT_DIGEST");
    let (pin, session, head) = (as_str(pin)?, as_str(session)?, as_str(head)?);
    need(
        [&pin, &session, &head].iter().all(|s| hex(s, 64)),
        "EXIT_DIGEST",
    )?;
    let scope = Scope::sealed(Path::new(path), &pin)?;
    if flag == "--close-owned-editor" || receipt.is_some() {
        return super::close::run(&scope, &session, &head, receipt);
    }
    scope.checked_sources(true, held)?;
    let report = history(&scope, &session, &head)?;
    let args = selection(&scope)?;
    if write {
        execute(&scope, &args, &report)?;
    }
    let root = &scope.config.root;
    let dir = &scope.dir;
    need(
        root.join("rust-after.json")
            .try_exists()
            .map_err(|_| "EXIT_PROOF_ACCESS")?,
        "EXIT_NO_RUST_RECEIPT",
    )?;
    need(
        read(&root.join("rust-after.json"))? == report
            && read(&dir.join("after-intent.json"))? == json!({"args":args})
            && read(&dir.join("after-exit.json"))? == json!({"exit":0}),
        "EXIT_CHECK",
    )?;
    gone(&read(&dir.join("after.json"))?)?;
    scope.checked_sources(true, held)?;
    need(history(&scope, &session, &head)? == report, "EXIT_DRIFT")?;
    exact_files(&dir.join("after"), &scope.files)?;
    let result = json!({"unchanged":scope.files.len(),"denied":[]});
    if write {
        persist(&root.join("verified.json"), result.clone())?;
    }
    need(read(&root.join("verified.json"))? == result, "EXIT_PROOF")?;
    Ok(json!({"status":"verified_saved_files","launched":write,"evidence":report}))
}

// Read-only access after a proven normal exit. Pin the original session/head
// and recheck the complete exit evidence on both sides of each exclusive read.
pub(crate) struct Reader {
    args: Vec<OsString>,
    evidence: Value,
    scope: Scope,
}

impl Reader {
    pub(crate) fn open(args: &[OsString]) -> Check<Self> {
        let [flag, path, tag, pin, profile, session, tail, head] = args else {
            return Err("EXIT_ARGS");
        };
        need(
            flag == "--verified-modules"
                && tag == "--sha256"
                && profile == "--session"
                && tail == "--head",
            "EXIT_ARGS",
        )?;
        need(
            [pin, session, head]
                .iter()
                .all(|v| v.to_str().is_some_and(|s| hex(s, 64))),
            "EXIT_DIGEST",
        )?;
        let mut review = args.to_vec();
        review[0] = "--review-owned-exit".into();
        let scope = Scope::sealed(Path::new(path), pin.to_str().ok_or("EXIT_DIGEST")?)?;
        let evidence = crate::profile::review::scoped(&scope.config.root, || {
            let evidence = run(&review)?;
            need(
                scope.rust_handoff
                    && evidence["status"] == "verified_saved_files"
                    && evidence["launched"] == false,
                "EXIT_MODULE_SCOPE",
            )?;
            sources::check(&scope)?;
            Ok(evidence)
        })?;
        Ok(Self {
            args: review,
            evidence,
            scope,
        })
    }

    pub(crate) fn saved_identity(&self) -> Check<(String, Value)> {
        let c = &self.scope.config;
        crate::profile::review::scoped(&c.root, || {
            need(run(&self.args)? == self.evidence, "EXIT_DRIFT")?;
            sources::check(&self.scope)?;
            sources::seed(&c.root, &c.seal)?.saved_identity()
        })
    }
    pub(crate) fn read(&self, id: &str) -> Check<Value> {
        self.module_source(id, None)
    }
    pub(crate) fn module_source(&self, id: &str, main: Option<bool>) -> Check<Value> {
        let scope = &self.scope;
        let c = &scope.config;
        need(c.targets.contains_key(id), "APPLIED_SCOPE")?;
        crate::profile::review::scoped(&c.root, || {
            need(run(&self.args)? == self.evidence, "EXIT_DRIFT")?;
            let seed = sources::seed(&c.root, &c.seal)?;
            seed.baseline(&scope.files)?;
            need(
                seed.grants == json!(c.targets) && seed.dir == scope.dir,
                "SOURCE_GRANTS",
            )?;
            seed.module_with_check(scope.identity, id, main, |file| {
                need(
                    run_checked(&self.args, Some(file))? == self.evidence,
                    "EXIT_DRIFT",
                )
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn each_disconnect_has_a_distinct_process_even_with_pid_reuse() {
        let entry = |id: u64| {
            (
                format!("host-17-{id:016x}.json"),
                json!({"pid":17,"birth":format!("{id:016x}")}),
            )
        };
        let end = json!({"hostPid":17,"hostBirth":"0000000000000002"});
        assert!(transport_history(&[entry(1), entry(2)], 2, &end).is_ok());
        assert_eq!(
            transport_history(&[entry(2)], 2, &end),
            Err("EXIT_HOST_COUNT")
        );
        assert_eq!(
            transport_history(&[entry(2), entry(2)], 2, &end),
            Err("EXIT_HOST_IDENTITY")
        );
        assert_eq!(
            transport_history(&[entry(1), entry(3)], 2, &end),
            Err("EXIT_LAST_HOST")
        );
        let mixed = (entry(2).0, entry(1).1);
        assert_eq!(
            transport_history(&[mixed], 1, &end),
            Err("EXIT_HOST_IDENTITY")
        );
        assert!(transport_history(&[("host-17.json".into(), entry(2).1)], 1, &end).is_ok());
    }
    #[test]
    fn after_rejects_unpinned_arguments_before_reading_any_path() {
        let args = [
            "--verify-owned-exit",
            "missing",
            "--sha256",
            &"0".repeat(64),
            "--session",
            &"1".repeat(64),
            "--head",
            "",
        ]
        .map(OsString::from);
        assert_eq!(run(&args), Err("EXIT_DIGEST"));
        let mut extra = args.to_vec();
        extra.push("/S".into());
        assert_eq!(run(&extra), Err("EXIT_ARGS"));
        let mut reader = args;
        reader[0] = "--verified-modules".into();
        assert!(matches!(Reader::open(&reader), Err("EXIT_DIGEST")));
        reader[7] = "b".repeat(64).into();
        reader[4] = "--receipt".into();
        assert!(matches!(Reader::open(&reader), Err("EXIT_ARGS")));
    }
    #[test]
    fn prompt_requires_separate_receipt_and_cannot_extend_other_modes() {
        let valid = "a".repeat(64);
        let args = [
            "--answer-owned-prompt",
            "invalid",
            "--sha256",
            &valid,
            "--session",
            &valid,
            "--head",
            &valid,
        ]
        .map(OsString::from);
        assert_eq!(run(&args), Err("EXIT_ARGS"));
        let mut bad = args.to_vec();
        bad.extend(["--receipt".into(), "missing".into()]);
        assert_eq!(run(&bad), Err("EXIT_DIGEST"));
        bad[0] = "--close-owned-editor".into();
        assert_eq!(run(&bad), Err("EXIT_ARGS"));
    }
    #[test]
    fn current_process_cannot_attest_its_own_exit() {
        // SAFETY: local query of the current pseudo-handle with stack output buffers.
        let (mut created, mut exit, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        let ok = unsafe {
            GetProcessTimes(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                &mut created,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        assert_ne!(ok, 0);
        let state = json!({"pid":std::process::id(),"birth":format!("{:08x}{:08x}",created.dwHighDateTime,created.dwLowDateTime)});
        assert_eq!(gone(&state), Err("EXIT_RUNNING"));
    }
}
