//! Bind immutable startup records to an approval issued *before* launch.
//! The caller owns the installation and the server child. The server verifies
//! its supervisor and editor handles, both at startup and on each assignment.
use super::*;

fn digest(v: &Value) -> String {
    sha256(v.to_string().as_bytes())
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key].as_str().ok_or(Error::Record)
}

fn timestamp(v: &Value) -> Result<&str> {
    v.as_str().filter(|s| hex(s, 16) && *s != "0000000000000000").ok_or(Error::Record)
}

// All current records are canonical and read under shared read-only locks.
// Do not use any observed digest as the caller's authority.
fn validate(control: &Value, db: &Value, records: &Value, approval: &str) -> Result<()> {
    let run = &records["launch"];
    let live = &records["live"];
    let start = &records["start"];
    let intent = &records["intent"];
    let ready = &records["ready"];
    let state = &records["state"];
    let mut profile = run.clone();
    let map = profile.as_object_mut().ok_or(Error::Record)?;
    map.remove("service_pid");
    map.remove("service_birth");
    let targets = profile["targets"].as_object().ok_or(Error::Record)?;
    let mut kinds = json!({});
    for (uuid, target) in targets {
        kinds[uuid] = json!(field(target, "kind")?);
    }
    let approved = json!({"version":1,"profile":profile,"server":control["guard"],
        "db":db,"platform":live["platform"],"command":digest(&intent["args"])});
    require(hex(approval, 64) && digest(&approved) == approval
        && targets.len() == 13 && timestamp(&control["serverBirth"])? <= timestamp(&run["service_birth"])?
        && timestamp(&run["service_birth"])? <= timestamp(&state["birth"])?
        && intent == &json!({"args":intent["args"]})
        && start == &json!({"monitor":1,"automaticRetry":false,"database_id":db,
            "server":control["server"],"serverBirth":control["serverBirth"],
            "serverImage":control["guard"],"profile":digest(run)})
        && records["born"] == json!({"start":digest(start),"state":state,"intent":digest(intent)})
        && state == &json!({"pid":live["pid"],"birth":live["birth"]})
        && ready == &json!({"pid":state["pid"],"birth":state["birth"],"wire":2,"observer":"rust",
            "coordinator":"rust","session_owner":"rust","seal":control["seal"],"targets":kinds})
        && live == &json!({"pid":state["pid"],"birth":state["birth"],"ready":digest(ready),
            "owner":run["owner"],"root":run["root"],"platform":live["platform"],
            "targets":targets,"seal":control["seal"],"library":run["library"],
            "service_pid":run["service_pid"],"service_birth":run["service_birth"]}),
        Error::Record)
}

pub(super) fn inputs(root: &Path, control: &Value, approval: &str) -> Result<(Vec<Record>, String, String)> {
    let install = Record::pinned(&root.join("install.json"), field(control, "seal")?, 1 << 20)?;
    let data: Value = serde_json::from_slice(&install.bytes).map_err(|_| Error::Record)?;
    let stand = field(&data, "stand")?;
    require(stand.strip_prefix("owned-existing-designer-").is_some_and(|s| hex(s, 32))
        && data["guard"] == control["guard"], Error::Record)?;
    let dir = root.join("build").join(stand);
    let receipt = Record::pinned(&root.join("prepared.json"), field(control, "prepared")?, 1 << 20)?;
    let db = receipt.profile()?["db"].clone();
    require(db.as_array().is_some_and(|a| a.len() == 2 && a.iter().all(Value::is_u64)), Error::Record)?;
    let mut locks = vec![install, receipt];
    let mut records = json!({});
    for (key, folder, name) in [
        ("launch", root, "launch.json"),
        ("start", root, "rust-start.json"),
        ("intent", &dir, "process-intent.json"),
        ("state", &dir, "process.json"),
        ("born", root, "rust-born.json"),
        ("ready", root, "ready.json"),
        ("live", root, "rust-session.json"),
    ] {
        let record = Record::open(&folder.join(name), MAX_PROFILE)?;
        records[key] = record.profile()?;
        locks.push(record);
    }
    validate(control, &db, &records, approval)?;
    Ok((locks, digest(&records["launch"]), digest(&records["live"])))
}

impl<'a> Session<'a> {
    /// Bind one fresh broker to an independent preflight of the same workspace.
    /// Use the approval from the successful, pinned --check-assigned-bootstrap
    /// process before starting the server. Never read it from a peer, a request
    /// or the workspace. An error consumes the attempt. Retain the server child
    /// and diagnose its state without restarting the editor.
    pub fn bind_prepared(broker: Broker<'a>, root: &Path, approval: &str, wait: Duration) -> Result<Self> {
        require(!broker.stopped && broker.sent.is_empty() && broker.last.is_none(), Error::Order)?;
        require(hex(approval, 64), Error::Record)?;
        directory(root)?;
        let controller = Record::pinned(&root.join("rust-controller.json"),
            &broker.controller_pin, 4096)?;
        let deadline = Instant::now().checked_add(wait).ok_or(Error::Timeout)?;
        until(deadline, || {
            alive(broker.server)?;
            present(&root.join("rust-session.json"))
        })?;
        let (locks, launch, live) = inputs(root, &controller.profile()?, approval)?;
        let mut session = Self::bind(broker, root, &launch, &live)?;
        session._inputs = locks;
        Ok(session)
    }

    /// Verified launch and session digests for comparison with an independent
    /// observer. They do not prove any edit or authorize another launch.
    pub fn digests(&self) -> (&str, &str) {
        (&self.launch, &self.session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Value, Value, Value, String) {
        fixture_with("b".repeat(64), "c".repeat(64))
    }

    fn fixture_with(seal: String, prepared: String) -> (Value, Value, Value, String) {
        let control = json!({"guard":"a".repeat(64),"server":11,
            "serverBirth":"1".repeat(16),"seal":seal,"prepared":prepared});
        let db = json!([23, 42]);
        let mut profile = json!({"targets":{},"root":"fixture","seal":control["seal"],
            "owner":"d".repeat(64),"library":"e".repeat(64),"prepared":prepared,
            "rust_coordinator":true});
        let mut kinds = json!({});
        for n in 0..13 {
            let key = n.to_string();
            kinds[&key] = json!("module");
            profile["targets"][&key] = json!({"kind":"module","initial":n});
        }
        let intent = json!({"args":["example"]});
        let approval = digest(&json!({"version":1,"profile":profile,"server":control["guard"],
            "db":db,"platform":"fixture.exe","command":digest(&intent["args"])}));
        let mut run = profile;
        run["service_pid"] = json!(12);
        run["service_birth"] = json!("2".repeat(16));
        let start = json!({"server":11,"serverBirth":control["serverBirth"],"database_id":db,
            "serverImage":control["guard"],"monitor":1,"automaticRetry":false,"profile":digest(&run)});
        let state = json!({"pid":13,"birth":"3".repeat(16)});
        let born = json!({"intent":digest(&intent),"start":digest(&start),"state":state});
        let ready = json!({"targets":kinds,"pid":13,"birth":state["birth"],"wire":2,
            "coordinator":"rust","session_owner":"rust","observer":"rust","seal":control["seal"]});
        let live = json!({"pid":13,"birth":state["birth"],"ready":digest(&ready),"service_pid":12,
            "service_birth":run["service_birth"],"platform":"fixture.exe","root":run["root"],
            "library":run["library"],"owner":run["owner"],"seal":control["seal"],"targets":run["targets"]});
        (control, db, json!({"live":live,"launch":run,"ready":ready,"state":state,
            "start":start,"born":born,"intent":intent}), approval)
    }

    #[test]
    fn pin_all_startup_records_and_refuse_changed_or_linked_files() {
        let root = std::env::temp_dir().join(format!("prepared-client-{}", process::id()));
        fs::create_dir(&root).unwrap();
        let stand = format!("owned-existing-designer-{}", "a".repeat(32));
        let dir = root.join("build").join(&stand);
        fs::create_dir_all(&dir).unwrap();
        let install = json!({"stand":stand,"guard":"a".repeat(64)});
        let receipt = json!({"db":[23,42]});
        let (control, _, r, pin) = fixture_with(digest(&install), digest(&receipt));
        fs::write(root.join("install.json"), install.to_string()).unwrap();
        fs::write(root.join("prepared.json"), receipt.to_string()).unwrap();
        let names = [("launch",&root,"launch.json"),("live",&root,"rust-session.json"),
            ("start",&root,"rust-start.json"),("born",&root,"rust-born.json"),
            ("intent",&dir,"process-intent.json"),("state",&dir,"process.json"),
            ("ready",&root,"ready.json")];
        for (key, base, name) in names {
            fs::write(base.join(name), r[key].to_string()).unwrap();
        }
        let (locked, launch, live) = inputs(&root, &control, &pin).unwrap();
        assert_eq!((launch, live), (digest(&r["launch"]), digest(&r["live"])));
        assert_eq!(locked.len(), 9);
        let ready = root.join("ready.json");
        assert!(OpenOptions::new().write(true).open(&ready).is_err());
        drop(locked);
        let link = root.join("other.json");
        fs::hard_link(&ready, &link).unwrap();
        assert!(matches!(inputs(&root, &control, &pin), Err(Error::Record)));
        fs::remove_file(link).unwrap();
        fs::write(&ready, format!("{} ", r["ready"])).unwrap();
        assert!(matches!(inputs(&root, &control, &pin), Err(Error::Record)));
        for (_, base, name) in names { fs::remove_file(base.join(name)).unwrap(); }
        fs::remove_file(root.join("install.json")).unwrap();
        fs::remove_file(root.join("prepared.json")).unwrap();
        fs::remove_dir(dir).unwrap();
        fs::remove_dir(root.join("build")).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn preflight_matches_only_complete_evidence() {
        let (control, db, records, pin) = fixture();
        assert_eq!(validate(&control, &db, &records, &pin), Ok(()));
        assert_eq!(validate(&control, &db, &records, &"1".repeat(64)), Err(Error::Record));
        for key in ["/launch/owner","/launch/targets","/launch/service_pid","/launch/service_birth",
            "/start/server","/start/serverBirth","/start/database_id","/start/automaticRetry",
            "/born/intent","/intent/args","/ready/targets","/state/pid","/state/birth",
            "/live/ready","/live/platform","/live/targets","/live/pid","/live/birth"] {
            let mut changed = records.clone();
            *changed.pointer_mut(key).unwrap() = Value::Null;
            assert_eq!(validate(&control, &db, &changed, &pin), Err(Error::Record), "{key}");
        }
    }

    #[test]
    fn consistent_substitutions_do_not_change_the_approval() {
        let (control, db, records, pin) = fixture();
        for key in ["owner","library","root","targets"] {
            let mut changed = records.clone();
            let mut value = json!("f".repeat(64));
            if key == "targets" {
                value = records["launch"]["targets"].clone();
                value["1"]["initial"] = json!(99);
            }
            changed["launch"][key] = value.clone();
            changed["live"][key] = value;
            changed["start"]["profile"] = json!(digest(&changed["launch"]));
            changed["born"]["start"] = json!(digest(&changed["start"]));
            assert_eq!(validate(&control, &db, &changed, &pin), Err(Error::Record));
        }
        let mut changed = records.clone();
        changed["intent"]["args"] = json!(["another"]);
        changed["born"]["intent"] = json!(digest(&changed["intent"]));
        assert_eq!(validate(&control, &db, &changed, &pin), Err(Error::Record));
        let mut changed = records;
        let other = json!([24, 42]);
        changed["start"]["database_id"] = other.clone();
        changed["born"]["start"] = json!(digest(&changed["start"]));
        assert_eq!(validate(&control, &other, &changed, &pin), Err(Error::Record));
    }
}
