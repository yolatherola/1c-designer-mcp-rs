use super::*;

const APPLY: &str = "apply_and_test_role";
const KEY: &str = "12345678901234567890123456789012";
const STATUS: &str = "operation_status";

fn id(n: u32) -> String {
    format!("00000000-1111-2222-3333-{n:012}")
}
struct Role {
    root: PathBuf,
    grant: Value,
}
impl Role {
    fn new() -> Self {
        Self::fixture("role-application")
    }
    fn fixture(domain: &str) -> Self {
        let root = env::temp_dir().join(domain).join(format!(
            "{:032x}",
            windows::core::GUID::new().unwrap().to_u128()
        ));
        fs::create_dir_all(root.parent().unwrap()).unwrap();
        fs::create_dir(&root).unwrap();
        let mut before = json!({});
        for i in 1..=6 {
            before[id(i)] = json!(hash(b"resource"));
            if i != 2 && i != 5 {
                before[format!("{}.0", id(i))] = json!(hash(b"original"));
            }
        }
        let files = |data: &[u8]| json!({"Roles/FixtureReader.xml":hash(b"role"),"Roles/FixtureReader/Ext/Rights.xml":hash(data)});
        let candidate = files(b"candidate");
        let grant = json!({"schemaVersion":1,"root":root,"operationId":KEY,"pid":1,"birth":"abcdef1234567890",
            "databaseId":[1,2],"ticketSha256":hash(b"ticket"),"artificial":true,"objectUuid":id(1),
            "allowLoad":true,"allowUpdate":true,"allowReadUsers":true,"platformExe":root.join("1cv8.exe"),
            "runtimeSha256":hash(b"runtime"),"workerSha256":hash(b"worker"),"baseline":files(b"before"),
            "candidate":candidate,"saved":files(b"after"),"packageSha256":hash(&serde_json::to_vec(&candidate).unwrap()),
            "resources":{"configuration":id(2),"admin":id(3),"denied":id(4),"catalog":id(5),"hooks":id(6),
             "hookTextSha256":hash(b"hooks"),"appliedRightsSha256":hash(b"new"),"before":before}});
        Self { root, grant }
    }
    fn launch(&self, review: bool, worker: &str) -> Command {
        let file = self.root.join("grant.json");
        let data = serde_json::to_vec(&self.grant).unwrap();
        fs::write(&file, &data).unwrap();
        let mut cmd = command();
        let event = self.root.parent().unwrap().ends_with("event-application");
        cmd.arg(
            if self
                .root
                .parent()
                .unwrap()
                .ends_with("schedule-application")
            {
                if review {
                    "--review-schedule-application"
                } else {
                    "--schedule-application"
                }
            } else if event {
                if review {
                    "--review-event-application"
                } else {
                    "--event-application"
                }
            } else if review {
                "--review-role-application"
            } else {
                "--role-application"
            },
        )
        .arg(file)
        .args(["--sha256", &hash(&data), "--worker-sha256", worker]);
        cmd
    }
}
impl Drop for Role {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn role_rejects_resealed_authority_drift_and_wrong_worker() {
    let mut f = Role::new();
    let original = f.grant.clone();
    for field in [
        "artificial",
        "allowLoad",
        "allowUpdate",
        "allowReadUsers",
        "resources",
        "candidate",
        "worker",
    ] {
        f.grant = original.clone();
        let mut pin = hash(b"worker");
        match field {
            "resources" => f.grant[field]["denied"] = json!(id(1)),
            "candidate" => f.grant[field]["extra.xml"] = json!(hash(b"other")),
            "worker" => pin = hash(b"unexpected"),
            _ => f.grant[field] = json!(false),
        }
        let out = f.launch(false, &pin).output().unwrap();
        assert!(!out.status.success() && out.stdout.is_empty(), "{field}");
    }
}
#[test]
fn role_status_without_receipt_never_grants_a_retry() {
    let f = Role::new();
    let op = json!({"operationId":KEY});
    let mut c = Client::start(&mut f.launch(false, &hash(b"worker")));
    assert_eq!(c.call(STATUS, op.clone(), false)["state"], "NotStarted");
    let args =
        json!({"objectUuid":id(1),"nocache":true,"expectedPackageSha256":f.grant["packageSha256"]});
    let mut bad = args.clone();
    bad["force"] = json!(true);
    assert_eq!(c.call(APPLY, bad, true)["code"], "ROLE_ARGUMENTS");
    assert_eq!(c.call(APPLY, args, true)["code"], "ROLE_OWNER");
    c.finish();
    assert!(!f.root.join("role.claim").exists());
    fs::write(f.root.join("role.claim"), b"incomplete").unwrap();
    let mut review = Client::start(&mut f.launch(true, &hash(b"worker")));
    let tools = review.rpc("tools/list", json!({}));
    assert!(
        tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["name"] != APPLY)
    );
    let status = review.call(STATUS, op, true);
    assert_eq!(status["code"], "ROLE_UNKNOWN");
    assert_eq!(status["automaticRetry"], false);
    review.finish();
    assert!(!f.root.join("role-operation").exists());
}

const EVENT: &str = "apply_and_test_event_subscription";
fn subscription() -> Role {
    let mut f = Role::fixture("event-application");
    let g = &mut f.grant;
    g["schemaVersion"] = json!(2);
    g.as_object_mut().unwrap().remove("allowReadUsers");
    g["allowControlWrite"] = json!(true);
    g["allowTriggerWrite"] = json!(true);
    for stage in ["candidate", "baseline", "saved"] {
        g[stage] = json!({"EventSubscriptions/FixtureSubscription.xml":hash(stage.as_bytes())});
    }
    g["packageSha256"] = json!(hash(&serde_json::to_vec(&g["candidate"]).unwrap()));
    let mut before = json!({});
    for i in 1..=5 {
        before[id(i)] = json!(hash(b"item"));
    }
    before[format!("{}.0", id(3))] = json!(hash(b"module"));
    g["resources"] = json!({"configuration":id(2),"hooks":id(3),"counter":id(4),"catalog":id(5),
        "hookTextSha256":hash(b"handler"),"appliedEventSha256":hash(b"new"),"before":before});
    f
}
#[test]
fn event_requires_two_separate_test_write_permissions_and_exact_resources() {
    let mut f = subscription();
    let original = f.grant.clone();
    for field in [
        "allowControlWrite",
        "allowTriggerWrite",
        "allowLoad",
        "allowUpdate",
        "allowReadUsers",
        "duplicate",
        "extra",
        "missing",
        "version",
        "baseline",
    ] {
        f.grant = original.clone();
        let g = &mut f.grant;
        match field {
            "duplicate" => g["resources"]["counter"] = json!(id(3)),
            "extra" => g["candidate"]["other.xml"] = json!(hash(b"file")),
            "missing" => {
                g["resources"]["before"]
                    .as_object_mut()
                    .unwrap()
                    .remove(&id(4));
            }
            "version" => g["schemaVersion"] = json!(1),
            "baseline" => g["baseline"] = g["candidate"].clone(),
            "allowReadUsers" => g[field] = json!(true),
            _ => g[field] = json!(false),
        }
        let out = f.launch(false, &hash(b"worker")).output().unwrap();
        assert!(!out.status.success() && out.stdout.is_empty(), "{field}");
    }
}
#[test]
fn event_review_is_read_only_and_an_unsealed_claim_blocks_the_operation() {
    let f = subscription();
    let op = json!({"operationId":KEY});
    let mut client = Client::start(&mut f.launch(false, &hash(b"worker")));
    let tools = client.rpc("tools/list", json!({}));
    let listed = tools["result"]["tools"].as_array().unwrap();
    assert!(listed.iter().all(|t| t["name"] != APPLY));
    let tool = listed.iter().find(|t| t["name"] == EVENT).unwrap();
    assert_eq!(tool["annotations"]["destructiveHint"], true);
    let args =
        json!({"objectUuid":id(1),"nocache":true,"expectedPackageSha256":f.grant["packageSha256"]});
    assert_eq!(
        client.call(STATUS, op.clone(), false)["state"],
        "NotStarted"
    );
    let mut bad = args.clone();
    bad["force"] = json!(true);
    assert_eq!(client.call(EVENT, bad, true)["state"], "Refused");
    assert_eq!(client.call(EVENT, args, true)["state"], "Refused");
    client.finish();
    assert!(!f.root.join("event.claim").exists());
    fs::write(f.root.join("event.claim"), b"open").unwrap();
    let mut review = Client::start(&mut f.launch(true, &hash(b"worker")));
    let menu = review.rpc("tools/list", json!({}));
    assert!(
        menu["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["name"] != EVENT && t["name"] != APPLY)
    );
    let result = review.call(STATUS, op, true);
    assert_eq!(result["state"], "Unknown");
    assert_eq!(result["code"], "EVENT_UNKNOWN");
    assert_eq!(result["automaticRetry"], false);
    review.finish();
    assert!(!f.root.join("event-operation").exists());
}

#[test]
fn event_zero_requires_a_distinct_grant_and_never_grants_write_on_review() {
    let mut f = subscription();
    for (version, initial) in [
        (2, None),
        (2, Some(0)),
        (3, None),
        (3, Some(1)),
        (4, Some(0)),
    ] {
        f.grant["schemaVersion"] = json!(version);
        f.grant["initialCounter"] = json!(initial);
        let invalid = f.launch(true, &hash(b"worker")).output().unwrap();
        assert!(!invalid.status.success() && invalid.stdout.is_empty());
    }
    f.grant["schemaVersion"] = json!(3);
    f.grant["initialCounter"] = json!(0);
    let mut review = Client::start(&mut f.launch(true, &hash(b"worker")));
    let menu = review.rpc("tools/list", json!({}));
    assert!(
        menu["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["name"] != EVENT)
    );
    assert_eq!(
        review.call(STATUS, json!({"operationId":KEY}), false)["state"],
        "NotStarted"
    );
    review.finish();
    assert!(!f.root.join("event.claim").exists());
}

const SCHEDULE: &str = "apply_and_test_scheduled_job";
fn scheduled() -> Role {
    let mut f = Role::fixture("schedule-application");
    let g = &mut f.grant;
    g["schemaVersion"] = json!(4);
    g.as_object_mut().unwrap().remove("allowReadUsers");
    g["allowScheduledClient"] = json!(true);
    g["initialCounter"] = json!(0);
    for stage in ["candidate", "baseline", "saved"] {
        g[stage] = json!({"ScheduledJobs/FixtureSchedule.xml":hash(stage.as_bytes()),
            "ScheduledJobs/FixtureSchedule/Ext/Schedule.xml":hash(b"interval")});
    }
    g["packageSha256"] = json!(hash(&serde_json::to_vec(&g["candidate"]).unwrap()));
    let mut before = json!({});
    for i in 1..=4 {
        before[id(i)] = json!(hash(b"item"));
    }
    for i in [1, 3] {
        before[format!("{}.0", id(i))] = json!(hash(b"extra"));
    }
    before[format!("{}.6", id(5))] = json!(hash(b"application"));
    g["resources"] = json!({"configuration":id(2),"hooks":id(3),"counter":id(4),"managedApplication":id(5),
        "hookTextSha256":hash(b"handler"),"appliedJobSha256":hash(b"new"),"before":before});
    f
}
#[test]
fn scheduled_client_needs_explicit_permission_and_exact_inputs() {
    let mut f = scheduled();
    let original = f.grant.clone();
    for field in [
        "allowScheduledClient",
        "allowLoad",
        "allowUpdate",
        "missing",
        "extra",
        "interval",
        "version",
        "counter",
        "trigger",
        "duplicate",
    ] {
        f.grant = original.clone();
        let g = &mut f.grant;
        match field {
            "missing" => {
                g["resources"]["before"]
                    .as_object_mut()
                    .unwrap()
                    .remove(&format!("{}.6", id(5)));
            }
            "extra" => g["resources"]["catalog"] = json!(id(6)),
            "interval" => {
                g["saved"]["ScheduledJobs/FixtureSchedule/Ext/Schedule.xml"] = json!(hash(b"other"))
            }
            "version" => g["schemaVersion"] = json!(3),
            "counter" => g["initialCounter"] = json!(1),
            "trigger" => g["allowTriggerWrite"] = json!(true),
            "duplicate" => g["resources"]["managedApplication"] = json!(id(3)),
            _ => g[field] = json!(false),
        }
        let out = f.launch(false, &hash(b"worker")).output().unwrap();
        assert!(!out.status.success() && out.stdout.is_empty(), "{field}");
    }
}
#[test]
fn scheduler_is_listed_only_on_its_apply_profile_and_never_retries() {
    let f = scheduled();
    let op = json!({"operationId":KEY});
    let args =
        json!({"objectUuid":id(1),"expectedPackageSha256":f.grant["packageSha256"],"nocache":true});
    for review in [false, true] {
        let mut client = Client::start(&mut f.launch(review, &hash(b"worker")));
        let menu = client.rpc("tools/list", json!({}));
        let list = menu["result"]["tools"].as_array().unwrap();
        assert!(
            list.iter()
                .all(|t| t["name"] != EVENT && t["name"] != APPLY)
        );
        assert_eq!(
            list.iter().filter(|t| t["name"] == SCHEDULE).count(),
            usize::from(!review)
        );
        if !review {
            assert_eq!(
                client.call(STATUS, op.clone(), false)["state"],
                "NotStarted"
            );
            let mut bad = args.clone();
            bad["force"] = json!(true);
            assert_eq!(client.call(SCHEDULE, bad, true)["state"], "Refused");
            assert!(!f.root.join("schedule.claim").exists());
            fs::write(f.root.join("schedule.claim"), b"open").unwrap();
            assert_eq!(
                client.call(SCHEDULE, args.clone(), true)["state"],
                "Unknown"
            );
        }
        let reply = client.call(STATUS, op.clone(), true);
        assert_eq!(reply["code"], "SCHEDULE_UNKNOWN");
        assert_eq!(reply["automaticRetry"], false);
        client.finish();
        assert!(!f.root.join("schedule-operation").exists());
    }
}
