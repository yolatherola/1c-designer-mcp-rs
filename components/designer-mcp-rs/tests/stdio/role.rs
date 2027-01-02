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
        let root = env::temp_dir().join("role-application").join(format!(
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
        cmd.arg(if review {
            "--review-role-application"
        } else {
            "--role-application"
        })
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
