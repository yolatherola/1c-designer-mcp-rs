//! Exercise the real child process without any language runtime on PATH.
#[path = "stdio/extension.rs"]
mod extension;
#[path = "stdio/modules.rs"]
mod modules;
#[path = "stdio/forms.rs"]
mod forms;
#[path = "stdio/nested.rs"]
mod nested;
#[path = "stdio/descriptor.rs"]
mod descriptor;
#[path = "stdio/boolean.rs"]
mod boolean;
#[path = "stdio/role.rs"]
mod role;
#[path = "stdio/resources.rs"]
mod resources;
#[path = "stdio/templates.rs"]
mod templates;
#[path = "stdio/template_batch.rs"]
mod template_batch;
#[path = "stdio/placement.rs"]
mod placement;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    path::PathBuf,
    process::{Child, ChildStdout, Command, Stdio},
};
fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn command() -> Command {
    isolated_command(PathBuf::from(env!("CARGO_BIN_EXE_designer-mcp")))
}
fn isolated_command(path: PathBuf) -> Command {
    let mut cmd = Command::new(path);
    cmd.env_clear()
        .env("SystemRoot", env::var_os("SystemRoot").unwrap())
        .env("PATH", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}
#[test]
fn preparation_never_accepts_arbitrary_commands_or_a_missing_pin() {
    for switch in [
        "--prepare-owned-fixture",
        "--check-owned-fixture",
        "--review-owned-preparation",
        "--prepared-filedb",
        "--prepared-modules",
    ] {
        for extra in [
            vec![],
            vec!["install.json", "--sha256", "bad", "/S", "other"],
        ] {
            let output = command().arg(switch).args(extra).output().unwrap();
            assert!(!output.status.success() && output.stdout.is_empty());
            assert!(String::from_utf8_lossy(&output.stderr).contains("PREPARE_ARGS"));
        }
    }
}
#[test]
fn plan_cannot_take_a_launch_request_or_omit_a_pin() {
    for mode in ["--plan-assigned-bootstrap", "--check-assigned-bootstrap", "--check-owned-bootstrap"] {
        for args in [
            vec!["install.json", "--sha256", "bad"],
            vec!["install.json", "--sha256", "a", "--prepared", "b", "--assigned-stdio"],
        ] {
            let out = command().arg(mode).args(args).output().unwrap();
            assert!(!out.status.success() && out.stdout.is_empty());
            assert!(String::from_utf8_lossy(&out.stderr).contains("BOOTSTRAP_ARGS"));
        }
    }
}
struct Client {
    child: Child,
    out: BufReader<ChildStdout>,
    seq: u32,
}
impl Client {
    fn start(cmd: &mut Command) -> Self {
        let mut child = cmd.spawn().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        let mut c = Self { child, out, seq: 0 };
        let init=c.rpc("initialize",json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}));
        assert_eq!(init["result"]["serverInfo"]["name"], "1c-designer-mcp");
        c.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        c
    }
    fn send(&mut self, v: Value) {
        writeln!(self.child.stdin.as_mut().unwrap(), "{v}").unwrap();
    }
    fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.seq += 1;
        self.send(json!({"jsonrpc":"2.0","id":self.seq,"method":method,"params":params}));
        let mut line = String::new();
        if self.out.read_line(&mut line).unwrap() == 0 {
            drop(self.child.stdin.take());
            let mut reason = String::new();
            self.child
                .stderr
                .take()
                .unwrap()
                .take(2048)
                .read_to_string(&mut reason)
                .unwrap();
            panic!("server closed before replying to {method}: {reason}");
        }
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], self.seq);
        reply
    }
    fn call(&mut self, name: &str, args: Value, err: bool) -> Value {
        let reply = self.rpc("tools/call", json!({"name":name,"arguments":args}));
        assert!(reply.get("error").is_none());
        let r = &reply["result"];
        assert_eq!(r["isError"].as_bool().unwrap_or(false), err);
        let value = r["structuredContent"].clone();
        assert!(value.is_object());
        if err {
            assert!(value.get("sourceText").is_none());
        }
        value
    }
    fn finish(self) {
        let output = self.child.wait_with_output().unwrap();
        assert!(output.status.success() && output.stderr.is_empty());
    }
}

#[test]
fn managed_command_inspection_pins_both_sources_and_rejects_cross_form_access() {
    let dir = env::temp_dir().join(format!("commands-{:032x}", windows::core::GUID::new().unwrap().to_u128()));
    fs::create_dir(&dir).unwrap();
    let form = dir.join("Form.xml");
    let other = dir.join("other.xml");
    let manifest = dir.join("files.json");
    let companion = dir.join("Form");
    fs::create_dir(&companion).unwrap();
    let module = companion.join("Module.bsl");
    let xml = br#"<Form xmlns="http://v8.1c.ru/8.3/xcf/logform">
        <ChildItems><Button name="Run"><CommandName>Form.Command.Run</CommandName></Button>
        <Button name="Stop"><CommandName>Form.Command.Stop</CommandName></Button></ChildItems>
        <Commands><Command name="Run"><Action>Go</Action></Command></Commands></Form>"#;
    let code = b"&AtClient\nProcedure Go(Command)\nEndProcedure\n";
    for path in [&form, &other] {
        fs::write(path, xml).unwrap();
    }
    fs::write(&module, code).unwrap();
    let assets = json!({"files":[{"path":form,"sha256":hash(xml),"moduleSha256":hash(code)},
        {"path":other,"sha256":hash(xml)}]}).to_string();
    fs::write(&manifest,&assets).unwrap();
    let mut c = Client::start(command().arg("--form-layout").arg(&manifest)
        .arg("--sha256").arg(hash(assets.as_bytes())));
    let inspect = "inspect_form_layout";
    let mut a = json!({"source_path":form,"expected_sha256":hash(xml),"kind":"managed","count":1});
    let plain = c.call(inspect,a.clone(),false);
    assert!(plain.get("commandCheck").is_none());
    assert!(plain["controls"][0].get("commandBinding").is_none());
    a["check_commands"] = json!(true);
    assert_eq!(c.call(inspect,a.clone(),true)["code"],"FORM_MODULE_PIN_REQUIRED");
    a["source_path"] = json!(other);
    let no_module = c.call(inspect,a.clone(),false);
    assert_eq!(no_module["controls"][0]["commandBinding"]["status"],"module_not_supplied");
    a["expected_module_sha256"] = json!(hash(code));
    assert_eq!(c.call(inspect,a.clone(),true)["code"],"FORM_MODULE_SCOPE");
    a["source_path"] = json!(form);
    let first = c.call(inspect,a.clone(),false);
    assert_eq!(first["commandCheck"]["moduleSha256"],hash(code));
    assert_eq!(first["commandCheck"]["writeAuthorized"],false);
    assert_eq!(first["commandCheck"]["liveEditorVerified"],false);
    assert_eq!(first["controls"][0]["commandBinding"]["status"],"procedure_found");
    assert_eq!(first["paging"]["nextOffset"],1);
    a["offset"] = json!(1);
    let last = c.call(inspect,a.clone(),false);
    assert_eq!(last["controls"][0]["commandBinding"]["status"],"missing_command");
    for (field, value) in [("module_path",json!(module)), ("kind",json!("ordinary")),
        ("check_commands",json!(false)),("expected_module_sha256",json!("bad"))] {
        let mut bad = a.clone();
        bad[field] = value;
        assert_eq!(c.call(inspect,bad,true)["code"],"FORM_LAYOUT_ARGUMENTS_OR_SOURCE_REJECTED");
    }
    fs::write(&module,b"// edited").unwrap();
    assert_eq!(c.call(inspect,a.clone(),true)["code"],"FORM_MODULE_DRIFT");
    fs::write(&module,code).unwrap();
    fs::write(&form,b"<Form/>").unwrap();
    assert_eq!(c.call(inspect,a.clone(),true)["code"],"FORM_SOURCE_DRIFT");
    fs::write(&form,xml).unwrap();
    fs::remove_file(&module).unwrap();
    assert_eq!(c.call(inspect,a,true)["code"],"FORM_MODULE_UNAVAILABLE");
    c.finish();
    for path in [form,other,manifest] {
        fs::remove_file(path).unwrap();
    }
    fs::remove_dir(companion).unwrap();
    fs::remove_dir(dir).unwrap();
}

const READ: &str = "read_applied_common_module";
const MODULE: &str = "read_applied_module";

#[test]
#[ignore = "explicit prepared synthetic 13-module workspace required"]
fn prepared_module_selection() {
    let path = PathBuf::from(env::var_os("DESIGNER_TEST_PREPARED_INSTALL").unwrap());
    let seal = env::var("DESIGNER_TEST_PREPARED_SEAL").unwrap();
    let ready = env::var("DESIGNER_TEST_PREPARED_DIGEST").unwrap();
    let raw = fs::read(&path).unwrap();
    assert_eq!(hash(&raw), seal);
    let install: Value = serde_json::from_slice(&raw).unwrap();
    let pins = install["pins"].as_object().unwrap();
    assert_eq!(pins.len(), 13);
    let args = |id: &str| json!({"objectUuid":id,"nocache":true});
    let start = |flag: &str| {
        Client::start(command().arg(flag).arg(&path).args([
            "--sha256",
            &seal,
            "--prepared",
            &ready,
        ]))
    };
    let mut legacy = start("--prepared-filedb");
    let other = pins
        .keys()
        .find(|k| install["syntax"] != k.as_str())
        .unwrap();
    assert_eq!(
        legacy.call(READ, args(other), true)["code"],
        "APPLIED_SCOPE"
    );
    assert!(
        legacy
            .rpc("tools/call", json!({"name":MODULE,"arguments":args(other)}))
            .get("error")
            .is_some()
    );
    legacy.finish();

    let mut c = start("--prepared-modules");
    let list = c.rpc("tools/list", json!({}));
    let names = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(names, ["designer_status", MODULE]);
    let unknown = "ffffffff-ffff-ffff-ffff-ffffffffffff";
    assert!(!pins.contains_key(unknown));
    assert_eq!(c.call(MODULE, args(unknown), true)["code"], "APPLIED_SCOPE");
    let db = path
        .parent()
        .unwrap()
        .join("build")
        .join(install["stand"].as_str().unwrap())
        .join("database/1Cv8.1CD");
    let held = File::open(db).unwrap();
    assert_eq!(
        c.call(MODULE, args(other), true)["code"],
        "SESSION_DATABASE_ACCESS"
    );
    drop(held);
    let mut variants = std::collections::BTreeSet::new();
    for (id, expected) in pins {
        let body = c.call(MODULE, args(id), false);
        assert_eq!(body["objectUuid"], *id);
        assert_eq!(body["sourceSha256"], *expected);
        assert_eq!(
            hash(body["sourceText"].as_str().unwrap().as_bytes()),
            *expected
        );
        assert_eq!(body["resourcesReleased"], true);
        assert_eq!(body["sourceDomain"], "DBConfiguration");
        assert_eq!(body["proof"]["expectedSourceVerified"], true);
        assert_eq!(body["proof"]["sourceRereadVerified"], true);
        assert_eq!(body["proof"]["modulePayloadsRead"], 2);
        assert_eq!(body["proof"]["configSaveRead"], false);
        assert_eq!(body["trace"]["fullConfigurationPass"], false);
        assert!(variants.insert((body["objectType"].to_string(), body["formType"].to_string())));
    }
    c.finish();
    for domain in ["database_saved", "main_saved"] {
        let mut saved = Client::start(
            command()
                .args(["--saved-modules", domain, "--prepared-modules"])
                .arg(&path)
                .args(["--sha256", &seal, "--prepared", &ready]),
        );
        let list = saved.rpc("tools/list", json!({}));
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 9);
        assert!(
            tools.iter().all(|t| t["name"] == "designer_status"
                || t["name"].as_str().unwrap().starts_with("saved_"))
        );
        assert_eq!(
            saved.call("saved_health", json!({}), false)["status"],
            "DISCONNECTED"
        );
        let open = saved.call("saved_open_saved_session", json!({}), false);
        let b = json!({"source_domain":domain,"binding_token":open["binding_token"],"generation":open["binding"]["generation"]});
        let mut a = b.clone();
        a["object_uuid"] = install["syntax"].clone();
        a["property_uuid"] = json!("d5963243-262e-4398-b4d7-fb16d06484f6");
        let obs = saved.call("saved_observe_module", a.clone(), false);
        assert_eq!(obs["status"], "APPLIED");
        let mut full = String::new();
        loop {
            let v = saved.call("saved_read_module_slice", a.clone(), false);
            assert_eq!(v["source_sha256"], obs["source_sha256"]);
            full.push_str(v["text"].as_str().unwrap());
            if v["next_offset"].is_null() {
                break;
            }
            a["offset"] = v["next_offset"].clone();
            assert_eq!(a["offset"], full.chars().count());
            a["expected_sha256"] = v["source_sha256"].clone();
        }
        assert_eq!(hash(full.as_bytes()), obs["source_sha256"]);
        assert_eq!(
            hash(
                full.trim_start_matches('\u{feff}')
                    .replace("\r\n", "\n")
                    .as_bytes()
            ),
            install["saved"]
        );
        assert_eq!(
            saved.call("saved_close_saved_session", b, false)["binding_retired"],
            true
        );
        saved.finish();
    }
}

#[test]
#[ignore = "explicit verified synthetic session with native handoff required"]
fn verified_module_selection() {
    let path = PathBuf::from(env::var_os("DESIGNER_TEST_VERIFIED_LAUNCH").unwrap());
    let pin = env::var("DESIGNER_TEST_VERIFIED_PIN").unwrap();
    let session = env::var("DESIGNER_TEST_VERIFIED_SESSION").unwrap();
    let head = env::var("DESIGNER_TEST_VERIFIED_HEAD").unwrap();
    let raw = fs::read(&path).unwrap();
    assert_eq!(hash(&raw), pin);
    let profile: Value = serde_json::from_slice(&raw).unwrap();
    let targets = profile["targets"].as_object().unwrap();
    assert_eq!(targets.len(), 13);
    let start = |digest: &str| {
        let mut cmd = command();
        cmd.arg("--verified-modules").arg(&path).args([
            "--sha256",
            &pin,
            "--session",
            &session,
            "--head",
            digest,
        ]);
        cmd
    };
    let wrong = start(&"0".repeat(64)).output().unwrap();
    assert!(!wrong.status.success() && wrong.stdout.is_empty());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("LOG_HEAD"));
    let mut c = Client::start(&mut start(&head));
    let status = c.call("designer_status", json!({}), false);
    assert_eq!(
        status["applied_module_operations"]["tools"][MODULE]["configured"],
        true
    );
    assert_eq!(
        status["common_module_operations"]["tools"][READ]["configured"],
        false
    );
    for (id, target) in targets {
        let args = json!({"objectUuid":id,"nocache":true});
        let body = c.call(MODULE, args, false);
        assert_eq!(body["objectUuid"], *id);
        assert_eq!(body["objectType"], target["kind"]);
        assert_eq!(body["formType"], target["form_type"]);
        assert_eq!(body["sourceSha256"], target["initial"]);
        assert_eq!(
            hash(body["sourceText"].as_str().unwrap().as_bytes()),
            target["initial"]
        );
        assert_eq!(body["proof"]["expectedSourceVerified"], true);
        assert_eq!(body["proof"]["sourceRereadVerified"], true);
        assert_eq!(body["resourcesReleased"], true);
    }
    c.finish()
}

#[test]
fn verified_reader_rejects_missing_pins_and_extra_actions() {
    for args in [
        vec!["--verified-modules"],
        vec![
            "--verified-modules",
            "x",
            "--sha256",
            "z",
            "--session",
            "a",
            "--head",
            "b",
        ],
        vec![
            "--verified-modules",
            "x",
            "--sha256",
            "z",
            "--session",
            "a",
            "--head",
            "b",
            "--receipt",
            "c",
        ],
    ] {
        let result = command().args(args).output().unwrap();
        assert!(!result.status.success() && result.stdout.is_empty());
        let message = String::from_utf8_lossy(&result.stderr);
        assert!(message.contains("EXIT_ARGS") || message.contains("EXIT_DIGEST"));
    }
}
#[test]
#[ignore = "explicit closed synthetic editor journal required"]
fn offline_editor_history() {
    let profile = env::var_os("DESIGNER_TEST_EDITOR").unwrap();
    let pin = env::var("DESIGNER_TEST_EDITOR_PIN").unwrap();
    let head = env::var("DESIGNER_TEST_EDITOR_HEAD").unwrap();
    let run = |tail: &[&str]| {
        command()
            .arg("--inspect-editor")
            .arg(&profile)
            .args(["--sha256", &pin])
            .args(tail)
            .output()
            .unwrap()
    };
    let verified = run(&["--head", &head]);
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let result: Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(result["head"], head);
    assert_eq!(result["status"], "verified_history");
    assert_eq!(result["matching_readbacks"], 26);
    assert_eq!(result["records"], 79);
    assert_eq!(result["retryAuthorized"], false);
    let no_head = run(&[]);
    let report: Value = serde_json::from_slice(&no_head.stdout).unwrap();
    assert_eq!(report["status"], "unknown");
    assert_eq!(report["needs_review"], true);
    assert_eq!(report["retryAuthorized"], false);
    let bad = run(&["--head", &"0".repeat(64)]);
    assert!(!bad.status.success() && bad.stdout.is_empty());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("LOG_HEAD"));
}

#[test]
#[ignore = "explicit closed synthetic Rust-managed session required"]
fn offline_owned_exit() {
    let launch = env::var_os("DESIGNER_TEST_LAUNCH").unwrap();
    let pin = env::var("DESIGNER_TEST_LAUNCH_PIN").unwrap();
    let session = env::var("DESIGNER_TEST_SESSION_PIN").unwrap();
    let head = env::var("DESIGNER_TEST_SESSION_HEAD").unwrap();
    let review = |digest: &str| {
        command()
            .arg("--review-owned-exit")
            .arg(&launch)
            .args(["--sha256", &pin, "--session", &session, "--head", digest])
            .output()
            .unwrap()
    };
    let result = review(&head);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let actual: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        actual,
        json!({"status":"verified_saved_files","launched":false,"evidence":{
        "launch":pin,"profile":session,"head":head,"confirmed":26,"restored":13,
        "saved_files":30,"automaticRetry":false}})
    );
    let wrong = review(&"0".repeat(64));
    assert!(!wrong.status.success() && wrong.stdout.is_empty());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("LOG_HEAD"));
}

// Cargo may hard-link its output. Install a distinct, single-link file
// exactly as a client would, and retain the original digest independently.
struct InstalledServer {
    dir: PathBuf,
    sha: String,
}

impl InstalledServer {
    fn new() -> Self {
        let dir = env::temp_dir().join(format!("runtime-{:032x}",
            windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir(&dir).unwrap();
        let data = fs::read(env!("CARGO_BIN_EXE_designer-mcp")).unwrap();
        let sha = hash(&data);
        File::create_new(dir.join("designer-mcp.exe")).unwrap().write_all(&data).unwrap();
        Self { dir, sha }
    }

    fn server(&self) -> Command {
        isolated_command(self.dir.join("designer-mcp.exe"))
    }
}

impl Drop for InstalledServer {
    fn drop(&mut self) {
        let removed = fs::remove_file(self.dir.join("designer-mcp.exe"))
            .and_then(|_| fs::remove_dir(&self.dir));
        if let Err(error) = removed {
            if !std::thread::panicking() {
                panic!("test server cleanup failed: {error}");
            }
            eprintln!("retained test server in {:?}: {error}", self.dir);
        }
    }
}

#[test]
fn runtime_rejects_an_aliased_image() {
    let binary = InstalledServer::new();
    let alias = binary.dir.join("alias.exe");
    fs::hard_link(binary.dir.join("designer-mcp.exe"), &alias).unwrap();
    let out = binary.server().args(["--require-runtime-sha256", &binary.sha]).output().unwrap();
    fs::remove_file(alias).unwrap();
    assert!(!out.status.success() && out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("RUNTIME_IMAGE_UNAVAILABLE"));
}

#[test]
fn pinned_runtime_reports_the_stdio_child_without_a_profile() {
    let binary = InstalledServer::new();
    let sha = binary.sha.as_str();
    let mut c = Client::start(binary.server().args(["--require-runtime-sha256", sha]));
    let list = c.rpc("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 3);
    assert_eq!(tools[0]["name"], "designer_status");
    assert_eq!(tools[1]["name"], "runtime_identity");
    assert_eq!(tools[2]["name"], "prepared_capabilities");
    assert_eq!(tools[2]["annotations"]["readOnlyHint"], true);
    assert_eq!(tools[1]["annotations"]["readOnlyHint"], true);
    let status = c.call("designer_status", json!({}), false);
    let info = c.call("runtime_identity", json!({}), false);
    assert_eq!(info["scope"], "rust-server-executable");
    let caps = c.call("prepared_capabilities",json!({}),false);
    let registry = &caps["registry"];
    assert_eq!(caps["sourceDomain"],"compiled-code");
    assert_eq!(caps["permissionGranted"],false);
    assert_eq!(caps["writeAuthorized"],false);
    assert_eq!(info["preparedCapabilitiesMatch"],true);
    assert_eq!(info["preparedCapabilitiesSha256"],caps["registrySha256"]);
    assert_eq!(caps["registrySha256"],format!("{:x}",Sha256::digest(registry.to_string().as_bytes())));
    assert_eq!(registry["families"].as_object().unwrap().len(),11);
    assert_eq!(registry["families"]["ordinary-form-module"]["types"],json!(["Document","DataProcessor","Report"]));
    assert_eq!(registry["families"]["common-ordinary-form-module"]["module"],"{directory}/{name}/Ext/Form.bin");
    assert_eq!(registry["families"]["web-service-module"]["batchTool"],"prepare_resource_module_batch");
    assert_eq!(registry["families"]["manager-module"]["types"],json!(["Document","Catalog"]));
    assert_eq!(registry["families"]["recordset-module"]["types"],json!(["InformationRegister"]));
    assert_eq!(registry["families"]["xml-template"]["batchTool"],"prepare_template_batch_change");
    assert_eq!(registry["families"]["managed-form"]["singleTool"],"prepare_form_change");
    assert_eq!(registry["families"]["common-managed-form"]["batchTool"],"prepare_form_batch_change");
    for args in [json!({"force":true}),json!({"sourceRoot":"other"}),json!({"permissionGranted":true})] {
        assert_eq!(c.call("prepared_capabilities",args,true)["code"],"PREPARED_CAPABILITIES_ARGUMENTS");
    }
    assert_eq!(c.call("prepared_capabilities",json!({}),false),caps);
    assert_eq!(info["process"]["processId"], c.child.id());
    assert_eq!(info["process"]["processId"], status["common_module_operations"]["process_id"]);
    assert_eq!(info["runtimeFingerprint"], sha);
    assert_eq!(info["executable"]["sha256"], sha);
    assert_eq!(info["executable"]["matchesPin"], true);
    assert_eq!(info["writeAuthorized"], false);
    assert_eq!(info["automaticRetry"], false);
    assert_eq!(info["complete"], true);
    for args in [json!({"pid":c.child.id()}), json!({"path":"other"}), json!({"force":true})] {
        assert_eq!(c.call("runtime_identity", args, true)["code"], "RUNTIME_IDENTITY_ARGUMENTS");
    }
    assert_eq!(c.call("runtime_identity", json!({}), false), info);
    assert_eq!(c.call("designer_status", json!({}), false), status);
    c.finish();
}

#[test]
fn wrong_image_is_refused_before_any_profile() {
    let binary = InstalledServer::new();
    for profile in ["--owned-editor", "--saved-modules", "--repository-change", "--prepared-change"] {
        let out = binary.server().args(["--require-runtime-sha256", &"1".repeat(64), profile])
            .output().unwrap();
        assert!(!out.status.success() && out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("RUNTIME_IMAGE_DRIFT"));
    }
}

#[test]
fn session_identity_never_falls_back_to_unbound_process_discovery() {
    let mut c = Client::start(&mut command());
    for args in [json!({}), json!({"process_id":std::process::id(),"nocache":true})] {
        let reply = c.rpc("tools/call",json!({"name":"designer_session_identity","arguments":args}));
        assert!(reply.get("error").is_some() && reply.get("result").is_none());
    }
    let status = c.call("designer_status", json!({}), false);
    assert_eq!(status["existing_editor"]["configured"], false);
    assert_eq!(status["native_owner_attached_by_status"], false);
    c.finish();
}

#[test]
fn no_profile_is_status_only() {
    let mut c = Client::start(&mut command());
    let list = c.rpc("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "designer_status");
    let status = c.call("designer_status", json!({}), false);
    assert_eq!(status["runtime"], "rust");
    assert_eq!(status["automatic_retries"], false);
    assert_eq!(
        status["common_module_operations"]["tools"][READ]["configured"],
        false
    );
    assert_eq!(
        c.call("designer_status", json!({"nocache":false}), true)["code"],
        "INVALID_STATUS_ARGUMENTS"
    );
    assert!(
        c.rpc("tools/call", json!({"name":READ,"arguments":{}}))
            .get("error")
            .is_some()
    );
    c.finish()
}

#[test]
fn unknown_option_or_wrong_profile_digest_stops_before_stdio() {
    let err = command().arg("--unrestricted").output().unwrap();
    assert!(!err.status.success() && err.stdout.is_empty());
    let bad = command()
        .arg("--profile")
        .arg(env::current_dir().unwrap().join("Cargo.toml"))
        .args(["--sha256", &"0".repeat(64)])
        .output()
        .unwrap();
    assert!(!bad.status.success() && bad.stdout.is_empty());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("PROFILE_DRIFT"));
}

#[test]
#[ignore = "explicit trusted, pinned, closed artificial FileDB required"]
fn owned_closed_workspace() {
    let path = PathBuf::from(env::var_os("DESIGNER_TEST_PROFILE").unwrap());
    let pin = env::var("DESIGNER_TEST_PIN").unwrap();
    let data = fs::read(&path).unwrap();
    assert_eq!(hash(&data), pin);
    let settings: Value = serde_json::from_slice(&data).unwrap();
    let args = json!({"objectUuid":settings["objectUuid"],"nocache":true});
    let mut c = Client::start(
        command()
            .arg("--profile")
            .arg(&path)
            .args(["--sha256", &pin]),
    );
    let list = c.rpc("tools/list", json!({}));
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 2);
    for a in [
        json!({"objectUuid":"bad","nocache":true}),
        json!({"objectUuid":settings["objectUuid"]}),
        json!({"objectUuid":settings["objectUuid"],"nocache":true,"path":"elsewhere"}),
        json!({"objectUuid":settings["objectUuid"],"nocache":false}),
    ] {
        assert_eq!(c.call(READ, a, true)["code"], "COMMON_MODULE_ARGUMENTS");
    }
    let mut other = settings["objectUuid"].as_str().unwrap().to_owned();
    other.replace_range(..1, if other.starts_with('1') { "2" } else { "1" });
    assert_eq!(
        c.call(READ, json!({"objectUuid":other,"nocache":true}), true)["code"],
        "APPLIED_SCOPE"
    );
    // Open only after the server independently validates this pinned profile.
    let base = PathBuf::from(settings["root"].as_str().unwrap());
    let held = File::open(base.join("database/1Cv8.1CD")).unwrap();
    assert_eq!(
        c.call(READ, args.clone(), true)["code"],
        "APPLIED_EXCLUSIVE_READ"
    );
    drop(held);
    let body = c.call(READ, args.clone(), false);
    assert_eq!(body["sourceSha256"], settings["expectedSourceSha256"]);
    assert_eq!(
        hash(body["sourceText"].as_str().unwrap().as_bytes()),
        body["sourceSha256"]
    );
    assert_eq!(body["proof"]["sourceRereadVerified"], true);
    assert_eq!(body["proof"]["configSaveRead"], false);
    assert!(body["proof"]["physicalBytesRead"].as_u64().unwrap() <= 1048576);
    assert_eq!(body["sourceDomain"], "DBConfiguration");
    assert_eq!(body["resourcesReleased"], true);
    c.finish();

    // All mutations below affect only new test profiles, never the trusted input or database.
    for (field, code) in [
        ("expectedSourceSha256", "APPLIED_SOURCE_DRIFT"),
        ("objectName", "APPLIED_SOURCE_DRIFT"),
        ("profile", "PROFILE_DRIFT"),
        ("ownerSha256", "PROFILE_DRIFT"),
        ("job", "JOB"),
    ] {
        let tmp =
            env::temp_dir().join(format!("designer-test-{}-{field}.json", std::process::id()));
        let mut copy = settings.clone();
        match field {
            "profile" => {}
            "objectName" => copy[field] = json!("CommonModule.Other"),
            "job" => copy[field] = json!("0".repeat(32)),
            _ => copy[field] = json!("0".repeat(64)),
        }
        let bytes = serde_json::to_vec(&copy).unwrap();
        File::create_new(&tmp).unwrap().write_all(&bytes).unwrap();
        let mut cmd = command();
        cmd.arg("--profile")
            .arg(&tmp)
            .args(["--sha256", &hash(&bytes)]);
        if matches!(field, "ownerSha256" | "job") {
            let o = cmd.output().unwrap();
            assert!(!o.status.success() && o.stdout.is_empty());
            assert!(String::from_utf8_lossy(&o.stderr).contains(code));
        } else {
            let mut c = Client::start(&mut cmd);
            if field == "profile" {
                fs::write(&tmp, b"{}").unwrap();
            }
            let failure = c.call(READ, args.clone(), true);
            assert_eq!(failure["code"], code);
            assert_eq!(failure["automaticRetry"], false);
            c.finish();
        }
        fs::remove_file(tmp).unwrap();
    }
}
