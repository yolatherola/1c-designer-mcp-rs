//! Build synthetic streams locally. No 1C files, executable or database required.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, write::DeflateEncoder};
use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA1_ALG_HANDLE, BCryptHash};

const TOOL: &str = "compare_configuration_extensions";
const ROOT: &str = "bbbbbbbb-0000-4000-8000-000000000001";
const ID: &str = "cccccccc-0000-4000-8000-000000000002";
const NIL: &str = "00000000-0000-0000-0000-000000000000";
const DESC: &str = "dddddddd-0000-4000-8000-000000000003";

fn archive(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    fn page(bytes: &[u8]) -> Vec<u8> {
        let n = bytes.len();
        let mut out = format!("\r\n{n:08x} {n:08x} 7fffffff \r\n").into_bytes();
        out.extend_from_slice(bytes);
        out
    }
    let mut out: Vec<u8> = [0x7fffffffu32, 512, entries.len() as u32, 0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let mut toc = vec![];
    let mut parts = vec![];
    let base = out.len() + 31 + entries.len() * 12;
    for (name, data) in entries {
        let mut header = vec![0; 20];
        header.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        header.extend([0; 4]);
        for slice in [&header, data] {
            toc.extend(((base + parts.len()) as u32).to_le_bytes());
            parts.extend(page(slice));
        }
        toc.extend(0x7fffffff_u32.to_le_bytes());
    }
    out.extend(page(&toc));
    out.extend(parts);
    out
}
fn deflate(bytes: &[u8]) -> Vec<u8> {
    let mut e = DeflateEncoder::new(Vec::new(), Compression::fast());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}
fn digest(bytes: &[u8]) -> String {
    let mut out = [0u8; 20];
    // SAFETY: both buffers live through this synchronous call.
    assert_eq!(
        unsafe {
            BCryptHash(
                BCRYPT_SHA1_ALG_HANDLE,
                std::ptr::null(),
                0,
                bytes.as_ptr(),
                bytes.len() as u32,
                out.as_mut_ptr(),
                20,
            )
        },
        0
    );
    STANDARD.encode(out)
}

fn descriptor(version: &str) -> String {
    let mut fields = vec!["0".to_string(); 55];
    fields[0] = "62".into();
    fields[1] = format!(
        "{{0,{{3,{{1,0,aaaaaaaa-0000-4000-8000-000000000001}},\"Demo\",{{0}},\"\",1,2,{NIL},3,{NIL},3,{NIL},0}}}}"
    );
    for i in [9, 11, 12] {
        fields[i] = NIL.into();
    }
    fields[10] = DESC.into();
    fields[15] = format!("\"{version}\"");
    fields[26] = "80318".into();
    fields[43] = "80318".into();
    let mut children = (1..=24)
        .map(|i| format!("{{11111111-0000-4000-8000-{i:012},0}}"))
        .collect::<Vec<_>>();
    children[2] = format!("{{0fe48980-252d-11d6-a3c7-0050bae0a776,1,{ID}}}");
    format!(
        "{{2,{{{ROOT}}},7,
 {{9cd510cd-abfc-11d4-9434-004095e12fc7,{{1,{{{}}},24,{}}}}},
 {{9fcd25a0-4822-11d4-9414-008048da11f9,{{6,{{0}}}}}},
 {{e3687481-0a87-462c-a166-9f34594f9bba,{{1,{{0}},2,{},{}}}}},
 {{9de14907-ec23-4a07-96f0-85521cb6b53b,{{1,{{0}},2,{},{}}}}},
 {{51f2d5d8-ea4d-4064-8892-82951750031e,{{1,{{0}},2,{},{}}}}},
 {{e68182ea-4237-4383-967f-90c1e3370bc7,{{1,{{0}},1,{}}}}},
 {{fb282519-d103-4dd3-bc12-cb271d631dfc,{{1,{{0}},1,{}}}}},{{{{0,\"\",\"\"}}}}}}",
        fields.join(","),
        children.join(","),
        children[0],
        children[1],
        children[3],
        children[4],
        children[5],
        children[6],
        children[7],
        children[8]
    )
}

fn package(version: &str, body: &str, case: &str) -> (Vec<u8>, Value) {
    let mut root = descriptor(version);
    match case {
        "extra" => root = root.replace("{{0,\"\",\"\"}}", "{{0,\"secret\",\"\"}}"),
        "module" => root = root.replace(ID, ROOT),
        "uuid" => root = root.replace(DESC, ROOT),
        "version" => root = root.replace(version, "8.9"),
        "scope" => root = root.replace("000000000001,0}", "000000000001,1,1}"),
        _ => {}
    }
    let module = format!(
        "{{1,{{12,{{3,{{1,0,{ID}}},\"Rates\",{{0}},\"\",0,0,{NIL},0}},0,1,0,0,0,0,0,0}},0}}"
    );
    let module = if case == "lab" {
        root = root.replace("Demo", "GapsCfe");
        module.replace("Rates", "GapsCfeEffect")
    } else {
        module
    };
    let inner = archive(&[
        ("text", body.as_bytes().to_vec()),
        ("info", b"{3,1,0,\"\",0}".to_vec()),
    ]);
    let data = format!("{ID}.0");
    let mut packed = vec![
        (ID, deflate(module.as_bytes())),
        (data.as_str(), deflate(&inner)),
        (ROOT, deflate(root.as_bytes())),
    ];
    if case == "trailing" {
        packed[0].1.push(0);
    }
    if case == "truncated" {
        packed[0].1.pop();
    }
    if case == "oversize" {
        packed[0].1 = deflate(&vec![1; 65537]);
    }
    let list = packed
        .iter()
        .map(|(key, value)| format!("\"{key}\",{}", digest(value)))
        .collect::<Vec<_>>()
        .join(",");
    let index =
        format!("{{0,\r\n{{216,0,\r\n{{80318,0}}\r\n}}\r\n}},\r\n{{2,{ROOT},}},\r\n{{3,{list}}}");
    if case == "index" {
        packed[2].1 = deflate(b"new root");
    }
    if case == "duplicate" {
        packed[1].0 = ID;
    }
    if case == "other" {
        packed[1].0 = "other";
    }
    packed.push(("configinfo", deflate(index.as_bytes())));
    let bytes = archive(&packed);
    let version = json!({"sha256":hash(&bytes),"version":version,"descriptorUuid":DESC,"moduleSha256":hash(body.as_bytes())});
    (bytes, version)
}

struct Lab {
    dir: PathBuf,
    grant: Value,
}
impl Lab {
    fn new() -> Self {
        let id = format!("{:032x}", windows::core::GUID::new().unwrap().to_u128());
        let dir = env::temp_dir().join(&id);
        fs::create_dir(&dir).unwrap();
        let owner = json!({"root":dir,"standId":id,"artificial":true}).to_string();
        fs::write(dir.join("owner.json"), &owner).unwrap();
        let (a, before) = package(
            "1.2",
            "Function Rate()\r\n Return 1;\r\nEndFunction\r\n",
            "",
        );
        let (b, after) = package("1.3", "Function Rate()\n Return 2;\nEndFunction\n", "");
        fs::write(dir.join("A.cfe"), a).unwrap();
        fs::write(dir.join("B.cfe"), b).unwrap();
        let grant = json!({"schemaVersion":1,"root":dir,"ownerSha256":hash(owner.as_bytes()),"standId":id,
 "configurationUuid":ROOT,"extensionName":"Demo","moduleUuid":ID,"moduleName":"Rates",
 "platformVersion":"8.3.18.1208","before":before,"after":after,"changedLines":[2]});
        Self { dir, grant }
    }
    fn cmd(&self) -> Command {
        let body = self.grant.to_string();
        let file = self.dir.join("grant.json");
        fs::write(&file, &body).unwrap();
        let mut cmd = command();
        cmd.arg("--extension-compare")
            .arg(file)
            .arg("--sha256")
            .arg(hash(body.as_bytes()));
        cmd
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        for path in ["A.cfe", "B.cfe", "owner.json", "grant.json"] {
            let _ = fs::remove_file(self.dir.join(path));
        }
        let _ = fs::remove_file(self.dir.join("state.json"));
        let _ = fs::remove_file(self.dir.join("database/1Cv8.1CD"));
        let _ = fs::remove_dir(self.dir.join("database"));
        fs::remove_dir(&self.dir).unwrap();
    }
}

#[test]
fn extension_state_has_no_write_surface_and_checks_the_file_before_parsing() {
    use std::os::windows::fs::OpenOptionsExt;
    const STATE: &str = "read_configuration_extension_state";
    let mut lab = Lab::new();
    let dir = lab.dir.join("database");
    fs::create_dir(&dir).unwrap();
    let db = dir.join("1Cv8.1CD");
    fs::write(&db, b"not a database").unwrap();
    let owner = json!({"root":lab.dir,"standId":lab.grant["standId"],"artificial":true,
        "database":dir,"runtime":{"version":"8.3.18.1208"}})
    .to_string();
    fs::write(lab.dir.join("owner.json"), &owner).unwrap();
    lab.grant["ownerSha256"] = json!(hash(owner.as_bytes()));
    lab.grant["extensionName"] = json!("GapsCfe");
    lab.grant["moduleName"] = json!("GapsCfeEffect");
    for (side, file, version, n) in [
        ("before", "A.cfe", "1.0.0", 1),
        ("after", "B.cfe", "2.0.0", 2),
    ] {
        let body = format!("Function Rate()\n Return {n};\nEndFunction\n");
        let (bytes, desc) = package(version, &body, "lab");
        fs::write(lab.dir.join(file), bytes).unwrap();
        lab.grant[side] = desc;
    }
    let mut cmp = Client::start(&mut lab.cmd());
    let receipt = cmp.call(TOOL, json!({}), false);
    cmp.finish();
    let profile = json!({"schemaVersion":1,"root":lab.dir,"standId":lab.grant["standId"],
        "platformVersion":"8.3.18.1208","ownerSha256":lab.grant["ownerSha256"],
        "grantSha256":hash(lab.grant.to_string().as_bytes()),"comparisonSha256":receipt["comparisonSha256"],
        "instanceUuid":DESC,"databaseId":["ffffffffffffffff","ffffffffffffffff"]});
    let binding = lab.dir.join("state.json");
    let start = |value: &Value| {
        let body = value.to_string();
        fs::write(&binding, &body).unwrap();
        let mut cmd = command();
        cmd.arg("--extension-state")
            .arg(&binding)
            .arg("--sha256")
            .arg(hash(body.as_bytes()));
        cmd
    };
    for (key, bad) in [
        ("apply", json!(true)),
        ("platformVersion", json!("8.3.27.1859")),
        ("ownerSha256", json!("0".repeat(64))),
        ("databaseId", json!([1, 2])),
        ("instanceUuid", json!(ROOT)),
    ] {
        let mut wrong = profile.clone();
        wrong[key] = bad;
        assert!(!start(&wrong).output().unwrap().status.success(), "{key}");
    }
    let mut c = Client::start(&mut start(&profile));
    let menu = c.rpc("tools/list", json!({}));
    let tools = menu["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[1]["name"], STATE);
    assert_eq!(tools[1]["annotations"]["readOnlyHint"], true);
    assert_eq!(
        c.call("designer_status", json!({}), false)["extensionState"]["applyAuthorized"],
        false
    );
    for args in [
        json!({"state":"applied"}),
        json!({"nocache":false}),
        json!({"apply":true}),
    ] {
        assert_eq!(c.call(STATE, args, true)["code"], "CFE_ARGUMENTS_REJECTED");
    }
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&db)
        .unwrap();
    assert_eq!(
        c.call(STATE, json!({}), true)["code"],
        "CFE_DATABASE_BUSY_OR_MISSING"
    );
    drop(held);
    assert_eq!(
        c.call(STATE, json!({"nocache":true}), true)["code"],
        "CFE_LAB_IDENTITY"
    );
    for file in ["owner.json", "grant.json", "B.cfe", "state.json"] {
        let path = lab.dir.join(file);
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, b"drift").unwrap();
        assert_eq!(c.call(STATE, json!({}), true)["code"], "CFE_SOURCE_DRIFT");
        fs::write(&path, bytes).unwrap();
    }
    c.finish();
    assert_eq!(fs::read(&db).unwrap(), b"not a database");
}

#[test]
fn extension_offline_menu_and_receipt() {
    let lab = Lab::new();
    let mut c = Client::start(&mut lab.cmd());
    let list = c.rpc("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0]["name"], "designer_status");
    assert_eq!(tools[1]["name"], TOOL);
    assert_eq!(tools[1]["annotations"]["readOnlyHint"], true);
    assert_eq!(
        c.call("designer_status", json!({}), false)["extensionComparison"]["applyAuthorized"],
        false
    );
    let mut result = c.call(TOOL, json!({}), false);
    assert_eq!(result, c.call(TOOL, json!({"nocache":true}), false));
    assert_eq!(result["status"], "compared");
    assert_eq!(result["changedLines"], json!([2]));
    assert_eq!(result["changedModule"], "CommonModule.Rates");
    for (side, key) in [("A", "before"), ("B", "after")] {
        for field in ["sha256", "version"] {
            assert_eq!(result["packages"][side][field], lab.grant[key][field]);
        }
    }
    for key in [
        "automaticRetry",
        "applyAuthorized",
        "platformStarted",
        "fullMainOrDbExport",
        "fullMainOrDbSnapshot",
    ] {
        assert_eq!(result[key], false);
    }
    for key in ["resourcesReleased", "resultKnown", "versionChanged"] {
        assert_eq!(result[key], true);
    }
    let fingerprint = result
        .as_object_mut()
        .unwrap()
        .remove("comparisonSha256")
        .unwrap();
    assert_eq!(fingerprint, hash(&serde_json::to_vec(&result).unwrap()));
    assert!(!result.to_string().contains("Return"));
    for args in [
        json!({"nocache":false}),
        json!({"path":"B.cfe"}),
        json!({"selection":"A"}),
    ] {
        assert_eq!(c.call(TOOL, args, true)["code"], "CFE_ARGUMENTS_REJECTED");
    }
    assert!(
        c.rpc(
            "tools/call",
            json!({"name":"apply_configuration_extension","arguments":{}})
        )["error"]
            .is_object()
    );
    c.finish();
    assert_eq!(fs::read_dir(&lab.dir).unwrap().count(), 4);
}

#[test]
fn extension_rereads_all_inputs() {
    let lab = Lab::new();
    let mut c = Client::start(&mut lab.cmd());
    for file in ["A.cfe", "B.cfe", "owner.json", "grant.json"] {
        let path = lab.dir.join(file);
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, b"drift").unwrap();
        let refusal = c.call(TOOL, json!({}), true);
        assert_eq!(refusal["code"], "CFE_SOURCE_DRIFT");
        assert_eq!(refusal["automaticRetry"], false);
        fs::write(&path, bytes).unwrap();
        assert_eq!(c.call(TOOL, json!({}), false)["status"], "compared");
    }
    c.finish();
}

#[test]
fn extension_rejects_resealed_packages() {
    let mut lab = Lab::new();
    for (case, expected) in [
        ("index", "CFE_INDEX_MISMATCH"),
        ("other", "CFE_PACKAGE_SCOPE"),
        ("duplicate", "RESOURCE_DUPLICATE"),
        ("extra", "CFE_ADDITIONAL_CHANGE"),
        ("scope", "CFE_PACKAGE_SCOPE"),
        ("module", "CFE_PACKAGE_SCOPE"),
        ("uuid", "CFE_DESCRIPTOR_REJECTED"),
        ("version", "CFE_DESCRIPTOR_REJECTED"),
        ("trailing", "CFE_COMPRESSION"),
        ("truncated", "CFE_COMPRESSION"),
        ("oversize", "CFE_COMPRESSION"),
        ("second edit", "CFE_MODULE_DELTA_MISMATCH"),
        ("insertion", "CFE_PACKAGE_SCOPE"),
    ] {
        let code = match case {
            "second edit" => "Function Cost()\n Return 2;\nEndFunction\n",
            "insertion" => "Function Rate()\n\n Return 2;\nEndFunction\n",
            _ => "Function Rate()\n Return 2;\nEndFunction\n",
        };
        let (bytes, v) = package("1.3", code, case);
        fs::write(lab.dir.join("B.cfe"), bytes).unwrap();
        lab.grant["after"] = v;
        let mut c = Client::start(&mut lab.cmd());
        let refused = c.call(TOOL, json!({}), true);
        assert_eq!(refused["code"], expected, "{case}");
        assert!(!refused.to_string().contains("secret"));
        c.finish();
    }
}

#[test]
fn extension_rejects_wrong_owner_unknown_keys_and_loose_profiles() {
    let mut lab = Lab::new();
    let baseline = lab.grant.clone();
    for (k, v) in [
        ("platformVersion", json!("8.3.27.1859")),
        ("allowApply", json!(true)),
        ("changedLines", json!([2, 2])),
        ("standId", json!("1".repeat(32))),
        ("moduleUuid", json!(ROOT)),
        ("before", baseline["after"].clone()),
    ] {
        lab.grant = baseline.clone();
        lab.grant[k] = v;
        assert!(!lab.cmd().output().unwrap().status.success(), "{k}");
    }
    lab.grant = baseline;
    let owner =
        json!({"standId":lab.grant["standId"],"root":lab.dir,"artificial":false}).to_string();
    fs::write(lab.dir.join("owner.json"), &owner).unwrap();
    lab.grant["ownerSha256"] = json!(hash(owner.as_bytes()));
    let out = lab.cmd().output().unwrap();
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains("CFE_OWNER_MISMATCH")
    );
}
