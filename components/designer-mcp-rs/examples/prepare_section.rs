//! Prepare and reopen a synthetic section through two stdio sessions. No 1C required.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

const DOC: &str = "Documents/Заказ.xml";
const CAT: &str = "Catalogs/Товары.xml";

fn call(server: &mut Child, tool: &str, args: Value) -> Result<Value> {
    let input = server.stdin.as_mut().ok_or("missing stdin")?;
    let mut output = BufReader::new(server.stdout.as_mut().ok_or("missing stdout")?);
    let mut send = |request: Value| -> Result<Value> {
        writeln!(input, "{request}")?;
        input.flush()?;
        let Some(id) = request.get("id") else {
            return Ok(Value::Null);
        };
        let mut line = String::new();
        if output.read_line(&mut line)? == 0 {
            return Err("server closed stdout".into());
        }
        let message: Value = serde_json::from_str(&line)?;
        if message["jsonrpc"] != "2.0" || message["id"] != *id || !message["result"].is_object() {
            return Err(format!("invalid response for request {id}").into());
        }
        Ok(message["result"].clone())
    };
    let hello = send(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-11-25","capabilities":{},
        "clientInfo":{"name":"section-example","version":"1.0"}
    }}))?;
    if hello["serverInfo"]["name"] != "1c-designer-mcp" {
        return Err("unexpected server".into());
    }
    send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))?;
    let reply = send(json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
        "name":tool,"arguments":args
    }}))?;
    let result = &reply["structuredContent"];
    if reply["isError"] == true || result["state"] != "Succeeded" || result["configurationWrites"] != 0 {
        return Err(format!("unexpected result from {tool}: {}", result["code"]).into());
    }
    Ok(result.clone())
}

fn session(profile: &Path, pin: &str, mode: &str, tool: &str, args: Value) -> Result<Value> {
    let binary = std::env::current_exe()?.ancestors().nth(2)
        .ok_or("missing build directory")?.join("designer-mcp.exe");
    if !binary.is_file() {
        return Err("build designer-mcp in the same profile first".into());
    }
    let mut child = Command::new(binary).arg(mode).arg(profile).arg("--sha256").arg(pin)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let reply = call(&mut child, tool, args);
    drop(child.stdin.take());
    if !child.wait()?.success() {
        return Err("server did not exit cleanly".into());
    }
    reply
}

fn main() -> Result<()> {
    let key = format!("{:032x}", windows::core::GUID::new().map_err(|_| "GUID")?.to_u128());
    let root = std::env::temp_dir().join(format!("section-example-{key}"));
    fs::create_dir(&root)?;
    let saved = root.join("saved");
    let empty = root.join("selected");
    let out = root.join("out");
    for dir in [&saved, &empty, &out, &saved.join("Documents"), &saved.join("Catalogs")] {
        fs::create_dir(dir)?;
    }
    let doc = "aba00000-1111-2222-3333-444444444444";
    let cat = "cba00000-1111-2222-3333-444444444444";
    let xml = |kind: &str, id: &str, name: &str| format!(r#"<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xr="http://v8.1c.ru/8.3/xcf/readable" xmlns:cfg="http://v8.1c.ru/8.1/data/enterprise/current-config" xmlns:v8="http://v8.1c.ru/8.1/data/core" version="2.11">
    <{kind} uuid="{id}">
        <Properties><Name>{name}</Name></Properties>
        <ChildObjects/>
    </{kind}>
</MetaDataObject>"#);
    let order = xml("Document", doc, "Заказ");
    let products = xml("Catalog", cat, "Товары");
    fs::write(saved.join(DOC), &order)?;
    fs::write(saved.join(CAT), &products)?;
    let profile = root.join("profile.json");
    let data = serde_json::to_vec_pretty(&json!({
        "schemaVersion":1,"output":{"directory":out,"changeId":key},
        "input":{"kind":"DocumentTabularSection","version":"2.11","targets":["Document.Заказ"],
            "ids":{"Document.Заказ":doc,"Catalog.Товары":cat},"selected":{},
            "saved":{(DOC):digest(order.as_bytes()),(CAT):digest(products.as_bytes())},
            "sourceRoot":empty,"savedRoot":saved,
            "tabular":{"catalog":"Catalog.Товары","sectionName":"Строки","fieldName":"Товар"}}}))?;
    fs::write(&profile, &data)?;
    let pin = digest(&data);
    let plan = session(&profile, &pin, "--descriptor-change", "prepare_document_tabular_section",
        json!({"requestKey":key,"objectUuid":doc,"catalogUuid":cat,"sectionName":"Строки","fieldName":"Товар"}))?;
    let check = session(&profile, &pin, "--review-descriptor-change", "mixed_package_status",
        json!({"requestKey":key}))?;
    let source = out.join(key).join("source");
    let candidate = source.join(DOC);
    let bytes = fs::read(&candidate)?;
    if check["status"] != "verified" || check["fingerprint"] != plan["fingerprint"]
        || check["added"]["referenceType"] != "cfg:CatalogRef.Товары"
        || check["sourceFiles"] != json!([DOC]) || check["referencePaths"] != json!([CAT])
        || check["inputFiles"] != 1 || check["payload"][0]["sha256"] != digest(&bytes)
        || source.join(CAT).exists() || fs::read_to_string(saved.join(DOC))? != order
        || fs::read_to_string(saved.join(CAT))? != products {
        return Err("unexpected inventory or changed input".into());
    }
    println!("Заказ.Строки.Товар → Справочник.Товары");
    println!("{}", candidate.display());
    Ok(())
}
