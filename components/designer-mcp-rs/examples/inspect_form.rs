//! Small stdio client for the repository's synthetic Form.xml. No 1C session.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

struct TempProfile(PathBuf);

impl Drop for TempProfile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn inspect(server: &mut Child, form: &Path, hash: &str) -> Result<()> {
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
        "clientInfo":{"name":"form-example","version":"1.0"}
    }}))?;
    if hello["serverInfo"]["name"] != "1c-designer-mcp" {
        return Err("unexpected server".into());
    }
    send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))?;
    let result = send(json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
        "name":"inspect_form_layout",
        "arguments":{"kind":"managed","source_path":form,"expected_sha256":hash}
    }}))?;
    let report = &result["structuredContent"];
    if result["isError"] == true || report["status"] != "analyzed" || report["sha256"] != hash {
        return Err(format!("inspection failed: {}", report["code"]).into());
    }
    let controls = report["controls"].as_array().ok_or("missing controls")?;
    if controls.len() != 2 || controls[0]["name"] != "Параметры"
        || controls[1]["parent"] != controls[0]["name"] || controls[1]["name"] != "Период"
    {
        return Err("the example form has changed".into());
    }
    println!("{} → {}", controls[0]["name"].as_str().unwrap(), controls[1]["name"].as_str().unwrap());
    Ok(())
}

fn main() -> Result<()> {
    let form = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors().nth(2).ok_or("missing checkout")?.join("examples/Form.xml");
    let hash = digest(&fs::read(&form)?);
    let manifest = serde_json::to_vec(&json!({"files":[{"path":form,"sha256":hash}]}))?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let path = std::env::temp_dir().join(format!("designer-example-{}-{stamp}.json", std::process::id()));
    let mut file = File::create_new(&path)?;
    let profile = TempProfile(path);
    file.write_all(&manifest)?;
    drop(file);

    // Cargo places the example in release/examples and the server in release.
    let server = std::env::current_exe()?.ancestors().nth(2)
        .ok_or("missing build directory")?.join("designer-mcp.exe");
    if !server.is_file() {
        return Err("build designer-mcp in the same profile first".into());
    }
    let mut child = Command::new(server)
        .arg("--form-layout").arg(&profile.0).arg("--sha256").arg(digest(&manifest))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let result = inspect(&mut child, &form, &hash);
    drop(child.stdin.take());
    let exit = child.wait()?;
    result?;
    if !exit.success() {
        return Err("server did not exit cleanly".into());
    }
    Ok(())
}
