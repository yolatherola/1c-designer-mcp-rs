//! Rank two artificial PFF records through the offline stdio server.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

struct Sample(PathBuf);

impl Drop for Sample {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn inspect(server: &mut Child) -> Result<()> {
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
    let hello = send(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-11-25","capabilities":{},
            "clientInfo":{"name":"performance-example","version":"1.0"}
        }}),
    )?;
    if hello["serverInfo"]["name"] != "1c-designer-mcp" {
        return Err("unexpected server".into());
    }
    send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))?;
    let result = send(json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
        "params":{"name":"read_performance_file","arguments":{"count":1}}}))?;
    let report = &result["structuredContent"];
    let top = &report["lines"][0];
    if report["status"] != "verified"
        || report["offline"] != true
        || report["totalLines"] != 2
        || report["nextOffset"] != 1
        || top["line"] != 42
        || top["ownSeconds"] != "0.018"
        || top["count"] != 1000
        || top["context"] != "Server"
    {
        return Err("unexpected measurement".into());
    }
    let ms = top["ownSeconds"].as_str().ok_or("time")?.parse::<f64>()? * 1000.0;
    println!(
        "Строка {} → {} выполнений, собственное время {ms:.0} мс",
        top["line"], top["count"]
    );
    Ok(())
}

fn main() -> Result<()> {
    let id = "11111111-2222-3333-4444-555555555555";
    let module = format!(r#"{id},{{0,{id},{id},0,0,0,0,0}},"Расчёт""#);
    // The client includes the server's work. Rank by own time, not total time.
    let sample = format!(
        r#"{{5,1,{id},{{10,"","",1234,0,1,0,{id},{id},1,0,0,0,0}},
{{0,2,{module},7,"",1,0.021,0.003,0,0,1,0,0,
{module},42,"",1000,0.018,0.018,0,0,0,1,1}},{id}}}"#
    );
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let path = std::env::temp_dir().join(format!("performance-{}-{stamp}.pff", std::process::id()));
    let mut file = File::create_new(&path)?;
    let recording = Sample(path);
    file.write_all(sample.as_bytes())?;
    drop(file);
    let server = std::env::current_exe()?
        .ancestors()
        .nth(2)
        .ok_or("missing build directory")?
        .join("designer-mcp.exe");
    let mut child = Command::new(server)
        .arg("--performance-file")
        .arg(&recording.0)
        .arg("--sha256")
        .arg(digest(sample.as_bytes()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let result = inspect(&mut child);
    drop(child.stdin.take());
    let exit = child.wait()?;
    result?;
    if !exit.success() {
        return Err("server did not exit cleanly".into());
    }
    Ok(())
}
