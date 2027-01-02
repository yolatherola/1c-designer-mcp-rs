//! One isolated COM connection per worker on an authorized training FileDB.
#[cfg(not(all(windows, target_arch = "x86")))]
compile_error!("Build the 8.3.18 training worker for 32-bit Windows only.");
use serde::Deserialize;
use std::{fs::File, io::Write, path::Path, process};
type Result<T> = std::result::Result<T, &'static str>;
fn need(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}

mod dispatch;
mod profile;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    root: String,
    allowed: Option<bool>,
    event_step: Option<String>,
    schedule_step: Option<String>,
    initial_counter: Option<u8>,
    pid: u32,
    birth: u64,
    artificial: bool,
    database: [u64; 2],
    worker: String,
    runtime: String,
    request: String,
    operation: String,
    authority: String,
}
mod fixture;
fn save(path: &Path, text: &str) -> Result<()> {
    let mut f = File::create_new(path).map_err(|_| "CLAIMED")?;
    f.write_all(text.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|_| "WRITE")
}
fn mark(root: &Path, name: &str, value: &str) -> Result<()> {
    let exe = std::env::current_exe().map_err(|_| "IMAGE")?;
    let dir = exe.parent().ok_or("DIR")?;
    need(dir == root || dir.parent() == Some(root), "SCOPE")?;
    save(
        &dir.join(format!("{name}.json")),
        &serde_json::json!({"event":name,"pid":process::id(),"value":value}).to_string(),
    )
}
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 1 {
        process::exit(2)
    }
    if let Err(code) = fixture::run(&args[0]) {
        eprintln!("{code}");
        process::exit(3)
    }
}
