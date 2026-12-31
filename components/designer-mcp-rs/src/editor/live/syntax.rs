//! Syntax runs out of process on an already authenticated common-module capture.
//! Only the launcher can select a parser. No MCP request supplies an image or text.
use super::*;
use designer_mcp::{Position, ScalarColumn};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::{fs::OpenOptionsExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

const DENIED: &str = "LIVE_SYNTAX_IMAGE";
const FAULT: &str = "LIVE_SYNTAX_INCOMPLETE";
const INVALID: &str = "LIVE_SYNTAX_RESPONSE";
const LIMIT: u64 = 16384;

pub(super) struct Parser {
    path: PathBuf,
    pin: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    protocol: u32,
    sha256: String,
    ranges: Vec<[usize; 2]>,
}

fn lock(path: &Path, pin: &str) -> Check<File> {
    crate::profile::local(path)?;
    let mut files = std::fs::read_dir(path.parent().ok_or(DENIED)?).map_err(|_| DENIED)?;
    need(
        files
            .next()
            .is_some_and(|entry| entry.is_ok_and(|f| f.path() == path))
            && files.next().is_none(),
        DENIED,
    )?;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| DENIED)?;
    crate::profile::single_file(&file)?;
    let mut image = Vec::new();
    const MAX: u64 = 32 * 1024 * 1024;
    need(
        file.metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX),
        DENIED,
    )?;
    (&file)
        .take(MAX + 1)
        .read_to_end(&mut image)
        .map_err(|_| DENIED)?;
    need(
        image.len() <= MAX as usize && image.starts_with(b"MZ") && sha256(&image) == pin,
        DENIED,
    )?;
    Ok(file)
}

impl Parser {
    pub(super) fn new(pin: &str) -> Check<Self> {
        need(hex(pin, 64), DENIED)?;
        let server = std::env::current_exe().map_err(|_| DENIED)?;
        let path = server
            .parent()
            .and_then(Path::parent)
            .ok_or(DENIED)?
            .join("syntax")
            .join("designer-bsl.exe");
        lock(&path, pin)?;
        Ok(Self {
            path,
            pin: pin.into(),
        })
    }

    fn request(&self, text: &str) -> Check<Vec<u8>> {
        let _image = lock(&self.path, &self.pin)?;
        let mut child = Command::new(&self.path)
            .arg("--syntax-v1")
            .current_dir(self.path.parent().ok_or(DENIED)?)
            .env_clear()
            .env("SystemRoot", std::env::var_os("SystemRoot").ok_or(DENIED)?)
            .env("DOTNET_ADD_GLOBAL_TOOLS_TO_PATH", "false")
            .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| FAULT)?;
        // One shot. The pinned worker reads to EOF before replying and has its own
        // five-second deadline. Drop both pipe ends before waiting on any error.
        let out = (|| {
            let mut data = Vec::new();
            child
                .stdin
                .take()
                .ok_or(FAULT)?
                .write_all(text.as_bytes())
                .map_err(|_| FAULT)?;
            child
                .stdout
                .take()
                .ok_or(FAULT)?
                .take(LIMIT + 1)
                .read_to_end(&mut data)
                .map_err(|_| FAULT)?;
            need(data.len() <= LIMIT as usize, INVALID)?;
            Ok(data)
        })();
        drop(child.stdin.take());
        drop(child.stdout.take());
        need(child.wait().is_ok_and(|status| status.success()), FAULT)?;
        out
    }

    pub(super) fn report(&self, entry: &Entry, a: &Value) -> Check<Value> {
        need(entry.common, "LIVE_SOURCE_HASH")?;
        self.checked_report(entry, a, "capture_version")
    }

    // Only the authenticated CommonModule change adapter calls this path.
    // Its editor protocol calls the capture sequence "revision".
    pub(super) fn report_change(&self, entry: &Entry, a: &Value) -> Check<Value> {
        need(!entry.common && entry.meta["object_uuid"] == a["object_uuid"]
            && entry.meta["property_uuid"] == a["property_uuid"]
            && entry.meta["capture_id"] == a["capture_id"], BAD)?;
        self.checked_report(entry, a, "revision")
    }

    fn checked_report(&self, entry: &Entry, a: &Value, sequence: &str) -> Check<Value> {
        let snap = entry.snapshot.as_ref().ok_or(EXPIRED)?;
        let text = snap.text.snapshot_text().map_err(|_| EXPIRED)?;
        need(
            entry.meta["object_uuid"] == snap.uid
                && entry.meta["source_sha256"] == snap.source
                && entry.meta[sequence] == snap.sequence
                && entry.meta["native_capture_version"] == snap.version
                && a["expected_sha256"] == snap.source
                && sha256(text.as_bytes()) == snap.source,
            "LIVE_SOURCE_HASH",
        )?;
        let data = self.request(text)?;
        let diagnostics = decode(snap, &data)?;
        let mut row = entry.meta.clone();
        let fields = json!({
            "status":"CAPTURE_SYNTAX_ANALYZED","analysis_basis":"captured_snapshot",
            "syntax_only":true,"syntax_valid":diagnostics.is_empty(),"syntax_analysis_blocked":false,
            "position_unit":"utf16_code_units","position_base":0,"diagnostics":diagnostics,
            "syntax_engine":"bsl-analyzer-rust","analyzer_sha256":self.pin,
            "platform_compilation_performed":false,"native_read_performed":false
        });
        row.as_object_mut()
            .ok_or(BAD)?
            .extend(fields.as_object().ok_or(BAD)?.clone());
        need(snap.text.fresh(), EXPIRED)?;
        bounded(row)
    }
}

pub(super) fn decode(snap: &Snapshot, data: &[u8]) -> Check<Vec<Value>> {
    need(data.len() <= LIMIT as usize, INVALID)?;
    let response: Response = serde_json::from_slice(data).map_err(|_| INVALID)?;
    need(
        response.protocol == 1 && response.sha256 == snap.source && response.ranges.len() <= 256,
        INVALID,
    )?;
    let text = snap.text.snapshot_text().map_err(|_| EXPIRED)?;
    // Byte offsets may be unordered. Walk only forwards and keep empty spans
    // (missing tokens) instead of inventing a highlight or a platform position.
    let mut offsets = Vec::new();
    for (i, &[start, end]) in response.ranges.iter().enumerate() {
        need(text.get(start..end).is_some(), INVALID)?;
        offsets.extend([(start, i * 2), (end, i * 2 + 1)]);
    }
    offsets.sort_unstable();
    let mut points = vec![
        Position {
            line: 0,
            column: ScalarColumn(0)
        };
        offsets.len()
    ];
    let (mut cursor, mut line, mut column) = (0, 0, 0);
    for (offset, i) in offsets {
        need(
            !text[..offset].ends_with('\r') || !text[offset..].starts_with('\n'),
            INVALID,
        )?;
        for ch in text[cursor..offset].chars() {
            match ch {
                '\n' => {
                    line += 1;
                    column = 0;
                }
                '\r' => {}
                _ => column += 1,
            }
        }
        points[i] = Position {
            line,
            column: ScalarColumn(column),
        };
        cursor = offset;
    }
    let spans: Vec<_> = points.chunks_exact(2).map(|p| p[0]..p[1]).collect();
    let checked = snap
        .text
        .scalar_ranges_to_utf16(&snap.source, snap.version, &spans)
        .map_err(|_| INVALID)?;
    Ok(checked
        .into_iter()
        .map(|span| {
            json!({"code":"ParseError","severity":1,
        "range":{"start":{"line":span.start.line,"character":span.start.column.0},
                 "end":{"line":span.end.line,"character":span.end.column.0}}})
        })
        .collect())
}
