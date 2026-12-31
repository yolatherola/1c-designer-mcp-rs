//! Syntax runs out of process on an already authenticated common-module capture.
//! Only the launcher can select a parser. No MCP request supplies an image or text.
use super::*;
use designer_mcp::{Position, ScalarColumn};
use sha2::{Digest, Sha256};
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

const MAX_IMAGE: u64 = 32 * 1024 * 1024;
const BLOCK: usize = 32 * 1024;

// Check the locked file without retaining its contents. Read exactly the
// advertised length, then require EOF before accepting the digest.
fn verify_image(mut reader: impl Read, len: u64, pin: &str) -> Check<()> {
    need((2..=MAX_IMAGE).contains(&len), DENIED)?;
    let mut buffer = [0u8; BLOCK];
    let mut digest = Sha256::new();
    let mut remaining = len as usize;
    while remaining != 0 {
        let chunk = &mut buffer[..remaining.min(BLOCK)];
        reader.read_exact(chunk).map_err(|_| DENIED)?;
        if remaining == len as usize {
            need(chunk.starts_with(b"MZ"), DENIED)?;
        }
        digest.update(&*chunk);
        remaining -= chunk.len();
    }
    need(reader.read(&mut buffer[..1]).map_err(|_| DENIED)? == 0, DENIED)?;
    need(format!("{:x}", digest.finalize()) == pin, DENIED)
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
    let metadata = file.metadata().map_err(|_| DENIED)?;
    need(metadata.is_file(), DENIED)?;
    verify_image(&file, metadata.len(), pin)?;
    Ok(file)
}

#[cfg(test)]
mod image_tests {
    use super::*;

    struct Fragments<'a> {
        data: &'a [u8],
        limit: usize,
        fail_at: Option<usize>,
    }

    impl Read for Fragments<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            assert!(out.len() <= BLOCK);
            if self.fail_at == Some(self.data.len()) {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            let n = self.limit.min(out.len());
            self.data.read(&mut out[..n])
        }
    }

    #[test]
    fn image_stream_hashes_short_reads_and_block_edges() {
        let mut bytes = vec![37; 2 * BLOCK + 1];
        bytes[..2].copy_from_slice(b"MZ");
        for n in [2, BLOCK - 1, BLOCK, BLOCK + 1, 2 * BLOCK, 2 * BLOCK + 1] {
            let data = &bytes[..n];
            let pin = designer_mcp::sha256(data);
            let reader = Fragments { data, limit: 17, fail_at: None };
            assert_eq!(verify_image(reader, n as u64, &pin), Ok(()));
        }
    }

    #[test]
    fn image_stream_refuses_changed_size_header_and_last_byte() {
        let mut data = vec![0; BLOCK + 1];
        data[..2].copy_from_slice(b"MZ");
        let n = data.len() as u64;
        let pin = designer_mcp::sha256(&data);
        let prefix_pin = designer_mcp::sha256(&data[..BLOCK]);
        assert_eq!(verify_image(&data[..], n - 1, &prefix_pin), Err(DENIED));
        assert_eq!(verify_image(&data[..], n + 1, &pin), Err(DENIED));
        data[BLOCK] = 1;
        assert_eq!(verify_image(&data[..], n, &pin), Err(DENIED));
        for bytes in [b"".as_slice(), b"M", b"NZ"] {
            let pin = designer_mcp::sha256(bytes);
            assert_eq!(verify_image(bytes, bytes.len() as u64, &pin), Err(DENIED));
        }
    }

    #[test]
    fn image_stream_refuses_payload_and_eof_errors() {
        let data = b"MZtest";
        let pin = designer_mcp::sha256(data);
        for fail_at in [Some(6), Some(3), Some(0)] {
            let reader = Fragments { data, limit: 3, fail_at };
            assert_eq!(verify_image(reader, 6, &pin), Err(DENIED));
        }
    }

    #[test]
    fn image_stream_limits_bytes_before_reading() {
        let mut data = b"MZ".as_slice();
        assert_eq!(verify_image(&mut data, MAX_IMAGE + 1, ""), Err(DENIED));
        assert_eq!(data, b"MZ");
        let mut full = b"MZ".as_slice().chain(std::io::repeat(0).take(MAX_IMAGE - 2));
        let mut digest = Sha256::new();
        std::io::copy(&mut full, &mut digest).unwrap();
        let pin = format!("{:x}", digest.finalize());
        let full = b"MZ".as_slice().chain(std::io::repeat(0).take(MAX_IMAGE - 2));
        assert_eq!(verify_image(full, MAX_IMAGE, &pin), Ok(()));
    }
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
