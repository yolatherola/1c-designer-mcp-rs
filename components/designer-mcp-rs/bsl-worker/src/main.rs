//! One bounded, local syntax pass. No editor handles, paths or source in the reply.
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::time::Duration;

const MAX: usize = 131072 * 4;

fn analyze(text: &str) -> Option<Vec<u8>> {
    if text.len() > MAX
        || text.chars().count() > 131072
        || text.contains('\0')
        || text.replace("\r\n", "\n").contains('\r')
    {
        return None;
    }
    // Preserve offsets in the original UTF-8 snapshot, including a leading BOM.
    let source = text.strip_prefix('\u{feff}').unwrap_or(text);
    let shift = text.len() - source.len();
    let tree = parser::parse(source);
    if tree.has_errors() == tree.errors().is_empty() || tree.errors().len() > 256 {
        return None;
    }
    let mut ranges = Vec::new();
    for error in tree.errors() {
        let span = error.range();
        let start = usize::from(span.start()) + shift;
        let end = usize::from(span.end()) + shift;
        text.get(start..end)?;
        ranges.push([start, end]);
    }
    serde_json::to_vec(&json!({
        "protocol": 1, "sha256": format!("{:x}", Sha256::digest(text.as_bytes())),
        "ranges": ranges
    }))
    .ok()
}

fn run() -> Option<()> {
    let mut text = String::new();
    io::stdin()
        .take(MAX as u64 + 1)
        .read_to_string(&mut text)
        .ok()?;
    let result = analyze(&text)?;
    io::stdout().lock().write_all(&result).ok()
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    if std::env::args_os()
        .skip(1)
        .ne([std::ffi::OsString::from("--syntax-v1")])
    {
        std::process::exit(2);
    }
    // This disposable worker never hosts an editor or performs mutations.
    // The parser cannot keep the parent waiting indefinitely on malformed input.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(5));
        std::process::exit(3);
    });
    let outcome = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(run)
        .ok()
        .and_then(|job| job.join().ok())
        .flatten();
    if outcome.is_none() {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_byte_spans_cross_the_pipe() {
        let text = "\u{feff}// 😀\r\nКонецЕсли;\r\n";
        let reply = analyze(text).unwrap();
        let row: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        let start = text.find('К').unwrap();
        assert_eq!(row["ranges"], json!([[start, start + "КонецЕсли".len()]]));
        assert_eq!(row.as_object().unwrap().len(), 3);
        assert!(analyze("X\0Y").is_none());
        assert!(analyze("X\rY").is_none());
        assert!(analyze(&"Я".repeat(131073)).is_none());
    }
}
