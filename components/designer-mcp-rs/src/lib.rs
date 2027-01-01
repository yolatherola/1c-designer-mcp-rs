//! Text operations and the Windows client for assigned editor channels.
//! Text operations remain independent of process access and persistence.
#[cfg(windows)]
pub mod assigned;

use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

const MAX_UNITS: usize = 524288;
const MAX_PAGE_BYTES: usize = 24576;
pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Debug, PartialEq)]
pub enum Refusal {
    Bound,
    Text,
    SourceChanged,
    Expired,
    NotWritable,
    Range,
    Surrogate,
    CrLf,
    MixedEndings,
    NoChange,
    LineBound,
}

fn units(text: &str) -> Result<Vec<u16>, Refusal> {
    if text.contains('\0') {
        return Err(Refusal::Text);
    }
    if text.len() > MAX_UNITS * 3 {
        return Err(Refusal::Bound);
    }
    let result: Vec<_> = text.encode_utf16().take(MAX_UNITS + 1).collect();
    if result.len() > MAX_UNITS {
        return Err(Refusal::Bound);
    }
    Ok(result)
}
pub struct Capture {
    text: String,
    digest: String,
    version: u32,
    flags: u32,
    created: Instant,
}
#[derive(PartialEq, Debug)]
pub struct Page<'a> {
    pub total_lines: usize,
    pub lines: Vec<&'a str>,
    pub line_start_utf16: Vec<usize>,
}
/// Zero-based line and column. The type parameter names the column unit.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Position<C> {
    pub line: usize,
    pub column: C,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct ScalarColumn(pub usize);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Utf16Column(pub usize);
/// Only a proposed change. The caller must reserve the request and verify the
/// native acknowledgement and a fresh read before reporting any successful edit.
pub struct Proposal {
    pub expected_version: u32,
    pub replacement: String,
    pub candidate_sha256: String,
}
impl Capture {
    /// Borrow the exact authenticated bytes only while this snapshot is fresh.
    /// Line pages cannot be joined to recover CR/LF boundaries or a BOM.
    pub fn snapshot_text(&self) -> Result<&str, Refusal> {
        self.fresh()
            .then_some(self.text.as_str())
            .ok_or(Refusal::Expired)
    }

    pub fn fresh(&self) -> bool {
        self.created.elapsed() < Duration::from_secs(60)
    }
    pub fn from_verified_reply(
        text: String,
        expected: &str,
        version: u32,
        flags: u32,
    ) -> Result<Self, Refusal> {
        units(&text)?;
        let digest = sha256(text.as_bytes());
        if digest != expected {
            return Err(Refusal::SourceChanged);
        }
        Ok(Self {
            text,
            digest,
            version,
            flags,
            created: Instant::now(),
        })
    }
    pub fn dirty(&self) -> bool {
        self.flags & 4 != 0
    }
    pub fn writable(&self) -> bool {
        self.flags & 32 != 0 && self.flags & 16 == 0
    }

    /// Convert up to 256 half-open diagnostic ranges from Unicode scalars
    /// to UTF-16 columns on the same captured text. Callers must establish
    /// the provider's units first. Already-UTF-16 input needs no conversion.
    pub fn scalar_ranges_to_utf16(
        &self,
        expected: &str,
        version: u32,
        ranges: &[std::ops::Range<Position<ScalarColumn>>],
    ) -> Result<Vec<std::ops::Range<Position<Utf16Column>>>, Refusal> {
        let text = self.snapshot_text()?;
        if expected != self.digest || version != self.version {
            return Err(Refusal::SourceChanged);
        }
        if ranges.len() > 256 {
            return Err(Refusal::Bound);
        }
        let mut points = Vec::with_capacity(ranges.len() * 2);
        for (i, range) in ranges.iter().enumerate() {
            if range.start > range.end {
                return Err(Refusal::Range);
            }
            points.push((range.start, 2 * i));
            points.push((range.end, 2 * i + 1));
        }
        // Walk the source once even for overlapping or unordered diagnostics.
        points.sort_unstable();
        let mut result = vec![
            Position {
                line: 0,
                column: Utf16Column(0)
            };
            points.len()
        ];
        let mut chars = text.chars().peekable();
        let (mut line, mut column, mut units) = (0, 0, 0);
        for (point, index) in points {
            while line < point.line || column < point.column.0 {
                match chars.next().ok_or(Refusal::Range)? {
                    sep @ ('\r' | '\n') => {
                        if line == point.line {
                            return Err(Refusal::Range);
                        }
                        if sep == '\r' && chars.peek() == Some(&'\n') {
                            chars.next();
                        }
                        line += 1;
                        column = 0;
                        units = 0;
                    }
                    ch => {
                        column += 1;
                        units += ch.len_utf16();
                    }
                }
            }
            result[index] = Position {
                line,
                column: Utf16Column(units),
            };
        }
        self.snapshot_text()?;
        Ok(result.chunks_exact(2).map(|p| p[0]..p[1]).collect())
    }

    pub fn page(
        &self,
        offset: usize,
        count: usize,
        expected: Option<&str>,
    ) -> Result<Page<'_>, Refusal> {
        if !(1..=120).contains(&count) {
            return Err(Refusal::Bound);
        }
        if (offset > 0 && expected.is_none()) || expected.is_some_and(|s| s != self.digest) {
            return Err(Refusal::SourceChanged);
        }
        let mut page = Page {
            total_lines: 0,
            lines: Vec::new(),
            line_start_utf16: Vec::new(),
        };
        let mut bytes = 0;
        let mut start = 0;
        let mut rest = self.text.as_str();
        loop {
            let end = rest.find(['\r', '\n']).unwrap_or(rest.len());
            let (line, tail) = rest.split_at(end);
            if page.total_lines >= offset && page.lines.len() < count {
                bytes += line.len() + 1;
                if bytes <= MAX_PAGE_BYTES {
                    page.lines.push(line);
                    page.line_start_utf16.push(start);
                } else if page.lines.is_empty() {
                    return Err(Refusal::LineBound);
                }
            }
            page.total_lines += 1;
            if tail.is_empty() {
                break;
            }
            let sep = if tail.starts_with("\r\n") { 2 } else { 1 };
            start += line.encode_utf16().count() + sep;
            rest = &tail[sep..];
        }
        Ok(page)
    }
    pub fn propose(
        &self,
        expected: &str,
        version: u32,
        start: usize,
        stop: usize,
        replacement: &str,
    ) -> Result<Proposal, Refusal> {
        if !self.fresh() {
            return Err(Refusal::Expired);
        }
        if !self.writable() {
            return Err(Refusal::NotWritable);
        }
        if expected != self.digest || version != self.version {
            return Err(Refusal::SourceChanged);
        }
        if replacement.len() > MAX_UNITS * 3 {
            return Err(Refusal::Bound);
        }
        let replacement = if self.text.contains('\r') {
            if replacement.contains(['\r', '\n']) {
                return Err(Refusal::MixedEndings);
            }
            replacement.to_owned()
        } else {
            replacement.replace("\r\n", "\n").replace('\r', "\n")
        };
        let source = units(&self.text)?;
        let insert = units(&replacement)?;
        if start > stop || stop > source.len() {
            return Err(Refusal::Range);
        }
        for at in [start, stop] {
            if at > 0 && at < source.len() {
                if source[at - 1] == 13 && source[at] == 10 {
                    return Err(Refusal::CrLf);
                }
                if (0xdc00..=0xdfff).contains(&source[at]) {
                    return Err(Refusal::Surrogate);
                }
            }
        }
        if source.len() - (stop - start) + insert.len() > MAX_UNITS {
            return Err(Refusal::Bound);
        }
        if source[start..stop] == insert {
            return Err(Refusal::NoChange);
        }
        let candidate = String::from_utf16(&[&source[..start], &insert, &source[stop..]].concat())
            .map_err(|_| Refusal::Surrogate)?;
        Ok(Proposal {
            expected_version: version,
            replacement,
            candidate_sha256: sha256(candidate.as_bytes()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn capture(text: &str, flags: u32) -> Capture {
        Capture::from_verified_reply(text.into(), &sha256(text.as_bytes()), 1, flags).unwrap()
    }
    #[test]
    fn replay_recorded_positions_and_change_without_dispatch() {
        let before = capture(
            "// Synthetic fixture 😀\nПроцедура Probe() Экспорт\nКонецПроцедуры\n",
            32,
        );
        assert_eq!(
            before.digest,
            "cea58abac38331b8d7945e7cb45a46fd33734dc578ea7c7136cc73936908b1b6"
        );
        assert!(!before.dirty());
        assert_eq!(
            before.page(0, 100, None).unwrap().line_start_utf16,
            [0, 24, 50, 65]
        );
        let edit = before
            .propose(
                &before.digest,
                1,
                34,
                49,
                "ПроверкаСуммы() Экспорт\r\n    Сумма = 1 + 2;",
            )
            .unwrap();
        assert_eq!(
            sha256(edit.replacement.as_bytes()),
            "747b47be110e4ff839872f983a949b7e019798c4dc75aaaa642d6e2ebf2fb2b1"
        );
        assert_eq!(
            edit.candidate_sha256,
            "c4953aa5e7fd2ca2801f60faa9df1cdc7b177cff637427e1f1198af888c26dd4"
        );
        let after = capture(
            "// Synthetic fixture 😀\nПроцедура ПроверкаСуммы() Экспорт\n    Сумма = 1 + 2;\nКонецПроцедуры\n",
            36,
        );
        assert_eq!(edit.candidate_sha256, after.digest);
        assert!(after.dirty());
        assert_eq!(
            after.page(0, 100, None).unwrap().line_start_utf16,
            [0, 24, 58, 77, 92]
        );
    }
    #[test]
    fn mixed_line_endings_and_page_binding() {
        let c = capture("А\r\nБ😀\rВ\n", 32);
        assert_eq!(c.page(1, 2, None), Err(Refusal::SourceChanged));
        assert_eq!(c.page(1, 2, Some("other")), Err(Refusal::SourceChanged));
        let p = c.page(1, 3, Some(&c.digest)).unwrap();
        assert_eq!(p.total_lines, 4);
        assert_eq!(p.lines, ["Б😀", "В", ""]);
        assert_eq!(p.line_start_utf16, [3, 7, 9]);
        assert_eq!(c.page(0, 121, None), Err(Refusal::Bound));
        let large = capture(&"я".repeat(12288), 32);
        assert_eq!(large.page(0, 1, None), Err(Refusal::LineBound));
    }
    #[test]
    fn diagnostic_ranges_preserve_order_line_breaks_and_end_of_file() {
        let c = capture("\u{feff}Х🧪\r\n🍀🍀e\u{301}\r\n\nZ\r", 0);
        let p = |line, n| Position {
            line,
            column: ScalarColumn(n),
        };
        let q = |line, n| Position {
            line,
            column: Utf16Column(n),
        };
        let spans = [
            p(1, 2)..p(1, 4),
            p(0, 2)..p(1, 1),
            p(1, 2)..p(1, 2),
            p(0, 3)..p(0, 3),
            p(2, 0)..p(4, 0),
            p(0, 2)..p(1, 1),
        ];
        assert_eq!(
            c.scalar_ranges_to_utf16(&c.digest, 1, &spans).unwrap(),
            [
                q(1, 4)..q(1, 6),
                q(0, 2)..q(1, 2),
                q(1, 4)..q(1, 4),
                q(0, 4)..q(0, 4),
                q(2, 0)..q(4, 0),
                q(0, 2)..q(1, 2),
            ]
        );
        let empty = capture("", 0);
        assert_eq!(
            empty
                .scalar_ranges_to_utf16(&empty.digest, 1, &[p(0, 0)..p(0, 0)])
                .unwrap(),
            [q(0, 0)..q(0, 0)]
        );
    }
    #[test]
    fn refuses_bad_diagnostic_batch_even_after_a_valid_range() {
        let mut c = capture("🧪\r\nXY", 32);
        let p = |line, n| Position {
            line,
            column: ScalarColumn(n),
        };
        let good = p(0, 0)..p(0, 1);
        for bad in [
            p(0, 1)..p(0, 2),
            p(1, 1)..p(0, 1),
            p(1, 1)..p(1, 0),
            p(2, 0)..p(2, 0),
            p(0, 0)..p(1, usize::MAX),
        ] {
            assert_eq!(
                c.scalar_ranges_to_utf16(&c.digest, 1, &[good.clone(), bad]),
                Err(Refusal::Range)
            );
        }
        assert_eq!(
            c.scalar_ranges_to_utf16(&c.digest, 2, &[]),
            Err(Refusal::SourceChanged)
        );
        assert_eq!(
            c.scalar_ranges_to_utf16("other", 1, &[]),
            Err(Refusal::SourceChanged)
        );
        assert_eq!(
            c.scalar_ranges_to_utf16(&c.digest, 1, &vec![good.clone(); 256])
                .unwrap()
                .len(),
            256
        );
        assert_eq!(
            c.scalar_ranges_to_utf16(&c.digest, 1, &vec![good; 257]),
            Err(Refusal::Bound)
        );
        c.created -= Duration::from_secs(61);
        assert_eq!(
            c.scalar_ranges_to_utf16(&c.digest, 1, &[]),
            Err(Refusal::Expired)
        );
    }
    #[test]
    fn rejects_split_crlf_and_surrogate() {
        let c = capture("A\r\n😀B", 32);
        for (start, stop, err) in [
            (0, 2, Refusal::CrLf),
            (2, 3, Refusal::CrLf),
            (4, 5, Refusal::Surrogate),
            (1, 4, Refusal::Surrogate),
            (2, 1, Refusal::Range),
            (0, 7, Refusal::Range),
        ] {
            assert_eq!(c.propose(&c.digest, 1, start, stop, "").err(), Some(err));
        }
        assert_eq!(
            c.propose(&c.digest, 1, 0, 1, "\n").err(),
            Some(Refusal::MixedEndings)
        );
        assert_eq!(
            c.propose(&c.digest, 1, 0, 1, "A").err(),
            Some(Refusal::NoChange)
        );
        assert_eq!(
            c.propose(&c.digest, 1, 0, 1, "\0").err(),
            Some(Refusal::Text)
        );
    }
    #[test]
    fn stale_or_read_only_capture() {
        let mut c = capture("x", 48);
        assert_eq!(
            c.propose(&c.digest, 1, 0, 1, "").err(),
            Some(Refusal::NotWritable)
        );
        c.flags = 32;
        assert_eq!(
            c.propose(&c.digest, 2, 0, 1, "").err(),
            Some(Refusal::SourceChanged)
        );
        assert_eq!(
            c.propose("other", 1, 0, 1, "").err(),
            Some(Refusal::SourceChanged)
        );
        c.created -= Duration::from_secs(61);
        assert_eq!(
            c.propose(&c.digest, 1, 0, 1, "").err(),
            Some(Refusal::Expired)
        );
    }
}
