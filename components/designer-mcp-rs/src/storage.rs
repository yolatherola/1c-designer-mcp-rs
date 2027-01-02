//! Selected reads through the 8.3.8.0 CONFIG, FILES and repository indexes.
//! No table scan, multi-leaf fallback or writes. Ordinary applied reads use
//! CONFIG alone. Explicit saved Main reads also check the CONFIGSAVE index.
use crate::resource::{self, Check, need, utf8, utf16, word};
pub use designer_mcp::sha256 as hash;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Seek, SeekFrom},
};

const LIMIT: usize = 1024 * 1024;
const MAX_SOURCE: usize = 262144;
const ROW: usize = 301;
const KEY: usize = 384;
const INDEX: &str = "BYNAMENO_CONFIG";
pub(crate) mod extension;
pub(crate) mod repository;
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn sealed_module_rejects_drift_and_wrong_resource_kind() {
        let original = hash(b"original");
        let mut grant = Module {
            kind: "Report.Form",
            model: None,
            full: "R.Form.F",
            expected: &original,
        };
        assert_eq!(grant.decode(b"untrusted"), Err("APPLIED_MODEL"));
        grant.kind = "Report";
        grant.model = Some("Managed");
        assert_eq!(grant.decode(b"untrusted"), Err("APPLIED_MODEL"));
        assert_eq!(grant.verify("original").unwrap(), original);
        assert_eq!(grant.verify("other"), Err("APPLIED_SOURCE_DRIFT"));
    }
    use std::io::Cursor;
    fn sample() -> Cursor<Vec<u8>> {
        let mut b = vec![0; 4096 * 160];
        b[..8].copy_from_slice(b"1CDBMSV8");
        b[8..12].copy_from_slice(&[8, 3, 8, 0]);
        b[12] = 160;
        b[21] = 16;
        Cursor::new(b)
    }
    #[test]
    fn rejects_drift_and_short_reads() {
        let mut f = sample();
        let mut s = Source::new(&mut f).unwrap();
        s.at(4096, 25).unwrap();
        s.file.get_mut()[4100] = 1;
        assert_eq!(s.verify().unwrap_err(), "SOURCE_DRIFT");
        s.file.get_mut().truncate(4097);
        assert_eq!(s.verify().unwrap_err(), "SHORT_READ");
    }
    #[test]
    fn bounds_include_second_read() {
        let mut f = sample();
        let mut s = Source::new(&mut f).unwrap();
        assert!(s.at(usize::MAX, 1).is_err());
        assert!(s.at(0, 65537).is_err());
        for i in 0..7 {
            s.at(i * 65536, 65536).unwrap();
        }
        s.at(0, 65536).unwrap();
        assert_eq!(s.at(7 * 65536, 65536).unwrap_err(), "READ_BUDGET");
        assert_eq!(
            s.verify().unwrap()["physicalBytesRead"],
            (7 * 65536 + 24) * 2
        );
    }
    #[test]
    fn rejects_unsupported_header_and_index() {
        let mut f = sample();
        f.get_mut()[10] = 7;
        assert!(matches!(Source::new(&mut f), Err("DATABASE_FORMAT")));
        let mut leaf = [0; 512];
        leaf[22] = 33;
        leaf[28] = 8;
        assert_eq!(entries::<{ KEY + 8 }>(&leaf).unwrap_err(), "LEAF_BITS");
        leaf[22] = 16;
        assert_eq!(entries::<{ KEY + 8 }>(&leaf).unwrap_err(), "LEAF_MASKS");
    }
}

struct Source<'a, R> {
    file: &'a mut R,
    size: usize,
    page: usize,
    bytes: usize,
    ranges: BTreeMap<(usize, usize), Vec<u8>>,
}
impl<'a, R: Read + Seek> Source<'a, R> {
    fn new(file: &'a mut R) -> Check<Self> {
        let size = file
            .seek(SeekFrom::End(0))
            .map_err(|_| "LENGTH")?
            .try_into()
            .map_err(|_| "LENGTH")?;
        let mut s = Self {
            file,
            size,
            page: 0,
            bytes: 0,
            ranges: BTreeMap::new(),
        };
        let h = s.at(0, 24)?;
        need(&h[..8] == b"1CDBMSV8", "DATABASE_SIGNATURE")?;
        need(h[8..12] == [8, 3, 8, 0], "DATABASE_FORMAT")?;
        s.page = word(&h, 20, 4)?;
        need(
            matches!(s.page, 4096 | 8192 | 16384 | 32768 | 65536),
            "PAGE_SIZE",
        )?;
        need(
            word(&h, 12, 4)?.checked_mul(s.page) == Some(size),
            "DATABASE_LENGTH",
        )?;
        Ok(s)
    }
    fn at(&mut self, offset: usize, n: usize) -> Check<Vec<u8>> {
        need(
            (1..=65536).contains(&n) && offset.checked_add(n).is_some_and(|x| x <= self.size),
            "READ_BOUNDS",
        )?;
        if let Some(b) = self.ranges.get(&(offset, n)) {
            return Ok(b.clone());
        }
        need((self.bytes + n) * 2 <= LIMIT, "READ_BUDGET")?;
        let mut v = vec![0; n];
        self.file
            .seek(SeekFrom::Start(offset as u64))
            .and_then(|_| self.file.read_exact(&mut v))
            .map_err(|_| "SHORT_READ")?;
        self.bytes += n;
        self.ranges.insert((offset, n), v.clone());
        Ok(v)
    }
    fn position(&self, page: usize) -> Check<usize> {
        need(page > 0 && page < self.size / self.page, "PAGE_BOUNDS")?;
        Ok(page * self.page)
    }
    fn verify(&mut self) -> Check<Value> {
        let mut audit = vec![];
        for (&(offset, n), prev) in &self.ranges {
            let mut v = vec![0; n];
            self.file
                .seek(SeekFrom::Start(offset as u64))
                .and_then(|_| self.file.read_exact(&mut v))
                .map_err(|_| "SHORT_READ")?;
            need(v == *prev, "SOURCE_DRIFT")?;
            audit.push((offset, n, hash(&v)));
        }
        need(
            self.file.seek(SeekFrom::End(0)).map_err(|_| "LENGTH")? == self.size as u64,
            "SOURCE_LENGTH_DRIFT",
        )?;
        Ok(
            json!({"physicalBytesRead":self.bytes*2,"distinctReadRanges":audit.len(),"byteBudget":LIMIT,
            "rangeSha256":hash(&serde_json::to_vec(&audit).map_err(|_|"RECEIPT")?)}),
        )
    }
}
struct View {
    head: Vec<u8>,
    level: usize,
    len: usize,
}
impl View {
    fn new<R: Read + Seek>(s: &mut Source<R>, page: usize) -> Check<Self> {
        let head = s.at(s.position(page)?, s.page)?;
        need(head[..2] == [0x1c, 0xfd], "OBJECT_SIGNATURE")?;
        let level = word(&head, 2, 2)?;
        let len = word(&head, 16, 8)?;
        need(level <= 1 && len <= s.size, "OBJECT_LENGTH")?;
        Ok(Self { head, level, len })
    }
    fn read<R: Read + Seek>(
        &self,
        s: &mut Source<R>,
        mut offset: usize,
        n: usize,
    ) -> Check<Vec<u8>> {
        need(
            (1..=65536).contains(&n) && offset.checked_add(n).is_some_and(|x| x <= self.len),
            "OBJECT_READ_BOUNDS",
        )?;
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let (logical, within) = (offset / s.page, offset % s.page);
            let page = if self.level == 0 {
                word(&self.head, 24 + logical * 4, 4)?
            } else {
                let fan = s.page / 4;
                let address = s.position(word(&self.head, 24 + (logical / fan) * 4, 4)?)?
                    + (logical % fan) * 4;
                word(&s.at(address, 4)?, 0, 4)?
            };
            let take = (n - out.len()).min(s.page - within);
            out.extend(s.at(s.position(page)? + within, take)?);
            offset += take;
        }
        Ok(out)
    }
    fn chain<R: Read + Seek>(
        &self,
        s: &mut Source<R>,
        mut block: usize,
        max: usize,
        count: usize,
    ) -> Check<Vec<u8>> {
        let mut out = vec![];
        let mut seen = BTreeSet::new();
        while block != 0 {
            need(seen.len() < count && seen.insert(block), "BLOB_CHAIN")?;
            let chunk = self.read(s, block * 256, 256)?;
            block = word(&chunk, 0, 4)?;
            let n = word(&chunk, 4, 2)?;
            need((1..=250).contains(&n) && out.len() + n <= max, "BLOB_SIZE")?;
            out.extend_from_slice(&chunk[6..6 + n]);
        }
        need(!out.is_empty(), "EMPTY_BLOB")?;
        Ok(out)
    }
}

type Entries<const N: usize> = Vec<([u8; N], usize)>;
fn entries<const N: usize>(b: &[u8]) -> Check<Entries<N>> {
    leaf_entries::<N>(b, false)
}
fn leaf_entries<const N: usize>(b: &[u8], repeated: bool) -> Check<Entries<N>> {
    let count = word(b, 2, 2)?;
    let (a, l, r, n) = (
        word(b, 22, 2)?,
        word(b, 24, 2)?,
        word(b, 26, 2)?,
        word(b, 28, 2)?,
    );
    need(
        (1..=8).contains(&n) && a <= 32 && l <= 16 && r <= 16 && a + l + r <= 8 * n,
        "LEAF_BITS",
    )?;
    let (am, lm, rm) = ((1usize << a) - 1, (1usize << l) - 1, (1usize << r) - 1);
    need(
        (am, lm, rm) == (word(b, 14, 4)?, word(b, 18, 2)?, word(b, 20, 2)?),
        "LEAF_MASKS",
    )?;
    let low = 30 + count * n;
    let mut pos = b.len();
    need(low <= pos, "LEAF_COUNT")?;
    let mut prev = [0; N];
    let mut items = Vec::new();
    for i in 0..count {
        let packed = word(b, 30 + i * n, n)?;
        let (left, right) = ((packed >> a) & lm, (packed >> (a + l)) & rm);
        need(
            left + right <= prev.len() && (i != 0 || left == 0),
            "LEAF_PREFIX",
        )?;
        let take = prev.len() - left - right;
        need(pos >= low + take, "LEAF_OVERLAP")?;
        pos -= take;
        let mut key = [0; N];
        key[..left].copy_from_slice(&prev[..left]);
        key[left..left + take].copy_from_slice(&b[pos..pos + take]);
        need(
            i == 0 || prev < key || (repeated && prev == key),
            "LEAF_ORDER",
        )?;
        items.push((key, packed & am));
        prev = key;
    }
    Ok(items)
}
struct Config {
    rows: View,
    blobs: View,
    names: Entries<{ KEY + 8 }>,
}
fn descriptor<R: Read + Seek>(s: &mut Source<R>, name: &str) -> Check<Value> {
    let quoted = format!("\"{name}\"");
    let root = View::new(s, 2)?;
    let catalog = root.chain(s, 1, 32768, 256)?;
    let count = word(&catalog, 32, 4)?;
    need(
        (1..=64).contains(&count) && catalog.len() == 36 + count * 4,
        "CATALOG_SHAPE",
    )?;
    let mut selected = None;
    for i in 0..count {
        let block = word(&catalog, 36 + 4 * i, 4)?;
        let h = root.read(s, block * 256, 256)?;
        let n = word(&h, 4, 2)?;
        need((1..=250).contains(&n), "TABLE_NAME_BLOCK")?;
        let prefix = h[6..6 + n]
            .strip_prefix(b"\xef\xbb\xbf")
            .unwrap_or(&h[6..6 + n])
            .trim_ascii_start();
        if prefix
            .strip_prefix(b"{")
            .and_then(|p| p.trim_ascii_start().strip_prefix(quoted.as_bytes()))
            .is_some_and(|p| p.trim_ascii_start().starts_with(b","))
        {
            need(selected.replace(block).is_none(), "CONFIG_DESCRIPTOR")?;
        }
    }
    resource::metadata(&root.chain(s, selected.ok_or("CONFIG_DESCRIPTOR")?, 32768, 256)?)
}
impl Config {
    fn open<R: Read + Seek>(s: &mut Source<R>) -> Check<Self> {
        Self::table(s, "CONFIG", INDEX)
    }
    fn table<R: Read + Seek>(s: &mut Source<R>, name: &str, index: &str) -> Check<Self> {
        let tree = descriptor(s, name)?;
        let layout = json!([
            name,
            0,
            [
                "Fields",
                ["FILENAME", "NVC", 0, 128, 0, "CI"],
                ["CREATION", "DT", 0, 0, 0, "CS"],
                ["MODIFIED", "DT", 0, 0, 0, "CS"],
                ["ATTRIBUTES", "N", 0, 5, 0, "CS"],
                ["DATASIZE", "N", 0, 20, 0, "CS"],
                ["BINARYDATA", "I", 0, 0, 0, "CS"],
                ["PARTNO", "N", 0, 10, 0, "CS"]
            ],
            ["Indexes", [index, 0, ["FILENAME", 128], ["PARTNO", 0]]],
            ["Recordlock", "0"]
        ]);
        let fields = tree.as_array().ok_or("CONFIG_LAYOUT")?;
        need(
            fields.len() == 6
                && layout.as_array().is_some_and(|x| x == &fields[..5])
                && tree[5][0] == "Files"
                && tree[5].as_array().is_some_and(|x| x.len() == 4),
            "CONFIG_LAYOUT",
        )?;
        let page = |i: usize| {
            tree[5][i]
                .as_u64()
                .and_then(|v| usize::try_from(v).ok())
                .ok_or("CONFIG_PAGE")
        };
        let (a, b, c) = (page(1)?, page(2)?, page(3)?);
        need(a != b && a != c && c != b, "CONFIG_PAGE")?;
        let rows = View::new(s, a)?;
        let blobs = View::new(s, b)?;
        let idx = View::new(s, c)?;
        need(rows.len % ROW == 0, "CONFIG_ROW_ALIGNMENT")?;
        let start = word(&idx.read(s, 4, 4)?, 0, 4)?;
        let page_size = s.page;
        let header = idx.read(s, start * page_size, 6)?;
        let leaf = word(&header, 0, 4)?;
        need(
            start > 0 && leaf > 0 && start != leaf && word(&header, 4, 2)? == KEY + 8,
            "CONFIG_INDEX_LAYOUT",
        )?;
        let raw = idx.read(s, leaf * page_size, page_size)?;
        need(
            word(&raw, 0, 2)? == 3 && raw[4..12] == [255; 8],
            "CONFIG_INDEX_MULTI_LEAF_UNSUPPORTED",
        )?;
        Ok(Self {
            rows,
            blobs,
            names: entries(&raw)?,
        })
    }
    fn name_prefix(name: &str) -> Check<Vec<u8>> {
        let mut weights = Vec::new();
        for ch in name.to_ascii_lowercase().bytes() {
            match ch {
                b'0'..=b'9' => weights.push(0x12 + 2 * (ch - b'0')),
                b'a'..=b'z' => weights.push(0x27 + 2 * (ch - b'a')),
                b'-' => weights.extend([6, 16]),
                b'.' => weights.push(9),
                _ => return Err("CONFIG_NAME_KEY"),
            }
        }
        Ok(weights)
    }

    fn record<R: Read + Seek>(
        &self,
        s: &mut Source<R>,
        name: &str,
        required: bool,
    ) -> Check<Option<Vec<u8>>> {
        let mut weights = Self::name_prefix(name)?;
        weights.extend([1, (name.len() + 4) as u8, 0, 16]);
        weights.resize(KEY, 0);
        let mut matches = self.names.iter().filter(|(k, _)| k[..KEY] == weights);
        let Some((key, num)) = matches.next() else {
            need(!required, "CONFIG_EXACT_RESOURCE_REQUIRED")?;
            return Ok(None);
        };
        need(
            matches.next().is_none() && key[KEY..] == [0; 8],
            "CONFIG_MULTIPART_UNSUPPORTED",
        )?;
        let row = self.rows.read(s, num * ROW, ROW)?;
        let len = word(&row, 1, 2)?;
        need(
            row[0] == 0
                && (1..=128).contains(&len)
                && utf16(&row[3..3 + 2 * len])?.eq_ignore_ascii_case(name)
                && row[295..] == [16, 0, 0, 0, 0, 0],
            "CONFIG_ROW_IDENTITY",
        )?;
        Ok(Some(row))
    }
    fn inflate<R: Read + Seek>(&self, s: &mut Source<R>, name: &str, max: usize) -> Check<Vec<u8>> {
        let row = self.record(s, name, true)?.ok_or("CONFIG_ROW")?;
        let size = word(&row, 291, 4)?;
        need(size > 0 && size <= max, "CONFIG_BLOB_SIZE")?;
        let packed = self
            .blobs
            .chain(s, word(&row, 287, 4)?, size, max / 250 + 2)?;
        need(packed.len() == size, "CONFIG_BLOB_LENGTH")?;
        let mut out = vec![0; max + 1];
        let mut inflater = flate2::Decompress::new(false);
        let status = inflater
            .decompress(&packed, &mut out, flate2::FlushDecompress::Finish)
            .map_err(|_| "CONFIG_COMPRESSION")?;
        let n = inflater.total_out() as usize;
        need(
            status == flate2::Status::StreamEnd
                && inflater.total_in() == size as u64
                && (1..=max).contains(&n),
            "CONFIG_RESOURCE_COMPRESSION",
        )?;
        out.truncate(n);
        Ok(out)
    }
}

pub fn read<R: Read + Seek>(file: &mut R, id: &str, platform: &str) -> Check<Value> {
    selected(file, id, platform, None)
}

// The captured training document has exactly one object module. An absent
// saved pair inherits the applied pair. Reject partial or divergent overlays.
pub(crate) fn protected_document<R: Read + Seek>(file: &mut R, id: &str) -> Check<Value> {
    let mut s = Source::new(file)?;
    let mut result = json!({});
    for (table, index) in [("CONFIG", INDEX), ("CONFIGSAVE", "BYNAMENO_CONFIGSAVE")] {
        let t = Config::table(&mut s, table, index)?;
        let mut rows = BTreeMap::new();
        for key in [
            id.to_owned(),
            format!("{id}.0"),
            format!("{id}.1"),
            format!("{id}.2"),
            format!("{id}.3"),
        ] {
            if t.record(&mut s, &key, false)?.is_some() {
                rows.insert(key.clone(), hash(&t.inflate(&mut s, &key, 65536)?));
            }
        }
        if table == "CONFIGSAVE" && rows.is_empty() {
            continue;
        }
        need(
            rows.contains_key(id) && rows.contains_key(&format!("{id}.0")) && rows.len() == 2,
            "DOCUMENT_RESOURCES",
        )?;
        if table == "CONFIG" {
            result = json!(rows);
        } else {
            need(result == json!(rows), "DOCUMENT_OVERRIDE")?;
        }
    }
    s.verify()?;
    Ok(result)
}

// A partial descriptor/text pair is never evidence of absence.
pub(crate) fn repository_module<R: Read + Seek>(
    file: &mut R,
    id: &str,
    name: &str,
) -> Check<Value> {
    repository_pair(file, id, name, None)
}

pub(crate) struct SavedPair<'a> {
    pub applied: &'a str,
    pub saved: &'a str,
    pub main: bool,
    pub already_read: u64,
}
pub(crate) fn repository_pair<R: Read + Seek>(
    file: &mut R,
    id: &str,
    name: &str,
    grant: Option<SavedPair<'_>>,
) -> Check<Value> {
    let mut s = Source::new(file)?;
    let key = format!("{id}.0");
    let mut result = json!({});
    let mut body = None;
    for (table, index) in [("CONFIG", INDEX), ("CONFIGSAVE", "BYNAMENO_CONFIGSAVE")] {
        let t = Config::table(&mut s, table, index)?;
        need(
            t.record(&mut s, "DynamicallyUpdated", false)?.is_none(),
            "CONFIG_DYNAMIC_UPDATE_UNSUPPORTED",
        )?;
        let found = t.record(&mut s, &key, false)?.is_some();
        need(
            t.record(&mut s, id, false)?.is_some() == found,
            "REPOSITORY_PARTIAL_MODULE",
        )?;
        result[table] = if found {
            let desc = t.inflate(&mut s, id, 4096)?;
            need(
                resource::module_name(&desc, id)? == name,
                "REPOSITORY_MODULE_NAME",
            )?;
            let raw = resource::module(&t.inflate(&mut s, &key, MAX_SOURCE)?)?;
            let digest = hash(&raw);
            if grant
                .as_ref()
                .is_some_and(|g| g.main == (table == "CONFIGSAVE"))
            {
                body = Some(raw);
            }
            json!(digest)
        } else {
            Value::Null
        };
    }
    let proof = s.verify()?;
    if let Some(g) = grant {
        need(
            g.saved != g.applied
                && result["CONFIG"] == g.applied
                && result["CONFIGSAVE"] == g.saved,
            "SAVED_PAIR_DRIFT",
        )?;
        return saved_reply(&body.ok_or("SAVED_PAIR")?, &proof, &g);
    }
    Ok(result)
}

#[test]
fn saved_pair_preserves_raw_text_and_rejects_the_other_revision() {
    let saved = "\u{feff}// 🧪\r\nПроцедура Новая()".as_bytes();
    let applied = "\u{feff}Процедура Новая()".as_bytes();
    let proof = json!({"physicalBytesRead":10,"rangeSha256":"f".repeat(64)});
    let mut grant = SavedPair {
        applied: &hash(applied),
        saved: &hash(saved),
        main: true,
        already_read: LIMIT as u64 - 10,
    };
    for (main, right, wrong) in [(true, saved, applied), (false, applied, saved)] {
        grant.main = main;
        let reply = saved_reply(right, &proof, &grant).unwrap();
        assert_eq!(reply["text"].as_str().unwrap().as_bytes(), right);
        assert_eq!(reply["main"], main);
        assert_eq!(saved_reply(wrong, &proof, &grant), Err("SAVED_PAIR_DRIFT"));
    }
    for used in [LIMIT as u64 - 9, u64::MAX] {
        grant.already_read = used;
        assert_eq!(saved_reply(applied, &proof, &grant), Err("REPOSITORY_BUDGET"));
    }
}

fn saved_reply(bytes: &[u8], proof: &Value, g: &SavedPair<'_>) -> Check<Value> {
    need(
        proof["physicalBytesRead"]
            .as_u64()
            .and_then(|b| b.checked_add(g.already_read))
            .is_some_and(|b| b <= LIMIT as u64),
        "REPOSITORY_BUDGET",
    )?;
    let text = std::str::from_utf8(bytes).map_err(|_| "UTF8")?;
    let expected = if g.main { g.saved } else { g.applied };
    need(hash(bytes) == expected, "SAVED_PAIR_DRIFT")?;
    Ok(json!({"text":text,"range":proof["rangeSha256"],"main":g.main}))
}

// Derived solely from the pinned source grant. No paths or formats from MCP.
pub(crate) struct Module<'a> {
    pub kind: &'a str,
    pub model: Option<&'a str>,
    pub full: &'a str,
    pub expected: &'a str,
}

impl Module<'_> {
    fn verify(&self, text: &str) -> Check<String> {
        let digest = hash(text.as_bytes());
        need(
            !text.contains('\r') && digest == self.expected,
            "APPLIED_SOURCE_DRIFT",
        )?;
        Ok(digest)
    }

    fn decode(&self, data: &[u8]) -> Check<(&'static str, Vec<u8>)> {
        let form = self.kind.ends_with(".Form") || self.kind == "CommonForm";
        match (form, self.model) {
            (true, Some("Managed")) => Ok(("ManagedForm/v4", resource::managed_module(data)?)),
            (true, Some("Ordinary")) => {
                Ok(("Format15/form+module", resource::ordinary_module(data)?))
            }
            (false, None) => Ok(("Format15/info+text", resource::module(data)?)),
            _ => Err("APPLIED_MODEL"),
        }
    }
}

pub(crate) fn selected<R: Read + Seek>(
    file: &mut R,
    id: &str,
    platform: &str,
    target: Option<Module<'_>>,
) -> Check<Value> {
    selected_source(file, id, platform, target, None)
}

// Keep the original payload inside the verified read. A normalized editor
// string cannot reconstruct the saved BOM or the mix of line endings.
pub(crate) fn selected_source<R: Read + Seek>(
    file: &mut R,
    id: &str,
    platform: &str,
    target: Option<Module<'_>>,
    saved_main: Option<bool>,
) -> Check<Value> {
    let mut s = Source::new(file)?;
    let config = Config::open(&mut s)?;
    config.record(&mut s, "root", true)?;
    need(
        config
            .record(&mut s, "DynamicallyUpdated", false)?
            .is_none(),
        "CONFIG_DYNAMIC_UPDATE_UNSUPPORTED",
    )?;
    // Choose a materialized saved pair only as a unit. The sealed fixture's
    // baseline matches CONFIG for an empty save index. A sparse or partial
    // override must not silently change the requested source domain.
    let config = if saved_main == Some(true) {
        let save = Config::table(&mut s, "CONFIGSAVE", "BYNAMENO_CONFIGSAVE")?;
        need(
            save.record(&mut s, "DynamicallyUpdated", false)?.is_none(),
            "CONFIG_DYNAMIC_UPDATE_UNSUPPORTED",
        )?;
        let descriptor = save.record(&mut s, id, false)?.is_some();
        let payload = save.record(&mut s, &format!("{id}.0"), false)?.is_some();
        match (descriptor, payload) {
            (true, true) => save,
            (false, false) if save.names.is_empty() => config,
            (false, false) => return Err("SAVED_SPARSE_INDEX"),
            _ => return Err("SAVED_PARTIAL_MODULE"),
        }
    } else {
        config
    };
    let desc = config.inflate(&mut s, id, 4096)?;
    let (kind, name) = if let Some(t) = &target {
        let leaf = t.full.rsplit(".Form.").next().ok_or("MODULE_NAME")?;
        resource::identity(&desc, t.kind, id, leaf)?;
        let top = t.kind.split('.').next().ok_or("MODULE_KIND")?;
        (t.kind, format!("{top}.{}", t.full))
    } else {
        (
            "CommonModule",
            format!("CommonModule.{}", resource::module_name(&desc, id)?),
        )
    };
    let key = format!("{id}.0");
    let data = config.inflate(&mut s, &key, MAX_SOURCE)?;
    let (format, raw) = match &target {
        Some(t) => t.decode(&data)?,
        None => ("Format15/info+text", resource::module(&data)?),
    };
    let text = utf8(&raw)?.replace("\r\n", "\n");
    need(
        !text.contains('\0') && !text.starts_with('\u{feff}'),
        "COMMON_MODULE_TEXT",
    )?;
    let digest = match &target {
        Some(t) => t.verify(&text)?,
        None => hash(text.as_bytes()),
    };
    let mut proof = s.verify()?;
    if let Some(main) = saved_main {
        need(target.is_some(), "SAVED_GRANT")?;
        let body = String::from_utf8(raw).map_err(|_| "UTF8")?;
        let mut result = json!({"text":body,"range":proof["rangeSha256"],"main":main});
        if format == "ManagedForm/v4" {
            // Internal identity of the complete form, independent of the BSL slice.
            result["formResourceSha256"] = json!(hash(&data));
        }
        return Ok(result);
    }
    let fixed = json!({"table":"CONFIG","index":INDEX,"configSaveRead":false,
        "descriptorKey":id,"textKey":key,"storageLayout":"8.3.8.0","modulePayloadsRead":2,
        "exclusiveReadOnlyHandle":true,"sourceRereadVerified":true,"format":format,"platformSha256":platform});
    proof
        .as_object_mut()
        .ok_or("PROOF")?
        .extend(fixed.as_object().ok_or("PROOF")?.clone());
    let mut result = json!({"status":"read","objectUuid":id,"objectType":kind,"objectName":name,
        "platformVersion":"8.3.18.1208","sourceDomain":"DBConfiguration","sourceText":text,
        "sourceSha256":digest,"rawSourceSha256":hash(&raw),
        "resultKnown":true,"resourcesReleased":true,"automaticRetry":false,
        "trace":{"method":"filedb-config-by-name-index-v1","targetedModuleCount":1,
        "fullConfigurationPass":false,"fullConfigurationExport":false,"fullConfigurationSnapshot":false},"proof":proof});
    if let Some(t) = target {
        result["formType"] = json!(t.model);
        result["proof"]["expectedSourceVerified"] = json!(true);
    }
    Ok(result)
}

pub(crate) mod role;
