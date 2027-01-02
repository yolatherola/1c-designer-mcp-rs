//! Bounded reads of a single 8.3.18 training extension. Only the separate trial profile starts 1C.
pub(crate) mod trial;
use super::*;
use crate::{
    profile::{hex, local, pinned, single_file, uuid},
    resource::extension::{Reader, stream_address as address},
    session::database_id,
};
use serde::Deserialize;
use std::{ffi::OsString, fs::OpenOptions, os::windows::fs::OpenOptionsExt, path::PathBuf};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

const EMPTY: &str = "CFE_PENDING_OR_UNSUPPORTED";
const WRONG: &str = "CFE_NOT_ACTIVE";
const BAD: &str = "CFE_LAYOUT";
type Parts = BTreeMap<String, Vec<u8>>;

fn files<R: Read + Seek>(s: &mut Source<R>, name: &str) -> Check<[View; 3]> {
    let t = descriptor(s, name)?;
    need(
        t[0] == name
            && t[1] == 0
            && t[4] == json!(["Recordlock", "0"])
            && t[5][0] == "Files"
            && t[5].as_array().is_some_and(|x| x.len() == 4),
        BAD,
    )?;
    if name == "_EXTENSIONSINFO" {
        need(
            t[2] == json!([
                "Fields",
                ["_IDRREF", "B", 0, 16, 0, "CS"],
                ["_EXTENSIONORDER", "N", 0, 9, 0, "CS"],
                ["_EXTNAME", "NVC", 0, 255, 0, "CI"],
                ["_UPDATETIME", "DT", 0, 0, 0, "CS"],
                ["_EXTENSIONUSEPURPOSE", "N", 0, 2, 0, "CS"],
                ["_EXTENSIONSCOPE", "N", 0, 2, 0, "CS"],
                ["_EXTENSIONZIPPEDINFO", "I", 0, 0, 0, "CS"],
                ["_MASTERNODE", "NT", 0, 0, 0, "CI"],
                ["_USEDINDISTRIBUTEDINFOBASE", "L", 0, 0, 0, "CS"],
                ["_VERSION", "RV", 0, 0, 0, "CS"]
            ]) && t[3] == json!(["Indexes", ["_IDRREFIDX", 1, ["_IDRREF", 16]]]),
            BAD,
        )?;
    }
    let page = |i: usize| {
        t[5][i]
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(BAD)
    };
    let (a, b, c) = (page(1)?, page(2)?, page(3)?);
    need(a != b && b != c && a != c, BAD)?;
    Ok([View::new(s, a)?, View::new(s, b)?, View::new(s, c)?])
}

fn leaf<R: Read + Seek>(s: &mut Source<R>, idx: &View, key_size: usize) -> Check<Vec<u8>> {
    let size = s.page;
    let h = word(&idx.read(s, 4, 4)?, 0, 4)?;
    let hdr = idx.read(s, h * size, 6)?;
    let p = word(&hdr, 0, 4)?;
    need(
        h != 0 && p != 0 && p != h && word(&hdr, 4, 2)? == key_size,
        BAD,
    )?;
    let buf = idx.read(s, p * size, size)?;
    need(word(&buf, 0, 2)? == 3 && buf[4..12] == [255; 8], BAD)?;
    Ok(buf)
}

fn stable<R: Read + Seek>(s: &mut Source<R>) -> Check<()> {
    let main = Config::table(s, "CONFIGSAVE", "BYNAMENO_CONFIGSAVE")?;
    inactive(s, &main, 11)?;
    for (name, width) in [
        ("_EXTENSIONSINFONGS", 16),
        ("_EXTENSIONSRESTRUCT", 21),
        ("_EXTENSIONSRESTRUCTNGS", 21),
    ] {
        let [rows, _, index] = files(s, name)?;
        need(
            rows.len == 0 && word(&leaf(s, &index, width)?, 2, 2)? == 0,
            EMPTY,
        )?;
    }
    Ok(())
}

fn active<R: Read + Seek>(s: &mut Source<R>, expected: &str) -> Check<Vec<u8>> {
    let [rows, blobs, index] = files(s, "_EXTENSIONSINFO")?;
    let ids = entries::<16>(&leaf(s, &index, 16)?)?;
    need(ids.len() == 1 && ids[0].1 == 1 && rows.len == 2 * 578, BAD)?;
    let row = rows.read(s, 578, 578)?;
    need(
        row[0] == 0
            && row[17..33] == ids[0].0
            && ids[0].0 != [0; 16]
            && word(&row, 38, 2)? == 7
            && utf16(&row[40..54])? == "GapsCfe"
            && word(&row, 565, 4)? == 97,
        BAD,
    )?;
    need(instance(&ids[0].0) == expected, "CFE_INSTANCE_MISMATCH")?;
    let result = blobs.chain(s, word(&row, 561, 4)?, 97, 1)?;
    need(result.len() == 97, BAD)?;
    Ok(result)
}

fn current(info: &[u8], parts: &Parts, version: &str, revision: u8) -> Check<()> {
    let mut expected = vec![0x43, 0xc2, 0x9a, 20];
    expected.extend(address(parts.get("configinfo").ok_or(BAD)?)?);
    expected.extend([
        0xa2, 0x9a, 8, 0, 0, 0, revision, 0, 0, 0, 0, 0x82, 0x81, 0x9a, 48,
    ]);
    expected.extend(b"{\"#\",87024738-fc2a-4436-ada1-df79d395c424,\n{0}\n}");
    expected.extend([0x9a, 5]);
    expected.extend(version.as_bytes());
    expected.extend([0x82, 0x82, 32]);
    need(info == expected, WRONG)
}

fn match_stream<R: Read + Seek>(s: &mut Source<R>, table: &Config, bytes: &[u8]) -> Check<usize> {
    let id = address(bytes)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let row = table.record(s, &id, true)?.ok_or(BAD)?;
    need(
        word(&row, 291, 4)? == bytes.len() && bytes.len() <= 65536,
        BAD,
    )?;
    let value = table
        .blobs
        .chain(s, word(&row, 287, 4)?, bytes.len(), 264)?;
    need(value == bytes, "CFE_CONTENT_MISMATCH")?;
    Ok(value.len())
}

// Match only the three observed key lengths. No collation fallback.
fn pending_name(instance: &str, key: &str) -> Check<Vec<u8>> {
    let mut name = Config::name_prefix(instance)?;
    name.extend([6, 12, 6, 12]);
    name.extend(Config::name_prefix(key)?);
    let suffix: &[u8] = match key.len() {
        10 => &[1, 52, 0, 16],
        36 => &[1, 69, 14, 0, 16],
        38 => &[1, 69, 16, 0, 16],
        _ => return Err(BAD),
    };
    name.extend(suffix);
    name.resize(KEY + 8, 0);
    Ok(name)
}
fn verify_pending<R: Read + Seek>(
    s: &mut Source<R>,
    instance: &str,
    changes: &Parts,
) -> Check<BTreeMap<String, String>> {
    let save = Config::table(s, "CONFIGCASSAVE", "BYNAMENO_CONFIGCASSAVE")?;
    need(
        save.names.len() == 4 && changes.len() == 4 && save.rows.len == ROW * 7,
        BAD,
    )?;
    let mut selected = BTreeSet::new();
    let mut verified = BTreeMap::new();
    for (name, bytes) in changes {
        let key = pending_name(instance, name)?;
        let (_, num) = save
            .names
            .iter()
            .find(|(k, _)| k.as_slice() == key)
            .ok_or("CFE_WRONG_EXTENSION")?;
        need(selected.insert(*num) && (1..=6).contains(num), BAD)?;
        let row = save.rows.read(s, *num * ROW, ROW)?;
        let full = format!("{instance}__{name}");
        need(
            row[0] == 0
                && word(&row, 1, 2)? == full.len()
                && utf16(&row[3..3 + 2 * full.len()])? == full
                && row[295..] == [16, 0, 0, 0, 0, 0],
            BAD,
        )?;
        let n = word(&row, 291, 4)?;
        need(n == bytes.len() && n <= 65536, "CFE_OTHER_PACKAGE")?;
        let data = save.blobs.chain(s, word(&row, 287, 4)?, n, 264)?;
        need(data == *bytes, "CFE_OTHER_PACKAGE")?;
        verified.insert(name.clone(), hash(bytes));
    }
    for i in 1..=6 {
        if !selected.contains(&i) {
            need(save.rows.read(s, i * ROW, 1)? == [1], "CFE_EXTRA_ROW")?;
        }
    }
    Ok(verified)
}

pub(crate) const NAME: &str = "read_configuration_extension_state";
pub(crate) fn tool() -> rmcp::model::Tool {
    use rmcp::model::{Tool, ToolAnnotations};
    Tool::new(NAME,"Read the active and staged GapsCfe versions on the closed lab FileDB. No write permission.",
json!({"type":"object","properties":{"nocache":{"type":"boolean","const":true}},"additionalProperties":false}).as_object().unwrap().clone())
.with_annotations(ToolAnnotations::new().read_only(true).destructive(false).idempotent(true).open_world(false))
}

// The installed instance identifier is independent of the CFE's configuration UUID.
fn instance(id: &[u8; 16]) -> String {
    let piece = |from: usize, to: usize| {
        id[from..to]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    format!(
        "{}-{}-{}-{}-{}",
        piece(12, 16),
        piece(10, 12),
        piece(8, 10),
        piece(0, 2),
        piece(2, 8)
    )
}
fn inactive<R: Read + Seek>(s: &mut Source<R>, table: &Config, count: usize) -> Check<()> {
    need(
        table.names.is_empty() && table.rows.len == ROW * count,
        EMPTY,
    )?;
    for i in 1..count {
        need(table.rows.read(s, i * ROW, 1)? == [1], EMPTY)?;
    }
    Ok(())
}

fn inspect<R: Read + Seek>(
    s: &mut Source<R>,
    a: &Parts,
    b: &Parts,
    installed: &str,
) -> Check<Value> {
    stable(s)?;
    let record = active(s, installed)?;
    let before = match record.get(30) {
        Some(2) => {
            current(&record, a, "1.0.0", 2)?;
            true
        }
        Some(3) => {
            current(&record, b, "2.0.0", 3)?;
            false
        }
        _ => return Err(WRONG),
    };
    let cas = Config::table(s, "CONFIGCAS", "BYNAMENO_CONFIGCAS")?;
    let streams = if before { a } else { b };
    need(
        streams.len() == 4
            && cas.names.len() == if before { 4 } else { 7 }
            && cas.rows.len == (cas.names.len() + 1) * ROW,
        BAD,
    )?;
    let rows = cas.names.iter().map(|(_, n)| *n).collect::<BTreeSet<_>>();
    need(rows.iter().copied().eq(1..=cas.names.len()), BAD)?;
    for bytes in streams.values() {
        match_stream(s, &cas, bytes)?;
    }
    if !before {
        // Old streams stay present in this exact two-version fixture.
        for bytes in a.values() {
            match_stream(s, &cas, bytes)?;
        }
    }
    let save = Config::table(s, "CONFIGCASSAVE", "BYNAMENO_CONFIGCASSAVE")?;
    let pending = if save.names.is_empty() {
        inactive(s, &save, 7)?;
        None
    } else {
        need(before, EMPTY)?;
        Some(verify_pending(s, installed, b)?)
    };
    let state = if pending.is_some() {
        "loaded"
    } else if before {
        "before"
    } else {
        "applied"
    };
    let version = if before { "1.0.0" } else { "2.0.0" };
    let digest = |parts: &Parts| {
        parts
            .iter()
            .map(|(k, v)| (k.clone(), hash(v)))
            .collect::<BTreeMap<_, _>>()
    };
    let staged = pending.as_ref().map(|_| "2.0.0");
    let proof = s.verify()?;
    need(
        proof["physicalBytesRead"]
            .as_u64()
            .is_some_and(|v| v > 0 && v < s.size as u64),
        BAD,
    )?;
    Ok(
        json!({"state":state,"activeVersion":version,"stagedVersion":staged,"activeStreams":digest(streams),
    "pendingStreams":pending,"recordSha256":hash(&record),"proof":proof}),
    )
}

const PROFILE: &str = "CFE_STATE_PROFILE";
const IDENTITY: &str = "CFE_LAB_IDENTITY";
const DRIFT: &str = "CFE_SOURCE_DRIFT";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Binding {
    schema_version: u32,
    platform_version: String,
    root: PathBuf,
    stand_id: String,
    owner_sha256: String,
    grant_sha256: String,
    comparison_sha256: String,
    // Use fixed-width hex. A JSON number may lose precision in an MCP client.
    database_id: [String; 2],
    instance_uuid: String,
}

impl Binding {
    fn validate(&self) -> Check<()> {
        need(
            self.schema_version == 1
                && self.platform_version == "8.3.18.1208"
                && hex(&self.stand_id, 32)
                && self.root.file_name().and_then(|v| v.to_str()) == Some(&self.stand_id)
                && self.root.is_absolute()
                && uuid(&self.instance_uuid)
                && self
                    .database_id
                    .iter()
                    .all(|n| hex(n, 16) && n != "0000000000000000")
                && [
                    &self.grant_sha256,
                    &self.owner_sha256,
                    &self.comparison_sha256,
                ]
                .into_iter()
                .all(|v| hex(v, 64)),
            PROFILE,
        )
    }
    fn check_database(&self, id: [u64; 2]) -> Check<()> {
        need(
            self.database_id == id.map(|n| format!("{n:016x}")),
            IDENTITY,
        )
    }
    fn inputs(&self) -> Check<()> {
        let root = &self.root;
        local(root)?;
        let parse = |name: &str, digest: &str| -> Check<Value> {
            serde_json::from_slice(&pinned(&root.join(name), digest, 16384).map_err(|_| DRIFT)?)
                .map_err(|_| PROFILE)
        };
        let owner = parse("owner.json", &self.owner_sha256)?;
        let grant = parse("grant.json", &self.grant_sha256)?;
        let path = root.join("database");
        need(
            owner["artificial"] == true
                && owner["root"] == json!(root)
                && owner["database"] == json!(path)
                && owner["standId"] == self.stand_id
                && owner["runtime"]["version"] == self.platform_version
                && grant["root"] == json!(root)
                && grant["standId"] == self.stand_id
                && grant["ownerSha256"] == self.owner_sha256
                && grant["platformVersion"] == self.platform_version,
            "CFE_OWNER_MISMATCH",
        )?;
        need(
            grant["extensionName"] == "GapsCfe"
                && grant["moduleName"] == "GapsCfeEffect"
                && grant["before"]["version"] == "1.0.0"
                && grant["after"]["version"] == "2.0.0"
                && grant["configurationUuid"] != self.instance_uuid
                && grant["moduleUuid"] != self.instance_uuid,
            PROFILE,
        )?;
        need(
            !root.join("repository").try_exists().map_err(|_| PROFILE)?,
            PROFILE,
        )
    }
}

pub(crate) struct Probe {
    binding: Binding,
    manifest: PathBuf,
    pin: String,
    files: Reader,
}
impl Probe {
    pub(crate) fn open(args: &[OsString]) -> Check<Self> {
        need(
            args.len() == 4 && args[0] == "--extension-state" && args[2] == "--sha256",
            PROFILE,
        )?;
        let manifest = PathBuf::from(&args[1]);
        let pin = args[3].to_str().ok_or(PROFILE)?.to_string();
        need(hex(&pin, 64), PROFILE)?;
        let binding: Binding =
            serde_json::from_slice(&pinned(&manifest, &pin, 16384)?).map_err(|_| PROFILE)?;
        binding.validate()?;
        binding.inputs()?;
        let files = Reader::open(&[
            "--extension-compare".into(),
            binding.root.join("grant.json").into_os_string(),
            "--sha256".into(),
            binding.grant_sha256.clone().into(),
        ])?;
        Ok(Self {
            binding,
            manifest,
            pin,
            files,
        })
    }
    fn check(&self) -> Check<()> {
        pinned(&self.manifest, &self.pin, 16384).map_err(|_| DRIFT)?;
        self.binding.inputs()?;
        let comparison = self.files.call(&json!({"nocache":true}))?;
        need(
            comparison["comparisonSha256"] == self.binding.comparison_sha256,
            "CFE_COMPARISON_MISMATCH",
        )
    }
    pub(crate) fn call(&self, args: &Value) -> Check<Value> {
        need(
            args == &json!({}) || args == &json!({"nocache":true}),
            "CFE_ARGUMENTS_REJECTED",
        )?;
        self.check()?;
        let [a, b] = self.files.state_inputs()?;
        let path = self.binding.root.join("database/1Cv8.1CD");
        local(&path)?;
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .map_err(|_| "CFE_DATABASE_BUSY_OR_MISSING")?;
        single_file(&file)?;
        self.binding.check_database(database_id(&file)?)?;
        let mut source = Source::new(&mut file)?;
        need(source.size == 2383872, BAD)?;
        let mut result = inspect(&mut source, &a, &b, &self.binding.instance_uuid)?;
        self.check()?;
        self.binding.check_database(database_id(&file)?)?;
        drop(file);
        result["extensionName"] = json!("GapsCfe");
        result["comparisonSha256"] = json!(self.binding.comparison_sha256);
        result["applyAuthorized"] = json!(false);
        result["automaticRetry"] = json!(false);
        result["platformStarted"] = json!(false);
        result["resourcesReleased"] = json!(true);
        result["resultKnown"] = json!(true);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_instance_uses_installed_byte_order() {
        let bytes = std::array::from_fn(|i| i as u8);
        assert_eq!(instance(&bytes), "0c0d0e0f-0a0b-0809-0001-020304050607");
    }

    #[test]
    fn extension_record_requires_address_revision_and_version_together() {
        let parts = Parts::from([("configinfo".into(), b"index A".to_vec())]);
        let mut record = vec![67, 194, 154, 20];
        record.extend(address(b"index A").unwrap());
        record.extend([162, 154, 8, 0, 0, 0, 2, 0, 0, 0, 0, 130, 129, 154, 48]);
        record.extend(b"{\"#\",87024738-fc2a-4436-ada1-df79d395c424,\n{0}\n}");
        record.extend([154, 5]);
        record.extend(b"1.0.0");
        record.extend([130, 130, 32]);
        assert_eq!(record.len(), 97);
        current(&record, &parts, "1.0.0", 2).unwrap();
        assert_eq!(current(&record, &parts, "2.0.0", 2), Err(WRONG));
        assert_eq!(current(&record, &parts, "1.0.0", 3), Err(WRONG));
        record[4] ^= 1;
        assert_eq!(current(&record, &parts, "1.0.0", 2), Err(WRONG));
    }
}
