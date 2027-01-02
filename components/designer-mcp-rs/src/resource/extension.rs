//! Read-only comparison of two explicitly granted single-module CFE packages.
//! This is an offline reader. It never authorizes or attempts installation.
use super::{Check, Node, Node::*, container, module_name, need, pair, tree, utf8};
use crate::profile::{hex, pinned, uuid};
use base64::{Engine, engine::general_purpose::STANDARD};
use designer_mcp::sha256;
use flate2::{Decompress, FlushDecompress, Status};
use rmcp::model::{Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{ffi::OsString, path::PathBuf};
use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA1_ALG_HANDLE, BCryptHash};

pub const COMPARE: &str = "compare_configuration_extensions";
const BAD: &str = "CFE_PROFILE_REJECTED";
const DRIFT: &str = "CFE_SOURCE_DRIFT";
const STRUCTURE: &str = "CFE_DESCRIPTOR_REJECTED";
const SCOPE: &str = "CFE_PACKAGE_SCOPE";
const INDEX: &str = "CFE_INDEX_MISMATCH";
const LIMIT: usize = 65536;
const PLATFORM: &str = "8.3.18.1208";
const NIL: &str = "00000000-0000-0000-0000-000000000000";

pub fn tool() -> Tool {
    Tool::new(COMPARE,"Compare two pinned 8.3.18 lab extension files and validate their link to one common module. Offline only. No application or database access.",
 json!({"type":"object","properties":{"nocache":{"type":"boolean","const":true}},"additionalProperties":false}).as_object().unwrap().clone())
 .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).idempotent(true).open_world(false))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Version {
    sha256: String,
    version: String,
    descriptor_uuid: String,
    module_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Grant {
    schema_version: u32,
    platform_version: String,
    root: PathBuf,
    owner_sha256: String,
    stand_id: String,
    configuration_uuid: String,
    extension_name: String,
    module_uuid: String,
    module_name: String,
    before: Version,
    after: Version,
    changed_lines: Vec<usize>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Owner {
    root: PathBuf,
    artificial: bool,
    stand_id: String,
}
pub struct Reader {
    manifest: PathBuf,
    pin: String,
    grant: Grant,
}

fn identifier(s: &str) -> bool {
    (1..=128).contains(&s.chars().count())
        && s.chars()
            .enumerate()
            .all(|(i, c)| c == '_' || c.is_alphabetic() || (i > 0 && c.is_ascii_digit()))
}

impl Grant {
    fn validate(&self) -> Check<()> {
        let a = &self.before;
        let b = &self.after;
        need(
            self.schema_version == 1
                && self.platform_version == PLATFORM
                && hex(&self.stand_id, 32)
                && hex(&self.owner_sha256, 64)
                && self.root.file_name().and_then(|v| v.to_str()) == Some(&self.stand_id)
                && uuid(&self.configuration_uuid)
                && uuid(&self.module_uuid)
                && self.module_uuid != self.configuration_uuid
                && identifier(&self.extension_name)
                && identifier(&self.module_name)
                && a.sha256 != b.sha256
                && a.version != b.version
                && a.module_sha256 != b.module_sha256
                && (1..=64).contains(&self.changed_lines.len())
                && self.changed_lines[0] > 0
                && self.changed_lines.windows(2).all(|p| p[0] < p[1])
                && [a, b].iter().all(|v| {
                    hex(&v.sha256, 64)
                        && hex(&v.module_sha256, 64)
                        && uuid(&v.descriptor_uuid)
                        && v.descriptor_uuid != self.module_uuid
                        && v.descriptor_uuid != self.configuration_uuid
                        && (1..=40).contains(&v.version.len())
                        && v.version.split('.').all(|segment| {
                            !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit())
                        })
                }),
            BAD,
        )
    }
}

impl Reader {
    pub fn open(args: &[OsString]) -> Check<Self> {
        need(
            args.len() == 4 && args[0] == "--extension-compare" && args[2] == "--sha256",
            BAD,
        )?;
        let manifest = PathBuf::from(&args[1]);
        let pin = args[3].to_str().ok_or(BAD)?.to_owned();
        need(hex(&pin, 64), BAD)?;
        let grant: Grant =
            serde_json::from_slice(&pinned(&manifest, &pin, 16384)?).map_err(|_| BAD)?;
        grant.validate()?;
        let reader = Self {
            manifest,
            pin,
            grant,
        };
        reader.inputs()?;
        Ok(reader)
    }
    fn inputs(&self) -> Check<[Vec<u8>; 2]> {
        let g = &self.grant;
        pinned(&self.manifest, &self.pin, 16384).map_err(|_| DRIFT)?;
        let owner: Owner = serde_json::from_slice(
            &pinned(&g.root.join("owner.json"), &g.owner_sha256, 16384).map_err(|_| DRIFT)?,
        )
        .map_err(|_| BAD)?;
        need(
            owner.artificial && owner.root == g.root && owner.stand_id == g.stand_id,
            "CFE_OWNER_MISMATCH",
        )?;
        let read = |name: &str, v: &Version| {
            pinned(&g.root.join(name), &v.sha256, LIMIT as u64).map_err(|_| DRIFT)
        };
        Ok([read("A.cfe", &g.before)?, read("B.cfe", &g.after)?])
    }
    pub(crate) fn state_inputs(&self) -> Check<[std::collections::BTreeMap<String, Vec<u8>>; 2]> {
        let [a, b] = self.inputs()?;
        Ok([container(&a, 4)?, container(&b, 4)?])
    }

    pub fn call(&self, args: &Value) -> Check<Value> {
        need(
            args == &json!({}) || args == &json!({"nocache":true}),
            "CFE_ARGUMENTS_REJECTED",
        )?;
        let [a, b] = self.inputs()?;
        let g = &self.grant;
        let left = unpack(&a, g, &g.before)?;
        let right = unpack(&b, g, &g.after)?;
        let x = descriptor(&left.root, g, &g.before)?;
        let y = descriptor(&right.root, g, &g.after)?;

        need(
            x == y && left.module == right.module && left.info == right.info,
            "CFE_ADDITIONAL_CHANGE",
        )?;
        let l = utf8(&left.body)?;
        let r = utf8(&right.body)?;
        let lines = changed_lines(l, r)?;
        need(lines == g.changed_lines, "CFE_MODULE_DELTA_MISMATCH")?;
        let mut result = json!({"status":"compared","platformVersion":PLATFORM,"platformStarted":false,
 "comparisonMode":"offlineCfe","resultKnown":true,"resourcesReleased":true,"automaticRetry":false,
 "fullMainOrDbExport":false,"fullMainOrDbSnapshot":false,"applyAuthorized":false,
 "packages":{"A":{"version":g.before.version,"sha256":g.before.sha256},"B":{"version":g.after.version,"sha256":g.after.sha256}},
 "extensionName":g.extension_name,"configurationUuid":g.configuration_uuid,
 "changedModule":format!("CommonModule.{}",g.module_name),"moduleUuid":g.module_uuid,
 "changedLines":lines,"versionChanged":true,"descriptorUuidChanged":g.before.descriptor_uuid!=g.after.descriptor_uuid});
        result["comparisonSha256"] = json!(sha256(&serde_json::to_vec(&result).map_err(|_| BAD)?));
        self.inputs()?;
        Ok(result)
    }
}

fn changed_lines(left: &str, right: &str) -> Check<Vec<usize>> {
    let lines = |s: &str| -> Check<String> {
        let body = s.replace("\r\n", "\n");
        need(!body.contains(['\r', '\0']), SCOPE)?;
        Ok(body)
    };
    let (l, r) = (lines(left)?, lines(right)?);
    need(l.split('\n').count() == r.split('\n').count(), SCOPE)?;
    let changes: Vec<_> = l
        .split('\n')
        .zip(r.split('\n'))
        .enumerate()
        .filter_map(|(i, (a, b))| (a != b).then_some(i + 1))
        .take(65)
        .collect();
    need((1..=64).contains(&changes.len()), SCOPE)?;
    Ok(changes)
}

struct Contents {
    root: Vec<u8>,
    module: Vec<u8>,
    info: Vec<u8>,
    body: Vec<u8>,
}

fn inflate(bytes: &[u8]) -> Check<Vec<u8>> {
    let mut dec = Decompress::new(false);
    let mut out = vec![0; LIMIT + 1];
    let status = dec
        .decompress(bytes, &mut out, FlushDecompress::Finish)
        .map_err(|_| "CFE_COMPRESSION")?;
    need(
        status == Status::StreamEnd
            && dec.total_in() == bytes.len() as u64
            && (1..=LIMIT as u64).contains(&dec.total_out()),
        "CFE_COMPRESSION",
    )?;
    out.truncate(dec.total_out() as usize);
    Ok(out)
}

pub(crate) fn stream_address(packed: &[u8]) -> Check<[u8; 20]> {
    let mut digest = [0u8; 20];
    // SAFETY: Both slices are live and bounded. This is the format's per-stream
    // address. Authorization always uses the independent whole-file SHA-256 pin.
    let status = unsafe {
        BCryptHash(
            BCRYPT_SHA1_ALG_HANDLE,
            std::ptr::null(),
            0,
            packed.as_ptr(),
            u32::try_from(packed.len()).map_err(|_| INDEX)?,
            digest.as_mut_ptr(),
            20,
        )
    };
    need(status == 0, INDEX)?;
    Ok(digest)
}

fn address(packed: &[u8]) -> Check<String> {
    Ok(STANDARD.encode(stream_address(packed)?))
}

fn unpack(bytes: &[u8], g: &Grant, v: &Version) -> Check<Contents> {
    need(bytes.len() <= LIMIT, SCOPE)?;
    let mut parts = container(bytes, 4)?;
    let root = &g.configuration_uuid;
    let id = &g.module_uuid;
    let data = format!("{id}.0");
    let index = inflate(&parts.remove("configinfo").ok_or(SCOPE)?)?;
    let mut entries = Vec::new();
    for name in [id, &data, root] {
        let packed = parts.get(name).ok_or(SCOPE)?;
        entries.push(format!("\"{name}\",{}", address(packed)?));
    }
    let expected = format!(
        "{{0,\r\n{{216,0,\r\n{{80318,0}}\r\n}}\r\n}},\r\n{{2,{root},}},\r\n{{3,{}}}",
        entries.join(",")
    );
    need(utf8(&index)? == expected, INDEX)?;
    let root = inflate(&parts[root])?;
    let module = inflate(&parts[id])?;
    need(module_name(&module, id)? == g.module_name, SCOPE)?;
    let mut inner = pair(&inflate(&parts[&data])?)?;
    let info = inner.remove("info").ok_or(SCOPE)?;
    need(utf8(&info)? == "{3,1,0,\"\",0}", SCOPE)?;
    let body = inner.remove("text").ok_or(SCOPE)?;
    need(sha256(&body) == v.module_sha256, "CFE_MODULE_DRIFT")?;
    Ok(Contents {
        root,
        module,
        body,
        info,
    })
}

fn descriptor<'a>(bytes: &'a [u8], g: &Grant, v: &Version) -> Check<Node<'a>> {
    let mut value = tree(bytes)?;
    let List(root) = &mut value else {
        return Err(STRUCTURE);
    };
    need(
        root.len() == 11
            && root[0] == Atom("2")
            && root[1] == List(vec![Atom(&g.configuration_uuid)])
            && root[2] == Atom("7"),
        STRUCTURE,
    )?;
    let groups = [
        ("9cd510cd-abfc-11d4-9434-004095e12fc7", "1", 24),
        ("9fcd25a0-4822-11d4-9414-008048da11f9", "6", 0),
        ("e3687481-0a87-462c-a166-9f34594f9bba", "1", 2),
        ("9de14907-ec23-4a07-96f0-85521cb6b53b", "1", 2),
        ("51f2d5d8-ea4d-4064-8892-82951750031e", "1", 2),
        ("e68182ea-4237-4383-967f-90c1e3370bc7", "1", 1),
        ("fb282519-d103-4dd3-bc12-cb271d631dfc", "1", 1),
    ];
    for (i, (kind, tag, count)) in groups.into_iter().enumerate() {
        let List(pair) = &mut root[i + 3] else {
            return Err(STRUCTURE);
        };
        let [Atom(category), List(contents)] = pair.as_mut_slice() else {
            return Err(STRUCTURE);
        };
        need(
            *category == kind && contents.first() == Some(&Atom(tag)),
            STRUCTURE,
        )?;
        if count == 0 {
            need(contents.len() == 2, STRUCTURE)?;
            continue;
        }
        need(
            contents.len() == count + 3 && contents[2] == Atom(&count.to_string()),
            STRUCTURE,
        )?;
        let mut seen = std::collections::BTreeSet::new();
        for (pos, entry) in contents[3..].iter().enumerate() {
            let List(items) = entry else {
                return Err(STRUCTURE);
            };
            let Some(Atom(id)) = items.first() else {
                return Err(STRUCTURE);
            };
            need(uuid(id) && seen.insert(*id), STRUCTURE)?;
            if i == 0 && pos == 2 {
                need(
                    items.as_slice()
                        == [
                            Atom("0fe48980-252d-11d6-a3c7-0050bae0a776"),
                            Atom("1"),
                            Atom(&g.module_uuid),
                        ],
                    SCOPE,
                )?;
            } else {
                need(items.as_slice() == [Atom(id), Atom("0")], SCOPE)?;
            }
        }
        if i != 0 {
            continue;
        }
        let List(fields) = &mut contents[1] else {
            return Err(STRUCTURE);
        };
        need(
            fields.len() == 55
                && fields[0] == Atom("62")
                && fields[9] == Atom(NIL)
                && fields[10] == Atom(&v.descriptor_uuid)
                && fields[11] == Atom(NIL)
                && fields[12] == Atom(NIL)
                && fields[15] == Text(v.version.clone())
                && fields[26] == Atom("80318")
                && fields[43] == Atom("80318"),
            STRUCTURE,
        )?;
        let List(binding) = &fields[1] else {
            return Err(STRUCTURE);
        };
        let [Atom("0"), List(meta)] = binding.as_slice() else {
            return Err(STRUCTURE);
        };
        need(
            meta.len() == 13
                && meta[0] == Atom("3")
                && meta[2] == Text(g.extension_name.clone())
                && matches!(&meta[1],List(parts) if matches!(parts.as_slice(),[Atom("1"),Atom("0"),Atom(id)] if uuid(id))),
            STRUCTURE,
        )?;
        // Canonicalize only the two explicitly pinned fields. All other nodes,
        // including the separate metadata identity, must be identical.
        fields[10] = Atom(NIL);
        fields[15] = Text(String::new());
    }
    Ok(value)
}
