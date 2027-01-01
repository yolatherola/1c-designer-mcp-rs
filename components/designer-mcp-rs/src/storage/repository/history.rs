//! Exact version proof for one artificial repository change. Indexes must agree
//! on row numbers. Read only selected history rows and external modules.
use super::*;
pub(crate) mod report;
use crate::profile;
use std::path::Path;
use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA1_ALG_HANDLE, BCryptHash};

pub(crate) struct Scope<'a> {
    pub root: &'a Path,
    pub root_uuid: &'a str,
    pub module: &'a str,
    pub document: &'a str,
    pub actor: &'a str,
    pub comment: &'a str,
    pub next: &'a str,
}

fn version_entries<const N: usize>(data: &[u8]) -> Check<Entries<N>> {
    leaf_entries::<N>(data, true)
}
fn number(bytes: &[u8]) -> Check<u64> {
    need(bytes.len() == 6, "NUMBER")?;
    let raw = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    need(
        raw.starts_with('1') && raw.ends_with('0') && raw.bytes().all(|b| b.is_ascii_digit()),
        "NUMBER",
    )?;
    let n = raw[1..11].parse().map_err(|_| "NUMBER")?;
    need(n > 0, "NUMBER")?;
    Ok(n)
}
pub(super) fn leaf<R: Read + Seek>(s: &mut Source<R>, ix: &View, slot: usize, width: usize) -> Check<Vec<u8>> {
    let size = s.page;
    let start = word(&ix.read(s, slot * 4, 4)?, 0, 4)?;
    need(start > 0, "DESCRIPTOR")?;
    let head = ix.read(s, start * size, 6)?;
    let first = word(&head, 0, 4)?;
    need(
        first > 0 && first != start && word(&head, 4, 2)? == width,
        "INDEX",
    )?;
    let raw = ix.read(s, first * size, size)?;
    need(
        word(&raw, 0, 2)? == 3 && raw[4..12] == [255; 8],
        "MULTI_LEAF",
    )?;
    Ok(raw)
}
fn reconcile(
    primary: &[([u8; 22], usize)],
    secondary: &[([u8; 6], usize)],
    max: u64,
    expected: &[Id],
) -> Check<Vec<(Id, usize)>> {
    let mut version_rows = BTreeSet::new();
    for (version, n) in secondary {
        let v = number(version)?;
        need(v <= max && *n > 0 && version_rows.insert((v, *n)), "VERNUM")?;
    }
    let mut rows = BTreeSet::new();
    let mut selected = Vec::new();
    for (pk, n) in primary {
        let v = number(&pk[16..])?;
        need(rows.insert(*n) && version_rows.remove(&(v, *n)), "DISAGREE")?;
        if v == max && v > 1 {
            selected.push((pk[..16].try_into().map_err(|_| "LENGTH")?, *n));
        }
    }
    need(version_rows.is_empty(), "EXTRA_INDEX")?;
    let mut ids = selected.iter().map(|v| v.0).collect::<Vec<_>>();
    ids.sort();
    let mut allowed = expected.to_vec();
    allowed.sort();
    need(
        ids == allowed && allowed.windows(2).all(|p| p[0] != p[1]),
        "MEMBERSHIP",
    )?;
    Ok(selected)
}
fn verify_row(raw: &[u8], id: &Id, v: u64, root: &str) -> Check<()> {
    need(
        raw.len() == 597
            && raw[0] == 0
            && raw[1..17] == *id
            && number(&raw[17..23])? == v
            && number(&raw[23..29])? == v
            && raw[29..45] != [0; 16]
            && raw[45..61] == key(root)?
            && raw[596] == 0,
        "HISTORY_ROW",
    )
}
fn extract(packed: &[u8]) -> Check<Vec<u8>> {
    resource::module(&inflate_external(packed)?)
}

fn inflate_external(packed: &[u8]) -> Check<Vec<u8>> {
    let mut buf = vec![0; 65537];
    let mut decoder = flate2::Decompress::new(false);
    let status = decoder
        .decompress(packed, &mut buf, flate2::FlushDecompress::Finish)
        .map_err(|_| "PACKED_MODULE")?;
    let n = decoder.total_out() as usize;
    need(
        status == flate2::Status::StreamEnd
            && decoder.total_in() == packed.len() as u64
            && (1..=65536).contains(&n),
        "PACKED_MODULE",
    )?;
    buf.truncate(n);
    Ok(buf)
}

struct ExternalIndex {
    data: View,
    by_id: Entries<22>,
    by_ext: Entries<408>,
}

fn external_index<R: Read + Seek>(s: &mut Source<R>) -> Check<ExternalIndex> {
    let [a, _, c] = table(
        s,
        "EXTERNALS",
        json!([
            "Fields",
            ["OBJID", "B", 0, 16, 0, "CS"],
            ["VERNUM", "N", 0, 10, 0, "CS"],
            ["EXTNAME", "NVC", 0, 128, 0, "CI"],
            ["EXTVERID", "B", 0, 16, 0, "CS"],
            ["DATAPACKED", "L", 0, 0, 0, "CS"],
            ["EXTDATA", "I", 0, 0, 0, "CS"],
            ["DATAHASH", "B", 1, 20, 0, "CS"]
        ]),
        json!([
            "Indexes",
            ["PK", 0, ["OBJID", 16], ["VERNUM", 0]],
            ["EXT", 0, ["OBJID", 16], ["VERNUM", 0], ["EXTNAME", 128]]
        ]),
    )?;
    let data = View::new(s, a)?;
    let ix = View::new(s, c)?;
    let by_id = version_entries::<22>(&leaf(s, &ix, 1, 22)?)?;
    let by_ext = entries::<408>(&leaf(s, &ix, 2, 408)?)?;
    Ok(ExternalIndex { data, by_id, by_ext })
}

fn external_payload<R: Read + Seek>(
    s: &mut Source<R>, module: &str, version: u64, objects: &Path,
) -> Check<(Vec<u8>, std::path::PathBuf)> {
    let ExternalIndex { data, by_id, by_ext } = external_index(s)?;
    let id = key(module)?;
    let mut primary = vec![];
    let mut secondary = vec![];
    for (record, row) in by_id {
        if record[..16] == id && number(&record[16..])? == version {
            primary.push(row);
        }
    }
    for (record, row) in by_ext {
        if record[..16] == id && number(&record[16..22])? == version {
            secondary.push(row);
        }
    }
    need(
        primary.len() == 1 && primary == secondary && primary[0] > 0 && data.len % 327 == 0,
        "EXTERNAL_MATCH",
    )?;
    read_external(s, &data, primary[0], module, version, objects)
}

fn read_external<R: Read + Seek>(
    s: &mut Source<R>, data: &View, n: usize, module: &str, version: u64, objects: &Path,
) -> Check<(Vec<u8>, std::path::PathBuf)> {
    let address = external_address(s, data, n, module, version)?;
    packed_object(objects, &address)
}

fn external_address<R: Read + Seek>(
    s: &mut Source<R>, data: &View, n: usize, module: &str, version: u64,
) -> Check<[u8; 20]> {
    let id = key(module)?;
    let row = data.read(s, n * 327, 327)?;
    let len = word(&row, 23, 2)?;
    need(
        row[0] == 0
            && row[1..17] == id
            && number(&row[17..23])? == version
            && (1..=128).contains(&len)
            && utf16(&row[25..25 + 2 * len])? == format!("{module}.0")
            && row[281..297] != [0; 16]
            && row[297] == 1
            && row[298..306] == [0; 8]
            && row[306] == 1
            && row[307..] != [0; 20],
        "EXTERNAL_RESOURCE",
    )?;
    row[307..].try_into().map_err(|_| "EXTERNAL_RESOURCE")
}

fn packed_object(objects: &Path, address_bytes: &[u8]) -> Check<(Vec<u8>, std::path::PathBuf)> {
    need(address_bytes.len() == 20 && address_bytes != [0; 20], "EXTERNAL_ADDRESS")?;
    let address = address_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let path = objects
        .join(&address[..2])
        .join(&address[2..]);
    let packed = profile::bounded(&path, 65536)?;
    verify_address(&packed,address_bytes)?;
    Ok((packed,path))
}

fn verify_address(packed: &[u8], address_bytes: &[u8]) -> Check<()> {
    let mut key = [0u8; 20];
    // SAFETY: Windows computes the existing 1C object address over a bounded
    // slice. Callers independently check the unpacked data or its SHA-256.
    let status = unsafe {
        BCryptHash(
            BCRYPT_SHA1_ALG_HANDLE,
            std::ptr::null(),
            0,
            packed.as_ptr(),
            packed.len() as u32,
            key.as_mut_ptr(),
            key.len() as u32,
        )
    };
    need(status == 0 && key == address_bytes, "EXTERNAL_ADDRESS")
}

fn external<R: Read + Seek>(s: &mut Source<R>, scope: &Scope) -> Check<Value> {
    let (packed, path) = external_payload(
        s, scope.module, 2, &scope.root.join("fixture-repository/data/objects"),
    )?;
    let text = extract(&packed)?;
    need(
        !text.is_empty() && hash(&text) == scope.next,
        "REPOSITORY_MODULE_DRIFT",
    )?;
    need(
        profile::bounded(&path, 65536)? == packed,
        "EXTERNAL_CHANGED",
    )?;
    Ok(
        json!({"textBytes":text.len(),"storedModuleSha256":hash(&text),"compressedSha256":hash(&packed)}),
    )
}

// A scoped comparison can materialize the initially absent snapshot on this
// exercise. Only accept that transition immediately after our successful
// comparison. The caller retains the full new row hash for subsequent reads.
fn comparison_transition(row: &[u8], original: &str) -> Check<()> {
    const DRIFT: &str = "REPORT_HEAD_DRIFT";
    need(row.len() == 604, DRIFT)?;
    if hash(row) == original {
        return Ok(());
    }
    need(row[566] == 1 && row[567..583] != [0;16] && row[583] == 1,DRIFT)?;
    let mut before = row.to_vec();
    before[567..588].fill(0);
    need(hash(&before) == original, DRIFT)
}

#[test]
fn comparison_only_accepts_first_materialization_inside_exact_version() {
    let mut row = vec![0;604];
    row[566] = 1;
    let prior = hash(&row);
    comparison_transition(&row,&prior).unwrap();
    row[567] = 5;
    assert!(comparison_transition(&row,&prior).is_err());
    row[583] = 1;
    comparison_transition(&row,&prior).unwrap();
    let cached = hash(&row);
    row[584] ^= 1;
    assert!(comparison_transition(&row,&cached).is_err());
    for i in [0,7,23,30,38,42,557,562,566,588,603] {
        let mut drift = row.clone();
        drift[i] ^= 1;
        assert!(comparison_transition(&drift,&prior).is_err());
    }
}

fn version<R: Read + Seek>(s: &mut Source<R>, max: u64, actor: &str, comment_hash: &str,
    compared: Option<&str>) -> Check<String> {
    version_records(s, Some((max, actor, comment_hash, compared))).map(|(_, record)| record)
}

// Observation derives the last number from the index. Placement always supplies
// an independent expectation and must also prove the author and comment.
pub(super) fn version_records<R: Read + Seek>(
    s: &mut Source<R>,
    expected: Option<(u64, &str, &str, Option<&str>)>,
) -> Check<(u64, String)> {
    let [rows, blobs, index] = table(
        s,
        "VERSIONS",
        json!([
            "Fields",
            ["VERNUM", "N", 0, 10, 0, "CS"],
            ["USERID", "B", 0, 16, 0, "CS"],
            ["VERDATE", "DT", 0, 0, 0, "CS"],
            ["PVERSION", "B", 0, 8, 0, "CS"],
            ["CVERSION", "B", 0, 4, 0, "CS"],
            ["CODE", "NVC", 1, 256, 0, "CS"],
            ["COMMENT", "NT", 1, 0, 0, "CI"],
            ["SNAPSHOTMAKER", "B", 1, 16, 0, "CS"],
            ["SNAPSHOTCRC", "B", 1, 4, 0, "CS"],
            ["VERSIONID", "B", 0, 16, 0, "CS"]
        ]),
        json!([
            "Indexes",
            ["VERSIONID", 0, ["VERSIONID", 16]],
            ["PK", 0, ["VERNUM", 0]],
            ["VERDATE", 0, ["VERDATE", 0]]
        ]),
    )?;
    let data = View::new(s, rows)?;
    let ix = View::new(s, index)?;
    let items = entries::<6>(&leaf(s, &ix, 2, 6)?)?;
    let max = items.len() as u64;
    need(
        max > 0 && expected.is_none_or(|e| e.0 == max)
            && data.len == (items.len() + 1) * 604,
        "REPOSITORY_HEAD",
    )?;
    let mut last = None;
    let mut ids = BTreeSet::new();
    for (i, (k, n)) in items.iter().enumerate() {
        let v = i as u64 + 1;
        need((1..=items.len()).contains(n) && number(k)? == v, "REPOSITORY_HEAD")?;
        let raw = data.read(s, n * 604, 604)?;
        need(
            raw[0] == 0
                && raw[1..7] == *k
                && raw[588..] != [0; 16]
                && ids.insert(raw[588..].to_vec()),
            "REPOSITORY_VERSION_ID",
        )?;
        if v == max && v > 1 && let Some((_, actor, comment_hash, _)) = expected {
            need(hash(&raw[7..23]) == actor, "REPOSITORY_AUTHOR")?;
            let length = word(&raw, 562, 4)?;
            let block = word(&raw, 558, 4)?;
            need(
                raw[557] == 1 && block > 0 && (2..=250).contains(&length),
                "REPOSITORY_COMMENT",
            )?;
            let text = View::new(s, blobs)?.read(s, block * 256, length + 6)?;
            need(
                word(&text, 0, 4)? == 0
                    && word(&text, 4, 2)? == length
                    && hash(utf16(&text[6..])?.as_bytes()) == comment_hash,
                "REPOSITORY_COMMENT",
            )?;
        }
        if v == max && let Some((_, _, _, Some(original))) = expected {
            comparison_transition(&raw,original)?;
        }
        if v == max {
            last = Some(hash(&raw));
        }
    }
    Ok((max, last.ok_or("REPOSITORY_HEAD")?))
}

pub(crate) fn head<R: Read + Seek>(
    db: &mut R, repo: &mut R, root: &str, actor: &str, peer: &str,
) -> Check<Value> {
    let mut client = Source::new(db)?;
    let mut storage = Source::new(repo)?;
    let (depot, bound) = linked(&mut client)?;
    let actors = principal(&mut storage, depot, key(root)?, bound, actor, None, Some(peer), true)?;
    need(hash(&actors.1) == peer, "REPOSITORY_PEER")?;
    let (number, record) = version_records(&mut storage, None)?;
    Ok(json!({
        "headVersionObserved":number, "versionRecordSha256":record,
        "databaseBytesRead":client.verify()?["physicalBytesRead"],
        "repositoryBytesRead":storage.verify()?["physicalBytesRead"]
    }))
}
pub(crate) fn inspect<R: Read + Seek>(file: &mut R, max: u64, scope: &Scope) -> Check<Value> {
    need(matches!(max, 1 | 2), "REPOSITORY_HEAD")?;
    let mut source = Source::new(file)?;
    let s = &mut source;
    let version_hash = version(s, max, scope.actor, &hash(scope.comment.as_bytes()),None)?;
    let (data, primary, actual) = members(s, max, if max == 2 {
        vec![key(scope.module)?]
    } else {
        Vec::new()
    })?;
    inspect_module(s, max, scope, version_hash, data, primary, actual)
}

type Members = (View, Entries<22>, Vec<(Id, usize)>);
fn members<R: Read + Seek>(s: &mut Source<R>, max: u64, expected: Vec<Id>) -> Check<Members> {
    let (data, primary, secondary) = history_index(s)?;
    let actual = reconcile(&primary, &secondary, max, &expected)?;
    Ok((data, primary, actual))
}

fn history_index<R: Read + Seek>(s: &mut Source<R>) -> Check<(View, Entries<22>, Entries<6>)> {
    let [a, _, c] = table(
        s,
        "HISTORY",
        json!([
            "Fields",
            ["OBJID", "B", 0, 16, 0, "CS"],
            ["VERNUM", "N", 0, 10, 0, "CS"],
            ["SELFVERNUM", "N", 0, 10, 0, "CS"],
            ["OBJVERID", "B", 0, 16, 0, "CS"],
            ["PARENTID", "B", 0, 16, 0, "CS"],
            ["OWNERID", "B", 1, 16, 0, "CS"],
            ["OBJNAME", "NVC", 0, 256, 0, "CI"],
            ["OBJPOS", "N", 0, 6, 0, "CS"],
            ["REMOVED", "L", 0, 0, 0, "CS"],
            ["DATAPACKED", "L", 1, 0, 0, "CS"],
            ["OBJDATA", "I", 1, 0, 0, "CS"],
            ["DATAHASH", "B", 1, 20, 0, "CS"]
        ]),
        json!([
            "Indexes",
            ["PK", 0, ["OBJID", 16], ["VERNUM", 0]],
            ["VERNUM", 0, ["VERNUM", 0]],
            ["SELFVERNUM", 0, ["OBJID", 16], ["SELFVERNUM", 0]],
            ["PARENTID", 0, ["PARENTID", 16], ["VERNUM", 0]]
        ]),
    )?;
    let data = View::new(s, a)?;
    let ix = View::new(s, c)?;
    let primary = entries::<22>(&leaf(s, &ix, 1, 22)?)?;
    let secondary = version_entries::<6>(&leaf(s, &ix, 2, 6)?)?;
    need(
        data.len == (primary.len() + 1) * 629 && primary.iter().all(|r| r.1 <= primary.len()),
        "HISTORY_LENGTH",
    )?;
    Ok((data, primary, secondary))
}

fn inspect_module<R: Read + Seek>(s: &mut Source<R>, max: u64, scope: &Scope, version_hash: String,
    data: View, primary: Entries<22>, actual: Vec<(Id, usize)>) -> Check<Value> {
    let mut checked = 0;
    let mut baseline = Vec::new();
    for (uuid, revision) in [(scope.module, max), (scope.document, 1)] {
        let id = key(uuid)?;
        let mut seen = 0;
        for (k, n) in primary.iter().filter(|(k, _)| k[..16] == id) {
            seen += 1;
            need(number(&k[16..])? == seen, "BASE")?;
            let row = data.read(s, n * 629, 597)?;
            verify_row(&row, &id, seen, scope.root_uuid)?;
            if seen == 1 {
                baseline.extend_from_slice(&row);
            }
            checked += 1;
        }
        need(seen == revision, "REVISION")?;
    }

    let members = if actual.is_empty() {
        vec![]
    } else {
        vec![scope.module]
    };
    let content = if max == 2 {
        external(s, scope)?
    } else {
        Value::Null
    };
    Ok(
        json!({"version":max,"versionRecordSha256":version_hash,"baseHistorySha256":hash(&baseline),"newVersionMembers":members,"historyRows":checked,
 "authorAndCommentVerified":max==2,"content":content,"read":s.verify()?}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    const MODULE: &str = "12345678-9abc-def0-1122-334455667788";
    const DOCUMENT: &str = "87654321-1234-5678-9876-123456789abc";
    const ROOT: &str = "99887766-0000-1111-2222-334455667788";
    #[test]
    fn rejects_extra_member_disagreement_and_revision_drift() {
        let one = [16, 0, 0, 0, 0, 16];
        let two = [16, 0, 0, 0, 0, 32];
        let module = key(MODULE).unwrap();
        let doc = key(DOCUMENT).unwrap();
        let entry = |id: Id, v: [u8; 6], row: usize| {
            let mut b = [0; 22];
            b[..16].copy_from_slice(&id);
            b[16..].copy_from_slice(&v);
            (b, row)
        };
        let mut main = vec![
            entry(doc, one, 1),
            entry(module, one, 2),
            entry(module, two, 3),
        ];
        let mut versions = vec![(one, 1), (one, 2), (two, 3)];
        assert!(reconcile(&main, &versions, 2, &[module]).is_ok());
        assert!(reconcile(&main, &versions, 1, &[]).is_err());
        assert_eq!(reconcile(&main, &versions, 2, &[doc]), Err("MEMBERSHIP"));
        assert_eq!(
            reconcile(&main, &versions, 2, &[module, doc]),
            Err("MEMBERSHIP")
        );
        versions[2].0 = one;
        assert_eq!(reconcile(&main, &versions, 2, &[module]), Err("DISAGREE"));
        versions[2].0 = two;
        versions.push((two, 4));
        assert_eq!(
            reconcile(&main, &versions, 2, &[module]),
            Err("EXTRA_INDEX")
        );
        main.push(entry(doc, two, 4));
        main.sort();
        assert_eq!(reconcile(&main, &versions, 2, &[module]), Err("MEMBERSHIP"));
        assert!(reconcile(&main, &versions, 2, &[module, doc]).is_ok());
        let mut row = [0; 597];
        row[1..17].copy_from_slice(&module);
        row[17..23].copy_from_slice(&two);
        row[23..29].copy_from_slice(&two);
        row[29] = 1;
        row[45..61].copy_from_slice(&key(ROOT).unwrap());
        assert!(verify_row(&row, &module, 2, ROOT).is_ok());
        for off in [0, 1, 17, 23, 29, 45, 596] {
            let mut bad = row;
            bad[off] ^= 1;
            assert!(verify_row(&bad, &module, 2, ROOT).is_err());
        }
    }
}
