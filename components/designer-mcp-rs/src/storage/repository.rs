//! Small, sealed two-user repositories. Action paths require both files exclusive.
use super::*;
use crate::{profile::uuid, repository::Target};
type Id = [u8; 16];
pub(crate) mod history;
pub(crate) mod catalog;
pub(crate) mod descriptor;

fn key(text: &str) -> Check<Id> {
    need(uuid(text), "REPOSITORY_UUID")?;
    let mut id = u128::from_str_radix(&text.replace('-', ""), 16)
        .map_err(|_| "REPOSITORY_UUID")?
        .to_be_bytes();
    id[..4].reverse();
    id[4..6].reverse();
    id[6..8].reverse();
    Ok(id)
}

fn binding(raw: &[u8]) -> Check<(Id, Id)> {
    let body = raw
        .strip_prefix(b"\xef\xbb\xbf{0,")
        .and_then(|b| b.strip_suffix(b"}"))
        .ok_or("REPOSITORY_LINK")?;
    let (depot, actor) = std::str::from_utf8(body)
        .ok()
        .and_then(|s| s.split_once(','))
        .ok_or("REPOSITORY_LINK")?;
    need(depot != actor, "REPOSITORY_LINK")?;
    Ok((key(depot)?, key(actor)?))
}

fn linked<R: Read + Seek>(s: &mut Source<R>) -> Check<(Id, Id)> {
    let files = Config::table(s, "FILES", "BYNAMENO_FILES")?;
    let row = files
        .record(s, "depot.nfo", true)?
        .ok_or("REPOSITORY_LINK")?;
    let block = word(&row, 287, 4)?;
    need(block != 0 && word(&row, 291, 4)? == 80, "REPOSITORY_LINK")?;
    let data = files.blobs.read(s, block * 256, 86)?;
    need(data[..6] == [0, 0, 0, 0, 80, 0], "REPOSITORY_LINK")?;
    binding(&data[6..])
}

fn table<R: Read + Seek>(
    s: &mut Source<R>,
    name: &str,
    fields: Value,
    indexes: Value,
) -> Check<[usize; 3]> {
    let t = descriptor(s, name)?;
    need(
        t.as_array().is_some_and(|v| v.len() == 6)
            && t[0] == name
            && t[1] == 0
            && t[2] == fields
            && t[3] == indexes
            && t[4] == json!(["Recordlock", "0"]),
        "REPOSITORY_SCHEMA",
    )?;
    let files = &t[5];
    let p = |i: usize| {
        files[i]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(|n| n as usize)
            .ok_or("REPOSITORY_PAGE")
    };
    let pages = [p(1)?, p(2)?, p(3)?];
    let [a, b, c] = pages;
    need(
        *files == json!(["Files", a, b, c])
            && a > 2
            && match name {
                "DEPOT" => b == 0 && c == 0,
                "USERS" | "VERSIONS" | "HISTORY" | "EXTERNALS" => {
                    b > 2 && c > 2 && a != b && a != c && b != c
                }
                "OBJECTS" => b == 0 && c > 2 && a != c,
                _ => false,
            },
        "REPOSITORY_PAGES",
    )?;
    Ok(pages)
}

fn pk<R: Read + Seek>(s: &mut Source<R>, page: usize) -> Check<Entries<16>> {
    let index = View::new(s, page)?;
    let size = s.page;
    need(index.len % size == 0, "REPOSITORY_LENGTH")?;
    let start = word(&index.read(s, 4, 4)?, 0, 4)?;
    need(start > 0, "REPOSITORY_INDEX")?;
    let header = index.read(s, start * size, 6)?;
    let first = word(&header, 0, 4)?;
    need(
        first > 0 && first != start && word(&header, 4, 2)? == 16,
        "REPOSITORY_KEY",
    )?;
    let leaf = index.read(s, first * size, size)?;
    need(
        word(&leaf, 0, 2)? == 3 && leaf[4..12] == [255; 8],
        "REPOSITORY_SINGLE_LEAF",
    )?;
    entries(&leaf)
}

fn check_binding(rows: &Entries<17>, bound: Id, user: usize) -> Check<()> {
    let mut key = [1u8; 17];
    key[1..].copy_from_slice(&bound);
    let mut matches = rows.iter().filter(|(k, _)| *k == key);
    need(
        matches.next().is_some_and(|(_, row)| *row == user) && matches.next().is_none(),
        "REPOSITORY_BINDING_INDEX",
    )
}

fn principal<R: Read + Seek>(
    s: &mut Source<R>,
    depot: Id,
    root: Id,
    bound: Id,
    pin: &str,
    login: Option<&str>,
    unbound_peer: Option<&str>,
    require_binding_index: bool,
) -> Check<(Id, Id)> {
    let [page, ..] = table(
        s,
        "DEPOT",
        json!([
            "Fields",
            ["DEPOTID", "B", 0, 16, 0, "CS"],
            ["ROOTOBJID", "B", 0, 16, 0, "CS"],
            ["CREATEDATE", "DT", 0, 0, 0, "CS"],
            ["DEPOTVER", "B", 0, 8, 0, "CS"],
            ["COMPATIBILITYMODE", "N", 0, 10, 0, "CS"]
        ]),
        json!(["Indexes"]),
    )?;
    let header = View::new(s, page)?;
    need(
        header.len == 108
            && header.read(s, 0, 1)? == [1]
            && header.read(s, 54, 1)? == [0]
            && header.read(s, 55, 16)? == depot
            && header.read(s, 71, 16)? == root,
        "REPOSITORY_DEPOT",
    )?;
    let [rows, _, index] = table(
        s,
        "USERS",
        json!([
            "Fields",
            ["USERID", "B", 0, 16, 0, "CS"],
            ["NAME", "NVC", 0, 256, 0, "CI"],
            ["PASSWORD", "NC", 0, 32, 0, "CI"],
            ["REMOVED", "L", 0, 0, 0, "CS"],
            ["BINDID", "B", 1, 16, 0, "CS"],
            ["BINDSTRING", "NT", 1, 0, 0, "CI"],
            ["RIGHTS", "B", 0, 4, 0, "CS"]
        ]),
        json!([
            "Indexes",
            ["PK", 0, ["USERID", 16]],
            ["NAME", 0, ["NAME", 256]],
            ["BINDID", 0, ["BINDID", 16]]
        ]),
    )?;
    let data = View::new(s, rows)?;
    let actors = pk(s, index)?;
    need(
        data.len == 3 * 626
            && actors.len() == 2
            && matches!((actors[0].1, actors[1].1), (1, 2) | (2, 1)),
        "REPOSITORY_USERS",
    )?;
    let mut selected = None;
    for (i, (id, num)) in actors.iter().enumerate() {
        let at = num * 626;
        // Never read password fields or connection strings. Writes also
        // verify the bound user's login, separately from the USERID pin.
        // Only the read-only editor observer may expect a specific unused
        // second account. Ordinary inspections and writes require both links.
        let unused = unbound_peer.is_some_and(|peer| hash(id) == peer);
        need(
            *id != [0; 16]
                && data.read(s, at, 1)? == [0]
                && data.read(s, at + 1, 16)? == *id
                && data.read(s, at + 595, 2)? == [0, u8::from(!unused)],
            "REPOSITORY_USER",
        )?;
        let link = data.read(s, at + 597, 16)?;
        if unused {
            need(link == [0; 16], "REPOSITORY_PEER")?;
            continue;
        }
        need(link != [0; 16], "REPOSITORY_UNBOUND")?;
        if link == bound {
            need(selected.replace(i).is_none(), "REPOSITORY_AMBIGUOUS")?;
        }
    }
    let i = selected.ok_or("REPOSITORY_UNBOUND")?;
    need(hash(&actors[i].0) == pin, "REPOSITORY_ACTOR")?;
    if require_binding_index {
        let ix = View::new(s, index)?;
        let leaf = history::leaf(s, &ix, 3, 17)?;
        check_binding(&entries::<17>(&leaf)?, bound, actors[i].1)?;
    }
    if let Some(expected) = login {
        let at = actors[i].1 * 626 + 17;
        let len = word(&data.read(s, at, 2)?, 0, 2)?;
        need(
            (1..=256).contains(&len) && utf16(&data.read(s, at + 2, len * 2)?)? == expected,
            "REPOSITORY_LOGIN",
        )?;
    }
    Ok((actors[i].0, actors[1 - i].0))
}

fn decode(row: &[u8], target: &Target, actors: (Id, Id)) -> Check<&'static str> {
    need(
        row.len() == 66
            && row[0] == 0
            && row[1..17] == key(&target.object_uuid)?
            && row[17..33] == key(&target.class_uuid)?,
        "REPOSITORY_IDENTITY",
    )?;
    let packed = row[33..39]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    need(
        packed.starts_with('1')
            && packed.ends_with('0')
            && packed.bytes().all(|b| b.is_ascii_digit()),
        "REPOSITORY_VERSION",
    )?;
    let version = packed[1..11]
        .parse::<u64>()
        .map_err(|_| "REPOSITORY_VERSION")?;
    need(version > 0 && version == target.version, "REPOSITORY_DRIFT")?;
    Ok(match (&row[39..42], row[58]) {
        ([0, 0, 0] | [1, 0, 0], 0) if row[42..58] == [0; 16] => "free",
        ([1, 1, 1], 1) if row[42..58] == actors.0 => "owned",
        ([1, 1, 1], 1) if row[42..58] == actors.1 => "foreign",
        _ => return Err("REPOSITORY_OWNER"),
    })
}

pub(crate) fn inspect<R: Read + Seek>(
    db: &mut R,
    repo: &mut R,
    root: &str,
    actor: &str,
    target: &Target,
    login: Option<&str>,
) -> Check<Value> {
    let mut client = Source::new(db)?;
    let mut s = Source::new(repo)?;
    let (depot, bound) = linked(&mut client)?;
    let actors = principal(&mut s, depot, key(root)?, bound, actor, login, None, false)?;
    let row = selected_record(&mut s, target)?;
    let state = decode(&row, target, actors)?;
    let db_read = client.verify()?;
    let repo_read = s.verify()?;
    let mut result = json!({"objectUuid":target.object_uuid,"classUuid":target.class_uuid,"version":target.version,"capture":state,"actorVerified":true,"writeAuthorized":false,"automaticRetry":false,"resultKnown":true,"resourcesReleased":true,"databaseRead":db_read,"repositoryRead":repo_read});
    // Include the complete revision record (including revision time) in the
    // guarded action evidence. Do not expose user IDs or timestamps.
    if login.is_some() {
        result["recordSha256"] = hash(&row).into();
    }
    Ok(result)
}

fn object_index<R: Read + Seek>(s: &mut Source<R>) -> Check<(View, Entries<16>)> {
    let [rows, _, index] = table(
        s,
        "OBJECTS",
        json!([
            "Fields",
            ["OBJID", "B", 0, 16, 0, "CS"],
            ["CLASSID", "B", 0, 16, 0, "CS"],
            ["SELFVERNUM", "N", 0, 10, 0, "CS"],
            ["REVISED", "L", 1, 0, 0, "CS"],
            ["REVISORID", "B", 1, 16, 0, "CS"],
            ["REVISEDATE", "DT", 1, 0, 0, "CS"]
        ]),
        json!([
            "Indexes",
            ["PK", 0, ["OBJID", 16]],
            ["CLASSID", 0, ["CLASSID", 16]]
        ]),
    )?;
    let data = View::new(s, rows)?;
    need(data.len % 66 == 0, "REPOSITORY_LENGTH")?;
    Ok((data, pk(s, index)?))
}

fn selected_record<R: Read + Seek>(s: &mut Source<R>, target: &Target) -> Check<Vec<u8>> {
    let (data, items) = object_index(s)?;
    let i = items
        .binary_search_by_key(&key(&target.object_uuid)?, |x| x.0)
        .map_err(|_| "REPOSITORY_MISSING")?;
    data.read(s, items[i].1 * 66, 66)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Binding {
    depot_uuid: String,
    root_uuid: String,
    binding_uuid: String,
    actor_sha256: String,
    peer_sha256: String,
    peer_bound: bool,
    login: String,
}

fn stamped(row: &[u8], state: &str) -> Check<()> {
    let stamp = &row[59..66];
    need(
        if state == "free" {
            stamp == [0; 7]
        } else {
            stamp.iter().all(|b| b >> 4 <= 9 && b & 15 <= 9)
                && stamp[..2] != [0; 2]
                && (1..=0x12).contains(&stamp[2])
                && (1..=0x31).contains(&stamp[3])
                && stamp[4] <= 0x23 && stamp[5] <= 0x59 && stamp[6] <= 0x59
        },
        "REPOSITORY_STAMP",
    )
}

impl Binding {
    // Called with an exclusive database handle only before launch or after exit.
    pub(crate) fn confirm_client<R: Read + Seek>(&self, db: &mut R) -> Check<Value> {
        let mut client = Source::new(db)?;
        need(
            linked(&mut client)? == (key(&self.depot_uuid)?, key(&self.binding_uuid)?),
            "EDITOR_REPOSITORY_BINDING",
        )?;
        client.verify()
    }

    pub(crate) fn observe<R: Read + Seek>(&self, repo: &mut R, target: &Target) -> Check<Value> {
        let depot = key(&self.depot_uuid)?;
        let root = key(&self.root_uuid)?;
        let bound = key(&self.binding_uuid)?;
        need(
            depot != bound && root != depot && root != bound
                && self.actor_sha256 != self.peer_sha256 && !self.login.is_empty()
                && key(&target.object_uuid)? != root,
            "EDITOR_REPOSITORY_SCOPE",
        )?;
        let mut s = Source::new(repo)?;
        let actors = principal(
            &mut s, depot, root, bound, &self.actor_sha256, Some(&self.login),
            (!self.peer_bound).then_some(self.peer_sha256.as_str()),
            true,
        )?;
        need(hash(&actors.1) == self.peer_sha256, "REPOSITORY_PEER")?;
        let row = selected_record(&mut s, target)?;
        let state = decode(&row, target, actors)?;
        need(state != "foreign" || self.peer_bound, "REPOSITORY_PEER")?;
        stamped(&row, state)?;
        let receipt = s.verify()?;
        Ok(json!({
            "capture":state,"objectUuid":target.object_uuid,"classUuid":target.class_uuid,
            "version":target.version,"recordSha256":hash(&row),"repositoryRead":receipt,
            "writeAuthorized":false,"automaticRetry":false
        }))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn binding_index_must_name_the_same_single_row_as_the_primary_key() {
        let mut key = [2; 17];
        key[0] = 1;
        super::check_binding(&vec![(key, 1)], [2; 16], 1).unwrap();
        for rows in [vec![], vec![(key, 2)], vec![(key, 1), (key, 2)]] {
            assert!(super::check_binding(&rows, [2; 16], 1).is_err());
        }
        key[0] = 0;
        assert!(super::check_binding(&vec![(key, 1)], [2; 16], 1).is_err());
    }
    #[test]
    fn observation_requires_consistent_revision_time() {
        let mut row = [0; 66];
        assert!(super::stamped(&row, "free").is_ok());
        assert!(super::stamped(&row, "owned").is_err());
        row[59..].copy_from_slice(&[0x20, 0x26, 0x12, 0x31, 0x23, 0x59, 0x59]);
        assert!(super::stamped(&row, "owned").is_ok());
        assert!(super::stamped(&row, "free").is_err());
        for (i, v) in [(0, 0xab), (2, 0), (3, 0x32), (4, 0x24), (5, 0x60), (6, 0x5c)] {
            let mut bad = row;
            bad[i + 59] = v;
            assert!(super::stamped(&bad, "foreign").is_err());
        }
    }
    use super::*;
    const A: &str = "12345678-9abc-def0-1122-334455667788";
    const B: &str = "87654321-1234-5678-9876-123456789abc";
    #[test]
    fn binding_requires_two_exact_distinct_guids() {
        let record = |a: &str, b: &str| format!("\u{feff}{{0,{a},{b}}}");
        let ok = record(A, B);
        assert_eq!(
            binding(ok.as_bytes()),
            Ok((key(A).unwrap(), key(B).unwrap()))
        );
        for invalid in [
            record(A, A),
            record(A, ""),
            record(&A.to_uppercase(), B),
            format!("{ok}\n"),
        ] {
            assert!(binding(invalid.as_bytes()).is_err());
        }
    }
    #[test]
    fn inconsistent_capture_is_never_free_or_owned() {
        let target = Target {
            object_uuid: A.into(),
            class_uuid: B.into(),
            version: 1,
        };
        let actors = ([1; 16], [2; 16]);
        let mut row = [0; 66];
        row[1..17].copy_from_slice(&key(A).unwrap());
        row[17..33].copy_from_slice(&key(B).unwrap());
        row[33] = 16;
        row[38] = 16;
        assert_eq!(decode(&row, &target, actors), Ok("free"));
        for offset in [0, 1, 17, 33, 38, 39, 40, 41, 42, 58] {
            let mut bad = row;
            bad[offset] ^= 15;
            assert!(decode(&bad, &target, actors).is_err());
        }
        row[39..42].fill(1);
        row[58] = 1;
        for (id, state) in [
            (0, Err("REPOSITORY_OWNER")),
            (1, Ok("owned")),
            (2, Ok("foreign")),
            (3, Err("REPOSITORY_OWNER")),
        ] {
            row[42..58].fill(id);
            assert_eq!(decode(&row, &target, actors), state);
        }
        row[38] = 32;
        assert_eq!(decode(&row, &target, actors), Err("REPOSITORY_DRIFT"));
    }
}
