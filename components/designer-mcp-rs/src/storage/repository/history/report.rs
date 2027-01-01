//! Exact membership of the latest version in a two-user exercise.
//! V2 registers a report with two templates. V3 adds its managed form.
//! Read only selected rows. No XML equivalence, capture or write authority.
use super::*;

const CONFIG: &str = "cf4abeab-37b2-11d4-940f-008048da11f9";
pub(crate) const REPORT: &str = "631b75a0-29e2-11d6-a3c7-0050bae0a776";
const TEMPLATE: &str = "3daea016-69b7-4ed4-9453-127911372fe6";
pub(crate) const FORM: &str = "a3b368c0-29e2-11d6-a3c7-0050bae0a776";
const SCOPE: &str = "REPORT_HISTORY_SCOPE";

pub(crate) struct Request<'a> {
    pub paired: Option<&'a VerifiedPeer>,
    pub compared: Option<&'a str>,
    pub objects: &'a Path,
    pub hashes: &'a BTreeMap<String, String>,
    pub pins: Option<&'a BTreeMap<String, String>>,
    pub version: u64,
    pub members: &'a BTreeMap<String, String>,
    pub root: &'a str,
    pub actor: &'a str,
    pub peer: &'a str,
    pub comment: &'a str,
}

// A peer is accepted only with an independent, exclusively held FileDB.
// Its saved configuration must still match the exact version 2 receipt.
pub(crate) struct VerifiedPeer {
    depot: Id,
    bound: Id,
    pub read: Value,
    pub marker: Option<String>,
}

pub(crate) fn verify_peer<R: Read + Seek>(
    db: &mut R, root: &str, members: &BTreeMap<String,String>, mut pins: BTreeMap<String,String>,
    updated: Option<&BTreeMap<String,String>>,
) -> Check<VerifiedPeer> {
    const ERROR: &str = "REPORT_PEER_BASELINE";
    let mut s = Source::new(db)?;
    let (depot,bound) = linked(&mut s)?;
    let main = Config::table(&mut s,"CONFIGSAVE","BYNAMENO_CONFIGSAVE")?;
    let applied = Config::open(&mut s)?;
    for table in [&main,&applied] {
        need(table.record(&mut s,"DynamicallyUpdated",false)?.is_none(),"CONFIG_DYNAMIC_UPDATE_UNSUPPORTED")?;
    }
    let report = members.iter().find(|(k,_)| k.split('.').count()==2).ok_or(SCOPE)?.1;
    let form = members.iter().find(|(k,_)| k.split('.').count()==4).ok_or(SCOPE)?.1;
    need(pins.len()==7 && pins.contains_key(root) && pins.contains_key(report)
        && pins.contains_key(&format!("{report}.0")), ERROR)?;
    let raw = main.inflate(&mut s,"root",256)?;
    let marker = if let Some(new) = updated {
        check_saved_names(&main.names,form,true)?;
        need(new.len()==4 && [report,form].iter().all(|id|
            new.contains_key(*id) && new.contains_key(&format!("{id}.0"))), ERROR)?;
        pins.extend(new.clone());
        need(pins.len()==9,ERROR)?;
        Some(received_root(&raw,root)?)
    } else {
        let prefix = Config::name_prefix(form)?;
        need(!main.names.iter().any(|(k,_)|k.starts_with(&prefix)), ERROR)?;
        need(raw == format!("\u{feff}{{2,{root},}}").as_bytes(), "REPORT_SAVED_ROOT")?;
        None
    };
    check_saved_names(&main.names,report,true)?;
    for (name,pin) in &pins {
        need(hash(&main.inflate(&mut s,name,65536)?) == *pin, ERROR)?;
    }
    Ok(VerifiedPeer {depot,bound,read:s.verify()?,marker})
}

fn clients<R: Read + Seek>(s:&mut Source<R>, q:&Request<'_>, depot:Id, bound:Id) -> Check<(Id,Id)> {
    let root = key(q.root)?;
    let actors = if let Some(peer) = q.paired {
        need(q.version == 3 && peer.depot == depot && peer.bound != bound, "REPOSITORY_PEER")?;
        let owner = principal(s,depot,root,bound,q.actor,Some("FixtureOwner"),None,true)?;
        let other = principal(s,depot,root,peer.bound,q.peer,Some("FixturePeer"),None,true)?;
        need(other == (owner.1,owner.0), "REPOSITORY_PEER")?;
        owner
    } else {
        principal(s,depot,root,bound,q.actor,None,Some(q.peer),true)?
    };
    need(hash(&actors.1) == q.peer, "REPOSITORY_PEER")?;
    Ok(actors)
}

struct Member<'a> {
    selector: &'a str,
    uuid: &'a str,
    class: &'static str,
    parent: Id,
    revision: u64,
}

fn select<'a>(q: &'a Request<'_>) -> Check<Vec<Member<'a>>> {
    let top = q.version == 2;
    let root = key(q.root)?;
    need(matches!(q.version, 2 | 3) && root != [0;16]
        && q.members.len() == if top { 4 } else { 2 }, SCOPE)?;
    let mut reports = q.members.iter().filter(|(k, _)| {
        k.starts_with("Report.") && k.split('.').count() == 2
    });
    let (selector, uuid) = reports.next().ok_or(SCOPE)?;
    let report = key(uuid)?;
    need(reports.next().is_none() && report != root && report != [0;16]
        && !selector.ends_with('.'), SCOPE)?;
    let mut result = vec![Member { selector, uuid, class: REPORT, parent: root,
        revision: if top { 1 } else { 2 } }];
    let mut ids = BTreeSet::from([root, report]);
    if top {
        let config = q.members.get("Configuration").ok_or(SCOPE)?;
        need(config == q.root, SCOPE)?;
        result.push(Member { selector: "Configuration", uuid: config, class: CONFIG,
            parent: [0;16], revision: 2 });
    }
    let prefix = format!("{selector}.{}.", if top { "Template" } else { "Form" });
    for (name, id) in q.members {
        if name == selector || top && name == "Configuration" {
            continue;
        }
        let suffix = name.strip_prefix(&prefix).ok_or(SCOPE)?;
        let bytes = key(id)?;
        need(!suffix.is_empty() && !suffix.contains('.') && bytes != [0;16]
            && ids.insert(bytes), SCOPE)?;
        result.push(Member { selector: name, uuid: id, class: if top { TEMPLATE } else { FORM },
            parent: report, revision: 1 });
    }
    Ok(result)
}

pub(crate) struct ReviewedResources {
    pub initial: String,
    pub committed: String,
    pub layout_changed: bool,
}

pub(crate) struct FormRead<'a> {
    pub pair: crate::storage::SavedPair<'a>,
    pub reviewed: Option<ReviewedResources>,
}

impl FormRead<'_> {
    // A layout-only plan may have identical BSL in both revisions. Only
    // independent matches of the entire original and committed resources
    // can establish that the reviewed form actually changed.
    fn verify(&self, original_module:&[u8], next:&str, old:&[u8], current:&[u8]) -> Check<()> {
        let pair=&self.pair;
        let different_text=pair.applied!=pair.saved;
        let distinct=match &self.reviewed {
            None => different_text,
            Some(pins) => (different_text || pins.layout_changed)
                && pins.initial!=pins.committed
                && hash(old)==pins.initial && hash(current)==pins.committed,
        };
        need(hash(original_module)==pair.applied && pair.saved==next && distinct, "SAVED_PAIR_DRIFT")
    }
}

#[test]
fn unchanged_text_requires_two_distinct_reviewed_resources_and_a_layout_edit() {
    let digest=hash(b"same text");
    let other=hash(b"other text");
    let mut grant=FormRead {
        pair:crate::storage::SavedPair{main:true,applied:&digest,saved:&digest,already_read:0},
        reviewed:None,
    };
    let check=|g:&FormRead<'_>| g.verify(b"same text",&digest,b"old form",b"new form");
    assert_eq!(check(&grant),Err("SAVED_PAIR_DRIFT"));
    grant.reviewed=Some(ReviewedResources{initial:hash(b"old form"),
        committed:hash(b"new form"),layout_changed:false});
    assert!(check(&grant).is_err());
    grant.reviewed.as_mut().unwrap().layout_changed=true;
    for main in [false,true] {
        grant.pair.main=main;
        check(&grant).unwrap();
        assert!(grant.verify(b"changed",&digest,b"old form",b"new form").is_err());
        assert!(grant.verify(b"same text",&other,b"old form",b"new form").is_err());
        assert!(grant.verify(b"same text",&digest,b"wrong",b"new form").is_err());
        assert!(grant.verify(b"same text",&digest,b"old form",b"wrong").is_err());
    }
    grant.reviewed.as_mut().unwrap().committed=hash(b"old form");
    assert!(grant.verify(b"same text",&digest,b"old form",b"old form").is_err());
    grant.pair.saved=&other;
    assert!(grant.verify(b"same text",&other,b"old form",b"new form").is_err());
    grant.reviewed=None;
    grant.verify(b"same text",&other,b"old form",b"new form").unwrap();
}

// An existing form advances alone from revision 1 to 2. Unlike adding a
// new form, neither the report nor the configuration root gets a revision.
pub(crate) fn existing_form<R: Read + Seek>(
    db: &mut R, repo: &mut R, max: u64, scope: &Scope, report: &str, form: &str,
    pack: &[String;2], source: Option<FormRead<'_>>,
) -> Check<(Value, Option<Value>)> {
    need(source.is_none() || max == 2, SCOPE)?;
    let mut selected = None;
    need(max == 1 || (max == 2 && !scope.comment.is_empty() && !scope.next.is_empty()), SCOPE)?;
    let mut s = Source::new(repo)?;
    let head = version(&mut s,max,scope.actor,&hash(scope.comment.as_bytes()),None)?;
    let expected = if max==2 {vec![key(scope.module)?]} else {vec![]};
    let (data,index,_) = members(&mut s,max,expected)?;
    let parent = Member {selector:report,uuid:scope.document,class:REPORT,
        parent:key(scope.root_uuid)?,revision:1};
    let child = Member {selector:form,uuid:scope.module,class:FORM,
        parent:key(scope.document)?,revision:max};
    let mut base = Vec::new();
    let mut original = None;
    for member in [&parent,&child] {
        let id = key(member.uuid)?;
        let mut revision = 0;
        for (k,n) in index.iter().filter(|(k,_)| k[..16]==id) {
            revision += 1;
            need(revision<=member.revision && number(&k[16..])?==revision, "REPORT_HISTORY_SEQUENCE")?;
            let row = data.read(&mut s,n*629,597)?;
            check_row(&row,member,revision,revision)?;
            if revision==1 {base.extend_from_slice(&row);}
            if member.class==FORM {
                let trailer=data.read(&mut s,n*629+597,32)?;
                let address=descriptor_address(&trailer)?;
                if revision==1 { original=Some(address.to_vec()); }
                else { need(original.as_deref()==Some(address), "REPORT_DESCRIPTOR_DRIFT")?; }
            }
        }
        need(revision==member.revision, "REPORT_HISTORY_REVISION")?;
    }
    let objects = scope.root.join("fixture-repository/data/objects");
    let address=original.ok_or(SCOPE)?;
    let descriptor=inflate_external(&archive(&objects,pack,&address)?)?;
    let content = if max==2 {
        let mut client = Source::new(db)?;
        let mut resources = Resources::open(&mut client,scope.root_uuid)?;
        check_saved_names(&resources.main.names,child.uuid,true)?;
        let saved=resources.main.inflate(&mut client,child.uuid,65536)?;
        resources.hashes.insert(child.uuid.into(),compare(&saved,&descriptor)?);
        let ext = external_index(&mut s)?;
        need(ext.data.len % 327 == 0, "REPORT_EXTERNAL_INDEX")?;
        let row = external_row(&ext.by_id,&ext.by_ext,ext.data.len/327,&child,max)?.ok_or(SCOPE)?;
        let payload = read_external(&mut s,&ext.data,row,child.uuid,max,&objects)?;
        let stored = resources.verify(&mut client,&format!("{}.0",child.uuid),payload)?;
        let text = module_bytes(FORM,&stored)?;
        need(hash(&text)==scope.next, "REPOSITORY_MODULE_DRIFT")?;
        // Saved sessions independently verify the old applied form against
        // revision one. A matching module alone cannot authenticate its layout.
        let mut applied = None;
        if let Some(grant) = &source {
            let first = external_row(&ext.by_id,&ext.by_ext,ext.data.len/327,&child,1)?.ok_or(SCOPE)?;
            let original = external_address(&mut s,&ext.data,first,child.uuid,1)?;
            let payload = archive(&objects,pack,&original)?;
            let old = inflate_external(&payload)?;
            let table = Config::open(&mut client)?;
            check_saved_names(&table.names,child.uuid,true)?;
            let marker = format!("\u{feff}{{2,{},}}",scope.root_uuid);
            need(table.inflate(&mut client,"root",128)? == marker.as_bytes(),"REPORT_SAVED_ROOT")?;
            compare(&table.inflate(&mut client,child.uuid,65536)?, &descriptor)?;
            compare(&table.inflate(&mut client,&format!("{}.0",child.uuid),65536)?, &old)?;
            let original_text = module_bytes(FORM,&old)?;
            grant.verify(&original_text,scope.next,&old,&stored)?;
            need(archive(&objects,pack,&original)? == payload, PACK)?;
            applied = Some(original_text);
        }
        resources.finish(None)?;
        let read = client.verify()?;
        if let Some(grant) = source {
            let bytes = if grant.pair.main { text.as_slice() } else { applied.as_deref().ok_or(SCOPE)? };
            selected = Some(crate::storage::saved_reply(bytes, &read, &grant.pair)?);
        }
        // Physical read counts can vary with packing and are not part of
        // the immutable content digest.
        need(read["physicalBytesRead"].as_u64().is_some_and(|b|b<=1048576),SCOPE)?;
        json!({"storedModuleSha256":hash(&text),"textBytes":text.len(),
            "savedResourcesCompared":true,"savedResources":resources.hashes})
    } else {Value::Null};
    need(inflate_external(&archive(&objects,pack,&address)?)?==descriptor,PACK)?;
    let ids = if max==2 {vec![scope.module]} else {vec![]};
    Ok((json!({"version":max,"versionRecordSha256":head,"baseHistorySha256":hash(&base),
        "newVersionMembers":ids,"historyRows":max+1,"parentUuid":scope.document,
        "authorAndCommentVerified":max==2,"content":content,"read":s.verify()?}), selected))
}

fn check_row(row: &[u8], m: &Member<'_>, v: u64, revision: u64) -> Check<()> {
    need(
        row.len() == 597 && row[0] == 0 && row[1..17] == key(m.uuid)?
            && number(&row[17..23])? == v && number(&row[23..29])? == revision
            && row[29..45] != [0;16] && row[45..61] == m.parent && row[596] == 0,
        "REPORT_HISTORY_ROW",
    )?;
    let n = word(row, 78, 2)?;
    need((1..=256).contains(&n), "REPORT_HISTORY_NAME")?;
    let name = utf16(&row[80..80+2*n])?;
    need(m.class == CONFIG || Some(name.as_str()) == m.selector.rsplit('.').next(),
        "REPORT_HISTORY_NAME")
}

// The supported repository stores descriptors and external parts out of line.
// Only the latest descriptor has to match Main. The older ones prove lineage.
fn descriptor_address(trailer: &[u8]) -> Check<&[u8]> {
    need(trailer.len() == 32 && trailer[..12] == [1,1,0,0,0,0,0,0,0,0,0,1]
        && trailer[12..] != [0;20], "REPORT_DESCRIPTOR_STORAGE")?;
    Ok(&trailer[12..])
}

// Restrict both index projections to one member and version. Technical
// resources belonging to other objects are outside this comparison.
fn external_row(
    primary: &[([u8;22],usize)], secondary: &[([u8;408],usize)],
    rows: usize, m: &Member<'_>, v: u64,
) -> Check<Option<usize>> {
    const BAD: &str = "REPORT_EXTERNAL_INDEX";
    let id = key(m.uuid)?;
    let mut left = None;
    let mut right = None;
    for (record,n) in primary {
        if record[..16] == id && number(&record[16..])? == v {
            need(*n > 0 && *n < rows && left.replace(*n).is_none(), BAD)?;
        }
    }
    for (record,n) in secondary {
        if record[..16] == id && number(&record[16..22])? == v {
            let name = format!("{}.0",m.uuid);
            let mut expected = Config::name_prefix(&name)?;
            expected.extend([1, (name.len()+4) as u8]);
            expected.resize(386,0);
            need(record[22..] == expected && right.replace(*n).is_none(), BAD)?;
        }
    }
    need(left == right && left.is_some() == (m.class != CONFIG), BAD)?;
    Ok(left)
}

// After a targeted Get the peer's saved root carries an opaque trailer.
// Check its exact wire format and bind both post-Get observations to it.
// No other client, table or phase accepts this representation.
fn received_root(raw: &[u8], root: &str) -> Check<String> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    const ERROR: &str = "REPORT_RECEIVED_ROOT";
    let prefix = format!("\u{feff}{{2,{root},");
    let field = std::str::from_utf8(raw).map_err(|_| ERROR)?
        .strip_prefix(&prefix).and_then(|v| v.strip_suffix('}')).ok_or(ERROR)?;
    let (a, b) = field.split_once("\r\r\n").ok_or(ERROR)?;
    need(a.len() == 64 && b.len() == 24, ERROR)?;
    let encoded = [a, b].concat();
    let data = STANDARD.decode(&encoded).map_err(|_| ERROR)?;
    need(data.len() == 64 && STANDARD.encode(data) == encoded, ERROR)?;
    Ok(hash(raw))
}

#[cfg(test)]
#[test]
fn received_marker_checks_the_exact_root_and_canonical_payload() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let encoded = STANDARD.encode([42; 64]);
    let (a, b) = encoded.split_at(64);
    let ok = format!("\u{feff}{{2,root,{a}\r\r\n{b}}}");
    assert_eq!(received_root(ok.as_bytes(), "root").unwrap(), hash(ok.as_bytes()));
    assert!(received_root(ok.as_bytes(), "other").is_err());
    for bad in [ok.replace("\r\r\n", "\n"), ok.replace('=', "?"),
                ok.replace("{2,", "{1,"), ok.replace('}', ",}"), ok.replace(b, "")] {
        assert!(received_root(bad.as_bytes(), "root").is_err());
    }
}

// Read the descriptor and the complete managed resource together. A peer can
// change layout without changing the module, so source hashes alone do not suffice.
pub(crate) fn form_layers<R: Read + Seek>(file: &mut R, root: &str, id: &str, received: bool) -> Check<Value> {
    need(uuid(id) && uuid(root) && root != id, SCOPE)?;
    let mut s = Source::new(file)?;
    let mut proof = json!({});
    let body_name = format!("{id}.0");
    let marker = format!("\u{feff}{{2,{root},}}");
    for (name, index) in [("CONFIG", INDEX), ("CONFIGSAVE", "BYNAMENO_CONFIGSAVE")] {
        let table = Config::table(&mut s, name, index)?;
        need(table.record(&mut s, "DynamicallyUpdated", false)?.is_none(),
            "CONFIG_DYNAMIC_UPDATE_UNSUPPORTED")?;
        let found = table.record(&mut s, id, false)?.is_some();
        need(table.record(&mut s, &body_name, false)?.is_some() == found, "REPORT_PARTIAL_FORM")?;
        if !found {
            let prefix = Config::name_prefix(id)?;
            need(!table.names.iter().any(|(key, _)| key.starts_with(&prefix)), "REPORT_SAVED_PARTS")?;
            proof[name] = Value::Null;
            continue;
        }
        check_saved_names(&table.names, id, true)?;
        if received && name == "CONFIGSAVE" {
            let raw = table.inflate(&mut s, "root", 256)?;
            proof["rootMarkerSha256"] = received_root(&raw, root)?.into();
        } else {
            need(table.inflate(&mut s, "root", 128)? == marker.as_bytes(), "REPORT_SAVED_ROOT")?;
        }
        let descriptor = table.inflate(&mut s, id, 65536)?;
        let body = table.inflate(&mut s, &body_name, 65536)?;
        let text = module_bytes(FORM, &body)?;
        proof[name] = json!({"descriptor":hash(&descriptor),"body":hash(&body),"module":hash(&text)});
    }
    let read = s.verify()?;
    need(read["physicalBytesRead"].as_u64().is_some_and(|n| n <= 1048576), "REPOSITORY_BUDGET")?;
    Ok(proof)
}

fn check_saved_names(names: &Entries<{ KEY+8 }>, id: &str, external: bool) -> Check<()> {
    let prefix = Config::name_prefix(id)?;
    let count = names.iter().filter(|(k,_)| k.starts_with(&prefix)).count();
    // Exact row names, part numbers and contents are checked by Config::inflate.
    need(count == 1 + usize::from(external), "REPORT_SAVED_PARTS")
}

fn compare(saved: &[u8], stored: &[u8]) -> Check<String> {
    need(!saved.is_empty() && saved == stored, "REPORT_SAVED_RESOURCE_DRIFT")?;
    Ok(hash(stored))
}

struct Resources {
    main: Config,
    files: Vec<(std::path::PathBuf,Vec<u8>)>,
    hashes: BTreeMap<String,String>,
}

impl Resources {
    fn open<R: Read + Seek>(s: &mut Source<R>, root: &str) -> Check<Self> {
        let main = Config::table(s,"CONFIGSAVE","BYNAMENO_CONFIGSAVE")?;
        let applied = Config::open(s)?;
        for table in [&main,&applied] {
            need(table.record(s,"DynamicallyUpdated",false)?.is_none(),
                "CONFIG_DYNAMIC_UPDATE_UNSUPPORTED")?;
        }
        let marker = format!("\u{feff}{{2,{root},}}");
        need(main.inflate(s,"root",128)? == marker.as_bytes(), "REPORT_SAVED_ROOT")?;
        Ok(Self { main, files:Vec::new(), hashes:BTreeMap::new() })
    }

    fn verify<R: Read + Seek>(
        &mut self, s: &mut Source<R>, name: &str, payload: (Vec<u8>,std::path::PathBuf),
    ) -> Check<Vec<u8>> {
        let (packed,path) = payload;
        let stored = inflate_external(&packed)?;
        let saved = self.main.inflate(s,name,65536)?;
        let digest = compare(&saved,&stored)?;
        need(self.hashes.insert(name.to_owned(),digest).is_none(),SCOPE)?;
        self.files.push((path,packed));
        Ok(stored)
    }

    fn finish(&self, pins: Option<&BTreeMap<String,String>>) -> Check<()> {
        if let Some(expected) = pins {
            need(expected == &self.hashes, "REPORT_RESOURCE_PIN_DRIFT")?;
        }
        for (file,packed) in &self.files {
            need(profile::bounded(file,65536)? == *packed, "EXTERNAL_CHANGED")?;
        }
        Ok(())
    }
}

// The exported managed module includes the UTF-8 signature. Its embedded
// string does not. Keep line endings, whitespace and all code points intact.
fn module_bytes(class: &str, stored: &[u8]) -> Check<Vec<u8>> {
    match class {
        REPORT => resource::module(stored),
        FORM => {
            let mut out = vec![0xef, 0xbb, 0xbf];
            out.extend(resource::managed_module(stored)?);
            Ok(out)
        }
        _ => Err(SCOPE),
    }
}

fn check_module(
    member: &Member<'_>, report: &str, data: &[u8], hashes: &BTreeMap<String,String>,
) -> Check<Option<(String,String)>> {
    let path = match member.class {
        REPORT => format!("Reports/{report}/Ext/ObjectModule.bsl"),
        FORM => {
            let form = member.selector.rsplit('.').next().ok_or(SCOPE)?;
            format!("Reports/{report}/Forms/{form}/Ext/Form/Module.bsl")
        }
        TEMPLATE => return Ok(None),
        _ => return Err(SCOPE),
    };
    let digest = hash(&module_bytes(member.class,data)?);
    need(hashes.get(&path) == Some(&digest),"REPOSITORY_MODULE_DRIFT")?;
    Ok(Some((path,digest)))
}

// Check the pinned table of contents and entry boundaries. Read the selected
// entry only, never the entire pack or other object payloads.
const PACK: &str = "REPORT_PARENT_PACK";

fn archive_entry<R: Read + Seek>(source: &mut R, index: &[u8], id: &str, address: &[u8]) -> Check<Vec<u8>> {
    need(index.len() >= 108 && index[..8] == [17,34,51,68,2,0,0,0],PACK)?;
    let count=word(index,8,4)?;
    need((2..=64).contains(&count) && index.len()==52+28*count,PACK)?;
    let end=12+28*count;
    let records=&index[12..end];
    let trailer=&index[end..end+20];
    verify_address(&index[..end+20],&index[end+20..])?;
    let tag = trailer.iter().map(|b| format!("{b:02x}")).collect::<String>();
    need(tag == id,PACK)?;
    let len = source.seek(SeekFrom::End(0)).map_err(|_|PACK)?;
    need((50..=131120).contains(&len),PACK)?;
    let mut read = |offset:usize,n:usize| -> Check<Vec<u8>> {
        need(offset <= len as usize && n <= len as usize-offset,PACK)?;
        source.seek(SeekFrom::Start(offset as u64)).map_err(|_|PACK)?;
        let mut bytes = vec![0;n];
        source.read_exact(&mut bytes).map_err(|_|PACK)?;
        Ok(bytes)
    };
    let header=read(0,12)?;
    need(header[..8] == [68,51,34,17,1,0,0,0] && header[8..]==index[8..12]
        && read(len as usize-20,20)? == trailer, PACK)?;
    let mut parts=Vec::with_capacity(count);
    for row in records.chunks_exact(28) {
        parts.push((word(row,20,8)?,&row[..20]));
    }
    need(parts.windows(2).all(|p|p[0].1<p[1].1),PACK)?;
    parts.sort_by_key(|p| p.0);
    let mut cursor = 12;
    let mut selected = None;
    for (offset,hash) in parts {
        need(offset == cursor,PACK)?;
        let n = word(&read(offset,8)?,0,8)?;
        need((1..=65536).contains(&n),PACK)?;
        if hash == address {
            selected = Some(read(offset+8,n)?);
        }
        cursor += n+8;
    }
    need(cursor == len as usize-20,PACK)?;
    let bytes = selected.ok_or(PACK)?;
    verify_address(&bytes,address)?;
    Ok(bytes)
}

fn archive(objects: &Path, pack: &[String;2], address: &[u8]) -> Check<Vec<u8>> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let [id,pin] = pack;
    need(profile::hex(id,40) && profile::hex(pin,64),PACK)?;
    let base = objects.parent().ok_or(PACK)?.join("pack").join(format!("pack-{id}"));
    let index = profile::pinned(&base.with_extension("ind"),pin,52+28*64)?;
    let path = base.with_extension("pck");
    profile::local(&path)?;
    let file = OpenOptions::new().read(true).share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path).map_err(|_|"REPOSITORY_BUSY")?;
    let mut data = Vec::new();
    profile::with_held(file,|f| {
        data = archive_entry(f,&index,id,address)?;
        Ok(Value::Null)
    })?;
    Ok(data)
}

// Independent startup observations for exactly one existing object.
pub(crate) struct Baseline<'a> {
    pub registration: Option<&'a str>,
    pub pack: Option<&'a [String;2]>,
    pub capture: &'a str,
    pub head: &'a str,
    pub comment: &'a str,
    pub resources: &'a BTreeMap<String,String>,
    pub before: &'a BTreeMap<String,String>,
}

fn require_owner(row: &[u8], target: &Target, actors: (Id,Id), capture: &str) -> Check<()> {
    let state = decode(row,target,actors)?;
    need(state != "foreign", "REPOSITORY_COMMIT_FOREIGN_CAPTURE")?;
    need(state == "owned", "REPOSITORY_COMMIT_CAPTURE_REQUIRED")?;
    stamped(row,state)?;
    need(hash(row) == capture, "REPORT_CAPTURE_DRIFT")
}

fn absent_members(
    ids: &BTreeSet<Id>, objects: &Entries<16>, history: &Entries<22>,
    ext: &Entries<22>, named: &Entries<408>,
) -> Check<()> {
    let selected = |bytes:&[u8]| ids.iter().any(|id| bytes[..16] == *id);
    need(!objects.iter().any(|(k,_)| selected(k))
        && !history.iter().chain(ext).any(|(k,_)| selected(k))
        && !named.iter().any(|(k,_)| selected(k)), "REPORT_MEMBER_ALREADY_EXISTS")
}

fn current_hashes<R: Read + Seek>(
    s: &mut Source<R>, chosen: &[Member<'_>], q: &Request<'_>, sealed: bool,
) -> Check<BTreeMap<String,String>> {
    let main = Resources::open(s,q.root)?.main;
    let report = chosen.first().and_then(|m| m.selector.strip_prefix("Report.")).ok_or(SCOPE)?;
    let mut verified = BTreeMap::new();
    for m in chosen {
        check_saved_names(&main.names,m.uuid,m.class != CONFIG)?;
        let descriptor = main.inflate(s,m.uuid,65536)?;
        verified.insert(m.uuid.to_owned(),hash(&descriptor));
        if m.class != CONFIG {
            let name = format!("{}.0",m.uuid);
            let data = main.inflate(s,&name,65536)?;
            verified.insert(name,hash(&data));
            check_module(m,report,&data,q.hashes)?;
        }
    }
    if sealed {
        need(&verified == q.pins.ok_or("REPORT_RESOURCE_PINS_REQUIRED")?,"REPORT_RESOURCE_PIN_DRIFT")?;
    }
    Ok(verified)
}

#[derive(Clone,Copy)]
pub(crate) enum Step<'a> {
    Free,
    Acquired,
    Held(&'a str),
    Loaded(&'a str),
    Prepare,
}

fn transition(row: &[u8], target: &Target, actors: (Id,Id), pin: &str,
    step: Step<'_>) -> Check<&'static str> {
    match step {
        Step::Free => {
            let state = decode(row,target,actors)?;
            need(state!="foreign","REPOSITORY_COMMIT_FOREIGN_CAPTURE")?;
            need(state=="free","REPORT_ALREADY_CAPTURED")?;
            stamped(row,state)?;
            need(hash(row)==pin,"REPORT_CAPTURE_DRIFT")?;
            Ok("free")
        }
        Step::Acquired => {
            let state = decode(row,target,actors)?;
            need(state=="owned","REPORT_CAPTURE_NOT_CONFIRMED")?;
            stamped(row,state)?;
            Ok("owned")
        }
        Step::Held(lock) | Step::Loaded(lock) => {
            require_owner(row,target,actors,lock)?;
            Ok("owned")
        }
        Step::Prepare => {
            require_owner(row,target,actors,pin)?;
            Ok("owned")
        }
    }
}

fn original<R: Read + Seek>(s:&mut Source<R>, chosen:&[Member<'_>], q:&Request<'_>,
    expected:&BTreeMap<String,String>) -> Check<BTreeMap<String,String>> {
    let main = Resources::open(s,q.root)?.main;
    for member in chosen {
        if member.revision == 1 {
            let prefix = Config::name_prefix(member.uuid)?;
            need(!main.names.iter().any(|(key,_)|key.starts_with(&prefix)), "REPORT_ALREADY_SAVED")?;
        } else {
            check_saved_names(&main.names,member.uuid,member.class!=CONFIG)?;
        }
    }
    for (name,pin) in expected {
        need(hash(&main.inflate(s,name,65536)?) == *pin,"REPORT_ORIGINAL_DRIFT")?;
    }
    Ok(expected.clone())
}

fn check_registration(bytes:&[u8],expected:&str)->Check<()> {
    need(hash(bytes)==expected,"REPORT_REGISTRATION_DRIFT")
}

#[test]
fn current_registration_has_to_match_the_saved_configuration_resource() {
    let expected=hash(b"registered");
    check_registration(b"registered",&expected).unwrap();
    assert_eq!(check_registration(b"changed",&expected),Err("REPORT_REGISTRATION_DRIFT"));
}

// This read never grants a write. A subsequent call starts again from the
// held files and the original source fingerprint, including the capture row.
pub(crate) fn prepare<R: Read + Seek>(
    db: &mut R, repo: &mut R, q: &Request<'_>, baseline: &Baseline<'_>,
) -> Check<Value> {
    stage(db,repo,q,baseline,Step::Prepare)
}

pub(crate) fn stage<R: Read + Seek>(
    db: &mut R, repo: &mut R, q: &Request<'_>, baseline: &Baseline<'_>, step: Step<'_>,
) -> Check<Value> {
    let chosen = select(q)?;
    let parent = chosen.iter().find(|m| m.revision == 2).ok_or(SCOPE)?;
    let id = key(parent.uuid)?;
    let new_ids = chosen.iter().filter(|m| m.revision == 1)
        .map(|m| key(m.uuid)).collect::<Check<BTreeSet<_>>>()?;
    let mut client = Source::new(db)?;
    let mut s = Source::new(repo)?;
    let (depot,bound) = linked(&mut client)?;
    let actors = clients(&mut s,q,depot,bound)?;
    let prior = q.version - 1;
    let head = version(&mut s,prior,q.actor,baseline.comment,q.compared)?;
    need(head == baseline.head || q.compared == Some(baseline.head),"REPORT_HEAD_DRIFT")?;
    let (table,objects) = object_index(&mut s)?;
    let mut seen = BTreeSet::new();
    need(table.len == (objects.len()+1)*66 && objects.iter().all(|(_,n)|
        *n > 0 && *n <= objects.len() && seen.insert(*n)), "REPORT_OBJECT_INDEX")?;
    let (data,primary,secondary) = history_index(&mut s)?;
    let ext = external_index(&mut s)?;
    need(ext.data.len % 327 == 0,"REPORT_EXTERNAL_INDEX")?;
    absent_members(&new_ids,&objects,&primary,&ext.by_id,&ext.by_ext)?;
    let index = objects.binary_search_by_key(&id,|x| x.0).map_err(|_|"REPOSITORY_MISSING")?;
    let record = table.read(&mut s,objects[index].1*66,66)?;
    let target = Target { object_uuid:parent.uuid.to_owned(),class_uuid:parent.class.to_owned(),
        version:1 };
    let capture = transition(&record,&target,actors,baseline.capture,step)?;

    let mut latest = Vec::new();
    let mut parent_row = None;
    for (k,n) in &primary {
        let v = number(&k[16..])?;
        if v == prior && prior > 1 {
            latest.push(k[..16].try_into().map_err(|_|SCOPE)?);
        }
        if k[..16] == id {
            need(v == prior && parent_row.replace(*n).is_none(),"REPORT_PARENT_HISTORY")?;
        }
    }
    reconcile(&primary,&secondary,prior,&latest)?;
    let n = parent_row.ok_or("REPORT_PARENT_HISTORY")?;
    check_row(&data.read(&mut s,n*629,597)?,parent,prior,1)?;
    let trailer = data.read(&mut s,n*629+597,32)?;
    let address = descriptor_address(&trailer)?;
    let mut files = Vec::new();
    let packed = if let Some(pack) = baseline.pack {
        need(prior == 1,PACK)?;
        archive(q.objects,pack,address)?
    } else {
        let (bytes,path) = packed_object(q.objects,address)?;
        files.push((path,bytes.clone()));
        bytes
    };
    let mut old = BTreeMap::from([(parent.uuid.to_owned(),hash(&inflate_external(&packed)?))]);
    if let Some(n) = external_row(&ext.by_id,&ext.by_ext,ext.data.len/327,parent,prior)? {
        let (packed,path) = read_external(&mut s,&ext.data,n,parent.uuid,prior,q.objects)?;
        let data = inflate_external(&packed)?;
        let name = parent.selector.strip_prefix("Report.").ok_or(SCOPE)?;
        check_module(parent,name,&data,baseline.before)?;
        old.insert(format!("{}.0",parent.uuid),hash(&data));
        files.push((path,packed));
    }
    need(&old == baseline.resources,"REPORT_PARENT_RESOURCE_DRIFT")?;
    if let Some(digest)=baseline.registration {
        need(q.version==3 && parent.class==REPORT,SCOPE)?;
        let main=Resources::open(&mut client,q.root)?.main;
        check_saved_names(&main.names,q.root,false)?;
        check_registration(&main.inflate(&mut client,q.root,65536)?,digest)?;
    }
    let current = match step {
        Step::Prepare => current_hashes(&mut client,&chosen,q,true)?,
        Step::Loaded(_) => current_hashes(&mut client,&chosen,q,false)?,
        _ => original(&mut client,&chosen,q,&old)?,
    };
    if let Some(pack) = baseline.pack {
        need(archive(q.objects,pack,address)? == packed,"EXTERNAL_CHANGED")?;
    }
    for (path,packed) in files {
        need(profile::bounded(&path,65536)? == packed,"EXTERNAL_CHANGED")?;
    }
    let mut result=json!({
        "repositoryVersion":prior,"versionRecordSha256":head,"captureSha256":hash(&record),
        "existingParent":parent.selector,"capture":capture,"newMembersAbsent":new_ids.len(),
        "previousResourceHashes":old,"savedResourceHashes":current,"moduleTextVerified":true,
        "commentSha256":q.comment,"actorSha256":q.actor,"exportedXmlCompared":false,
        "databaseRead":client.verify()?,"repositoryRead":s.verify()?
    });
    if baseline.registration.is_some() && !matches!(step,Step::Prepare) {
        result["registrationVerified"]=json!(true);
    }
    Ok(result)
}

pub(crate) fn inspect<R: Read + Seek>(db: &mut R, repo: &mut R, q: &Request<'_>) -> Check<Value> {
    let chosen = select(q)?;
    let report = chosen.first().and_then(|m| m.selector.strip_prefix("Report.")).ok_or(SCOPE)?;
    let mut modules = BTreeMap::new();
    let mut client = Source::new(db)?;
    let mut storage = Source::new(repo)?;
    let s = &mut storage;
    let (depot, bound) = linked(&mut client)?;
    let actors = clients(s,q,depot,bound)?;
    let head = version(s, q.version, q.actor, q.comment,q.compared)?;
    let expected = chosen.iter().map(|m| key(m.uuid)).collect::<Check<Vec<_>>>()?;
    let (data, primary, current) = members(s, q.version, expected)?;
    let mut resources = Resources::open(&mut client,q.root)?;
    let ext = external_index(s)?;
    need(ext.data.len % 327 == 0, "REPORT_EXTERNAL_INDEX")?;
    let mut revisions = BTreeMap::new();
    let mut history_rows = 0;
    for member in chosen {
        let id = key(member.uuid)?;
        let mut revision = 0;
        let mut latest = None;
        for (k, n) in primary.iter().filter(|(k, _)| k[..16] == id) {
            revision += 1;
            let v = number(&k[16..])?;
            need(v == q.version + revision - member.revision
                && (revision != member.revision || current.contains(&(id,*n))),
                "REPORT_HISTORY_SEQUENCE")?;
            check_row(&data.read(s, n*629, 597)?, &member, v, revision)?;
            if v == q.version {
                latest = Some(*n);
            }
            history_rows += 1;
        }
        need(revision == member.revision, "REPORT_HISTORY_REVISION")?;
        let target = Target { object_uuid: member.uuid.to_owned(), class_uuid: member.class.to_owned(),
            version: revision };
        let row = selected_record(s, &target)?;
        let state = decode(&row, &target, actors)?;
        need(state == "free", "REPORT_HISTORY_CAPTURE")?;
        stamped(&row, state)?;
        let extra = external_row(&ext.by_id,&ext.by_ext,ext.data.len/327,&member,q.version)?;
        check_saved_names(&resources.main.names,member.uuid,extra.is_some())?;
        let trailer = data.read(s,latest.ok_or(SCOPE)?*629+597,32)?;
        let object = packed_object(q.objects,descriptor_address(&trailer)?)?;
        resources.verify(&mut client,member.uuid,object)?;
        revisions.insert(member.selector, revision);
        let Some(n) = extra else { continue };
        let part = read_external(s,&ext.data,n,member.uuid,q.version,q.objects)?;
        let stored = resources.verify(&mut client,&format!("{}.0",member.uuid),part)?;
        if let Some((relative,digest)) = check_module(&member,report,&stored,q.hashes)? {
            modules.insert(relative, digest);
        }
    }
    resources.finish(q.pins)?;
    Ok(json!({
        "savedResourcesCompared":true,"savedResourceHashes":resources.hashes,
        "resourcePinsVerified":q.pins.is_some(),"exportedXmlCompared":false,
        "moduleHashes":modules,"moduleTextVerified":true,
        "status":"verified_report_membership","version":q.version,
        "versionRecordSha256":head,"members":q.members,"revisions":revisions,
        "historyRows":history_rows,"capturesFree":true,"authorAndCommentVerified":true,
        "clientBound":true,"savedContentCompared":false,"writeAuthorized":false,
        "captureAuthorized":false,"commitAuthorized":false,"automaticRetry":false,
        "databaseRead":client.verify()?,"repositoryRead":s.verify()?
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROOT: &str = "10000000-0000-4000-8000-000000000001";
    const PARENT: &str = "20000000-0000-4000-8000-000000000002";
    const CHILD: &str = "30000000-0000-4000-8000-000000000003";
    const OTHER: &str = "40000000-0000-4000-8000-000000000004";

    fn check(list: &[(&str,&str)], v: u64) -> Check<()> {
        let ids = list.iter().map(|(n,id)| (n.to_string(),id.to_string())).collect();
        select(&Request { paired:None, members:&ids, version:v, root:ROOT, actor:"", peer:"", comment:"",
            objects:Path::new(""), hashes:&BTreeMap::new(), pins:None, compared:None })?;
        Ok(())
    }

    #[test]
    fn report_history_requires_current_packed_descriptor_and_exact_main_bytes() {
        let mut trailer = [0;32];
        trailer[0] = 1;
        trailer[1] = 1;
        trailer[11] = 1;
        trailer[12] = 9;
        assert_eq!(descriptor_address(&trailer).unwrap(), &trailer[12..]);
        for i in 0..12 {
            let mut bad = trailer;
            bad[i] ^= 1;
            assert!(descriptor_address(&bad).is_err());
        }
        assert!(descriptor_address(&trailer[..31]).is_err());
        trailer[12] = 0;
        assert!(descriptor_address(&trailer).is_err());
        for body in [b"descriptor".as_slice(), b"form + module", b"MOXCEL\0", b"\0\x01schema"] {
            assert_eq!(compare(body,body).unwrap(),hash(body));
            for i in 0..body.len() {
                let mut changed = body.to_vec();
                changed[i] ^= 1;
                assert_eq!(compare(body,&changed),Err("REPORT_SAVED_RESOURCE_DRIFT"));
            }
            assert!(compare(body,&body[..body.len()-1]).is_err());
        }
        assert!(compare(&[],&[]).is_err());
    }

    #[test]
    fn report_history_checks_selected_resource_keys_and_each_row_number() {
        let m = Member { selector:"Report.R.Template.T", uuid:CHILD, class:TEMPLATE,
            parent:key(PARENT).unwrap(), revision:1 };
        let mut pk = [0;22];
        pk[..16].copy_from_slice(&key(CHILD).unwrap());
        pk[16..].copy_from_slice(&[16,0,0,0,0,32]);
        let mut named = [0;408];
        named[..22].copy_from_slice(&pk);
        let prefix = Config::name_prefix(&format!("{CHILD}.0")).unwrap();
        named[22..64].copy_from_slice(&prefix);
        named[64..66].copy_from_slice(&[1,42]);
        let left = [(pk,1)];
        let right = [(named,1)];
        assert_eq!(external_row(&left,&right,3,&m,2),Ok(Some(1)));
        assert!(external_row(&left,&right,1,&m,2).is_err());
        assert!(external_row(&left,&[],3,&m,2).is_err());
        assert!(external_row(&[],&right,3,&m,2).is_err());
        assert!(external_row(&left,&[(named,2)],3,&m,2).is_err());
        assert!(external_row(&[(pk,1),(pk,2)],&right,3,&m,2).is_err());
        assert!(external_row(&left,&[(named,1),(named,2)],3,&m,2).is_err());
        named[63] ^= 2;
        assert!(external_row(&left,&[(named,1)],3,&m,2).is_err());
        let root = Member { class:CONFIG, ..m };
        assert_eq!(external_row(&[],&[],3,&root,2),Ok(None));
        assert!(external_row(&left,&right,3,&root,2).is_err());
    }

    #[test]
    fn report_history_does_not_count_other_owners_or_accept_extra_saved_parts() {
        let record = |name:&str,n| {
            let weights = Config::name_prefix(name).unwrap();
            let mut key = [0;KEY+8];
            key[..weights.len()].copy_from_slice(&weights);
            (key,n)
        };
        let mut names = vec![record(PARENT,1),record(CHILD,2),record(&format!("{CHILD}.0"),3)];
        check_saved_names(&names,PARENT,false).unwrap();
        check_saved_names(&names,CHILD,true).unwrap();
        assert!(check_saved_names(&names,PARENT,true).is_err());
        assert!(check_saved_names(&names,CHILD,false).is_err());
        names.push(record(&format!("{CHILD}.1"),4));
        assert!(check_saved_names(&names,CHILD,true).is_err());
        check_saved_names(&names,PARENT,false).unwrap();
    }

    #[test]
    fn report_prepare_reads_only_the_requested_archive_record() {
        fn bytes(s: &str) -> Vec<u8> {
            s.as_bytes().chunks_exact(2).map(|p|
                u8::from_str_radix(std::str::from_utf8(p).unwrap(),16).unwrap()).collect()
        }
        // Synthetic payloads "red" and "green". The index is in address order.
        let id = "9909f527d2f87f1e6f46a55d9fba14daab389319";
        let pack = bytes("44332211010000000200000003000000000000007265640500000000000000677265656e9909f527d2f87f1e6f46a55d9fba14daab389319");
        let index = bytes(concat!("11223344020000000200000078988010b890ce6f4d2136481f392787ec6d61060c00000000000000bc74f4f071a5a33f00ab88a6d638",
                                  "5b5e6638b86c17000000000000009909f527d2f87f1e6f46a55d9fba14daab389319298d9424805db4378739b43adf760590c9504314"));
        let wanted = bytes("78988010b890ce6f4d2136481f392787ec6d6106");
        let read = |input:&[u8],ix:&[u8],name:&str,address:&[u8]| {
            archive_entry(&mut std::io::Cursor::new(input),ix,name,address)
        };
        assert_eq!(read(&pack,&index,id,&wanted).unwrap(),b"red");
        for i in [0,4,8,12,20,23,36] {
            let mut bad = pack.clone();
            bad[i] ^= 1;
            assert!(read(&bad,&index,id,&wanted).is_err());
        }
        for i in [0,4,8,12,32,40,60,68,88] {
            let mut bad = index.clone();
            bad[i] ^= 1;
            assert!(read(&pack,&bad,id,&wanted).is_err());
        }
        let mut unrelated = pack.clone();
        unrelated[31] ^= 1;
        assert_eq!(read(&unrelated,&index,id,&wanted).unwrap(),b"red");
        assert!(read(&pack,&index,id,&[0;20]).is_err());
        assert!(read(&pack,&index,&"0".repeat(40),&wanted).is_err());
        assert!(read(&pack[..35],&index,id,&wanted).is_err());
    }

    #[test]
    fn report_stage_checks_each_transition_against_the_right_row() {
        let target = Target { object_uuid:PARENT.to_owned(),class_uuid:REPORT.to_owned(),version:1 };
        let actors = (key(CHILD).unwrap(),key(OTHER).unwrap());
        let mut row = [0;66];
        row[1..17].copy_from_slice(&key(PARENT).unwrap());
        row[17..33].copy_from_slice(&key(REPORT).unwrap());
        row[33..39].copy_from_slice(&[16,0,0,0,0,16]);
        let free = hash(&row);
        let check = |data:&[u8],step| transition(data,&target,actors,&free,step);
        assert_eq!(check(&row,Step::Free),Ok("free"));
        assert!(check(&row,Step::Acquired).is_err());
        row[39] = 1;
        assert_eq!(check(&row,Step::Free),Err("REPORT_CAPTURE_DRIFT"));
        row[39..42].fill(1);
        row[42..58].copy_from_slice(&actors.1);
        row[58..].copy_from_slice(&[1,32,38,1,1,0,0,0]);
        for step in [Step::Free,Step::Acquired,Step::Held(&free),Step::Loaded(&free)] {
            assert!(check(&row,step).is_err());
        }
        row[42..58].copy_from_slice(&actors.0);
        let owned = hash(&row);
        assert_eq!(check(&row,Step::Free),Err("REPORT_ALREADY_CAPTURED"));
        for step in [Step::Acquired,Step::Held(&owned),Step::Loaded(&owned)] {
            assert_eq!(check(&row,step),Ok("owned"));
        }
        row[65] = 1;
        assert_eq!(check(&row,Step::Held(&owned)),Err("REPORT_CAPTURE_DRIFT"));
        assert_eq!(check(&row,Step::Loaded(&owned)),Err("REPORT_CAPTURE_DRIFT"));
    }

    #[test]
    fn report_prepare_distinguishes_owner_peer_free_and_changed_capture() {
        let target = Target { object_uuid:PARENT.to_owned(),class_uuid:REPORT.to_owned(),version:1 };
        let actors = (key(CHILD).unwrap(),key(OTHER).unwrap());
        let mut row = [0;66];
        row[1..17].copy_from_slice(&key(PARENT).unwrap());
        row[17..33].copy_from_slice(&key(REPORT).unwrap());
        row[33..39].copy_from_slice(&[16,0,0,0,0,16]);
        assert_eq!(require_owner(&row,&target,actors,&hash(&row)),
            Err("REPOSITORY_COMMIT_CAPTURE_REQUIRED"));
        row[39..42].fill(1);
        row[42..58].copy_from_slice(&actors.1);
        row[58..].copy_from_slice(&[1,32,38,1,1,0,0,0]);
        assert_eq!(require_owner(&row,&target,actors,&hash(&row)),
            Err("REPOSITORY_COMMIT_FOREIGN_CAPTURE"));
        row[42..58].copy_from_slice(&actors.0);
        let pin = hash(&row);
        require_owner(&row,&target,actors,&pin).unwrap();
        row[65] = 1;
        assert_eq!(require_owner(&row,&target,actors,&pin),Err("REPORT_CAPTURE_DRIFT"));
        row[38] = 32;
        assert_eq!(require_owner(&row,&target,actors,&hash(&row)),Err("REPOSITORY_DRIFT"));
    }

    #[test]
    fn report_prepare_rejects_reuse_in_any_index_even_without_an_object_record() {
        let id = key(CHILD).unwrap();
        let wanted = BTreeSet::from([id,key(OTHER).unwrap()]);
        let mut versioned = [0;22];
        let mut named = [0;408];
        versioned[..16].copy_from_slice(&id);
        named[..16].copy_from_slice(&id);
        let existing = vec![(key(PARENT).unwrap(),1)];
        absent_members(&wanted,&existing,&vec![],&vec![],&vec![]).unwrap();
        for check in [
            absent_members(&wanted,&vec![(id,1)],&vec![],&vec![],&vec![]),
            absent_members(&wanted,&existing,&vec![(versioned,2)],&vec![],&vec![]),
            absent_members(&wanted,&existing,&vec![],&vec![(versioned,2)],&vec![]),
            absent_members(&wanted,&existing,&vec![],&vec![],&vec![(named,2)]),
        ] {
            assert_eq!(check,Err("REPORT_MEMBER_ALREADY_EXISTS"));
        }
    }

    #[test]
    fn report_history_only_accepts_one_exact_family() {
        let report = ("Report.R", PARENT);
        let form = ("Report.R.Form.F", CHILD);
        let first = ("Report.R.Template.T", CHILD);
        let second = ("Report.R.Template.U", OTHER);
        let root = ("Configuration", ROOT);
        check(&[report,form],3).unwrap();
        check(&[root,report,first,second],2).unwrap();
        for bad in [("Report.R.Form.F",PARENT), ("Report.R.Form.F",ROOT), ("Report.S.Form.F",CHILD),
            ("Report.R.Form.X.F",CHILD), first, root] {
            assert!(check(&[report,bad],3).is_err());
        }
        assert!(check(&[report,form,second],3).is_err());
        assert!(check(&[root,report,first,form],2).is_err());
        assert!(check(&[("Configuration", OTHER),report,first,second],2).is_err());
    }

    #[test]
    fn report_history_rejects_reparenting_deletion_and_name_drift() {
        let m = Member { selector:"Report.R.Form.F", uuid:CHILD, class:FORM,
            parent:key(PARENT).unwrap(), revision:1 };
        let mut row = [0;597];
        row[1..17].copy_from_slice(&key(CHILD).unwrap());
        row[17]=16; row[22]=48; row[23]=16; row[28]=16; row[29]=1;
        row[45..61].copy_from_slice(&m.parent);
        row[78]=1; row[80]=b'F';
        check_row(&row,&m,3,1).unwrap();
        for index in [0,1,22,28,29,45,79,80,596] {
            let mut bad = row;
            bad[index] ^= 1;
            assert!(check_row(&bad,&m,3,1).is_err());
        }
    }

    #[test]
    fn report_history_requires_the_entire_latest_version() {
        let ver = [16,0,0,0,0,48];
        let prior = [16,0,0,0,0,32];
        let record = |id, v: [u8;6], n| {
            let mut bytes=[0;22];
            bytes[..16].copy_from_slice(&key(id).unwrap());
            bytes[16..].copy_from_slice(&v);
            (bytes,n)
        };
        let ids = [key(PARENT).unwrap(),key(CHILD).unwrap()];
        let pk = [record(PARENT,prior,1),record(PARENT,ver,2),record(CHILD,ver,3)];
        let ix = [(prior,1),(ver,2),(ver,3)];
        assert_eq!(reconcile(&pk,&ix,3,&ids).unwrap().len(),2);
        assert!(reconcile(&pk,&ix,3,&ids[..1]).is_err());
        assert!(reconcile(&pk,&ix[..2],3,&ids).is_err());
        assert!(reconcile(&pk,&[(prior,1),(ver,2),(prior,3)],3,&ids).is_err());
    }
}
