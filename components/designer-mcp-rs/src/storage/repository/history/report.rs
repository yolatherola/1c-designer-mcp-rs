//! Exact membership of the latest version in a two-user exercise.
//! V2 registers a report with two templates. V3 adds its managed form.
//! Read only selected rows. No XML equivalence, capture or write authority.
use super::*;

const CONFIG: &str = "cf4abeab-37b2-11d4-940f-008048da11f9";
const REPORT: &str = "631b75a0-29e2-11d6-a3c7-0050bae0a776";
const TEMPLATE: &str = "3daea016-69b7-4ed4-9453-127911372fe6";
const FORM: &str = "a3b368c0-29e2-11d6-a3c7-0050bae0a776";
const SCOPE: &str = "REPORT_HISTORY_SCOPE";

pub(crate) struct Request<'a> {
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

pub(crate) fn inspect<R: Read + Seek>(db: &mut R, repo: &mut R, q: &Request<'_>) -> Check<Value> {
    let chosen = select(q)?;
    let report = chosen.first().and_then(|m| m.selector.strip_prefix("Report.")).ok_or(SCOPE)?;
    let mut modules = BTreeMap::new();
    let mut client = Source::new(db)?;
    let mut storage = Source::new(repo)?;
    let s = &mut storage;
    let (depot, bound) = linked(&mut client)?;
    let actors = principal(s, depot, key(q.root)?, bound, q.actor, None, Some(q.peer), true)?;
    need(hash(&actors.1) == q.peer, "REPOSITORY_PEER")?;
    let head = version(s, q.version, q.actor, q.comment)?;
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
        if matches!(member.class, REPORT | FORM) {
            let relative = if member.class == REPORT {
                format!("Reports/{report}/Ext/ObjectModule.bsl")
            } else {
                let form = member.selector.rsplit('.').next().ok_or(SCOPE)?;
                format!("Reports/{report}/Forms/{form}/Ext/Form/Module.bsl")
            };
            let digest = hash(&module_bytes(member.class, &stored)?);
            need(q.hashes.get(&relative) == Some(&digest), "REPOSITORY_MODULE_DRIFT")?;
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
        select(&Request { members:&ids, version:v, root:ROOT, actor:"", peer:"", comment:"",
            objects:Path::new(""), hashes:&BTreeMap::new(), pins:None })?;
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
