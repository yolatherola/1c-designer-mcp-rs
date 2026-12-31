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

// The exported managed module includes the UTF-8 signature. Its embedded
// string does not. Keep line endings, whitespace and all code points intact.
fn module_bytes(class: &str, packed: &[u8]) -> Check<Vec<u8>> {
    match class {
        REPORT => extract(packed),
        FORM => {
            let mut out = vec![0xef, 0xbb, 0xbf];
            out.extend(resource::managed_module(&inflate_external(packed)?)?);
            Ok(out)
        }
        _ => Err(SCOPE),
    }
}

pub(crate) fn inspect<R: Read + Seek>(db: &mut R, repo: &mut R, q: &Request<'_>) -> Check<Value> {
    let chosen = select(q)?;
    let report = chosen.first().and_then(|m| m.selector.strip_prefix("Report.")).ok_or(SCOPE)?;
    let mut modules = BTreeMap::new();
    let mut payloads = Vec::new();
    let mut client = Source::new(db)?;
    let mut storage = Source::new(repo)?;
    let s = &mut storage;
    let (depot, bound) = linked(&mut client)?;
    let actors = principal(s, depot, key(q.root)?, bound, q.actor, None, Some(q.peer), true)?;
    need(hash(&actors.1) == q.peer, "REPOSITORY_PEER")?;
    let head = version(s, q.version, q.actor, q.comment)?;
    let expected = chosen.iter().map(|m| key(m.uuid)).collect::<Check<Vec<_>>>()?;
    let (data, primary, current) = members(s, q.version, expected)?;
    let mut revisions = BTreeMap::new();
    let mut history_rows = 0;
    for member in chosen {
        let id = key(member.uuid)?;
        let mut revision = 0;
        for (k, n) in primary.iter().filter(|(k, _)| k[..16] == id) {
            revision += 1;
            let v = number(&k[16..])?;
            need(v == q.version + revision - member.revision
                && (revision != member.revision || current.contains(&(id,*n))),
                "REPORT_HISTORY_SEQUENCE")?;
            check_row(&data.read(s, n*629, 597)?, &member, v, revision)?;
            history_rows += 1;
        }
        need(revision == member.revision, "REPORT_HISTORY_REVISION")?;
        let target = Target { object_uuid: member.uuid.to_owned(), class_uuid: member.class.to_owned(),
            version: revision };
        let row = selected_record(s, &target)?;
        let state = decode(&row, &target, actors)?;
        need(state == "free", "REPORT_HISTORY_CAPTURE")?;
        stamped(&row, state)?;
        if matches!(member.class, REPORT | FORM) {
            let relative = if member.class == REPORT {
                format!("Reports/{report}/Ext/ObjectModule.bsl")
            } else {
                let form = member.selector.rsplit('.').next().ok_or(SCOPE)?;
                format!("Reports/{report}/Forms/{form}/Ext/Form/Module.bsl")
            };
            let (packed, file) = external_payload(s, member.uuid, q.version, q.objects)?;
            let digest = hash(&module_bytes(member.class, &packed)?);
            need(q.hashes.get(&relative) == Some(&digest), "REPOSITORY_MODULE_DRIFT")?;
            modules.insert(relative, digest);
            payloads.push((file, packed));
        }
        revisions.insert(member.selector, revision);
    }
    for (file, packed) in payloads {
        need(profile::bounded(&file, 65536)? == packed, "EXTERNAL_CHANGED")?;
    }
    Ok(json!({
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
            objects:Path::new(""), hashes:&BTreeMap::new() })?;
        Ok(())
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
