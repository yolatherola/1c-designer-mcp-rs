//! Finalize only a proven application whose terminal receipt was published
//! before the last index append. Never infer success from a missing file,
//! launch Designer, resubmit a write or release an incomplete application.
use super::*;
use std::io::Seek;

pub(crate) const INSPECT: &str = "inspect_mixed_package_readback";
pub(crate) const FINISH: &str = "reconcile_mixed_package_readback";
pub(super) const FIRST: &str = "BATCH_INSPECT_FIRST";
pub(super) const KEYS: &str = "MIXED_PACKAGE_RECOVERY_KEY_CONFLICT";
pub(super) const STOP: &str = "BATCH_NOT_STOPPED";
const REVIEW: &str = "readback.json";

pub(crate) fn tool(name: &str) -> Option<Tool> {
    let description = match name {
        INSPECT => "Verify a completed module application against both saved domains. A missing final index entry requires a durable local inspection. No 1C launch or retry.",
        FINISH => "Recheck the inspected application and append only its existing terminal receipt hash to the local journal. Use the same inspection key. No 1C launch or retry.",
        _ => return None,
    };
    let key = json!({"type":"string","pattern":"^[a-f0-9]{32}$"});
    let schema = json!({"type":"object","additionalProperties":false,
        "properties":{"operationId":key,"requestKey":key},"required":["operationId","requestKey"]});
    Some(Tool::new(name.to_owned(),description,schema.as_object()?.clone()).with_annotations(
        ToolAnnotations::new().read_only(false).destructive(false).idempotent(true).open_world(false)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
struct Query {
    operation_id: String,
    request_key: String,
}

impl Query {
    fn parse(a:&Value) -> Check<Self> {
        let q:Self = serde_json::from_value(a.clone()).map_err(|_|ARGS)?;
        need(valid_key(&q.operation_id) && valid_key(&q.request_key)
            && q.operation_id != q.request_key,ARGS)?;
        Ok(q)
    }

    fn scope(&self, rows:&[metadata::Entry], members:&[Member]) -> Check<bool> {
        let [first,last] = rows else {
            need(rows.len()<2 && rows.iter().all(|r| r.result.is_some()),UNKNOWN)?;
            return Err(STOP);
        };
        need(first.result.is_some() && valid_key(&first.key) && first.key != last.key,UNKNOWN)?;
        need(last.key == self.operation_id && first.key != self.request_key
            && members.iter().all(|m| m.change_id != self.request_key
                && m.form.as_ref().is_none_or(|f|f.operation!=self.request_key)),ARGS)?;
        Ok(last.result.is_none())
    }
}

fn history(route:&mut Route,q:&Query,pin:&str,pending:bool) -> Check<Plan> {
    route.index.rewind().map_err(|_|UNKNOWN)?;
    let rows = metadata::read_index(&mut route.index,&route.base)?;
    let members = parse_profile(&route.reader.fixture.seed.install["moduleDeployment"])?;
    need(q.scope(&rows,&members)? == pending,UNKNOWN)?;
    let (first,last) = (&rows[0],&rows[1]);
    need(pending || last.result.as_deref()==Some(pin),UNKNOWN)?;
    let mut plan = Plan::new(route,members,&first.key)?;
    let folder = route.base.join(&first.key);
    let _hold = directory(&folder)?;
    need(hash(&plan.request)?==first.request,UNKNOWN)?;
    let prepared = pin_json(&folder.join("receipt.json"),first.result.as_deref().ok_or(UNKNOWN)?)?;
    need(plan.receipt(route,&folder)?==prepared,UNKNOWN)?;
    let (_,result) = apply::verify_receipt(route,&plan,&prepared,last,pin)?;
    applied::terminal(&result)?;
    need(hash(&result)?==pin,UNKNOWN)?;
    if plan.members[0].form.is_some() {
        plan.verified_resources=serde_json::from_value(result["update"]["formResources"].clone())
            .map_err(|_|UNKNOWN)?;
    }
    Ok(plan)
}

#[derive(Debug,PartialEq)]
enum Action { Inspect, Index, Report }

fn action(name:&str,pending:bool,reviewed:bool) -> Check<Action> {
    match (name,pending,reviewed) {
        (INSPECT,true,false) => Ok(Action::Inspect),
        (INSPECT,_,_) | (FINISH,false,true) => Ok(Action::Report),
        (FINISH,true,true) => Ok(Action::Index),
        (FINISH,true,false) => Err(FIRST),
        (FINISH,false,false) => Err(STOP),
        _ => Err(ARGS),
    }
}

fn review(root:&Path,record:&Value) -> Check<Option<File>> {
    no_file(&root.join("readback.publishing"))?;
    let path = root.join(REVIEW);
    let mut names = vec!["request.json","save","saved.json","update","receipt.json"];
    let file = if path.try_exists().map_err(|_|UNKNOWN)? {
        let f = held(&path)?;
        let value = parse(&bounded(&path,M)?)?;
        need(value["requestKey"]==record["requestKey"],KEYS)?;
        need(pin_json(&path,&hash(record)?).map_err(|_|UNKNOWN)? == *record,UNKNOWN)?;
        names.push(REVIEW);
        Some(f)
    } else { None };
    exact_children(root,&names)?;
    Ok(file)
}

pub(super) fn run(route:&mut Route,name:&str,a:&Value) -> Check<Value> {
    need(route.reader.deployment_apply(),apply::DENIED)?;
    let q = Query::parse(a)?;
    let rows = metadata::read_index(&mut route.index,&route.base).map_err(|_|UNKNOWN)?;
    let members = parse_profile(&route.reader.fixture.seed.install["moduleDeployment"])?;
    let pending = q.scope(&rows,&members)?;
    let folder = route.base.join(&q.operation_id);
    let mut verify = || -> Check<Value> {
        let _dir = directory(&folder)?;
        let path = folder.join("receipt.json");
        let _receipt = held(&path)?;
        let pin = sha256(&bounded(&path,M)?);
        let receipt = pin_json(&path,&pin)?;
        applied::terminal(&receipt)?;
        let proof = json!({"version":1,"operationId":q.operation_id,"requestKey":q.request_key,
            "receipt":pin,"prepare":rows[0].result,"candidateId":rows[0].key,
            "request":rows[1].request,"install":route.reader.fixture.seal,
            "prepared":route.reader.pin,"adapter":route.exe,"database":route.db});
        let digest = hash(&proof)?;
        let prior = review(&folder,&proof)?;
        let next = action(name,pending,prior.is_some())?;
        applied::with_sources(route,None,true,&[],
            |r| history(r,&q,&pin,pending), |r,_| {
                need(review(&folder,&proof)?.is_some()==prior.is_some(),UNKNOWN)?;
                let mut leased = pending;
                match next {
                    Action::Inspect => {
                        need(publish_signal(&folder.join(REVIEW),proof.clone())?==digest,UNKNOWN)?;
                        need(review(&folder,&proof)?.is_some(),UNKNOWN)?;
                    }
                    Action::Index => {
                        metadata::append(&mut r.index,&pin)?;
                        history(r,&q,&pin,false)?;
                        leased = false;
                    }
                    Action::Report => (),
                }
                let targets:Vec<_> = members.iter().map(|m| &m.object_name).collect();
                Ok(json!({"status":if name==INSPECT {"verified"} else {"succeeded"},
                    "operationId":q.operation_id,"requestKey":q.operation_id,"recoveryKey":q.request_key,
                    "candidateId":rows[0].key,"fingerprint":receipt["fingerprint"],
                    "configurationEffect":"applied","nativeWritesDispatched":true,
                    "receiptSha256":pin,"proofSha256":digest,"resultKnown":true,
                    "databaseApplied":true,"originalActorsClosed":true,"sourceVerified":true,
                    "leaseHeld":leased,"resourcesClosed":!leased,"writeAuthorized":false,
                    "repositoryCommitted":false,"automaticRetry":false,"replayedWrites":0,
                    "captureObjects":targets,"inputFiles":members.len(),"localOnly":true}))
            })
    };
    verify().map_err(|code| match code { FIRST|KEYS|STOP => code, _ => UNKNOWN })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(key:u8, done:bool) -> metadata::Entry {
        metadata::Entry { key:format!("{key:032x}"),request:"b".repeat(64),
            result:done.then(|| "a".repeat(64)) }
    }

    #[test]
    fn recovery_keys_cannot_select_another_job_or_reuse_an_identity() {
        let q = |a:u8,b:u8| Query::parse(&json!({"operationId":row(a,false).key,
            "requestKey":row(b,false).key})).unwrap();
        let members = parse_profile(&super::super::tests::sample()).unwrap();
        let stopped = [row(3,true),row(4,false)];
        assert_eq!(q(4,5).scope(&stopped,&members),Ok(true));
        assert_eq!(q(4,5).scope(&[row(3,true),row(4,true)],&members),Ok(false));
        for other in [q(3,5),q(4,1),q(4,2),q(4,3),q(6,5)] {
            assert_eq!(other.scope(&stopped,&members),Err(ARGS));
        }
        assert_eq!(q(4,5).scope(&[row(3,false)],&members),Err(UNKNOWN));
        assert_eq!(q(4,5).scope(&[row(3,true)],&members),Err(STOP));
        assert_eq!(q(4,5).scope(&[row(3,true),row(4,true),row(6,false)],&members),Err(UNKNOWN));
    }

    #[test]
    fn schema_and_parser_forbid_authority_or_paths() {
        for name in [INSPECT,FINISH] {
            let item = serde_json::to_value(tool(name).unwrap()).unwrap();
            assert_eq!(item["inputSchema"]["additionalProperties"],false);
            assert_eq!(item["inputSchema"]["required"],json!(["operationId","requestKey"]));
            assert_eq!(item["annotations"]["readOnlyHint"],false);
            assert_eq!(item["annotations"]["destructiveHint"],false);
        }
        assert!(tool(APPLY).is_none());
        let a = json!({"operationId":"a".repeat(32),"requestKey":"b".repeat(32)});
        for k in ["operationId","requestKey"] {
            for bad in [Value::Null,json!(1),json!("../"),json!("0".repeat(32)),
                json!("C".repeat(32)),json!("a".repeat(33))] {
                let mut v=a.clone();
                v[k]=bad;
                assert!(Query::parse(&v).is_err());
            }
        }
        let mut v=a.clone();
        v["requestKey"]=a["operationId"].clone();
        assert!(Query::parse(&v).is_err());
        for extra in ["force","output","install","confirmedDeployPermission","proofSha256"] {
            let mut v=a.clone();
            v[extra]=json!(true);
            assert!(Query::parse(&v).is_err());
        }
    }

    #[test]
    fn only_a_second_checked_request_can_complete_an_open_index() {
        assert_eq!(action(INSPECT,true,false),Ok(Action::Inspect));
        assert_eq!(action(FINISH,true,false),Err(FIRST));
        assert_eq!(action(FINISH,false,false),Err(STOP));
        assert_eq!(action(FINISH,true,true),Ok(Action::Index));
        for (name,pending,reviewed) in [(INSPECT,false,false),(INSPECT,true,true),
            (INSPECT,false,true),(FINISH,false,true)] {
            assert_eq!(action(name,pending,reviewed),Ok(Action::Report));
        }
        assert_eq!(action(APPLY,true,true),Err(ARGS));
    }

    #[test]
    fn inspection_is_bound_to_the_exact_record_and_directory() {
        let dir = std::env::temp_dir().join(format!("review-{:032x}",windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir(&dir).unwrap();
        for name in ["request.json","save","saved.json","update","receipt.json"] {
            fs::write(dir.join(name),b"").unwrap();
        }
        let record = json!({"requestKey":"c".repeat(32),"receipt":"d".repeat(64)});
        assert!(review(&dir,&record).unwrap().is_none());
        let path = dir.join(REVIEW);
        publish_signal(&path,record.clone()).unwrap();
        assert!(review(&dir,&record).unwrap().is_some());
        for (key,code) in [("requestKey",KEYS),("receipt",UNKNOWN)] {
            let mut altered=record.clone();
            altered[key]=json!("changed");
            assert_eq!(review(&dir,&altered).unwrap_err(),code);
        }
        for other in ["other","readback.publishing"] {
            fs::write(dir.join(other),b"").unwrap();
            assert!(review(&dir,&record).is_err());
            fs::remove_file(dir.join(other)).unwrap();
        }
        assert_eq!(pin_json(&path,&hash(&record).unwrap()).unwrap(),record);
        for name in ["request.json","save","saved.json","update","receipt.json",REVIEW] {
            fs::remove_file(dir.join(name)).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }
}
