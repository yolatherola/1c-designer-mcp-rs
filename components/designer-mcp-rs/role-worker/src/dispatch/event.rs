//! A control write and a test write, each followed by a separate read-only process.
use super::*;
const CONTROL: &str = "EVENT04";
const TRIGGER: &str = "EVENT05";
fn caption(code: &str) -> String {
    format!("Synthetic fixture record {code}")
}

fn count(s: &IDispatch) -> Result<i32> {
    let hits = object(&object(s, "Constants")?, "FixtureHits")?;
    let value = call(&hits, "Get", DISPATCH_METHOD, None)?;
    let n = f64::try_from(&value).map_err(|_| "COUNT_TYPE")?;
    need(n == 1.0 || n == 2.0, "COUNT_RANGE")?;
    Ok(n as i32)
}
fn catalog(s: &IDispatch) -> Result<IDispatch> {
    let md = object(s, "Metadata")?;
    need(
        text(&md, "Name")? == "MetadataAccessEventsFixture",
        "METADATA",
    )?;
    object(&object(s, "Catalogs")?, "FixtureCatalog")
}
fn found(c: &IDispatch, code: &str) -> Result<bool> {
    let row = invoke(c, "FindByCode", Some(code.into()))?;
    if flag(call(&row, "IsEmpty", DISPATCH_METHOD, None)?)? {
        return Ok(false);
    }
    need(
        text(&row, "Code")? == code && text(&row, "Description")? == caption(code),
        "IDENTITY",
    )?;
    Ok(true)
}

fn state(s: &IDispatch, c: &IDispatch) -> Result<(i32, bool, bool)> {
    Ok((count(s)?, found(c, CONTROL)?, found(c, TRIGGER)?))
}
fn expected(step: &str) -> Result<(&'static str, bool, (i32, bool, bool), (i32, bool, bool))> {
    let initial = (1, false, false);
    let control = (1, true, false);
    let triggered = (2, true, true);
    match step {
        "control" => Ok((CONTROL, true, initial, control)),
        "check-control" => Ok((CONTROL, false, control, control)),
        "trigger" => Ok((TRIGGER, true, control, triggered)),
        "check-trigger" => Ok((TRIGGER, false, triggered, triggered)),
        _ => Err("STEP"),
    }
}
pub(super) fn run(root: &Path, dll: &str, job: &crate::Grant, step: &str) -> Result<Value> {
    let (code, write, before, after) = expected(step)?;
    let conn = connector(dll)?;
    let file = format!("File=\"{}\";", root.join("database").display());
    let session = invoke(&conn, "Connect", Some(file.as_str().into()))?;
    let c = catalog(&session)?;
    need(state(&session, &c)? == before, "EVENT_BASELINE")?;
    mark(root, "observation", step)?;
    if write {
        let row = invoke(&c, "CreateItem", None)?;
        let name = caption(code);
        for (field, val) in [("Code", code), ("Description", name.as_str())] {
            call(&row, field, DISPATCH_PROPERTYPUT, Some(val.into()))?;
            need(text(&row, field)? == val, "FIELDS")?;
        }
        need(state(&session, &c)? == before, "EVENT_DRIFT")?;
        crate::fixture::owner(job.pid, job.birth)?;
        mark(root, "write-intent", code)?;
        call(&row, "Write", DISPATCH_METHOD, None)?;
        mark(root, "write-returned", code)?;
    }
    need(state(&session, &c)? == after, "EVENT_READBACK")?;
    Ok(
        json!({"step":step,"code":code,"controlPresent":after.1,"triggerPresent":after.2,
        "counterBefore":before.0,"counterAfter":after.0,"invocations":after.0-before.0,"testWrites":u8::from(write)}),
    )
}
#[test]
fn only_the_second_write_increments_the_counter() {
    let mut previous = (1, false, false);
    let mut writes = 0;
    for step in ["control", "check-control", "trigger", "check-trigger"] {
        let (_, write, start, end) = expected(step).unwrap();
        assert_eq!(previous, start);
        assert_eq!(write, matches!(step, "control" | "trigger"));
        assert_eq!(end.0 - start.0, i32::from(step == "trigger"));
        if !write {
            assert_eq!(start, end);
        }
        writes += u8::from(write);
        previous = end;
    }
    assert_eq!((writes, previous), (2, (2, true, true)));
    assert!(expected("other").is_err());
}
