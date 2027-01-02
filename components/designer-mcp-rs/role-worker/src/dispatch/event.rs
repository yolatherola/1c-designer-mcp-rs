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
    need(n == 0.0 || n == 1.0 || n == 2.0, "COUNT_RANGE")?;
    Ok(n as i32)
}
fn expected_count(step: &str) -> Result<i32> {
    match step {
        "pre-client" => Ok(0),
        "post-client" => Ok(1),
        _ => Err("SCHEDULE_STEP"),
    }
}
pub(super) fn scheduled_count(root: &Path, dll: &str, step: &str) -> Result<Value> {
    let expected = expected_count(step)?;
    let conn = connector(dll)?;
    let file = format!("File=\"{}\";", root.join("database").display());
    let session = invoke(&conn, "Connect", Some(file.as_str().into()))?;
    need(
        text(&object(&session, "Metadata")?, "Name")? == "MetadataAccessEventsFixture",
        "METADATA",
    )?;
    mark(root, "observation", step)?;
    let counter = count(&session)?;
    need(counter == expected, "SCHEDULE_COUNTER")?;
    Ok(json!({"counter":counter,"writes":0}))
}
#[test]
fn schedule_steps_are_read_only_and_ordered() {
    assert_eq!(expected_count("pre-client"), Ok(0));
    assert_eq!(expected_count("post-client"), Ok(1));
    for label in ["control", "trigger", "client", ""] {
        assert!(expected_count(label).is_err());
    }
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
fn expected(
    step: &str,
    initial_counter: Option<u8>,
) -> Result<(&'static str, bool, (i32, bool, bool), (i32, bool, bool))> {
    let base = match initial_counter {
        None => 1,
        Some(0) => 0,
        _ => return Err("COUNTER_POLICY"),
    };
    let initial = (base, false, false);
    let control = (base, true, false);
    let triggered = (base + 1, true, true);
    match step {
        "control" => Ok((CONTROL, true, initial, control)),
        "check-control" => Ok((CONTROL, false, control, control)),
        "trigger" => Ok((TRIGGER, true, control, triggered)),
        "check-trigger" => Ok((TRIGGER, false, triggered, triggered)),
        _ => Err("STEP"),
    }
}
pub(super) fn run(root: &Path, dll: &str, job: &crate::Grant, step: &str) -> Result<Value> {
    let (code, write, before, after) = expected(step, job.initial_counter)?;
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
    for (policy, base) in [(None, 1), (Some(0), 0)] {
        let mut previous = (base, false, false);
        let mut writes = 0;
        for step in ["control", "check-control", "trigger", "check-trigger"] {
            let (_, write, start, end) = expected(step, policy).unwrap();
            assert_eq!(previous, start);
            assert_eq!(write, matches!(step, "control" | "trigger"));
            assert_eq!(end.0 - start.0, i32::from(step == "trigger"));
            if !write {
                assert_eq!(start, end);
            }
            writes += u8::from(write);
            previous = end;
        }
        assert_eq!((writes, previous), (2, (base + 1, true, true)));
        assert!(expected("other", policy).is_err());
    }
}
#[test]
fn initial_counter_cannot_be_chosen_by_observation() {
    assert!(expected("control", Some(1)).is_err());
    assert_ne!(
        expected("trigger", None).unwrap().2,
        expected("trigger", Some(0)).unwrap().2
    );
}
