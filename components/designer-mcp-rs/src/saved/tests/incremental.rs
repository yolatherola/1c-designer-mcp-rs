use super::*;

fn pin(row: &Value) -> Value {
    json!({"object_uuid":row["object_uuid"],"property_uuid":row["property_uuid"],
        "revision":row["revision"],"expected_sha256":row["source_sha256"]})
}

fn refresh(b: &Value, rows: &[Value]) -> Value {
    let mut args = b.clone();
    args["targets"] = json!(rows);
    args
}

#[test]
fn selective_refresh_replaces_only_the_changed_callers() {
    let (mut r, b) = with_middle(EXPORTED);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    let mut args = incoming_args(&b, &goal);
    args["incoming"]["max_depth"] = json!(3);
    fake(&mut r).text = "Procedure Total() Export\n Итоги.Итог();\nEndProcedure".into();
    let middle = r.call(OBSERVE, target(&b, 3)).unwrap();
    fake(&mut r).text = "Procedure Print()\n Свод.Total();\nEndProcedure".into();
    let top = r.call(OBSERVE, target(&b, 1)).unwrap();
    let before = r.call(CONTEXT, args.clone()).unwrap();
    assert_eq!(before["incoming"]["graph"]["edges"].as_array().unwrap().len(), 2);

    let selected = refresh(&b, &[pin(&middle)]);
    fake(&mut r).text = "Procedure Total() Export\n Other.Use();\nEndProcedure".into();
    let out = r.call(REFRESH, selected.clone()).unwrap();
    assert_eq!(out["refreshed"], 1);
    assert_eq!(out["reindexed"], 1);
    assert_eq!(out["reused"], 0);
    assert_eq!(out["writer_authorized"], false);
    assert_eq!(out["body_retained"], false);
    assert_eq!(out["observations"][0]["index_status"], "APPLIED");
    let after = r.call(CONTEXT, args.clone()).unwrap();
    assert_eq!(after["incoming"]["total"], 0);
    assert_eq!(after["incoming"]["graph"]["edges"], json!([]));
    assert_eq!(after["incoming"]["graph"]["sites_checked"], 0);
    assert_eq!(r.call(REFRESH, selected).unwrap_err()["code"], "SAVED_REFRESH_PIN");
    let changed = pin(&out["observations"][0]);
    fake(&mut r).text = "Procedure Total() Export\n // move\n Итоги.Итог();\nEndProcedure".into();
    r.call(REFRESH, refresh(&b, &[changed])).unwrap();
    let new = r.call(CONTEXT, args).unwrap();
    let g = &new["incoming"]["graph"];
    assert_eq!(g["edges"][0]["line"], 3);
    assert_eq!(g["edges"][1]["line"], 2);
    assert_eq!(g["nodes"][0]["revision"], goal["revision"]);
    assert_eq!(g["nodes"][2]["revision"], top["revision"]);
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 5);
}

#[test]
fn selective_refresh_preflights_every_pin_before_any_read() {
    let (mut r, b) = fixture(EXPORTED);
    let first = pin(&r.call(OBSERVE, target(&b, 1)).unwrap());
    let second = pin(&r.call(OBSERVE, target(&b, 2)).unwrap());
    for (field, value) in [
        ("object_uuid", json!(id(3))), ("object_uuid", json!(id(11))),
        ("property_uuid", json!(id(5))), ("revision", json!(0)),
        ("revision", json!(1)), ("revision", json!("2")),
        ("expected_sha256", json!("0".repeat(64))), ("expected_sha256", Value::Null),
        ("mode", json!("all")),
    ] {
        let mut wrong = second.clone();
        wrong[field] = value;
        let err = r.call(REFRESH, refresh(&b, &[first.clone(), wrong])).unwrap_err();
        assert_eq!(err["automaticRetry"], false);
    }
    for rows in [json!([]), json!({}), Value::Null, json!([first, first]), json!([first, second, first, second, first])] {
        let mut bad = b.clone();
        bad["targets"] = rows;
        assert_eq!(r.call(REFRESH,bad).unwrap_err()["code"], BAD);
    }
    for (key, value) in [("source_domain", json!("main_saved")), ("generation", json!(2)),
        ("binding_token",json!("f".repeat(32)))] {
        let mut wrong = refresh(&b, std::slice::from_ref(&first));
        wrong[key] = value;
        assert_eq!(r.call(REFRESH, wrong).unwrap_err()["code"], STALE);
    }
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 2);
    let out = r.call(REFRESH, refresh(&b, &[second,first])).unwrap();
    assert_eq!(out["reused"], 2);
    assert_eq!(out["observations"][0]["object_uuid"], id(2));
    assert_eq!(out["observations"][1]["object_uuid"], id(1));
}

#[test]
fn selective_refresh_reuses_parsed_module_but_retires_old_revision() {
    let (mut r, b) = fixture(EXPORTED);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    let old = incoming_args(&b, &goal);
    for n in [1,3,4,5,6] {
        r.call(OBSERVE, target(&b, n)).unwrap();
    }
    for record in &mut r.state.lock().unwrap().records {
        record.fresh_until = 0.;
    }
    let out = r.call(REFRESH, refresh(&b, &[pin(&goal)])).unwrap();
    assert_eq!(out["remaining_stale"], 5);
    assert_eq!(out["observations"][0]["index_status"], "UNCHANGED");
    assert_eq!(out["observations"][0]["source_sha256"], goal["source_sha256"]);
    assert_eq!(out["observations"][0]["revision"], 7);
    assert_eq!(r.call(CONTEXT,old).unwrap_err()["code"], "BSL_INCOMING_STALE");
    let new = incoming_args(&b, &out["observations"][0]);
    assert_eq!(r.call(CONTEXT,new).unwrap()["incoming"]["omitted_modules"], 5);
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 7);
}

#[test]
fn selective_refresh_excludes_failed_or_unindexable_callers() {
    for fail in [true, false] {
        let (mut r, b) = fixture(EXPORTED);
        let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
        fake(&mut r).text = "Procedure Use()\n Итоги.Итог();\nEndProcedure".into();
        let caller = r.call(OBSERVE, target(&b, 1)).unwrap();
        let args = incoming_args(&b, &goal);
        assert_eq!(r.call(CONTEXT, args.clone()).unwrap()["incoming"]["total"], 1);
        if fail { fake(&mut r).fail = Some("APPLIED_SOURCE_DRIFT"); }
        else { fake(&mut r).text = "x\n".repeat(8193); }
        let out = r.call(REFRESH, refresh(&b, &[pin(&caller)])).unwrap();
        assert_eq!(out["refreshed"], 0);
        assert_eq!(out[if fail {"refused"} else {"unindexable"}], 1);
        assert_eq!(out["observations"][0]["index_fresh"], false);
        assert!(out["observations"][0].get("source_sha256").is_none());
        assert_eq!(r.call(CONTEXT,args).unwrap()["incoming"]["total"], 0);
    }
}

#[test]
fn selective_refresh_stops_on_unknown_and_preserves_ownership() {
    let (mut r, b) = fixture(EXPORTED);
    let selected = (1..=4).map(|i|pin(&r.call(OBSERVE,target(&b,i)).unwrap())).collect::<Vec<_>>();
    fake(&mut r).fail = Some(UNKNOWN);
    let args = refresh(&b, &selected);
    assert_eq!(r.call(REFRESH,args.clone()).unwrap_err()["status"], "unknown");
    assert_eq!(r.call(REFRESH,args).unwrap_err()["code"], "SAVED_UNKNOWN_RETAIN");
    assert!(r.call(CLOSE,b).is_err());
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 5);
}

#[test]
fn reverse_index_preserves_source_order_and_conflicts() {
    let (mut r, b) = fixture(EXPORTED);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    fake(&mut r).text = concat!(
        "Procedure Z()\n Other.Итог(); Итоги.ИТОГ(); Итоги.Итог();\n Итоги.Другое();\nEndProcedure\n",
        "Procedure A(Итоги)\n Итоги.Итог();\nEndProcedure\n",
        "Procedure B()\n Итоги.Итог();\nEndProcedure").into();
    r.call(OBSERVE, target(&b, 1)).unwrap();
    let mut args = incoming_args(&b, &goal);
    args["incoming"]["max_depth"] = json!(1);
    let out = r.call(CONTEXT,args).unwrap();
    let inc = &out["incoming"];
    let rows = inc["matches"].as_array().unwrap();
    assert_eq!(rows.iter().map(|r| r["caller"].as_str().unwrap()).collect::<Vec<_>>(), ["Z","Z","A","B"]);
    assert_eq!(rows[2]["receiver_conflict"], "parameter");
    assert_eq!(inc["graph"]["sites_checked"], 4);
    assert_eq!(inc["graph"]["edges"].as_array().unwrap().len(), 3);
}

#[test]
fn reverse_index_budget_still_limits_actual_matching_sites() {
    let (mut r, b) = sized_fixture(EXPORTED, false, 10);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    fake(&mut r).text = format!("Procedure Noise(Итоги)\n{}\nEndProcedure", "Итоги.Итог();".repeat(8192));
    for n in (1..=10).filter(|n| *n != 2) {
        r.call(OBSERVE, target(&b,n)).unwrap();
    }
    let mut args = incoming_args(&b, &goal);
    args["incoming"]["max_depth"] = json!(2);
    let out = r.call(CONTEXT,args).unwrap();
    let g = &out["incoming"]["graph"];
    assert_eq!(g["limit"], "site_budget");
    assert_eq!(g["sites_checked"], 65536);
    assert_eq!(g["excluded_conflicts"], 65536);
    assert_eq!(g["edges"], json!([]));
    assert_eq!(out["incoming"]["total"], 9*8192);
}
