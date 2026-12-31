use super::*;

#[test]
fn all_bound_responses_carry_the_saved_gateway_restrictions() {
    let (reader, b) = fixture("Procedure One()\nEndProcedure");
    let mut method = target(&b, 1);
    method["method_name"] = json!("One");
    for (name, args) in [
        (OPEN, json!({})),
        (HEALTH, json!({})),
        (OBSERVE, target(&b, 1)),
        (SLICE, target(&b, 1)),
        (SEARCH, b.clone()),
        (CONTEXT, method),
        (REFRESH, b.clone()),
        (CLOSE, b.clone()),
    ] {
        let out = reader.call(name, args).unwrap();
        for flag in [
            "native_install_performed",
            "native_binding_verified",
            "writer_authorized",
            "editor_buffer_equivalence_verified",
        ] {
            assert_eq!(out[flag], false, "{name} / {flag}");
        }
        assert_eq!(out["source_view"], b["source_domain"]);
        for key in ["generation", "source_domain", "binding_token"] {
            assert_eq!(out[key], b[key], "{name} / {key}");
        }
    }
}

#[test]
fn rejected_renewal_invalidates_all_prior_symbols() {
    let (mut reader, binding) = fixture("Procedure One()\nEndProcedure");
    reader.call(OBSERVE, target(&binding, 1)).unwrap();
    fake(&mut reader).root = id(7);
    assert!(reader.call(OPEN, json!({})).is_err());
    assert_eq!(
        reader.call(HEALTH, json!({})).unwrap()["status"],
        "STALE_BINDING"
    );
    assert!(reader.call(SEARCH, binding.clone()).is_err());
    assert!(reader.state.lock().unwrap().records.is_empty());
    assert_eq!(reader.call(CLOSE, binding).unwrap()["status"], "CLOSED");
}

#[test]
fn ambiguous_definitions_pagination_and_bounded_context() {
    let source = "Procedure Run()\n Echo(); Echo();\nEndProcedure\nFunction Echo()\nEndFunction\nProcedure ECHO()\nEndProcedure";
    let (mut r, b) = fixture(source);
    let mut t = target(&b, 1);
    r.call(OBSERVE, t.clone()).unwrap();
    t["method_name"] = json!("echo");
    assert_eq!(r.call(CONTEXT, t.clone()).unwrap()["status"], "AMBIGUOUS");
    t["method_name"] = json!("run");
    let out = r.call(CONTEXT, t.clone()).unwrap();
    let calls = out["entries"][0]["direct_calls"].as_array().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["resolution"], "ambiguous_local");
    assert_eq!(calls[0]["candidates"].as_array().unwrap().len(), 2);
    let mut page = b.clone();
    page["query"] = json!("echo");
    page["limit"] = json!(1);
    page["offset"] = json!(1);
    let found = r.call(SEARCH, page).unwrap();
    assert_eq!(found["total"], 2);
    assert_eq!(found["matches"][0]["name"], "ECHO");
    fake(&mut r).text = format!(
        "Procedure Run()\n{}EndProcedure\nProcedure Echo()\nEndProcedure",
        " Echo();\n".repeat(300)
    );
    r.call(OBSERVE, target(&b, 1)).unwrap();
    assert_eq!(
        r.call(CONTEXT, t).unwrap_err()["code"],
        "SAVED_RESPONSE_LIMIT"
    );
}
use std::sync::atomic::{AtomicUsize, Ordering};
pub(super) struct Fake {
    root: String,
    grants: Value,
    text: String,
    fail: Option<&'static str>,
    reads: AtomicUsize,
}
impl Fake {
    pub(super) fn identity(&self) -> Check<(String, Value)> {
        Ok((self.root.clone(), self.grants.clone()))
    }
    pub(super) fn read(&self, _id: &str, main: bool) -> Check<Value> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if let Some(e) = self.fail {
            return Err(e);
        }
        Ok(json!({"range":sha256(b"test"),"text":self.text,"main":main}))
    }
}
const PROP: &str = "fe900d1e-0000-4040-8d85-69f6e45e393c";
fn id(n: u32) -> String {
    format!("de900d1e-0000-4040-8d85-{n:012x}")
}
fn fixture(text: &str) -> (Reader, Value) {
    let mut grants = json!({});
    for n in 1..=6 {
        grants[id(n)] = json!({"wire":{"property_uuid":PROP}});
    }
    let r = Reader::new(
        Db::Fake(Fake {
            root: id(0),
            text: text.into(),
            grants,
            fail: None,
            reads: AtomicUsize::new(0),
        }),
        "database_saved",
    )
    .unwrap();
    assert_eq!(r.call(HEALTH, json!({})).unwrap()["status"], "DISCONNECTED");
    let open = r.call(OPEN, json!({})).unwrap();
    assert_eq!(r.call(OPEN, json!({"nocache":true})).unwrap(), open);
    let bound = json!({"binding_token":open["binding_token"],"generation":1,"source_domain":"database_saved"});
    (r, bound)
}
fn target(b: &Value, n: u32) -> Value {
    let mut v = b.clone();
    v["object_uuid"] = json!(id(n));
    v["property_uuid"] = json!(PROP);
    v
}
fn fake(r: &mut Reader) -> &mut Fake {
    let Db::Fake(f) = &mut r.db else { panic!() };
    f
}
#[test]
fn raw_pages_keep_bom_code_points_and_exact_mixed_endings() {
    let raw = "\u{feff}а🙂\r\nБ\n";
    let (mut r, b) = fixture(raw);
    let mut v = target(&b, 1);
    v["count"] = json!(3);
    let first = r.call(SLICE, v.clone()).unwrap();
    assert_eq!(first["source_sha256"], sha256(raw.as_bytes()));
    assert_eq!(first["text"], "\u{feff}а🙂");
    assert_eq!(first["crlf_count"], 1);
    assert_eq!(first["next_offset"], 3);
    v["offset"] = json!(3);
    assert!(r.call(SLICE, v.clone()).is_err());
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 1);
    v["expected_sha256"] = first["source_sha256"].clone();
    v["count"] = json!(32);
    let second = r.call(SLICE, v.clone()).unwrap();
    assert_eq!(second["text"], "\r\nБ\n");
    assert!(second["next_offset"].is_null());
    assert_eq!(second["index_status"], "UNCHANGED");
    fake(&mut r).text = raw.replace("\r\n", "\n");
    assert_eq!(
        r.call(SLICE, v).unwrap_err()["code"],
        "SAVED_SOURCE_CHANGED"
    );
}
#[test]
fn bad_scope_and_untrusted_inputs_never_reach_source() {
    let (mut r, b) = fixture("Процедура А()\nКонецПроцедуры");
    for (k, v) in [
        ("generation", json!(0)),
        ("generation", json!(true)),
        ("generation", json!(2)),
        ("source_domain", json!("main_saved")),
        ("binding_token", json!("a".repeat(32))),
        ("property_uuid", json!(id(2))),
        ("object_uuid", json!(id(10))),
        ("object_uuid", json!(id(1).to_uppercase())),
        ("nocache", json!(false)),
        ("count", json!(0)),
        ("path", json!("other")),
    ] {
        let mut t = target(&b, 1);
        t[k] = v;
        assert!(r.call(SLICE, t).is_err(), "{k}");
    }
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 0);
    let mut bad = b.clone();
    bad["binding_token"] = json!("0".repeat(32));
    assert!(r.call(CLOSE, bad).is_err());
    assert_eq!(r.call(CLOSE, b.clone()).unwrap()["binding_retired"], true);
    assert!(r.call(OPEN, json!({})).is_err());
    assert!(r.call(OBSERVE, target(&b, 1)).is_err());
    assert_eq!(r.call(HEALTH, json!({})).unwrap()["status"], "CLOSED");
}
#[test]
fn refresh_budget_unknown_close_and_expiration() {
    let (mut r, b) = fixture("Procedure Check()\nEndProcedure");
    for n in 1..=6 {
        r.call(OBSERVE, target(&b, n)).unwrap();
    }
    assert_eq!(r.call(REFRESH, b.clone()).unwrap()["refreshed"], 0);
    for rec in &mut r.state.lock().unwrap().records {
        rec.fresh_until = 0.;
    }
    let result = r.call(REFRESH, b.clone()).unwrap();
    assert_eq!(result["refreshed"], 4);
    assert_eq!(result["remaining_stale"], 2);
    fake(&mut r).fail = Some(UNKNOWN);
    assert_eq!(r.call(REFRESH, b.clone()).unwrap_err()["status"], "unknown");
    assert!(r.call(REFRESH, b.clone()).is_err());
    assert!(r.call(CLOSE, b.clone()).is_err());
    assert_eq!(
        r.call(HEALTH, json!({})).unwrap()["status"],
        "UNKNOWN_RETAIN"
    );
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 11);
}
#[test]
fn binding_renewal_drops_index_and_rejects_old_generation() {
    let (r, b) = fixture("Procedure Check()\nEndProcedure");
    r.call(OBSERVE, target(&b, 1)).unwrap();
    r.state.lock().unwrap().until = 0.;
    assert!(r.call(SEARCH, b.clone()).is_err());
    let open = r.call(OPEN, json!({})).unwrap();
    assert_eq!(open["binding"]["generation"], 2);
    assert!(r.call(CLOSE, b.clone()).is_err());
    let mut new = b;
    new["generation"] = json!(2);
    assert_eq!(r.call(SEARCH, new).unwrap()["total"], 0);
}
#[test]
fn stale_and_unindexable_never_report_fresh_symbols() {
    let (mut r, b) = fixture("Процедура Проба()\nКонецПроцедуры");
    let t = target(&b, 1);
    let mut ctx = t.clone();
    ctx["method_name"] = json!("проба");
    assert_eq!(
        r.call(CONTEXT, ctx.clone()).unwrap()["status"],
        "NOT_OBSERVED"
    );
    r.call(OBSERVE, t.clone()).unwrap();
    fake(&mut r).fail = Some("APPLIED_SOURCE_DRIFT");
    assert!(r.call(OBSERVE, t.clone()).is_err());
    assert_eq!(r.call(CONTEXT, ctx.clone()).unwrap()["status"], "STALE");
    assert_eq!(r.call(SEARCH, b.clone()).unwrap()["total"], 0);
    ctx["include_stale"] = json!(true);
    assert_eq!(r.call(CONTEXT, ctx).unwrap()["stale"], true);
    fake(&mut r).fail = None;
    fake(&mut r).text = "x\n".repeat(8193);
    let read = r.call(SLICE, t).unwrap();
    assert_eq!(read["index_status"], "UNINDEXABLE");
    assert_eq!(read["index_reason"], "LINE_BOUND");
    assert_eq!(read["text"].as_str().unwrap().len(), 4096);
    assert_eq!(r.call(SEARCH, b).unwrap()["total"], 0);
}
#[test]
fn lexical_direct_calls_are_scoped_and_ignore_comments_and_strings() {
    let (mut r, b) = fixture(
        "\u{feff}&НаКлиенте\nПроцедура Пуск(Знач А = \"//(\",\n   Б = 0) Экспорт\n  Локально(); // Забыть()\n  Сообщить(\"1\n  |Тень()\"); Модуль.Общий();\nКонецПроцедуры\nПроцедура Локально()\nКонецПроцедуры",
    );
    r.call(OBSERVE, target(&b, 1)).unwrap();
    let mut v = target(&b, 1);
    v["method_name"] = json!("пуск");
    let data = r.call(CONTEXT, v).unwrap();
    let first = &data["entries"][0];
    assert_eq!(first["symbol"]["directives"], json!(["&НаКлиенте"]));
    assert_eq!(first["symbol"]["parameters"], "Знач А = \"//(\",    Б = 0");
    assert_eq!(first["symbol"]["end_line"], 7);
    assert_eq!(first["direct_calls"].as_array().unwrap().len(), 2);
    assert_eq!(first["direct_calls"][0]["resolution"], "local");
    assert_eq!(first["direct_calls"][1]["callee"], "Модуль.Общий");
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 1);
}
