use super::*;
mod incremental;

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
    build_fixture(text, false)
}
fn with_middle(text: &str) -> (Reader, Value) {
    build_fixture(text, true)
}
fn build_fixture(text: &str, middle: bool) -> (Reader, Value) {
    sized_fixture(text, middle, 6)
}
fn sized_fixture(text: &str, middle: bool, count: u32) -> (Reader, Value) {
    let mut grants = json!({});
    for n in 1..=count {
        grants[id(n)] = json!({"kind":if n == 2 {"CommonModule"} else {"Document"},
            "wire":{"property_uuid":PROP}});
    }
    grants[id(2)]["metadata_name"] = json!("Итоги");
    if middle {
        grants[id(3)]["kind"] = json!("CommonModule");
        grants[id(3)]["metadata_name"] = json!("Свод");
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

const EXPORTED: &str = "Функция Итог() Экспорт\nВозврат 1;\nКонецФункции";

fn incoming_args(b: &Value, row: &Value) -> Value {
    let mut args = target(b, 2);
    args["method_name"] = json!("итог");
    args["incoming"] = json!({"qualifier":"ИтОгИ","revision":row["revision"],
        "expected_sha256":row["source_sha256"]});
    args
}

#[test]
fn incoming_distinguishes_named_target_from_parameters_variables_and_assignments() {
    let (mut r, b) = fixture(EXPORTED);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    let mut args = incoming_args(&b, &goal);
    fake(&mut r).text = concat!(
        "Процедура Печать(Знач Первый, // хвост\n Знач иТоГи = Неопределено)\n Итоги.Итог();\nКонецПроцедуры\n",
        "Процедура Вторая()\n Перем А,\n Итоги; Итоги.Итог();\nКонецПроцедуры\n",
        "Procedure Third()\n Итоги = Make(); Итоги.Итог();\nEndProcedure\n",
        "Procedure Fourth(Val X = \", Итоги\")\n // Var Итоги;\n s = \"Итоги = x;\"; Итоги.Итог(); Чужой.Итог();\nEndProcedure\n",
        "Процедура ЦиклПоСтрокам()\nДля Каждого Итоги Из Список Цикл\nИтоги.Итог();\nКонецЦикла;\nКонецПроцедуры"
    ).into();
    r.call(OBSERVE, target(&b, 1)).unwrap();
    fake(&mut r).text = "Var ИТОГИ Export;\nProcedure Fifth()\n Итоги.Итог();\nEndProcedure".into();
    r.call(OBSERVE, target(&b, 3)).unwrap();
    let out = r.call(CONTEXT, args.clone()).unwrap();
    let q = &out["incoming"];
    assert_eq!(q["qualifier_matches_metadata"], true);
    assert_eq!(q["metadata_candidates"], 1);
    assert_eq!(q["total"], 6);
    assert_eq!(q["global_resolution"], "UNVERIFIED");
    let reasons: Vec<_> = q["matches"].as_array().unwrap().iter()
        .map(|site| site["receiver_conflict"].as_str()).collect();
    assert_eq!(reasons, [Some("parameter"), Some("local_variable"), Some("assignment"),
                         None, Some("loop_variable"), Some("module_variable")]);
    args["incoming"]["qualifier"] = json!("Чужой");
    let out = r.call(CONTEXT, args).unwrap();
    assert_eq!(out["incoming"]["qualifier_matches_metadata"], false);
    assert_eq!(out["incoming"]["metadata_candidates"], 0);
    assert_eq!(out["incoming"]["total"], 1);
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 3);
}

#[test]
fn incoming_name_drift_invalidates_saved_scope() {
    let (mut r, b) = fixture(EXPORTED);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    fake(&mut r).grants[id(2)]["metadata_name"] = json!("Другое");
    assert_eq!(r.call(OPEN, json!({})).unwrap_err()["code"], "SAVED_SCOPE");
    assert!(r.call(CONTEXT, incoming_args(&b, &goal)).is_err());
    assert!(r.state.lock().unwrap().records.is_empty());
}

#[test]
fn incoming_uses_only_fresh_observations_and_no_implicit_reads() {
    let (mut r, b) = fixture(EXPORTED);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    let args = incoming_args(&b, &goal);
    let first = r.call(CONTEXT, args.clone()).unwrap();
    assert_eq!(first["incoming"]["other_scanned_modules"], 0);
    assert_eq!(first["incoming"]["omitted_modules"], 5);
    fake(&mut r).text = concat!(
        "Процедура Печать()\r\n",
        "// Итоги.Итог();\r\n",
        "Стр = \"Итоги.Итог()\";\r\n",
        "Справочник.Итоги.Итог();\r\n",
        "ИТОГИ . // перенос\r\n",
        "  Итог ();\r\n",
        "КонецПроцедуры\r\n"
    ).into();
    let caller = r.call(OBSERVE, target(&b, 1)).unwrap();
    fake(&mut r).text = "Процедура Итог()\nИтог(); Чужой.Итог();\nКонецПроцедуры".into();
    r.call(OBSERVE, target(&b, 3)).unwrap();
    let out = r.call(CONTEXT, args.clone()).unwrap();
    let q = &out["incoming"];
    assert_eq!(q["total"], 1);
    assert_eq!(q["other_scanned_modules"], 2);
    assert_eq!(q["omitted_modules"], 3);
    assert_eq!(q["matches"][0]["caller"], "Печать");
    assert_eq!(q["matches"][0]["line"], 6);
    assert_eq!(q["matches"][0]["source"]["object_uuid"], id(1));
    assert_eq!(q["matches"][0]["source"]["source_sha256"], caller["source_sha256"]);
    assert_eq!(q["global_resolution"], "UNVERIFIED");
    assert_eq!(q["configuration_wide"], false);
    assert_eq!(out["writer_authorized"], false);
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 3);
    let mut plain = args.clone();
    plain.as_object_mut().unwrap().remove("incoming");
    assert!(r.call(CONTEXT, plain).unwrap().get("incoming").is_none());
    r.state.lock().unwrap().records.iter_mut().find(|v| v.id == id(1)).unwrap().fresh_until = 0.;
    let after = r.call(CONTEXT, args.clone()).unwrap();
    assert_eq!(after["incoming"]["total"], 0);
    assert_eq!(after["incoming"]["omitted_modules"], 4);
    fake(&mut r).text = EXPORTED.into();
    r.call(OBSERVE, target(&b, 2)).unwrap();
    assert_eq!(r.call(CONTEXT, args.clone()).unwrap_err()["code"], "BSL_INCOMING_STALE");
    r.call(CLOSE, b).unwrap();
    assert!(r.call(CONTEXT, args).is_err());
}

#[test]
fn incoming_refuses_untrusted_scope_stale_pins_and_ambiguous_exports() {
    let (mut r, b) = fixture(EXPORTED);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    let args = incoming_args(&b, &goal);
    for n in 0..10 {
        let mut bad = args.clone();
        match n {
            0 => bad["incoming"]["revision"] = json!(0),
            1 => bad["incoming"]["expected_sha256"] = json!("a".repeat(64)),
            2 => bad["incoming"]["qualifier"] = json!("Alias.X"),
            3 => bad["incoming"]["path"] = json!("extra"),
            4 => bad["object_uuid"] = json!(id(1)),
            5 => bad["include_stale"] = json!(true),
            6 => bad["generation"] = json!(0),
            7 => bad["source_domain"] = json!("main_saved"),
            8 => bad["method_name"] = json!("Absent"),
            _ => bad["incoming"] = Value::Null,
        }
        assert!(r.call(CONTEXT, bad).is_err(), "{n}");
    }
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 1);
    for body in [format!("{EXPORTED}\n{EXPORTED}"), EXPORTED.replace("Экспорт", "")] {
        fake(&mut r).text = body;
        let new = r.call(OBSERVE, target(&b, 2)).unwrap();
        assert_eq!(r.call(CONTEXT, incoming_args(&b, &new)).unwrap_err()["code"],
            "BSL_INCOMING_UNIQUE_EXPORT_REQUIRED");
    }
}

#[test]
fn incoming_bounds_returned_sites_but_counts_all_calls() {
    let (mut r, b) = fixture(EXPORTED);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    fake(&mut r).text = format!("Procedure Run()\n{}\nEndProcedure", "Итоги.Итог(); ".repeat(70));
    r.call(OBSERVE, target(&b, 1)).unwrap();
    let out = r.call(CONTEXT, incoming_args(&b, &goal)).unwrap();
    assert_eq!(out["incoming"]["total"], 70);
    assert_eq!(out["incoming"]["metadata_candidates"], 70);
    assert_eq!(out["incoming"]["matches"].as_array().unwrap().len(), 64);
    assert_eq!(out["incoming"]["truncated"], true);
}

#[test]
fn incoming_graph_closes_a_cycle_and_stops_at_the_requested_depth() {
    let (mut r, b) = with_middle("Функция Итог() Экспорт\n Возврат Свод.Сумма();\nКонецФункции");
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    fake(&mut r).text = "Функция Сумма() Экспорт\n Возврат Итоги.Итог();\nКонецФункции".into();
    let middle = r.call(OBSERVE, target(&b, 3)).unwrap();
    fake(&mut r).text = "Процедура Печать()\n Свод.Сумма();\nКонецПроцедуры".into();
    r.call(OBSERVE, target(&b, 1)).unwrap();
    let mut args = incoming_args(&b, &goal);
    let direct = r.call(CONTEXT, args.clone()).unwrap();
    assert!(direct["incoming"].get("graph").is_none());
    args["incoming"]["max_depth"] = json!(1);
    let one = r.call(CONTEXT, args.clone()).unwrap();
    let short = &one["incoming"]["graph"];
    assert_eq!(short["depth_limited"], true);
    assert_eq!(short["edges"], json!([{"from":1,"to":0,"line":2}]));
    assert_eq!(short["nodes"][1]["source_sha256"], middle["source_sha256"]);
    args["incoming"]["max_depth"] = json!(4);
    let full = r.call(CONTEXT, args.clone()).unwrap();
    let g = &full["incoming"]["graph"];
    assert_eq!(g["nodes"].as_array().unwrap().len(), 3);
    assert_eq!(g["nodes"][2]["object_uuid"], id(1));
    assert_eq!(g["nodes"][2]["depth"], 2);
    assert_eq!(g["nodes"][2]["method"], "Печать");
    assert_eq!(g["nodes"][1]["revision"], middle["revision"]);
    assert_eq!(g["edges"], json!([{"from":1,"to":0,"line":2},
        {"from":0,"to":1,"line":2},{"from":2,"to":1,"line":2}]));
    assert_eq!(g["depth_limited"], false);
    assert_eq!(g["omitted_modules"], 3);
    assert_eq!(g["configuration_wide"], false);
    assert_eq!(g["global_resolution"], "UNVERIFIED");
    assert_eq!(full["incoming"]["matches"], direct["incoming"]["matches"]);
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 3);
    r.state.lock().unwrap().records[1].fresh_until = 0.;
    let stale = r.call(CONTEXT, args).unwrap();
    assert_eq!(stale["incoming"]["graph"]["edges"], json!([]));
    assert_eq!(stale["incoming"]["graph"]["omitted_modules"], 4);
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 3);
}

#[test]
fn incoming_graph_does_not_follow_conflicts_or_duplicate_definitions() {
    let (mut r, b) = with_middle(EXPORTED);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    fake(&mut r).text = concat!("Процедура Сумма() Экспорт\n Итоги.Итог();\nКонецПроцедуры\n",
        "Процедура СУММА() Экспорт\nКонецПроцедуры").into();
    r.call(OBSERVE, target(&b, 3)).unwrap();
    fake(&mut r).text = "Процедура Печать(Итоги)\n Итоги.Итог(); Свод.Сумма();\nКонецПроцедуры".into();
    r.call(OBSERVE, target(&b, 1)).unwrap();
    let mut args = incoming_args(&b, &goal);
    args["incoming"]["max_depth"] = json!(3);
    let out = r.call(CONTEXT, args).unwrap();
    assert_eq!(out["incoming"]["total"], 2);
    let g = &out["incoming"]["graph"];
    assert_eq!(g["excluded_conflicts"], 1);
    assert_eq!(g["ambiguous_targets"], 1);
    assert_eq!(g["edges"], json!([{"from":1,"to":0,"line":2}]));
}

#[test]
fn incoming_graph_requires_matching_name_and_bounded_integer() {
    let (mut r, b) = fixture(EXPORTED);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    let mut args = incoming_args(&b, &goal);
    for invalid in [json!(-1), json!(0), json!(5), json!(1.5), json!(null), json!("2"), json!(true)] {
        args["incoming"]["max_depth"] = invalid;
        assert!(r.call(CONTEXT, args.clone()).is_err());
    }
    args["incoming"]["max_depth"] = json!(2);
    args["incoming"]["qualifier"] = json!("Подмена");
    assert_eq!(r.call(CONTEXT, args.clone()).unwrap_err()["code"], "BSL_INCOMING_QUALIFIER_MISMATCH");
    args["incoming"]["qualifier"] = json!("Итоги");
    args["incoming"]["other"] = json!(true);
    assert!(r.call(CONTEXT, args).is_err());
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 1);
}

#[test]
fn incoming_graph_limits_nodes_and_edges_independently() {
    let (mut r, b) = fixture(EXPORTED);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    let mut args = incoming_args(&b, &goal);
    args["incoming"]["max_depth"] = json!(2);
    fake(&mut r).text = (0..40).map(|i|
        format!("Procedure Test{i}()\n Итоги.Итог();\nEndProcedure\n")).collect();
    r.call(OBSERVE, target(&b, 1)).unwrap();
    let out = r.call(CONTEXT, args.clone()).unwrap();
    let g = &out["incoming"]["graph"];
    assert_eq!(g["nodes"].as_array().unwrap().len(), 32);
    assert_eq!(g["edges"].as_array().unwrap().len(), 31);
    assert_eq!(g["limit"], "node_limit");
    fake(&mut r).text = format!("Procedure Test()\n{}\nEndProcedure", "Итоги.Итог();\n".repeat(65));
    r.call(OBSERVE, target(&b, 1)).unwrap();
    let out = r.call(CONTEXT, args).unwrap();
    let g = &out["incoming"]["graph"];
    assert_eq!(g["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(g["edges"].as_array().unwrap().len(), 64);
    assert_eq!(g["limit"], "edge_limit");
}

#[test]
fn incoming_graph_skips_unrelated_sites_without_spending_the_budget() {
    let (mut r, b) = with_middle(EXPORTED);
    let goal = r.call(OBSERVE, target(&b, 2)).unwrap();
    fake(&mut r).text = (0..12).map(|i|
        format!("Procedure Run{i}() Export\n Итоги.Итог();\nEndProcedure\n")).collect();
    r.call(OBSERVE, target(&b, 3)).unwrap();
    fake(&mut r).text = format!("Procedure Noise()\n{}\nEndProcedure", "Other.X();\n".repeat(6000));
    r.call(OBSERVE, target(&b, 1)).unwrap();
    let mut args = incoming_args(&b, &goal);
    args["incoming"]["max_depth"] = json!(2);
    let out = r.call(CONTEXT, args).unwrap();
    assert_eq!(out["incoming"]["truncated"], false);
    let g = &out["incoming"]["graph"];
    assert_eq!(g["edges"].as_array().unwrap().len(), 12);
    assert_eq!(g["limit"], Value::Null);
    assert_eq!(g["sites_checked"], 12);
    assert_eq!(fake(&mut r).reads.load(Ordering::SeqCst), 3);
}
