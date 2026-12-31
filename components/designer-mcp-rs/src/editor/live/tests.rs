//! Synthetic, process-free fixtures. These exercise the same receipt join,
//! capture registry and response builders used after the owner has read.
use super::*;

const ROOT: &str = "11111111-2222-3333-4444-555555555555";
const OBJ: &str = "22222222-3333-4444-5555-666666666666";
const PROP: &str = "33333333-4444-5555-6666-777777777777";
const SID: &str = "dddddddddddddddddddddddddddddddd";
const OLD: &str = "\u{feff}Процедура Альфа()\r\n    Бета();\r\nКонецПроцедуры\r\nФункция Бета()\r\n    Возврат \"Тест😀\";\r\nКонецФункции\r\n";
const OBJECT: &str = "Процедура Синтетика()\r\n    Значение = 1;\r\nКонецПроцедуры\r\n";
fn cfg(kind: &str, body: &str) -> Settings {
    let wire = json!({"class_uuid":ROOT,"property_uuid":PROP,"parent_uuid":ROOT,"adapter_id":1});
    serde_json::from_value(json!({"pid":101,"birth":"1".repeat(16),"service_pid":2,"service_birth":"2",
        "root":"test","platform":"test","seal":"","ready":"","owner":"","library":"",
        "targets":{(OBJ):{"kind":kind,"wire":wire,"form_type":null,"initial":sha256(body.as_bytes()),"changes":[]}}})).unwrap()
}

fn capture(bank: &mut Bank, c: &Settings, uid: &str, body: &str, n: u64) -> Value {
    publish_fixture(bank, c, uid, body, n).unwrap()
}

fn publish_fixture(bank: &mut Bank, c: &Settings, uid: &str, body: &str, n: u64) -> Check<Value> {
    let name = (c.targets[uid].kind == "CommonModule").then(|| "Итоги".into());
    publish_bound(bank, c, uid, body, n, SID, name)
}

fn publish_bound(bank: &mut Bank, c: &Settings, uid: &str, body: &str, n: u64,
                 session: &str, name: Option<String>) -> Check<Value> {
    let t = &c.targets[uid];
    let hash = sha256(body.as_bytes());
    let mut state = State {
        session: Some(session.into()),
        sequence: n,
        ..Default::default()
    };
    let raw = format!("{:032x}", n + 1000);
    let public = format!("{n:032x}");
    let reply = json!({"status":"captured","session_id":session,"object_uuid":uid,"module_kind":t.kind,
        "class_uuid":t.wire["class_uuid"],"property_uuid":t.wire["property_uuid"],
        "parent_uuid":t.wire["parent_uuid"],"form_type":t.form_type,
        "source_domain":"editor_live","sha256":hash,"offset":0,"capture_id":raw,
        "dirty":true,"writable":true,"pageSource":"rust"});
    let receipt = json!({"objectUuid":uid,"target":t.wire,"beforeFlags":36,"afterFlags":36,
        "captureVersion":4,"sourceSha256":hash});
    let args: ReadArgs =
        serde_json::from_value(json!({"session_id":session,"object_uuid":uid,"count":1})).unwrap();
    let reply = state
        .accept_capture(c, &args, reply, &receipt, Some(body.into()))
        .unwrap();
    let snapshot = state
        .captures
        .remove(field(&reply, "capture_id").unwrap())
        .unwrap();
    assert!(state.captures.is_empty());
    let row = bank.publish(
        c,
        ROOT,
        &"e".repeat(64),
        session,
        public,
        snapshot,
        name,
        bank.last_time.unwrap_or(10.),
    )?;
    assert_eq!(row["writer_authorized"], false);
    assert_ne!(row["capture_id"], raw);
    assert_eq!(row["native_read_performed"], true);
    Ok(row)
}

#[test]
fn last_possible_page_uses_unicode_scalars_and_no_unreachable_continuation() {
    let mut bank = Bank::default();
    let mut body = "X\n".repeat(65535) + "Y😀";
    let c = cfg("Document", &body);
    let row = capture(&mut bank, &c, OBJ, &body, 1);
    let args = json!({"source_domain":DOMAIN,"capture_id":row["capture_id"],"offset":131071,"count":1,"expected_sha256":row["source_sha256"]});
    let page = reply(&mut bank, &c, EDITOR_PAGE, args);
    assert_eq!(page["body"], "😀");
    assert_eq!(page["complete"], true);
    body.push('Z');
    let c = cfg("Document", &body);
    assert_eq!(publish_fixture(&mut bank, &c, OBJ, &body, 2), Err(TOO_LONG));
}

fn reply(bank: &mut Bank, c: &Settings, name: &str, a: Value) -> Value {
    let Action::Reply(row) = bank.plan(name, &a, c, Some(SID), 11.).unwrap() else {
        panic!("unexpected native read")
    };
    row
}

fn example(common: bool) -> Value {
    let (kind, body, names) = if common {
        (
            "CommonModule",
            OLD,
            [OPEN, OBSERVE, READ_PAGE, SEARCH, CONTEXT, REFRESH, CLOSE],
        )
    } else {
        (
            "Document",
            OBJECT,
            [
                OPEN_EDITOR,
                OBSERVE_EDITOR,
                EDITOR_PAGE,
                SEARCH_EDITOR,
                EDITOR_CONTEXT,
                REFRESH_EDITOR,
                CLOSE_EDITOR,
            ],
        )
    };
    let c = cfg(kind, body);
    let mut bank = Bank::default();
    let mut a = json!({"object_uuid":OBJ,"source_domain":DOMAIN});
    if !common {
        a["property_uuid"] = json!(PROP)
    }
    assert!(bank.plan(names[0], &a, &c, None, 10.).is_err());
    assert!(matches!(bank.plan(names[0],&a,&c,Some(SID),10.),Ok(Action::Read(id)) if id==OBJ));
    let row = capture(&mut bank, &c, OBJ, body, 1);
    let cap = json!({"source_domain":DOMAIN,"capture_id":row["capture_id"]});
    let mut target = cap.clone();
    if common {
        target["object_uuid"] = json!(OBJ);
        target["property_uuid"] = json!(PROP);
    }
    let observed = reply(&mut bank, &c, names[1], target.clone());
    assert_eq!(observed["native_read_performed"], false);
    assert_eq!(observed["source_sha256"], sha256(body.as_bytes()));
    let mut page = target.clone();
    page["count"] = json!(7);
    let first = reply(&mut bank, &c, names[2], page.clone());
    page["offset"] = first["next_offset"].clone();
    page["count"] = json!(16384);
    assert!(bank.plan(names[2], &page, &c, Some(SID), 11.).is_err());
    page["expected_sha256"] = json!("0".repeat(64));
    assert!(bank.plan(names[2], &page, &c, Some(SID), 11.).is_err());
    page["expected_sha256"] = observed["source_sha256"].clone();
    let last = reply(&mut bank, &c, names[2], page);
    let key = if common { "text" } else { "body" };
    assert_eq!(
        field(&first, key).unwrap().to_owned() + field(&last, key).unwrap(),
        body
    );
    assert_eq!(first["next_offset"], 7);
    if common {
        assert_eq!(last["next_offset"], Value::Null);
        assert_eq!(last["total_code_points"], body.chars().count());
        assert_eq!(last["utf16_units"], body.encode_utf16().count());
        assert_eq!(last["bom_present"], true);
    } else {
        assert_eq!(last["next_offset"], body.chars().count());
        assert_eq!(last["complete"], true);
    }
    let symbols = reply(&mut bank, &c, names[3], cap.clone());
    let mut context = target.clone();
    context["method_name"] = json!(if common {
        "Альфа"
    } else {
        "Синтетика"
    });
    let result = reply(&mut bank, &c, names[4], context);
    assert_eq!(result["context"]["status"], "FOUND");
    assert_eq!(result["context"]["body_included"], true);
    assert_eq!(result["context"]["writer_authorized"], false);
    assert!(matches!(bank.plan(names[5],&cap,&c,Some(SID),11.),Ok(Action::Read(id)) if id==OBJ));
    let fresh = capture(&mut bank, &c, OBJ, body, 2);
    assert!(bank.plan(names[1], &target, &c, Some(SID), 11.).is_err());
    let closing = json!({"source_domain":DOMAIN,"capture_id":fresh["capture_id"]});
    let closed = reply(&mut bank, &c, names[6], closing.clone());
    assert_eq!(closed["body_retained"], false);
    assert_eq!(closed["native_connection_closed"], false);
    assert!(bank.plan(names[6], &closing, &c, Some(SID), 11.).is_err());
    assert!(bank.entries.is_empty());
    json!({"open":row,"observed":observed,"first":first,"last":last,"symbols":symbols,
        "method":result,"refreshed":fresh,"closed":closed})
}

fn analysis_args(row: &Value) -> Value {
    json!({"capture_id":row["capture_id"],"object_uuid":OBJ,"property_uuid":PROP,
        "expected_sha256":row["source_sha256"],"source_domain":DOMAIN,"nocache":true})
}

#[test]
fn syntax_requires_explicit_grant_and_exact_schema() {
    let c = cfg("CommonModule", OLD);
    let mut bank = Bank::default();
    let row = capture(&mut bank, &c, OBJ, OLD, 1);
    let a = analysis_args(&row);
    assert!(!bank.enabled(ANALYZE));
    assert!(matches!(
        bank.plan(ANALYZE, &a, &c, Some(SID), 11.),
        Err("LIVE_SYNTAX_DISABLED")
    ));
    assert!(
        Bank::open(&[
            "--syntax-sha256".into(),
            "fake".into(),
            "--owned-editor".into()
        ])
        .is_err()
    );
    assert!(Bank::open(&["--editor".into()]).is_err());
    let schema = Value::Object((*tool(ANALYZE).unwrap().input_schema).clone());
    assert_eq!(
        sha256(&serde_json::to_vec(&schema).unwrap()),
        "a1de1f0f37e9e9974a4131f538f7d62d75fa31945813193b5ac86d2467c39983"
    );
    for key in [
        "capture_id",
        "object_uuid",
        "property_uuid",
        "source_domain",
        "expected_sha256",
    ] {
        let mut bad = a.clone();
        bad.as_object_mut().unwrap().remove(key);
        assert!(validate(ANALYZE, &bad).is_err());
    }
    for (key, value) in [
        ("nocache", json!(false)),
        ("expected_sha256", Value::Null),
        ("expected_sha256", json!("A".repeat(64))),
        ("text", json!(OLD)),
        ("program", json!("worker")),
    ] {
        let mut bad = a.clone();
        bad[key] = value;
        assert!(validate(ANALYZE, &bad).is_err());
    }
}

#[test]
fn syntax_checks_untrusted_bytes_even_for_empty_or_overlapping_spans() {
    let text = "😀X\r\nБ";
    let c = cfg("CommonModule", text);
    let mut bank = Bank::default();
    capture(&mut bank, &c, OBJ, text, 1);
    let snap = bank.entries[0].snapshot.as_ref().unwrap();
    let make = |ranges: Value| json!({"protocol":1,"sha256":snap.source,"ranges":ranges});
    let parse = |v: &Value| syntax::decode(snap, &serde_json::to_vec(v).unwrap());
    let good = parse(&make(json!([[7, 9], [4, 4], [0, 5], [9, 9]]))).unwrap();
    assert_eq!(good[0]["range"]["end"], json!({"line":1,"character":1}));
    assert_eq!(good[1]["range"]["start"]["character"], 2);
    assert_eq!(good[2]["range"]["end"]["character"], 3);
    assert_eq!(good[3]["range"]["end"]["line"], 1);
    for ranges in [
        json!([[0, 1]]),
        json!([[6, 7]]),
        json!([[4, 0]]),
        json!([[0, 4], [9, 10]]),
        json!([[-1, 4]]),
        json!(vec![[0, 0]; 257]),
    ] {
        assert!(parse(&make(ranges)).is_err());
    }
    for (k, v) in [
        ("protocol", json!(2)),
        ("sha256", json!("0".repeat(64))),
        ("body", json!(text)),
    ] {
        let mut bad = make(json!([]));
        bad[k] = v;
        assert!(parse(&bad).is_err());
    }
    assert!(syntax::decode(snap, b"").is_err());
    assert!(syntax::decode(snap, &[b' '; 16385]).is_err());
}

#[test]
#[ignore = "requires a reviewed ../syntax/designer-bsl.exe and DESIGNER_BSL_SHA256"]
fn syntax_worker_on_verified_snapshots() {
    let pin = std::env::var("DESIGNER_BSL_SHA256").unwrap();
    assert!(syntax::Parser::new(&"0".repeat(64)).is_err());
    let argv = [
        "--syntax-sha256".into(),
        pin.clone().into(),
        "--owned-editor".into(),
    ];
    let (mut bank, args) = Bank::open(&argv).unwrap();
    assert_eq!(args[0], "--owned-editor");
    assert_eq!(TOOLS.iter().filter(|name| bank.enabled(name)).count(), 16);
    let fixtures = [
        ("Процедура Т()\nКонецПроцедуры\n", true),
        ("\u{feff}// 😀\r\nКонецЕсли;\r\n", false),
        (
            "Процедура Пример()\n    А = \"🧪🧪\"; Б = ;\nКонецПроцедуры\n",
            false,
        ),
        (
            "Процедура Пример()\n    А = \"🧪🧪\"; Б = 1;\nКонецПроцедуры\n",
            true,
        ),
    ];
    let mut last = None;
    for (i, (body, valid)) in fixtures.into_iter().enumerate() {
        let c = cfg("CommonModule", body);
        let row = capture(&mut bank, &c, OBJ, body, i as u64 + 1);
        let a = analysis_args(&row);
        if let Some(old) = last {
            assert!(bank.plan(ANALYZE, &old, &c, Some(SID), 11.).is_err());
        }
        for (k, v) in [
            ("expected_sha256", json!("0".repeat(64))),
            ("object_uuid", json!(ROOT)),
            ("property_uuid", json!(ROOT)),
            ("capture_id", json!(SID)),
        ] {
            let mut bad = a.clone();
            bad[k] = v;
            assert!(bank.plan(ANALYZE, &bad, &c, Some(SID), 11.).is_err());
        }
        let answer = reply(&mut bank, &c, ANALYZE, a.clone());
        assert_eq!(answer["status"], "CAPTURE_SYNTAX_ANALYZED");
        assert_eq!(answer["syntax_valid"], valid);
        assert_eq!(answer["analyzer_sha256"], pin);
        assert_eq!(answer["capture_version"], i + 1);
        assert_eq!(answer["source_sha256"], row["source_sha256"]);
        for k in [
            "native_read_performed",
            "source_body_included",
            "writer_authorized",
            "platform_compilation_performed",
            "syntax_analysis_blocked",
        ] {
            assert_eq!(answer[k], false);
        }
        assert!(!answer.to_string().contains("Пример"));
        if i == 1 {
            assert_eq!(
                answer["diagnostics"][0]["range"]["end"],
                json!({"line":1,"character":9})
            );
        }
        if i == 2 {
            assert_eq!(
                answer["diagnostics"][0]["range"]["start"],
                json!({"line":1,"character":20})
            );
        }
        last = Some(a);
    }
    let c = cfg("CommonModule", fixtures[3].0);
    assert!(matches!(
        bank.plan(ANALYZE, &last.unwrap(), &c, Some(SID), 72.),
        Err(EXPIRED)
    ));
    let c = cfg("Document", OBJECT);
    let other = capture(&mut bank, &c, OBJ, OBJECT, 6);
    assert!(
        bank.plan(ANALYZE, &analysis_args(&other), &c, Some(SID), 73.)
            .is_err()
    );
}

#[test]
fn terminal_binds_to_the_last_explicit_close_and_exact_session() {
    let pin = "e".repeat(64);
    for (kind, close, end, other, digest) in [
        (
            "CommonModule",
            CLOSE,
            END_COMMON,
            END_EDITOR,
            "9028bf65c5dbe703589fd54ec4ac8b10f60fd35c8183a634a861ab026d2ff290",
        ),
        (
            "Document",
            CLOSE_EDITOR,
            END_EDITOR,
            END_COMMON,
            "85877c7223aa15a31a683ab8a0251c87a877d06fc9eabf9dbbb3e35b44cd3465",
        ),
    ] {
        let schema = Value::Object((*tool(end).unwrap().input_schema).clone());
        assert_eq!(sha256(&serde_json::to_vec(&schema).unwrap()), digest);
        let mut bank = Bank::default();
        let cfg = cfg(kind, OBJECT);
        let valid = json!({"nocache":true});
        assert!(!bank.enabled(end));
        bank.direct_terminal = true;
        assert!(bank.enabled(end));
        assert!(bank.terminal_request(end, &valid, &pin, SID).is_err());
        let row = capture(&mut bank, &cfg, OBJ, OBJECT, 1);
        assert_eq!(
            bank.terminal_request(end, &valid, &pin, SID),
            Err("LIVE_CAPTURE_OPEN")
        );
        let a = json!({"capture_id":row["capture_id"],"source_domain":DOMAIN});
        reply(&mut bank, &cfg, close, a);
        for bad in [
            json!({"nocache":false}),
            json!({"session_id":SID}),
            json!({"force":true}),
        ] {
            assert!(bank.terminal_request(end, &bad, &pin, SID).is_err());
        }
        assert!(bank.terminal_request(other, &valid, &pin, SID).is_err());
        assert!(
            bank.terminal_request(end, &valid, &"0".repeat(64), SID)
                .is_err()
        );
        assert!(
            bank.terminal_request(end, &valid, &pin, &"a".repeat(32))
                .is_err()
        );
        bank.terminal_request(end, &valid, &pin, SID).unwrap();
        bank.direct_terminal = false;
        assert!(bank.terminal_request(end, &valid, &pin, SID).is_err());
        bank.direct_terminal = true;
        bank.retire();
        assert!(bank.terminal_request(end, &valid, &pin, SID).is_err());
    }
}

#[test]
fn live_reference_vectors() {
    let bank = Bank::default();
    let schemas: serde_json::Map<String, Value> = TOOLS
        .iter()
        .filter(|name| bank.enabled(name))
        .map(|name| {
            (
                name.to_string(),
                Value::Object((*tool(name).unwrap().input_schema).clone()),
            )
        })
        .collect();
    assert_eq!(schemas.len(), 15);
    let data = json!({"common":example(true),"editor":example(false),"schemas":schemas});
    // Only the two synthetic constants above are used for these interop vectors.
    println!("LIVE_TEST_VECTOR {}", data);
}

#[test]
fn rejects_aliases_mixed_targets_bad_limits_and_unbound_requests() {
    let c = cfg("CommonModule", OLD);
    let mut bank = Bank::default();
    let disconnected = bank.plan(HEALTH, &json!({}), &c, None, 1.).unwrap();
    assert!(matches!(disconnected,Action::Reply(row) if row["status"]=="DISCONNECTED"));
    let row = capture(&mut bank, &c, OBJ, OLD, 1);
    let id = row["capture_id"].clone();
    let target =
        json!({"source_domain":DOMAIN,"capture_id":id,"object_uuid":OBJ,"property_uuid":PROP});
    for (key, bad) in [
        ("property_uuid", json!(ROOT)),
        ("object_uuid", json!(ROOT)),
        ("source_domain", json!("database_saved")),
        ("nocache", json!(false)),
        ("offset", json!(true)),
        ("count", json!(0)),
        ("count", json!(16385)),
        ("offset", json!(131073)),
        ("extra", json!(1)),
    ] {
        let mut a = target.clone();
        a[key] = bad;
        assert!(bank.plan(READ_PAGE, &a, &c, Some(SID), 11.).is_err());
    }
    let cap = json!({"source_domain":DOMAIN,"capture_id":id});
    assert!(bank.plan(EDITOR_PAGE, &cap, &c, Some(SID), 11.).is_err());
    assert!(bank.plan(CLOSE_EDITOR, &cap, &c, Some(SID), 11.).is_err());
    assert!(bank.plan(READ_PAGE, &target, &c, None, 11.).is_err());
    assert!(tool("live_apply_editor_change").is_none());
    assert!(!bank.enabled(END_COMMON) && !bank.enabled(END_EDITOR));
    for name in [END_COMMON, END_EDITOR] {
        assert!(
            bank.terminal_request(name, &json!({}), &"e".repeat(64), SID)
                .is_err()
        );
    }
    assert_eq!(bank.entries.len(), 1);
    bank.retire();
    assert!(bank.plan(OBSERVE, &target, &c, Some(SID), 11.).is_err());
}

#[test]
fn expiration_drops_body_and_index_while_common_can_be_refreshed_explicitly() {
    for kind in ["Document", "CommonModule"] {
        let common = kind == "CommonModule";
        let c = cfg(kind, OLD);
        let mut bank = Bank::default();
        let row = capture(&mut bank, &c, OBJ, OLD, 1);
        let a = json!({"source_domain":DOMAIN,"capture_id":row["capture_id"]});
        let key = if common { SEARCH } else { SEARCH_EDITOR };
        assert!(matches!(
            bank.plan(key, &a, &c, Some(SID), 70.),
            Err(EXPIRED)
        ));
        assert!(bank.entries[0].snapshot.is_none() && bank.entries[0].index.is_none());
        let refresh = if common { REFRESH } else { REFRESH_EDITOR };
        assert_eq!(bank.plan(refresh, &a, &c, Some(SID), 71.).is_ok(), common);
        assert!(bank.plan(HEALTH, &json!({}), &c, Some(SID), 69.).is_err());
        assert!(bank.entries.is_empty());
    }
}

#[test]
fn bounded_context_preserves_crlf_and_avoids_false_cross_object_links() {
    let text = format!(
        "Процедура Начало()\r\n    Получатель. // продолжение\r\n   Зависимость();\r\n    Зов();\r\n    // {}\r\nКонецПроцедуры\r\nПроцедура Зависимость()\r\nКонецПроцедуры\r\nПроцедура Зов()\r\n    Начало();\r\nКонецПроцедуры\r\n",
        "🟢".repeat(4100)
    );
    let mut bank = Bank::default();
    let c = cfg("Report", &text);
    let row = capture(&mut bank, &c, OBJ, &text, 1);
    let args =
        json!({"source_domain":DOMAIN,"capture_id":row["capture_id"],"method_name":"начало"});
    let result = reply(&mut bank, &c, EDITOR_CONTEXT, args);
    let ctx = &result["context"];
    let bytes = serde_json::to_vec(ctx).unwrap().len();
    assert!(bytes <= 24576);
    assert_eq!(ctx["budget"]["used_utf8_bytes"], bytes);
    assert_eq!(ctx["truncated"], true);
    assert_eq!(
        ctx["unresolved"][0]["classification"],
        "qualified_callsite_uncertain"
    );
    assert_eq!(
        ctx["neighbors"][0]["relations"],
        json!(["callee", "caller"])
    );
    assert_eq!(ctx["callers"][0]["symbol"]["name"], "Зов");
    let snippet = &ctx["snippets"][0];
    assert!(snippet["utf8_bytes"].as_u64().unwrap() <= 8192);
    let end = snippet["end_offset"].as_u64().unwrap() as usize;
    assert_eq!(snippet["text"], text.chars().take(end).collect::<String>());
}

#[test]
fn eighth_limit_eviction_and_read_budget() {
    let mut bank = Bank::default();
    let mut c = cfg("Document", OBJECT);
    for n in 1..=64 {
        let id = format!("00000000-0000-0000-0000-{n:012x}");
        let mut source = cfg("Document", OBJECT);
        c.targets
            .insert(id.clone(), source.targets.remove(OBJ).unwrap());
        capture(&mut bank, &c, &id, OBJECT, n);
    }
    assert_eq!(bank.entries.len(), 8);
    assert_eq!(bank.entries[0].meta["sequence"], 57);
    let args = json!({"source_domain":DOMAIN,"object_uuid":OBJ,"property_uuid":PROP});
    assert!(matches!(
        bank.plan(OPEN_EDITOR, &args, &c, Some(SID), 11.),
        Err("LIVE_READ_BUDGET")
    ));
}

#[test]
#[ignore = "requires a pinned, closed artificial verified-modules stand"]
fn verified_thirteen_sources_with_synthetic_read_receipts() {
    use std::{env, ffi::OsString, path::Path};
    let var = |name: &str| env::var(format!("DESIGNER_TEST_VERIFIED_{name}")).unwrap();
    let path = var("LAUNCH");
    let pin = var("PIN");
    let session = var("SESSION");
    let args = [
        "--verified-modules",
        &path,
        "--sha256",
        &pin,
        "--session",
        &session,
        "--head",
        &var("HEAD"),
    ]
    .map(OsString::from);
    let reader = crate::session::after::Reader::open(&args).unwrap();
    let launch: Value =
        serde_json::from_slice(&crate::profile::pinned(Path::new(&path), &pin, 1 << 20).unwrap())
            .unwrap();
    let root = Path::new(field(&launch, "root").unwrap());
    let cfg: Settings = serde_json::from_slice(
        &crate::profile::pinned(&root.join("rust-session.json"), &session, 1 << 20).unwrap(),
    )
    .unwrap();
    let (_, grants, names) =
        crate::session::sources::live_identity(root, field(&launch, "seal").unwrap()).unwrap();
    assert_eq!(grants, json!(cfg.targets));
    let common = cfg.targets.iter().find(|(_, t)| t.kind == "CommonModule").unwrap().0;
    assert_eq!(names.len(), 1);
    assert_eq!(names[common], "UnifiedCommonModule");
    assert_eq!(cfg.targets.len(), 13);
    let mut bank = Bank::default();
    let mut pages = 0;
    for (i, (uid, t)) in cfg.targets.iter().enumerate() {
        let body = reader.read(uid).unwrap();
        let source = field(&body, "sourceText").unwrap();
        let common = t.kind == "CommonModule";
        let mut a = json!({"source_domain":DOMAIN,"object_uuid":uid});
        if !common {
            a["property_uuid"] = t.wire["property_uuid"].clone();
        }
        assert!(
            matches!(bank.plan(if common {OPEN} else {OPEN_EDITOR},&a,&cfg,Some(SID),11.),Ok(Action::Read(id)) if id==*uid)
        );
        let row = publish_bound(&mut bank, &cfg, uid, source, i as u64 + 1, SID, names.get(uid).cloned()).unwrap();
        assert_eq!(row["source_sha256"], t.initial);
        assert_eq!(row["property_uuid"], t.wire["property_uuid"]);
        let mut args = json!({"source_domain":DOMAIN,"capture_id":row["capture_id"],"count":16384});
        if common {
            args["object_uuid"] = json!(uid);
            args["property_uuid"] = row["property_uuid"].clone();
        }
        let mut joined = String::new();
        loop {
            let page = reply(
                &mut bank,
                &cfg,
                if common { READ_PAGE } else { EDITOR_PAGE },
                args.clone(),
            );
            pages += 1;
            let part = field(&page, if common { "text" } else { "body" }).unwrap();
            joined.push_str(part);
            assert!(joined.len() <= source.len());
            if if common {
                page["next_offset"].is_null()
            } else {
                page["complete"] == true
            } {
                break;
            }
            assert!(!part.is_empty());
            assert_eq!(page["next_offset"], joined.chars().count());
            args["offset"] = page["next_offset"].clone();
            args["expected_sha256"] = row["source_sha256"].clone();
        }
        assert!(joined == source);
    }
    assert!(pages > 13);
}

#[test]
fn live_mode_requires_explicit_owner() {
    for args in [
        vec!["--live-modules"],
        vec!["--live-modules", "--verified-modules"],
    ] {
        assert!(matches!(
            Editor::open(&args.into_iter().map(Into::into).collect::<Vec<_>>()),
            Err("LIVE_OWNER_REQUIRED")
        ));
    }
}

#[test]
fn incoming_uses_the_current_capture_per_object_and_retires_changed_sources() {
    let source = "00000000-0000-0000-0000-000000000001";
    let other = "00000000-0000-0000-0000-000000000002";
    let export = "Функция Итог() Экспорт\nВозврат 1;\nКонецФункции";
    let print = "Процедура Печать()\n Итоги.Итог();\nКонецПроцедуры";
    let shadow = "Процедура Итог()\n Итог();\nКонецПроцедуры";
    let mut c = cfg("CommonModule", export);
    for (id, body) in [(source, print), (other, shadow)] {
        c.targets.insert(id.into(), cfg("Document", body).targets.remove(OBJ).unwrap());
    }
    let mut bank = Bank::default();
    let goal = capture(&mut bank, &c, OBJ, export, 1);
    let old = capture(&mut bank, &c, source, print, 2);
    capture(&mut bank, &c, other, shadow, 3);
    let args = json!({"method_name":"итог","source_domain":DOMAIN,"capture_id":goal["capture_id"],
        "object_uuid":OBJ,"property_uuid":PROP,
        "incoming":{"qualifier":"Итоги","expected_sha256":goal["source_sha256"],
            "revision":goal["capture_version"]}});
    let first = reply(&mut bank, &c, CONTEXT, args.clone());
    assert_eq!(first["native_read_performed"], false);
    assert_eq!(first["incoming"]["other_scanned_modules"], 2);
    assert_eq!(first["incoming"]["total"], 1);
    assert_eq!(first["incoming"]["qualifier_matches_metadata"], true);
    assert_eq!(first["incoming"]["metadata_candidates"], 1);
    let hit = &first["incoming"]["matches"][0];
    assert_eq!(hit["caller"], "Печать");
    assert_eq!(hit["line"], 2);
    assert_eq!(hit["source"]["object_uuid"], source);
    assert_eq!(hit["source"]["capture_id"], old["capture_id"]);
    assert_eq!(hit["source"]["revision"], old["capture_version"]);
    assert_eq!(hit["source"]["source_sha256"], old["source_sha256"]);
    bank.mark_edited(source);
    let excluded = reply(&mut bank, &c, CONTEXT, args.clone());
    assert_eq!(excluded["incoming"]["omitted_modules"], 1);
    assert_eq!(excluded["incoming"]["total"], 0);
    let historical = json!({"source_domain":DOMAIN,"capture_id":old["capture_id"]});
    assert_eq!(reply(&mut bank,&c,EDITOR_PAGE,historical.clone())["body"],print);
    // Simulate the independent receipt for a new, unsaved body.
    c.targets.insert(source.into(), cfg("Document", OBJECT).targets.remove(OBJ).unwrap());
    let new = capture(&mut bank, &c, source, OBJECT, 4);
    assert!(bank.plan(EDITOR_PAGE,&historical,&c,Some(SID),11.).is_err());
    let changed = reply(&mut bank, &c, CONTEXT, args.clone());
    assert_eq!(changed["incoming"]["total"], 0);
    assert_eq!(changed["incoming"]["omitted_modules"], 0);
    assert!(changed["incoming"]["inputs"].as_array().unwrap().iter().any(|v|
        v["capture_id"] == new["capture_id"] && v["source_sha256"] == new["source_sha256"]));
    bank.mark_edited(OBJ);
    assert!(matches!(bank.plan(CONTEXT,&args,&c,Some(SID),11.),Err("BSL_INCOMING_STALE")));
    bank.retire();
    assert!(bank.plan(CONTEXT,&args,&c,Some(SID),11.).is_err());
}

#[test]
fn incoming_reconnect_requires_both_fresh_handles_even_when_text_is_identical() {
    let doc = "00000000-0000-0000-0000-000000000003";
    let module = "Procedure Total() Export\nEndProcedure";
    let text = "Procedure Caller(Val Reports)\n Reports.Total();\nEndProcedure";
    let mut c = cfg("CommonModule", module);
    c.targets.insert(doc.into(), cfg("Document", text).targets.remove(OBJ).unwrap());
    let mut bank = Bank::default();
    let query = |goal: &Value| json!({"method_name":"Total","source_domain":DOMAIN,
        "capture_id":goal["capture_id"],"object_uuid":OBJ,"property_uuid":PROP,
        "incoming":{"qualifier":"Reports","expected_sha256":goal["source_sha256"],
            "revision":goal["capture_version"]}});
    let old = publish_bound(&mut bank, &c, OBJ, module, 1, SID, Some("Reports".into())).unwrap();
    let source = publish_bound(&mut bank, &c, doc, text, 2, SID, None).unwrap();
    let result = reply(&mut bank, &c, CONTEXT, query(&old));
    assert_eq!(result["incoming"]["matches"][0]["receiver_conflict"], "parameter");
    assert_eq!(result["incoming"]["qualifier_matches_metadata"], true);
    assert_eq!(result["incoming"]["metadata_candidates"], 0);
    bank.retire();
    let sid = "cccccccccccccccccccccccccccccccc";
    let next = publish_bound(&mut bank, &c, OBJ, module, 3, sid, Some("Reports".into())).unwrap();
    assert_ne!(old["operation_id"], next["operation_id"]);
    assert!(bank.plan(CONTEXT, &query(&old), &c, Some(sid), 11.).is_err());
    let page = json!({"source_domain":DOMAIN,"capture_id":source["capture_id"],"count":1});
    assert!(bank.plan(EDITOR_PAGE, &page, &c, Some(sid), 11.).is_err());
    let read = |b: &mut Bank| match b.plan(CONTEXT, &query(&next), &c, Some(sid), 11.).unwrap() {
        Action::Reply(row) => row["incoming"].clone(),
        _ => panic!("unexpected native read"),
    };
    assert_eq!(read(&mut bank)["other_scanned_modules"], 0);
    let fresh = publish_bound(&mut bank, &c, doc, text, 4, sid, None).unwrap();
    let incoming = read(&mut bank);
    assert_eq!(incoming["total"], 1);
    assert_eq!(incoming["inputs"][0]["capture_id"], fresh["capture_id"]);
    assert_ne!(fresh["capture_id"], source["capture_id"]);
}

#[test]
fn incoming_never_crosses_sessions_or_uses_an_expired_capture() {
    let source = "00000000-0000-0000-0000-000000000003";
    let export = "Procedure Total() Export\nEndProcedure";
    let text = "Procedure Caller()\n Reports.Total();\nEndProcedure";
    let mut c = cfg("CommonModule",export);
    c.targets.insert(source.into(),cfg("Report",text).targets.remove(OBJ).unwrap());
    let mut bank = Bank::default();
    capture(&mut bank,&c,source,text,1);
    let goal = capture(&mut bank,&c,OBJ,export,2);
    let args = json!({"method_name":"Total","source_domain":DOMAIN,"capture_id":goal["capture_id"],
        "object_uuid":OBJ,"property_uuid":PROP,
        "incoming":{"qualifier":"Reports","expected_sha256":goal["source_sha256"],
            "revision":goal["capture_version"]}});
    let mut bad = args.clone();
    bad["incoming"]["expected_sha256"] = json!("0".repeat(64));
    assert!(bank.plan(CONTEXT,&bad,&c,Some(SID),11.).is_err());
    bad = args.clone();
    bad["incoming"]["other_capture"] = json!("b".repeat(32));
    assert!(bank.plan(CONTEXT,&bad,&c,Some(SID),11.).is_err());
    assert!(bank.plan(CONTEXT,&args,&c,None,11.).is_err());
    assert!(matches!(bank.plan(CONTEXT,&args,&c,Some(&"c".repeat(32)),11.),
        Err("BSL_INCOMING_SCOPE")));
    bank.entries[0].deadline = 11.;
    let out = reply(&mut bank,&c,CONTEXT,args.clone());
    assert_eq!(out["incoming"]["total"],0);
    assert_eq!(out["incoming"]["omitted_modules"],1);
    assert!(bank.plan(CONTEXT,&args,&c,Some(SID),71.).is_err());
}

#[test]
fn incoming_graph_rechecks_the_intermediate_snapshot_after_an_edit() {
    let mid = "00000000-0000-0000-0000-000000000001";
    let doc = "00000000-0000-0000-0000-000000000002";
    let other = "00000000-0000-0000-0000-000000000003";
    let leaf = "Функция Итог() Экспорт\n Возврат 1;\nКонецФункции";
    let middle = "Функция Сумма() Экспорт\n Возврат Итоги.Итог();\nКонецФункции";
    let print = "Процедура Печать()\n Свод.Сумма();\nКонецПроцедуры";
    let shadow = "Процедура Итог()\n // Свод.Сумма();\n Текст = \"Итоги.Итог()\";\n Итог();\nКонецПроцедуры";
    let changed = "Функция Сумма() Экспорт\n Возврат 0;\nКонецФункции";
    let mut c = cfg("CommonModule", leaf);
    for (id, kind, body) in [(mid, "CommonModule", middle), (doc, "Document", print),
                              (other, "Document", shadow)] {
        c.targets.insert(id.into(), cfg(kind, body).targets.remove(OBJ).unwrap());
    }
    let mut bank = Bank::default();
    let goal = capture(&mut bank, &c, OBJ, leaf, 1);
    let pivot = publish_bound(&mut bank, &c, mid, middle, 2, SID, Some("Свод".into())).unwrap();
    let start = capture(&mut bank, &c, doc, print, 3);
    capture(&mut bank, &c, other, shadow, 4);
    let args = json!({"method_name":"Итог","source_domain":DOMAIN,"capture_id":goal["capture_id"],
        "object_uuid":OBJ,"property_uuid":PROP,
        "incoming":{"qualifier":"Итоги","expected_sha256":goal["source_sha256"],
            "revision":goal["capture_version"],"max_depth":2}});
    let read = |bank: &mut Bank, cfg: &Settings| {
        let out = reply(bank, cfg, CONTEXT, args.clone());
        assert_eq!(out["native_read_performed"], false);
        out["incoming"]["graph"].clone()
    };
    let g = read(&mut bank, &c);
    assert_eq!(g["edges"], json!([{"from":1,"to":0,"line":2},{"from":2,"to":1,"line":2}]));
    assert_eq!(g["nodes"][1]["method"], "Сумма");
    assert_eq!(g["nodes"][2]["method"], "Печать");
    assert_eq!(g["omitted_modules"], 0);
    for (node, item) in g["nodes"].as_array().unwrap().iter().zip([&goal, &pivot, &start]) {
        assert_eq!(node["capture_id"], item["capture_id"]);
        assert_eq!(node["revision"], item["capture_version"]);
        assert_eq!(node["source_sha256"], item["source_sha256"]);
    }
    bank.mark_edited(mid);
    let gap = read(&mut bank, &c);
    assert_eq!(gap["omitted_modules"], 1);
    assert_eq!(gap["edges"], json!([]));
    c.targets.insert(mid.into(), cfg("CommonModule", changed).targets.remove(OBJ).unwrap());
    publish_bound(&mut bank, &c, mid, changed, 5, SID, Some("Свод".into())).unwrap();
    let after = read(&mut bank, &c);
    assert_eq!(after["omitted_modules"], 0);
    assert_eq!(after["edges"], json!([]));
    assert_eq!(after["nodes"].as_array().unwrap().len(), 1);
    bank.retire();
    assert!(bank.plan(CONTEXT, &args, &c, Some(SID), 11.).is_err());
}
