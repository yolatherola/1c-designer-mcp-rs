use super::*;

fn xml(items: &str) -> Vec<u8> {
    format!(
        r#"<Form xmlns="http://v8.1c.ru/8.3/xcf/logform"><ChildItems>{items}</ChildItems></Form>"#
    )
    .into_bytes()
}
fn ordinary_bytes(form: &str, module: &str) -> Vec<u8> {
    const END: u32 = 0x7fff_ffff;
    let name = |s: &str| {
        let mut b = vec![0; 20];
        b.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        b.extend([0; 4]);
        b
    };
    let mut out: Vec<u8> = [END, 512, 2, 0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let mut offsets = vec![];
    for data in [
        vec![0; 24],
        name("form"),
        form.as_bytes().to_vec(),
        name("module"),
        module.as_bytes().to_vec(),
    ] {
        offsets.push(out.len() as u32);
        let len = data.len();
        let cap = len.max(1);
        write!(&mut out, "\r\n{len:08x} {cap:08x} {END:08x} \r\n").unwrap();
        out.extend(data);
        out.resize(out.len() + cap - len, 0);
    }
    let toc = [offsets[1], offsets[2], END, offsets[3], offsets[4], END];
    for (i, word) in toc.iter().enumerate() {
        out[47 + 4 * i..51 + 4 * i].copy_from_slice(&word.to_le_bytes());
    }
    out
}
use std::io::Write;

fn old() -> Value {
    let slots = ["{0,{2,0,0,0},{2,0,0,0}}"; 6].join(",");
    let field = |name: &str, top: usize, n: usize| {
        format!(
            r#"{{"T",{n},{{9}},{{8,0,{top},10,{},1,{slots},0,0,0,0,0,0,0,{n},1,0,0}},{{14,"{name}",0}},{{0}}}}"#,
            top + 5
        )
    };
    // Collection order and serialized order disagree. Physical rectangles are disjoint.
    let form = format!(
        r#"{{0,{{"Panel",0,{{14,"Root",0}},{{{},{}}}}}}}"#,
        field("B", 6, 0),
        field("A", 0, 1)
    );
    ordinary::inspect(&ordinary_bytes(&form, "")).unwrap()
}
fn new(first: &str, second: &str) -> Value {
    managed::inspect(&xml(&format!(
        r#"<UsualGroup name="Root"><Group>Vertical</Group>
       <ChildItems><InputField name="{first}"/><InputField name="{second}"/></ChildItems>
       </UsualGroup>"#
    )))
    .unwrap()
}
#[test]
fn managed_paths_titles_handlers_and_unknown_values() {
    let data = xml(
        r#"<Pages name="Tabs"><ChildItems><Page name="Первая"><ChildItems>
      <InputField name="Поле" id="3"><Title><item><lang>ru</lang><content>🧪</content></item></Title>
      <Events><Event name="OnChange">Изменение</Event></Events><ContextMenu name="Меню"/></InputField>
      </ChildItems></Page></ChildItems></Pages>"#,
    );
    let r = managed::inspect(&data).unwrap();
    let c = &r["controls"][2];
    assert_eq!(c["pagePath"][0]["page"], "Первая");
    assert_eq!(c["caption"], "🧪");
    assert_eq!(c["handlers"]["OnChange"], "Изменение");
    assert!(c["staticProperties"]["Visible"].is_null());
    assert_eq!(r["controls"][3]["parentKey"], c["key"]);
    assert_eq!(r["visualVerified"], false);
}
#[test]
fn malformed_managed_inputs_are_rejected() {
    for (bytes, code) in [
        (b"<!DOCTYPE x><Form/>".to_vec(), "FORM_XML_DTD_REJECTED"),
        (b"<Form/>".to_vec(), "MANAGED_FORM_ROOT_REQUIRED"),
        (xml("<Button/>"), "FORM_CONTROL_NAME_REQUIRED"),
        (
            xml(r#"<Button id="1" name="a"/><Button id="1" name="b"/>"#),
            "FORM_DUPLICATE_CONTROL_ID",
        ),
        (
            xml(&format!("{}{}", "<x>".repeat(130), "</x>".repeat(130))),
            LIMIT,
        ),
    ] {
        assert_eq!(managed::inspect(&bytes), Err(code));
    }
}
#[test]
fn ordinary_character_offsets_and_handler_links() {
    let raw = r#"{0,"😀",{"T",2,{14,"A",0},"Тест",{"ru","Ввод ""А"""},{8,1,1,1,1,1}}}"#;
    let v = ordinary::inspect(&ordinary_bytes(raw, "Процедура Тест()\r\nКонецПроцедуры")).unwrap();
    let c = &v["controls"][0];
    assert_eq!(c["handlers"], json!(["Тест"]));
    assert_eq!(c["captions"], json!(["Ввод \"А\""]));
    assert_eq!(c["span"], json!([7, raw.chars().count() - 1]));
    assert!(c["geometry"].is_null());
    assert_eq!(c["geometryRaw"], json!([8, 1, 1, 1, 1, 1]));
}
#[test]
fn malformed_ordinary_inputs_are_rejected() {
    for text in ["{0", r#"{"quote}"#, "{1}garbage"] {
        assert!(ordinary::inspect(&ordinary_bytes(text, "")).is_err());
    }
    let deep = format!("{}{}", "{".repeat(130), "}".repeat(130));
    assert_eq!(ordinary::inspect(&ordinary_bytes(&deep, "")), Err(LIMIT));
    let mut raw = ordinary_bytes("{0}", "");
    raw.pop();
    assert_eq!(ordinary::inspect(&raw), Err(BAD));
}
#[test]
fn spatial_order_is_independent_of_storage_and_tab_order() {
    let o = old();
    assert_eq!(o["decodedGeometryCount"], 2);
    let same = compare::run(o.clone(), new("A", "B"), None).unwrap();
    assert_eq!(same["summary"]["changed"], 0);
    let swapped = compare::run(o, new("B", "A"), None).unwrap();
    assert_eq!(swapped["summary"]["changed"], 2);
    assert_eq!(
        swapped["rows"][1]["differences"],
        json!(["relative-order-changed"])
    );
}
#[test]
fn explicit_mapping_is_bound_to_both_sources_and_types() {
    let old = old();
    let new = new("A", "A");
    let plain = compare::run(old.clone(), new.clone(), None).unwrap();
    assert_eq!(plain["summary"]["ambiguous"], 1);
    assert_eq!(plain["summary"]["unmatched"], 1);
    let mut map = json!({"schema":"form-layout-map/1","ordinarySha256":old["sha256"],"managedSha256":new["sha256"],
      "entries":[{"source":old["controls"][1]["key"],"targets":[new["controls"][1]["key"]],"reason":"Renamed"}]});
    let test = |m: &Value| compare::run(old.clone(), new.clone(), Some(m));
    assert_eq!(test(&map).unwrap()["summary"]["explicit"], 1);
    let entry = map["entries"][0].clone();
    map["entries"].as_array_mut().unwrap().push(entry);
    assert_eq!(test(&map), Err("FORM_MAPPING_ENTRY_REJECTED"));
    map["managedSha256"] = json!("0".repeat(64));
    assert_eq!(test(&map), Err("FORM_MAPPING_DRIFT_OR_SCHEMA"));
}
#[test]
fn paging_does_not_hide_truncation_or_overflow() {
    let mut v = json!({"controls":[1,2],"pages":vec![1;101],"commands":vec![2;100]});
    page(&mut v, "controls", usize::MAX, 100).unwrap();
    assert_eq!(v["controls"], json!([]));
    assert!(v["paging"]["nextOffset"].is_null());
    assert_eq!(v["pagesTruncated"], true);
    assert_eq!(v["commandsTruncated"], false);
    assert_eq!(v["pagesTotal"], 101);
}
#[test]
fn exact_grant_only_and_no_caching() {
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };
    let dir = std::env::temp_dir().join(format!(
        "layout-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("Form.xml");
    let body = xml("<Button name=\"Test\"/>");
    fs::write(&path, &body).unwrap();
    let sha = sha256(&body);
    let manifest = dir.join("scope.json");
    let data = serde_json::to_vec(&json!({"files":[{"path":path,"sha256":sha}]})).unwrap();
    fs::write(&manifest, &data).unwrap();
    let mut args = [
        "--form-layout".into(),
        manifest.clone().into_os_string(),
        "--sha256".into(),
        "0".repeat(64).into(),
    ];
    assert!(Reader::open(&args).is_err());
    args[3] = sha256(&data).into();
    let reader = Reader::open(&args).unwrap();
    let a = json!({"source_path":path,"kind":"managed","expected_sha256":sha});
    let good = reader.execute(INSPECT, &a).unwrap();
    assert_eq!(good["controlCount"], 1);
    assert_eq!(reader.execute(COMPARE, &a), Err(BAD));
    for (k, v) in [
        ("count", json!(101)),
        ("nocache", json!(false)),
        ("offset", json!(-1)),
        ("extra", json!(true)),
    ] {
        let mut bad = a.clone();
        bad[k] = v;
        assert_eq!(reader.execute(INSPECT, &bad), Err(BAD));
    }
    let mut other = a.clone();
    other["source_path"] = json!(dir.join("other.xml"));
    assert_eq!(reader.execute(INSPECT, &other), Err("FORM_SOURCE_SCOPE"));
    fs::write(&path, xml("")).unwrap();
    assert_eq!(reader.execute(INSPECT, &a), Err(DRIFT));
    fs::write(&path, &body).unwrap();
    assert_eq!(reader.execute(INSPECT, &a).unwrap(), good);
    fs::write(&manifest, b"{}").unwrap();
    assert_eq!(reader.execute(INSPECT, &a), Err(DRIFT));
    assert!(reader.tool(PREVIEW).is_none());
    assert_eq!(reader.status()["readOnly"], true);
    assert_eq!(reader.tools(), [INSPECT, COMPARE]);
    fs::remove_file(manifest).unwrap();
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}
