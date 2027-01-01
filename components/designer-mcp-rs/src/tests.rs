use super::*;
#[test]
fn managed_source_requires_exact_field_and_complete_pairs() {
    let data = r#"{4,{49,"layout"},"a""b"\d83e"\ddea",{4},{0},{0},{0},{0},0,0}"#;
    assert_eq!(
        resource::managed_module(data.as_bytes()).unwrap(),
        "a\"b🧪".as_bytes()
    );
    for change in [
        data.replace("49", "50"),
        data.replace(",0,0}", ",0,}"),
        data.replace(r#""\ddea"#, ""),
        data.replace("ddea", "abcd"),
        data.replace("d83e", "ddea"),
        data.replace("ddea", "dd"),
        data.replace("ddea", "dd💡"),
        data.replace("d83e", "zzzz"),
        data.replace("{4}", "{5}"),
        format!("{data}extra"),
    ] {
        assert!(resource::managed_module(change.as_bytes()).is_err());
    }
}

#[test]
fn applied_descriptor_never_searches_for_an_id_in_other_fields() {
    let data = br#"{1,{0,0,{3,{1,0,id},"Name",0,0,0,0,0,0},0,0,0,0,0},0,0}"#;
    let check = |kind, uid, name| resource::identity(data, kind, uid, name);
    check("WebService", "id", "Name").unwrap();
    assert!(check("Report", "id", "Name").is_err());
    assert!(check("WebService", "other", "Name").is_err());
    assert!(check("WebService", "id", "Other").is_err());
    assert!(check("Unknown", "id", "Name").is_err());
}

#[test]
fn module_reader_does_not_accept_scope_or_location_from_request() {
    let s = Server {
        identity: None,
        profile: None,
        editor: None,
        unknown: AtomicBool::new(false),
    };
    assert!(s.get_tool(MODULE).is_none());
    let valid = json!({"objectUuid":"00000000-0000-0000-0000-000000000001","nocache":true});
    for key in [
        "path",
        "name",
        "formType",
        "expected",
        "force",
        "profile",
        "objectType",
    ] {
        let mut args = valid.clone();
        args[key] = json!("x");
        assert_eq!(
            s.call(MODULE, args).unwrap_err()["code"],
            "MODULE_ARGUMENTS"
        );
    }
}
#[test]
fn unknown_close_prevents_second_dispatch() {
    let s = Server {
        identity: None,
        profile: None,
        editor: None,
        unknown: AtomicBool::new(false),
    };
    assert!(s.guarded_read(|| Err("APPLIED_EXCLUSIVE_READ")).is_err());
    assert!(s.guarded_read(|| Ok(json!({}))).is_ok());
    assert_eq!(
        s.guarded_read(|| Err("APPLIED_COMMON_MODULE_CLOSE_UNKNOWN")),
        Err("APPLIED_COMMON_MODULE_CLOSE_UNKNOWN")
    );
    assert_eq!(
        s.guarded_read(|| panic!("unexpected repeat")),
        Err("COMMON_MODULE_PREVIOUS_OUTCOME_UNKNOWN")
    );
    assert_eq!(
        s.call(STATUS, json!({})).unwrap()["common_module_operations"]["tools"][READ]["outcomeUnknown"],
        true
    );
}
#[test]
fn narrow_uuid() {
    let id = "00000000-0000-0000-0000-000000000001";
    assert!(profile::uuid(id));
    for v in [
        id.replace('1', "0"),
        id.replace('-', "_"),
        id.replace('1', "g"),
        format!("{id}.0"),
    ] {
        assert!(!profile::uuid(&v));
    }
}
#[test]
fn strict_tree_and_encoding() {
    assert_eq!(
        resource::metadata(br#"{0,"A""B",{-1}}"#).unwrap(),
        json!([0, "A\"B", [-1]])
    );
    for v in [
        "{0}abc",
        "{1,,1}",
        "{0.1}",
        "{1",
        "{,}",
        "{abc}",
        &"{".repeat(100),
    ] {
        assert!(resource::metadata(v.as_bytes()).is_err());
    }
    assert!(resource::utf16(&[0, 216]).is_err());
    assert!(resource::utf16(&[1]).is_err());
}
#[test]
fn format15_rejects_cycles_truncation_and_unowned_pages() {
    fn page(payload: &[u8]) -> Vec<u8> {
        let n = payload.len();
        let mut b = format!("\r\n{n:08x} {n:08x} 7fffffff \r\n").into_bytes();
        b.extend(payload);
        b
    }
    fn label(name: &str) -> Vec<u8> {
        let mut b = vec![0; 20];
        b.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        b.extend([0; 4]);
        page(&b)
    }
    let mut b = [0x7fffffffu32, 512, 2, 0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    let mut toc = vec![];
    let mut blocks = vec![];
    for (name, data) in [("info", "{1}"), ("text", "Привет 🧪")] {
        for block in [label(name), page(data.as_bytes())] {
            toc.extend(((16 + 31 + 24 + blocks.len()) as u32).to_le_bytes());
            blocks.extend(block);
        }
        toc.extend(0x7fffffffu32.to_le_bytes());
    }
    b.extend(page(&toc));
    b.extend(blocks);
    assert_eq!(resource::module(&b).unwrap(), "Привет 🧪".as_bytes());
    for end in 0..b.len() {
        assert!(resource::module(&b[..end]).is_err())
    }
    let mut cycle = b.clone();
    cycle[36..44].copy_from_slice(b"00000010");
    assert!(resource::module(&cycle).is_err());
    b.extend(page(b"extra"));
    assert_eq!(resource::module(&b).unwrap_err(), "RESOURCE_UNOWNED");
}
