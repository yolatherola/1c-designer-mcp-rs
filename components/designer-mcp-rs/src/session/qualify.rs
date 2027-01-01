//! Single-use local qualification. No caller-supplied DB, data or commands.
use super::*;
use crate::platform::Candidate;
use prepare::directory;

const BAD: &str = "QUALIFICATION_ARGUMENTS";
const DRIFT: &str = "QUALIFICATION_DRIFT";
const UNKNOWN: &str = "QUALIFICATION_UNKNOWN";
const STEPS: [&str; 3] = ["create", "load", "read"];
const MODULE: &str = "CommonModules/UnifiedCommonModule/Ext/Module.bsl";
const METADATA: &str = "CommonModules/UnifiedCommonModule.xml";
const TEXT: &str = "// Rust FileDB — проверка разрядности";
const SELECT: &str = "\u{feff}CommonModule.UnifiedCommonModule\r\n";

fn seed() -> BTreeMap<String, String> {
    const HEADER: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.11" xmlns:app="http://v8.1c.ru/8.2/managed-application/core" xmlns:v8="http://v8.1c.ru/8.1/data/core" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xr="http://v8.1c.ru/8.3/xcf/readable">"#;
    let mut files = BTreeMap::new();
    for (name, body) in [
        (
            "CommonModules/UnifiedCommonModule.xml",
            r#"<CommonModule uuid="b9822eac-1071-5377-8201-d645e0815478">
<Properties><Name>UnifiedCommonModule</Name><Synonym/><Comment/><Global>false</Global><ClientManagedApplication>false</ClientManagedApplication><Server>true</Server><ExternalConnection>false</ExternalConnection><ClientOrdinaryApplication>false</ClientOrdinaryApplication><ServerCall>false</ServerCall><Privileged>false</Privileged><ReturnValuesReuse>DontUse</ReturnValuesReuse></Properties></CommonModule>"#,
        ),
        (
            "Configuration.xml",
            r#"<Configuration uuid="a0f824bf-01fe-5355-b067-d24449db1a44"><InternalInfo>
<xr:ContainedObject><xr:ClassId>9cd510cd-abfc-11d4-9434-004095e12fc7</xr:ClassId><xr:ObjectId>50e51d5e-4411-5451-963d-7067ad9cadd1</xr:ObjectId></xr:ContainedObject>
<xr:ContainedObject><xr:ClassId>9fcd25a0-4822-11d4-9414-008048da11f9</xr:ClassId><xr:ObjectId>3754bee7-5708-5bb2-a369-5588e40227e1</xr:ObjectId></xr:ContainedObject>
<xr:ContainedObject><xr:ClassId>e3687481-0a87-462c-a166-9f34594f9bba</xr:ClassId><xr:ObjectId>dabfbd81-60d2-5131-bc14-d0ab75047ee6</xr:ObjectId></xr:ContainedObject>
<xr:ContainedObject><xr:ClassId>9de14907-ec23-4a07-96f0-85521cb6b53b</xr:ClassId><xr:ObjectId>8347614e-aa98-53ac-8e87-8c644dcd7277</xr:ObjectId></xr:ContainedObject>
<xr:ContainedObject><xr:ClassId>51f2d5d8-ea4d-4064-8892-82951750031e</xr:ClassId><xr:ObjectId>eb2dc0fb-520e-5ace-b617-4a38f8ad2cdd</xr:ObjectId></xr:ContainedObject>
<xr:ContainedObject><xr:ClassId>e68182ea-4237-4383-967f-90c1e3370bc7</xr:ClassId><xr:ObjectId>e38e7ce8-7a42-54f0-a063-bb775a01c927</xr:ObjectId></xr:ContainedObject>
<xr:ContainedObject><xr:ClassId>fb282519-d103-4dd3-bc12-cb271d631dfc</xr:ClassId><xr:ObjectId>7b6dacb7-6d1d-5116-9037-67497a60990a</xr:ObjectId></xr:ContainedObject></InternalInfo>
<Properties><Name>EditorFixture</Name><Synonym/><Comment/><NamePrefix/><ConfigurationExtensionCompatibilityMode>Version8_3_18</ConfigurationExtensionCompatibilityMode><DefaultRunMode>ManagedApplication</DefaultRunMode><UsePurposes><v8:Value xsi:type="app:ApplicationUsePurpose">PlatformApplication</v8:Value></UsePurposes><ScriptVariant>Russian</ScriptVariant><DefaultLanguage>Language.Русский</DefaultLanguage><InterfaceCompatibilityMode>Taxi</InterfaceCompatibilityMode><CompatibilityMode>Version8_3_18</CompatibilityMode></Properties>
<ChildObjects><Language>Русский</Language><CommonModule>UnifiedCommonModule</CommonModule></ChildObjects></Configuration>"#,
        ),
        (
            "Languages/Русский.xml",
            r#"<Language uuid="1b296c3f-a685-5076-8b15-05298b8f9783">
<Properties><Name>Русский</Name><Synonym/><Comment/><LanguageCode>ru</LanguageCode></Properties></Language>"#,
        ),
    ] {
        files.insert(
            name.to_owned(),
            format!("\u{feff}{HEADER}{body}</MetaDataObject>"),
        );
    }
    files.insert(MODULE.into(), format!("\u{feff}{TEXT}\r\n"));
    files
}

fn fresh(dir: &Path) -> Check<File> {
    fs::create_dir(dir).map_err(|_| "QUALIFICATION_OCCUPIED")?;
    directory(dir)
}

fn write(path: &Path, text: &str) -> Check<File> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| DRIFT)?;
    single_file(&f)?;
    f.write_all(text.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|_| DRIFT)?;
    drop(f);
    let held = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| DRIFT)?;
    single_file(&held)?;
    pinned(path, &sha256(text.as_bytes()), M)?;
    Ok(held)
}

fn sources(work: &Path) -> Check<()> {
    let files = seed()
        .into_iter()
        .map(|(k, v)| (k, sha256(v.as_bytes())))
        .collect();
    exact_files(&work.join("seed"), &files)?;
    pinned(&work.join("select.txt"), &sha256(SELECT.as_bytes()), 512)?;
    Ok(())
}

fn decoded(raw: &[u8]) -> Check<&str> {
    std::str::from_utf8(raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(raw)).map_err(|_| DRIFT)
}

fn metadata_ok(raw: &[u8]) -> Check<()> {
    const NS: &str = "http://v8.1c.ru/8.3/MDClasses";
    let doc = roxmltree::Document::parse(decoded(raw)?).map_err(|_| DRIFT)?;
    let root = doc.root_element();
    need(root.has_tag_name((NS, "MetaDataObject")), DRIFT)?;
    let mut objects = root.children().filter(|n| n.is_element());
    let module = objects.next().ok_or(DRIFT)?;
    need(
        objects.next().is_none()
            && module.has_tag_name((NS, "CommonModule"))
            && module.attribute("uuid") == Some("b9822eac-1071-5377-8201-d645e0815478"),
        DRIFT,
    )?;
    let mut node = module;
    for tag in ["Properties", "Name"] {
        let mut matches = node.children().filter(|n| n.has_tag_name((NS, tag)));
        node = matches.next().ok_or(DRIFT)?;
        need(matches.next().is_none(), DRIFT)?;
    }
    need(
        node.children().count() == 1 && node.text() == Some("UnifiedCommonModule"),
        DRIFT,
    )
}

fn verify_module(work: &Path) -> Check<Value> {
    let out = work.join("after");
    let xml = bounded(&out.join(METADATA), 128 * 1024)?;
    let bsl = bounded(&out.join(MODULE), 4096)?;
    let body = decoded(&bsl)?;
    metadata_ok(&xml)?;
    need(
        body.strip_suffix("\r\n")
            .or_else(|| body.strip_suffix('\n'))
            .unwrap_or(body)
            == TEXT,
        DRIFT,
    )?;
    let mut files = BTreeMap::from([
        (METADATA.into(), sha256(&xml)),
        (MODULE.into(), sha256(&bsl)),
    ]);
    let index = out.join("ConfigDumpInfo.xml");
    if index.try_exists().map_err(|_| DRIFT)? {
        files.insert("ConfigDumpInfo.xml".into(), sha256(&bounded(&index, M)?));
    }
    exact_files(&out, &files)?;
    Ok(json!(files))
}

fn command(work: &Path, step: &str) -> Check<Vec<String>> {
    let path = |s: &str| work.join(s).to_str().map(str::to_string).ok_or(BAD);
    let db = path("database")?;
    let mut args = if step == "create" {
        vec!["CREATEINFOBASE".into(), format!("File={db};")]
    } else {
        vec!["DESIGNER".into(), "/F".into(), db]
    };
    match step {
        "create" => (),
        "load" => args.extend([
            "/LoadConfigFromFiles".into(),
            path("seed")?,
            "/UpdateDBCfg".into(),
        ]),
        "read" => args.extend([
            "/DumpConfigToFiles".into(),
            path("after")?,
            "-Format".into(),
            "Hierarchical".into(),
            "-ListFile".into(),
            path("select.txt")?,
        ]),
        _ => return Err(BAD),
    }
    args.extend([
        "/UseHwLicenses+".into(),
        "/DisableStartupDialogs".into(),
        "/DisableStartupMessages".into(),
        "/DisableUnrecoverableErrorMessage".into(),
        "/Out".into(),
        path(&format!("{step}/private.log"))?,
    ]);
    Ok(args)
}

fn scope(root: &Path, used: bool) -> Check<()> {
    let mut allowed = BTreeSet::from(["bin", "runtime.json"]);
    if used {
        allowed.insert("work");
    }
    for item in fs::read_dir(root).map_err(|_| DRIFT)? {
        let name = item.map_err(|_| DRIFT)?.file_name();
        need(
            allowed.remove(name.to_str().ok_or(DRIFT)?),
            "QUALIFICATION_OCCUPIED",
        )?;
    }
    need(allowed.is_empty(), DRIFT)
}

fn owner(candidate: &Candidate, pin: &str) -> Value {
    json!({"purpose":"owned-filedb-qualification","profileSha256":pin,
           "client":candidate.identity(),"artificial":true})
}

fn phase(
    work: &Path,
    candidate: &Candidate,
    step: &str,
    prior: Option<[u64; 2]>,
    seal: &str,
) -> Check<Value> {
    let dir = work.join(step);
    let mut guards = vec![fresh(&dir)?];
    for leaf in ["local", "roaming", "temp"] {
        guards.push(fresh(&dir.join(leaf))?);
    }
    let args = command(work, step)?;
    let intent = persist(
        &dir.join("intent.json"),
        json!({"owner":seal,"step":step,"db":prior,"args":args}),
    )?;
    scope(work.parent().ok_or(BAD)?, true)?;
    sources(work)?;
    pinned(&work.join("owner.json"), seal, M)?;
    pinned(&dir.join("intent.json"), &intent, M)?;
    no_file(&dir.join("private.log"))?;
    let image = candidate.image()?;
    let db = work.join("database");
    if let Some(id) = prior {
        guards.push(directory(&db)?);
        drop(database(&db.join("1Cv8.1CD"), id, true)?);
    } else {
        need(step == "create", DRIFT)?;
        no_file(&db)?;
    }
    let (child, pid, birth) = launch_checked(image, work, &args, Some(&dir))?;
    let state = json!({"pid":pid,"birth":birth,"intent":intent});
    let process = persist(&dir.join("process.json"), state.clone())?;
    let owned = Process::open(pid, &birth, Some(image));
    let mut code = 0;
    // SAFETY: retain the exact child handle across both queries. Never stop
    // or restart this process, even on timeout or a lost ownership check.
    let known = unsafe {
        WaitForSingleObject(child.as_raw_handle(), 180000) == 0
            && GetExitCodeProcess(child.as_raw_handle(), &mut code) != 0
    };
    need(known, UNKNOWN)?;
    drop(child);
    after::gone(&state)?;
    let exit = persist(
        &dir.join("exit.json"),
        json!({"process":process,"exit":code,"owned":owned.is_ok()}),
    )?;
    owned?;
    Ok(json!({"step":step,"intent":intent,"process":process,"receipt":exit,"exit":code}))
}

fn execute(root: &Path, candidate: &Candidate, pin: &str) -> Check<String> {
    scope(root, false)?;
    environment::check_private()?;
    let work = root.join("work");
    let mut guards = vec![fresh(&work)?];
    let seal = persist(&work.join("owner.json"), owner(candidate, pin))?;
    for name in [
        "seed",
        "seed/CommonModules",
        "seed/CommonModules/UnifiedCommonModule",
        "seed/CommonModules/UnifiedCommonModule/Ext",
        "seed/Languages",
        "after",
    ] {
        guards.push(fresh(&work.join(name))?);
    }
    for (name, content) in seed() {
        guards.push(write(&work.join("seed").join(name), &content)?);
    }
    guards.push(write(&work.join("select.txt"), SELECT)?);
    let mut db = None;
    let mut phases = Vec::new();
    let mut passed = false;
    for step in STEPS {
        let row = phase(&work, candidate, step, db, &seal)?;
        let ok = row["exit"] == 0;
        phases.push(row);
        if !ok {
            break;
        }
        let id = database_id(&open_database(&work.join("database/1Cv8.1CD"), true)?)?;
        need(db.is_none_or(|old| old == id), "SESSION_DATABASE_CHANGED")?;
        db = Some(id);
        passed = step == "read";
    }
    let output = if passed {
        verify_module(&work)?
    } else {
        Value::Null
    };
    let report = json!({"owner":seal,"client":candidate.identity(),"steps":phases,"db":db,
                     "output":output,"passed":passed});
    persist(&work.join("result.json"), report)
}

fn review(root: &Path, candidate: &Candidate, pin: &str, receipt: &str) -> Check<Value> {
    let work = root.join("work");
    scope(root, true)?;
    candidate.image()?;
    sources(&work)?;
    let result = pin_json(&work.join("result.json"), receipt)?;
    let seal = field(&result, "owner")?;
    need(
        pin_json(&work.join("owner.json"), seal)? == owner(candidate, pin)
            && result["client"] == candidate.identity(),
        DRIFT,
    )?;
    let rows = result["steps"].as_array().ok_or(DRIFT)?;
    need((1..=STEPS.len()).contains(&rows.len()), DRIFT)?;
    let mut db = Value::Null;
    let mut passed = false;
    for (i, row) in rows.iter().enumerate() {
        let step = STEPS[i];
        let dir = work.join(step);
        let intent = field(row, "intent")?;
        let process = field(row, "process")?;
        let state = pin_json(&dir.join("process.json"), process)?;
        let code = row["exit"].as_u64().ok_or(DRIFT)?;
        need(
            row["step"] == step
                && state["intent"] == intent
                && pin_json(&dir.join("intent.json"), intent)?
                    == json!({"owner":seal,"step":step,"db":db,"args":command(&work,step)?})
                && pin_json(&dir.join("exit.json"), field(row, "receipt")?)?
                    == json!({"process":process,"exit":code,"owned":true}),
            DRIFT,
        )?;
        after::gone(&state)?;
        if code != 0 {
            need(i + 1 == rows.len(), DRIFT)?;
            break;
        }
        if i == 0 {
            db = json!(database_id(&open_database(
                &work.join("database/1Cv8.1CD"),
                true
            )?)?);
        }
        passed = step == "read";
        need(passed || i + 1 < rows.len(), DRIFT)?;
    }
    need(
        db == result["db"]
            && result["passed"] == passed
            && result["output"]
                == if passed {
                    verify_module(&work)?
                } else {
                    Value::Null
                },
        DRIFT,
    )?;
    Ok(result)
}

pub(crate) fn run(args: &[OsString]) -> Check<Value> {
    let [flag, path, tag, pin, tail @ ..] = args else {
        return Err(BAD);
    };
    let start = flag == "--qualify-filedb" && tail.is_empty();
    let audit =
        flag == "--review-filedb-qualification" && tail.len() == 2 && tail[0] == "--receipt";
    let pin = pin.to_str().ok_or(BAD)?;
    need((start || audit) && tag == "--sha256" && hex(pin, 64), BAD)?;
    let path = Path::new(path);
    let root = path.parent().ok_or(BAD)?;
    let candidate = Candidate::open(path, pin)?;
    let receipt = if start {
        execute(root, &candidate, pin)?
    } else {
        let s = tail[1].to_str().ok_or(BAD)?;
        need(hex(s, 64), BAD)?;
        s.to_owned()
    };
    let report = review(root, &candidate, pin, &receipt)?;
    Ok(json!({"report":report,"receipt":receipt}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn readback_requires_one_exact_module_and_text() {
        let seed = seed();
        let doc = &seed[METADATA];
        metadata_ok(doc.as_bytes()).unwrap();
        for altered in [
            doc.replace("b9822eac", "c9822eac"),
            doc.replace("<Name>", "<Name>Other</Name><Name>"),
            doc.replace("UnifiedCommonModule", "Other"),
            doc.replace("</MetaDataObject>", "<Report/></MetaDataObject>"),
        ] {
            assert!(metadata_ok(altered.as_bytes()).is_err());
        }
        let dir = std::env::temp_dir().join(format!("module-check-{}", std::process::id()));
        let root = fresh(&dir).unwrap();
        let out = dir.join("after");
        fs::create_dir_all(out.join(MODULE).parent().unwrap()).unwrap();
        let xml = write(&out.join(METADATA), doc).unwrap();
        drop(write(&out.join(MODULE), &seed[MODULE]).unwrap());
        verify_module(&dir).unwrap();
        fs::write(out.join(MODULE), "// different").unwrap();
        assert!(verify_module(&dir).is_err());
        fs::write(out.join(MODULE), TEXT).unwrap();
        let extra = write(&out.join("extra.xml"), "<Report/>").unwrap();
        assert!(verify_module(&dir).is_err());
        drop((extra, xml, root));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn qualification_is_local_and_single_module() {
        let work = Path::new(r"C:\lab\work");
        for step in STEPS {
            let args = command(work, step).unwrap();
            assert!(args.contains(&"/UseHwLicenses+".to_owned()));
            if step == "create" {
                assert_eq!(args[1], r"File=C:\lab\work\database;");
            } else {
                assert_eq!(args[1], "/F");
                assert_eq!(args[2], r"C:\lab\work\database");
            }
        }
        let read = command(work, "read").unwrap();
        assert_eq!(
            read[6..9],
            ["Hierarchical", "-ListFile", r"C:\lab\work\select.txt"]
        );
        assert_eq!(SELECT.lines().count(), 1);
        assert!(command(work, "editor").is_err());
        assert_eq!(seed().len(), 4);
        assert!(
            seed()[MODULE]
                .trim_start_matches('\u{feff}')
                .starts_with("//")
        );
    }

    #[test]
    fn reject_existing_work_and_drift() {
        let dir = std::env::temp_dir().join(format!("trial-check-{}", std::process::id()));
        let root = fresh(&dir).unwrap();
        let bin = fresh(&dir.join("bin")).unwrap();
        let profile = write(&dir.join("runtime.json"), "{}").unwrap();
        scope(&dir, false).unwrap();
        let work = fresh(&dir.join("work")).unwrap();
        assert!(scope(&dir, false).is_err());
        assert!(fresh(&dir.join("work")).is_err());
        scope(&dir, true).unwrap();
        let extra = write(&dir.join("extra.cfg"), "changed").unwrap();
        assert!(scope(&dir, true).is_err());
        drop((work, extra, profile, bin, root));
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn qualification_cannot_choose_flags_or_use_an_unpinned_review() {
        for flag in ["--qualify-filedb", "--review-filedb-qualification"] {
            let mut args = vec![
                flag.into(),
                "runtime.json".into(),
                "--sha256".into(),
                "a".repeat(64).into(),
            ];
            if flag.contains("review") {
                assert_eq!(run(&args), Err(BAD));
            }
            args.push("/S".into());
            assert_eq!(run(&args), Err(BAD));
        }
    }
}
