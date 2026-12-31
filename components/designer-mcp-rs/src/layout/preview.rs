//! Render the same source-only diagram as the original viewer. Dynamic text
//! is escaped and only allowlisted styles reach inline CSS.
use super::*;
use std::fmt::Write as _;
const LARGE: &str = "FORM_PREVIEW_SIZE_REJECTED";
const ACTIVE: &str = "FORM_OBSERVATIONS_ACTIVE_PAGE_INVALID";
const TABLE: &str = "ea83fe3a-ac3c-4cce-8045-3dddf35b28b1";
const CSS: &str = include_str!("preview/style.css");

#[derive(Default)]
struct Html(String);
impl std::fmt::Write for Html {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if self.0.len() + s.len() > SIZE as usize {
            return Err(std::fmt::Error);
        }
        self.0.push_str(s);
        Ok(())
    }
}
macro_rules! emit {
    ($out:expr,$($args:tt)*)=>{write!($out,$($args)*).map_err(|_|LARGE)?}
}

mod managed;
mod observations;
mod ordinary;
mod publish;
use observations::{panel_list, table};
pub(super) use publish::Directory;
fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}
fn readable(name: &str) -> String {
    let mut out = String::new();
    let mut lower = false;
    for c in name.chars() {
        if lower && matches!(c,'А'..='Я'|'Ё'|'A'..='Z') {
            out.push(' ');
        }
        lower = matches!(c,'а'..='я'|'ё'|'a'..='z'|'0'..='9');
        out.push(if c == '_' { ' ' } else { c });
    }
    out
}
fn children(report: &Value) -> BTreeMap<&str, Vec<&Value>> {
    let mut result = BTreeMap::new();
    for row in list(&report["controls"]) {
        result
            .entry(s(&row["parentKey"]))
            .or_insert_with(Vec::new)
            .push(row);
    }
    result
}
type Selection = BTreeMap<String, String>;
fn selections(v: &Value) -> Selection {
    v.as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| (k.clone(), s(v).to_owned()))
        .collect()
}
fn take_active<'a>(
    group: &str,
    pages: &[&'a Value],
    active: &mut Selection,
) -> Check<Option<&'a Value>> {
    let Some(name) = active.remove(group) else {
        return Ok(None);
    };
    let mut matching = pages.iter().copied().filter(|p| p["name"] == name);
    let selected = matching.next().ok_or(ACTIVE)?;
    need(matching.next().is_none(), ACTIVE)?;
    Ok(Some(selected))
}
fn nav(out: &mut Html, pages: &[&Value], prefix: &str, label: fn(&Value) -> String) -> Check<()> {
    emit!(out, "<nav class=\"tabs\" aria-label=\"Вкладки формы\">");
    for page in pages {
        emit!(
            out,
            "<a href=\"#{prefix}{}\">{}</a>",
            esc(s(&page["key"])),
            esc(&label(page))
        );
    }
    emit!(out, "</nav>");
    Ok(())
}

fn document(old: &Value, new: &Value, title: &str, obs: &Value) -> Check<String> {
    let active = !obs["activePages"].is_null();
    let states = !obs["controlStates"].is_null();
    let samples = !obs["tableSamples"].is_null();
    let mut intro = if active {
        "Предпросмотр по сохранённым исходникам. Для проверенных групп показаны страницы из открытых форм 1С."
    } else {
        "Предпросмотр по сохранённым исходникам. Все страницы раскрыты, чтобы можно было пролистать всю форму."
    };
    if samples {
        let colors = obs["tableSamples"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(_, v)| v.as_object())
            .flat_map(|m| m.values())
            .flat_map(|t| list(&t["rows"]))
            .flat_map(list)
            .any(|cell| cell["background"].is_string());
        intro = if colors {
            "Предпросмотр форм с образцами тестовых строк и их окраски по результатам проверки в 1С."
        } else {
            "Предпросмотр форм с образцами тестовых строк из проверки в 1С."
        };
    }
    let old_note = if states {
        "Координаты и доступность измеренных элементов прочитаны из открытой формы. Остальные свойства взяты из разметки."
    } else if active {
        "Сохранённые координаты. Активные страницы встроены в панели с известными координатами."
    } else {
        "Сохранённые координаты. Вложенные панели раскрыты под основной частью. Подписи таблиц могут включать дополнительные строки."
    };
    let new_note = if states {
        "Видимость и доступность измеренных элементов прочитаны из открытой формы. Раскладка построена по XML."
    } else {
        "Группы, команды и поля из XML. Размеры и отсутствующие подписи восстанавливает просмотрщик."
    };
    let limits = if obs.is_null() {
        "Фактическая отрисовка 1С, оформление из BSL, данные, права и пользовательские настройки этим просмотром не проверены."
    } else {
        "Геометрия окна, тема и пользовательские настройки остаются вне этой схемы."
    };
    let class = if samples {
        " class=\"sample-report\""
    } else {
        ""
    };
    let title = esc(title);
    let mut out = Html::default();
    let css = CSS.trim_end_matches(['\r', '\n']).replace("\r\n", "\n");
    emit!(
        out,
        r#"<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>{title}</title><style>
{css}
</style></head><body{class}>
<h1>{title}</h1><p class="intro">{intro}</p>
"#
    );
    if !samples {
        panel_list(&mut out, obs)?;
    }
    emit!(
        out,
        r#"<div class="pair">
<section class="pane"><header><h2>Обычная форма</h2><small>Элементы {} · Страницы {}</small></header>
<div class="content"><p class="note">{old_note}</p>
"#,
        list(&old["controls"]).len(),
        list(&old["pages"]).len()
    );
    ordinary::draw(&mut out, old, obs)?;
    emit!(
        out,
        r#"<div class="source note">Form.bin · SHA-256 {}</div></div></section>
<section class="pane"><header><h2>Управляемая форма</h2><small>Элементы {} · Страницы {}</small></header>
<div class="content"><p class="note">{new_note}</p>
<div class="managed">"#,
        s(&old["sha256"]),
        list(&new["controls"]).len(),
        list(&new["pages"]).len()
    );
    managed::draw(&mut out, new, obs)?;
    emit!(out, "</div>");
    managed::appearance(&mut out, new)?;
    emit!(
        out,
        "<div class=\"source note\">Form.xml · SHA-256 {}</div></div></section>\n</div>",
        s(&new["sha256"])
    );
    if samples {
        panel_list(&mut out, obs)?;
    }
    emit!(out, "<p class=\"source note\">{limits}</p>\n</body></html>");
    Ok(out.0)
}

pub(super) fn render(reader: &Reader, args: &Value) -> Check<Value> {
    let dir = reader
        .output
        .as_ref()
        .ok_or("FORM_PREVIEW_DIRECTORY_REJECTED")?;
    let has = args.get("observations_path").is_some();
    need(
        has == args.get("expected_observations_sha256").is_some(),
        "FORM_OBSERVATIONS_PIN_REQUIRED",
    )?;
    let mut inputs = vec![];
    let mut read = |kind: &str, ext: &str| -> Check<Vec<u8>> {
        let path = Path::new(args[format!("{kind}_path")].as_str().ok_or(BAD)?);
        let pin = args[format!("expected_{kind}_sha256")]
            .as_str()
            .ok_or(BAD)?;
        let bytes = reader.source(path, ext, pin)?;
        inputs.push((path, pin));
        Ok(bytes)
    };
    let mut old = super::ordinary::inspect(&read("ordinary", "bin")?)?;
    let mut new = super::managed::preview(&read("managed", "xml")?)?;
    let hashes = json!({"ordinary":old["sha256"],"managed":new["sha256"]});
    let obs = if has {
        observations::parse(&read("observations", "json")?, &hashes, &mut old, &mut new)?
    } else {
        Value::Null
    };
    let title = args["title"]
        .as_str()
        .unwrap_or("Сравнение обычной и управляемой формы");
    let html = document(&old, &new, title, &obs)?;
    let digest = sha256(html.as_bytes());
    inputs.push((&reader.manifest, &reader.pin));
    let path = dir.publish(html.as_bytes(), &digest, &inputs)?;
    let mut reply = json!({"status":"rendered","visualVerified":false,"renderMode":"source-layout",
      "sourceSha256":hashes,"previewPath":path,"previewSha256":digest,
      "controls":{"ordinary":old["controlCount"],"managed":new["controlCount"]},
      "pages":{"ordinary":list(&old["pages"]).len(),"managed":list(&new["pages"]).len()}});
    if has {
        reply["renderMode"] = json!("source-layout-with-observations");
        reply["observationsSha256"] = args["expected_observations_sha256"].clone();
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::Barrier,
        time::{SystemTime, UNIX_EPOCH},
    };
    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "preview-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }
    #[test]
    fn concurrent_publication_is_complete_and_never_replaces() {
        let dir = scratch();
        let data = "Учебная форма".repeat(22000);
        let pin = sha256(data.as_bytes());
        let target = dir.join(format!("{pin}.html"));
        let gate = Barrier::new(8);
        let grant = Directory::open(dir.clone()).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    gate.wait();
                    assert_eq!(grant.publish(data.as_bytes(), &pin, &[]).unwrap(), target);
                    assert_eq!(fs::read(&target).unwrap(), data.as_bytes());
                });
            }
        });
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::write(&target, "other").unwrap();
        assert_eq!(
            grant.publish(data.as_bytes(), &pin, &[]),
            Err("FORM_PREVIEW_ARTIFACT_REJECTED")
        );
        assert_eq!(fs::read(&target).unwrap(), b"other");
        drop(grant);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn last_check_refuses_source_changes_before_publication() {
        let dir = scratch();
        let grant = Directory::open(dir.clone()).unwrap();
        let src = dir.join("input.xml");
        fs::write(&src, b"changed").unwrap();
        let expected = sha256(b"before");
        let inputs = [(src.as_path(), expected.as_str())];
        assert_eq!(
            grant.publish(b"diagram", &sha256(b"diagram"), &inputs),
            Err(DRIFT)
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        assert!(Directory::open(src).is_err());
        assert!(Directory::open(dir.join("missing")).is_err());
        drop(grant);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn html_budget_includes_escaping_and_markup() {
        let mut html = Html::default();
        html.write_str(&"x".repeat(SIZE as usize - 1)).unwrap();
        assert!(html.write_str(&esc("<")).is_err());
        assert_eq!(html.0.len(), SIZE as usize - 1);
        assert_eq!(esc("a'<&>\""), "a&#x27;&lt;&amp;&gt;&quot;");
    }
    #[test]
    fn extra_details_are_preview_only_and_untrusted_text_stays_text() {
        let xml=br#"<Form xmlns="http://v8.1c.ru/8.3/xcf/logform"><Commands><Command name="Go"><Title>&lt;script&gt;</Title></Command></Commands>
        <ChildItems><Button name="Action"><CommandName>Form.Command.Go</CommandName><BackColor>web:navy</BackColor><TextColor>red;url(unsafe)</TextColor></Button>
        <RadioButtonField name="Mode"><ChoiceList><item><Presentation>One</Presentation></item><item><Value><Presentation>Two</Presentation></Value></item></ChoiceList></RadioButtonField></ChildItems>
        <conditionalAppearance><item><selection><x><field>A</field></x></selection><filter><x><left>A</left></x></filter><appearance><x><parameter>Background</parameter><value>#112233</value></x></appearance></item></conditionalAppearance></Form>"#;
        let plain = super::super::managed::inspect(xml).unwrap();
        assert!(plain["controls"][0].get("commandCaption").is_none());
        let detailed = super::super::managed::preview(xml).unwrap();
        let old = json!({"sha256":"old","controls":[],"pages":[],"commands":[]});
        let html = document(&old, &detailed, "</title><script>", &Value::Null).unwrap();
        for part in [
            "&lt;/title&gt;&lt;script&gt;",
            "background-color:navy",
            "One / Two",
            "background-color:#112233",
            "left=A",
            "default-src 'none'",
        ] {
            assert!(html.contains(part), "{part}");
        }
        assert!(!html.contains("<script>") && !html.contains("color:red;url("));
    }
    #[test]
    fn observations_are_bounded_and_bound_to_both_sources() {
        let hashes = json!({"ordinary":"old","managed":"new"});
        let panel = json!({"title":"Panel","columns":["A"],"rows":[[{"text":"<row>","background":"#010203"}]]});
        let doc = json!({"sourceSha256":hashes,"description":"demo","ordinary":[panel],"managed":[panel]});
        let test = |raw: &[u8]| observations::parse(raw, &hashes, &mut json!({}), &mut json!({}));
        assert_eq!(test(&serde_json::to_vec(&doc).unwrap()).unwrap(), doc);
        assert_eq!(
            test(&vec![0; 128 * 1024 + 1]),
            Err("FORM_OBSERVATIONS_LIMIT")
        );
        for (path, value) in [
            ("/sourceSha256/managed", json!("drift")),
            ("/description", json!("a".repeat(2001))),
            ("/managed/0/columns", json!(["A", "B"])),
            ("/ordinary/0/rows/0/0/background", json!("#abc;url(test)")),
        ] {
            let mut bad = doc.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert_eq!(
                test(&serde_json::to_vec(&bad).unwrap()),
                Err("FORM_OBSERVATIONS_INVALID")
            );
        }
    }
    #[test]
    fn preview_has_no_caller_selected_output_or_paging() {
        let args = json!({"ordinary_path":"old","managed_path":"new","expected_ordinary_sha256":"a".repeat(64),"expected_managed_sha256":"b".repeat(64)});
        validate(PREVIEW, &args).unwrap();
        for (k, v) in [
            ("output_path", json!("elsewhere")),
            ("count", json!(1)),
            ("title", json!("a".repeat(161))),
            ("nocache", json!(true)),
        ] {
            let mut bad = args.clone();
            bad[k] = v;
            assert_eq!(validate(PREVIEW, &bad), Err(BAD));
        }
    }
}
