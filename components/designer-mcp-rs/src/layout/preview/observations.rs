//! Optional local observations are tied to both sources. Validate even
//! invisible panels before permitting any HTML output.
use super::*;
const INVALID: &str = "FORM_OBSERVATIONS_INVALID";
const CONTROL: &str = "FORM_OBSERVATIONS_CONTROL_INVALID";
const SAMPLE: &str = "FORM_OBSERVATIONS_TABLE_INVALID";
type Object = serde_json::Map<String, Value>;

fn object<'a>(v: &'a Value, required: &[&str], optional: &[&str]) -> Check<&'a Object> {
    let obj = v.as_object().ok_or(INVALID)?;
    need(
        required.iter().all(|k| obj.contains_key(*k))
            && obj.iter().all(|(k, v)| {
                !v.is_null() && (required.contains(&k.as_str()) || optional.contains(&k.as_str()))
            }),
        INVALID,
    )?;
    Ok(obj)
}
fn array(v: &Value, max: usize) -> Check<&[Value]> {
    need((1..=max).contains(&list(v).len()), INVALID)?;
    Ok(list(v))
}
fn text(v: &Value) -> Check<()> {
    need(
        v.as_str().is_some_and(|t| t.chars().count() <= 2000),
        INVALID,
    )
}
fn identifier(k: &str) -> bool {
    (1..=128).contains(&k.chars().count())
        && k.chars().enumerate().all(|(i, c)| {
            matches!(c,'а'..='я'|'А'..='Я'|'ё'|'Ё'|'a'..='z'|'A'..='Z'|'_')
                || i > 0 && c.is_ascii_digit()
        })
}
fn named(v: &Value, max: usize) -> Check<&Object> {
    let obj = v.as_object().ok_or(INVALID)?;
    need(
        (1..=max).contains(&obj.len()) && obj.keys().all(|k| identifier(k)),
        INVALID,
    )?;
    Ok(obj)
}
pub(super) fn rgb(t: &str) -> bool {
    t.len() == 7 && t.starts_with('#') && t.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit)
}
fn panel(v: &Value, sample: bool) -> Check<()> {
    let obj = object(v, &["title"], &["text", "rows", "columns"])?;
    text(&v["title"])?;
    if let Some(t) = obj.get("text") {
        text(t)?;
    }
    if !sample && !obj.contains_key("columns") && !obj.contains_key("rows") {
        return need(obj.contains_key("text"), INVALID);
    }
    let columns = array(&v["columns"], 12)?;
    for item in columns {
        text(item)?;
    }
    for row in array(&v["rows"], 20)? {
        need(list(row).len() == columns.len(), INVALID)?;
        for cell in list(row) {
            let data = object(cell, &["text"], &["background"])?;
            text(&cell["text"])?;
            if let Some(color) = data.get("background") {
                need(rgb(s(color)), INVALID)?;
            }
        }
    }
    Ok(())
}
fn states(v: &Value, report: &mut Value, ordinary: bool) -> Check<()> {
    let input = named(v, 128)?;
    let mut left: BTreeSet<_> = input.keys().map(String::as_str).collect();
    for row in report["controls"].as_array_mut().ok_or(BAD)? {
        let name = s(&row["name"]);
        let Some(m) = input.get(name) else { continue };
        need(left.remove(name), CONTROL)?;
        object(
            m,
            &["visible", "enabled"],
            &[if ordinary { "bounds" } else { "caption" }],
        )?;
        let visible = m["visible"].as_bool().ok_or(INVALID)?;
        let enabled = m["enabled"].as_bool().ok_or(INVALID)?;
        if ordinary {
            if let Some(bounds) = m.get("bounds") {
                let edges = ["left", "top", "right", "bottom"];
                object(bounds, &edges, &[])?;
                let mut coords = [0; 4];
                for (i, k) in edges.iter().enumerate() {
                    coords[i] = bounds[*k].as_i64().ok_or(INVALID)?;
                    need((-8192..=8192).contains(&coords[i]), INVALID)?;
                }
                need(coords[0] < coords[2] && coords[1] < coords[3], CONTROL)?;
                row["geometry"] = bounds.clone();
            }
            if row["geometry"].is_object() {
                row["geometry"]["staticVisible"] = json!(visible);
            }
            row["observedEnabled"] = json!(enabled);
        } else {
            row["staticProperties"]["Visible"] = json!(visible.to_string());
            row["staticProperties"]["Enabled"] = json!(enabled.to_string());
            if let Some(caption) = m.get("caption") {
                text(caption)?;
                need(row["type"] == "LabelDecoration", CONTROL)?;
                row["observedCaption"] = caption.clone();
            }
        }
    }
    need(left.is_empty(), CONTROL)
}
pub(super) fn parse(raw: &[u8], hashes: &Value, old: &mut Value, new: &mut Value) -> Check<Value> {
    need(raw.len() <= 128 * 1024, "FORM_OBSERVATIONS_LIMIT")?;
    let data: Value = serde_json::from_str(utf8(raw).map_err(|_| INVALID)?).map_err(|_| INVALID)?;
    let sides = ["ordinary", "managed"];
    object(
        &data,
        &["sourceSha256", "description", "ordinary", "managed"],
        &["activePages", "controlStates", "tableSamples"],
    )?;
    need(data["sourceSha256"] == *hashes, INVALID)?;
    text(&data["description"])?;
    for name in ["activePages", "controlStates", "tableSamples"] {
        if let Some(v) = data.get(name) {
            object(v, &sides, &[])?;
        }
    }
    for (side, report) in [("ordinary", old), ("managed", new)] {
        for block in array(&data[side], 6)? {
            panel(block, false)?;
        }
        if let Some(active) = data.get("activePages") {
            for name in named(&active[side], 8)?.values() {
                need(identifier(s(name)), INVALID)?;
            }
        }
        if let Some(values) = data.get("controlStates") {
            states(&values[side], report, side == "ordinary")?;
        }
        if let Some(tables) = data.get("tableSamples") {
            for (name, item) in named(&tables[side], 4)? {
                panel(item, true)?;
                let count = list(&report["controls"])
                    .iter()
                    .filter(|r| {
                        s(&r["name"]) == name
                            && if side == "ordinary" {
                                r["typeUuid"] == TABLE
                            } else {
                                r["type"] == "Table"
                            }
                    })
                    .count();
                need(count == 1, SAMPLE)?;
            }
        }
    }
    Ok(data)
}
pub(super) fn table(out: &mut Html, item: &Value, sample: bool) -> Check<()> {
    emit!(out, "<div class=\"scroll\"><table");
    if sample {
        emit!(
            out,
            " class=\"sample-table\" aria-label=\"{}\"",
            esc(s(&item["title"]))
        );
    }
    emit!(out, "><thead><tr>");
    for title in list(&item["columns"]) {
        emit!(out, "<th>{}</th>", esc(s(title)));
    }
    emit!(out, "</tr></thead><tbody>");
    for row in list(&item["rows"]) {
        emit!(out, "<tr>");
        for cell in list(row) {
            emit!(out, "<td");
            if let Some(color) = cell["background"].as_str() {
                emit!(out, " style=\"background-color:{color}\"");
            }
            emit!(out, ">{}</td>", esc(s(&cell["text"])));
        }
        emit!(out, "</tr>");
    }
    emit!(out, "</tbody></table></div>");
    Ok(())
}
pub(super) fn panel_list(out: &mut Html, v: &Value) -> Check<()> {
    if v.is_null() {
        return Ok(());
    }
    emit!(
        out,
        "<section class=\"observation-details\"><h2>Данные тестовых сеансов</h2><p>{}</p><div class=\"pair\">",
        esc(s(&v["description"]))
    );
    for (side, tag) in [("ordinary", "ОФ"), ("managed", "УФ")] {
        emit!(
            out,
            "<section class=\"pane\"><header>{tag}</header><div class=\"content\">"
        );
        for item in list(&v[side]) {
            emit!(
                out,
                "<section class=\"ordinary-group\"><h3>{}</h3>",
                esc(s(&item["title"]))
            );
            if let Some(note) = item["text"].as_str() {
                emit!(
                    out,
                    "<p style=\"white-space:pre-wrap;overflow-wrap:anywhere\">{}</p>",
                    esc(note)
                );
            }
            if item["columns"].is_array() {
                table(out, item, false)?;
            }
            emit!(out, "</section>");
        }
        emit!(out, "</div></section>");
    }
    emit!(out, "</div></section>");
    Ok(())
}
