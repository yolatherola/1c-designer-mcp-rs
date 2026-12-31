use super::super::managed::PROPS;
use super::*;
fn label(row: &Value) -> String {
    for key in ["caption", "commandCaption"] {
        if let Some(t) = row[key].as_str().filter(|s| !s.is_empty()) {
            return t.into();
        }
    }
    let raw = ["dataPath", "command", "name"]
        .into_iter()
        .map(|k| s(&row[k]))
        .find(|v| !v.is_empty())
        .unwrap_or("");
    let tail = raw.rsplit('.').next().unwrap_or("");
    match tail {
        "Add" => "Добавить",
        "Close" => "Закрыть",
        "Code" => "Код",
        "Copy" => "Скопировать",
        "Create" => "Создать",
        "CreateFolder" => "Создать группу",
        "Date" => "Дата",
        "Delete" => "Удалить",
        "Description" => "Наименование",
        "LineNumber" => "Номер строки",
        "ListSettings" => "Настроить список",
        "Number" => "Номер",
        "MoveItem" => "Переместить в группу",
        "OpenFromStandaloneServer" => "Открыть",
        "Post" => "Провести",
        "Refresh" => "Обновить",
        "SetDeletionMark" => "Пометка удаления",
        "UndoPosting" => "Отменить проведение",
        "SortListAsc" => "Сортировать по возрастанию",
        "SortListDesc" => "Сортировать по убыванию",
        "Write" => "Записать",
        "WriteAndClose" => "Записать и закрыть",
        _ => return readable(tail),
    }
    .into()
}
fn color(t: &str) -> Option<&str> {
    if observations::rgb(t) {
        return Some(t);
    }
    let web = t.strip_prefix("web:")?;
    ((3..=24).contains(&web.len()) && web.bytes().all(|c| c.is_ascii_alphabetic())).then_some(web)
}
fn style(p: &Value) -> String {
    [
        ("BackColor", "background-color"),
        ("TextColor", "color"),
        ("BorderColor", "border-color"),
    ]
    .into_iter()
    .filter_map(|(k, css)| Some(format!("{css}:{}", color(s(&p[k]))?)))
    .collect::<Vec<_>>()
    .join(";")
}
fn numeric(t: &str, len: usize) -> Option<usize> {
    if t.len() > len || t.starts_with('0') || !t.bytes().all(|c| c.is_ascii_digit()) {
        None
    } else {
        t.parse().ok()
    }
}
fn width(p: &Value) -> usize {
    numeric(s(&p["Width"]), 3).map_or(128, |x| (x * 8).clamp(24, 720))
}

struct View<'a> {
    children: BTreeMap<&'a str, Vec<&'a Value>>,
    active: Selection,
    measured: bool,
    samples: &'a Value,
}
impl<'a> View<'a> {
    fn layout(&mut self, out: &mut Html, rows: &[&'a Value], direction: &str) -> Check<()> {
        emit!(out, "<div class=\"{direction}\">");
        let mut hidden = vec![];
        for &row in rows {
            if row["staticProperties"]["Visible"] == "false" {
                if s(&row["observedCaption"]).is_empty() {
                    hidden.push(row);
                }
            } else {
                self.control(out, row)?;
            }
        }
        if !hidden.is_empty() {
            let title = if self.measured {
                "Скрытые элементы"
            } else {
                "Скрыто по XML"
            };
            emit!(
                out,
                "<details class=\"muted\"><summary>{title} · {}</summary>",
                hidden.len()
            );
            for row in hidden {
                self.control(out, row)?;
            }
            emit!(out, "</details>");
        }
        emit!(out, "</div>");
        Ok(())
    }
    fn control(&mut self, out: &mut Html, r: &'a Value) -> Check<()> {
        let key = s(&r["key"]);
        let kind = s(&r["type"]);
        let p = &r["staticProperties"];
        let title = esc(&label(r));
        let off = if p["Enabled"] == "false" {
            " inactive"
        } else {
            ""
        };
        let cmd = s(&r["command"]);
        let mut props = vec![
            s(&r["name"]).to_owned(),
            if cmd.is_empty() {
                s(&r["dataPath"])
            } else {
                cmd
            }
            .to_owned(),
        ];
        for k in PROPS {
            if !s(&p[k]).is_empty() {
                props.push(format!("{k}={}", s(&p[k])));
            }
        }
        let tip = esc(&props.join(" · "));
        let css = style(p);
        let attrs = format!("title=\"{tip}\" style=\"{css}\"");
        let mut items = self.children.remove(key).unwrap_or_default();
        match kind {
            "LabelDecoration" if !s(&r["observedCaption"]).is_empty() => {
                emit!(
                    out,
                    "<div class=\"element{off}\" title=\"{tip}\" style=\"white-space:pre-wrap;overflow-wrap:anywhere;{css}\">{}</div>",
                    esc(s(&r["observedCaption"]))
                );
            }
            "Pages" => {
                let mut pages = items
                    .iter()
                    .copied()
                    .filter(|item| item["type"] == "Page")
                    .collect::<Vec<_>>();
                if let Some(active) = take_active(s(&r["name"]), &pages, &mut self.active)? {
                    items.retain(|v| v["type"] != "Page" || v["key"] == active["key"]);
                    pages = vec![active];
                }
                emit!(out, "<section class=\"grouping\" {attrs}>");
                if !pages.is_empty() {
                    if p["PagesRepresentation"] == "None" {
                        emit!(
                            out,
                            "<p class=\"note\">В исходнике заголовки вкладок скрыты.</p>"
                        );
                    } else {
                        nav(out, &pages, "new-", label)?;
                    }
                }
                self.layout(out, &items, "stack")?;
                emit!(out, "</section>");
            }
            "Page" => {
                emit!(
                    out,
                    "<details open id=\"new-{}\"><summary>{title}</summary>",
                    esc(key)
                );
                self.layout(out, &items, "stack")?;
                emit!(out, "</details>");
            }
            "Popup" => {
                emit!(
                    out,
                    "<details class=\"popup{off}\" {attrs}><summary class=\"button\">{title}</summary>"
                );
                self.layout(out, &items, "stack")?;
                emit!(out, "</details>");
            }
            "AutoCommandBar" | "CommandBar" | "ButtonGroup" => {
                emit!(out, "<div {attrs}>");
                self.layout(out, &items, "row")?;
                emit!(out, "</div>");
            }
            "ContextMenu" => {
                if !items.is_empty() {
                    emit!(out, "<details open><summary>Контекстное меню</summary>");
                    self.layout(out, &items, "row")?;
                    emit!(out, "</details>");
                }
            }
            "Table" => {
                let (columns, rest): (Vec<_>, Vec<_>) = items.into_iter().partition(|item| {
                    (!s(&item["dataPath"]).is_empty() || s(&item["type"]).ends_with("Field"))
                        && item["staticProperties"]["Visible"] != "false"
                });
                emit!(out, "<div class=\"table\" {attrs}>");
                if p["ShowTitle"] == "true" {
                    emit!(out, "<span class=\"column-head\">{title}</span>");
                }
                self.layout(out, &rest, "stack")?;
                if let Some(sample) = self.samples.get(s(&r["name"])) {
                    table(out, sample, true)?;
                } else {
                    emit!(
                        out,
                        "<div class=\"scroll\"><table aria-label=\"{title}\"><thead><tr>"
                    );
                    let mut blank = String::new();
                    for c in &columns {
                        let css = style(&c["staticProperties"]);
                        if s(&c["caption"]).is_empty()
                            && s(&c["dataPath"]).ends_with(".DefaultPicture")
                        {
                            emit!(
                                out,
                                "<th class=\"row-picture\" aria-label=\"Значок строки\" style=\"{css}\"></th>"
                            );
                            blank.push_str("<td class=\"row-picture\"></td>");
                        } else {
                            emit!(out, "<th style=\"{css}\">{}</th>", esc(&label(c)));
                            blank.push_str("<td></td>");
                        }
                    }
                    if columns.is_empty() {
                        emit!(out, "<th>Колонки в XML не заданы</th>");
                        blank.push_str("<td></td>");
                    }
                    emit!(out, "</tr></thead><tbody>");
                    for _ in 0..numeric(s(&p["Height"]), 2).unwrap_or(3).min(12) {
                        emit!(out, "<tr>{blank}</tr>");
                    }
                    emit!(out, "</tbody></table></div>");
                }
                emit!(out, "</div>");
            }
            "Button" | "PictureButton" | "Hyperlink" => {
                emit!(out, "<span class=\"button{off}\" {attrs}>{title}</span>");
                if !items.is_empty() {
                    self.layout(out, &items, "stack")?;
                }
            }
            "CheckBoxField" | "RadioButtonField" => {
                let mark = if kind == "CheckBoxField" {
                    "☐"
                } else {
                    "◯"
                };
                let choices = list(&r["choiceCaptions"])
                    .iter()
                    .map(s)
                    .collect::<Vec<_>>()
                    .join(" / ");
                let content = if choices.is_empty() {
                    title
                } else {
                    esc(&choices)
                };
                emit!(
                    out,
                    "<span class=\"element{off}\" {attrs}>{mark} {content}</span>"
                );
            }
            "SpreadSheetDocumentField" => {
                let w = if s(&p["Width"]).is_empty() {
                    "100%".into()
                } else {
                    format!("{}px", width(p))
                };
                emit!(
                    out,
                    "<div class=\"document-preview{off}\" role=\"region\" aria-label=\"{title}\" title=\"{tip}\" style=\"width:{w};{css}\"><span class=\"note\">Табличный документ</span></div>"
                );
            }
            "InputField" | "TextDocumentField" | "SearchStringAddition" => {
                let above = if matches!(s(&p["TitleLocation"]), "Top" | "TopLeft") {
                    " above"
                } else {
                    ""
                };
                emit!(out, "<div class=\"element{off}{above}\" {attrs}>");
                if p["TitleLocation"] != "None" && p["ShowTitle"] != "false" {
                    emit!(out, "<span>{title}</span>");
                }
                let h = if p["MultiLine"] == "true" || kind == "TextDocumentField" {
                    ";min-height:58px"
                } else {
                    ""
                };
                let (class, button) = if p["ChoiceButton"] == "true" {
                    (" choice", "…")
                } else {
                    ("", "")
                };
                emit!(
                    out,
                    "<span class=\"field{class}\" style=\"width:{}px{h}\">{button}</span></div>",
                    width(p)
                );
                if !items.is_empty() {
                    self.layout(out, &items, "stack")?;
                }
            }
            _ if !items.is_empty() || kind == "UsualGroup" => {
                let dir = if matches!(s(&p["Group"]), "Horizontal" | "AlwaysHorizontal") {
                    "row"
                } else {
                    "stack"
                };
                emit!(out, "<div class=\"grouping{off}\" {attrs}>");
                if p["ShowTitle"] == "true" || !s(&r["caption"]).is_empty() {
                    emit!(out, "<span class=\"column-head\">{title}</span>");
                }
                self.layout(out, &items, dir)?;
                emit!(out, "</div>");
            }
            _ => {
                emit!(out, "<span class=\"element{off}\" {attrs}>{title}</span>");
            }
        }
        Ok(())
    }
}
pub(super) fn draw(out: &mut Html, report: &Value, obs: &Value) -> Check<()> {
    let mut view = View {
        children: children(report),
        active: selections(&obs["activePages"]["managed"]),
        samples: &obs["tableSamples"]["managed"],
        measured: obs["controlStates"].is_object(),
    };
    let roots = view.children.remove("").unwrap_or_default();
    view.layout(out, &roots, "stack")?;
    need(view.active.is_empty(), ACTIVE)
}
pub(super) fn appearance(out: &mut Html, report: &Value) -> Check<()> {
    let rules = list(&report["appearanceRules"]);
    if rules.is_empty() {
        return Ok(());
    }
    emit!(
        out,
        "<details open><summary>Условное оформление из XML</summary><p class=\"note\">Поля, значения и цвета из сохранённых правил. Условия здесь не исполняются.</p><ul>"
    );
    for r in rules {
        emit!(
            out,
            "<li>{} — ",
            esc(&list(&r["selected"])
                .iter()
                .map(s)
                .collect::<Vec<_>>()
                .join(", "))
        );
        for (i, p) in list(&r["properties"]).iter().enumerate() {
            if i > 0 {
                emit!(out, ", ");
            }
            if let Some(shade) = color(s(&p[1])) {
                emit!(
                    out,
                    "<span class=\"sample\" style=\"background-color:{shade}\"></span>"
                );
            }
            emit!(out, "{} = {}", esc(s(&p[0])), esc(s(&p[1])));
        }
        let terms = list(&r["filters"])
            .iter()
            .map(|v| format!("{}={}", s(&v[0]), s(&v[1])))
            .collect::<Vec<_>>()
            .join(" · ");
        emit!(out, "<br><span class=\"note\">{}</span></li>", esc(&terms));
    }
    emit!(out, "</ul></details>");
    Ok(())
}
