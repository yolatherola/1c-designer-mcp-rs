//! Ordinary forms retain source coordinates. Keep unknown geometry in
//! the evidence list, never invent a position from the collection order.
use super::*;
type Rows<'a> = Vec<&'a Value>;
fn kind(row: &Value) -> &'static str {
    match s(&row["typeUuid"]) {
        "0fc7e20d-f241-460c-bdf4-5ad88e5474a5" => "label",
        "381ed624-9217-4e63-85db-c4c3cb87daae" => "field",
        "e69bf21d-97b2-4f37-86db-675aea9ec2cb" => "bar",
        TABLE => "table",
        "6ff79819-710e-4145-97cd-1618da79e3e2" => "button",
        "35af3d93-d7c7-4a2e-a8eb-bac87a1a3f26" => "check",
        "782e569a-79a7-4a4f-a936-b48d013936ec" => "radio",
        _ => "group",
    }
}
fn normalize(t: &str) -> String {
    t.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}
fn titles(v: &Value) -> impl Iterator<Item = &str> {
    list(v)
        .iter()
        .filter_map(Value::as_str)
        .filter(|v| !v.trim().is_empty())
}
fn visible_titles(row: &Value) -> Vec<&str> {
    let events = list(&row["handlers"])
        .iter()
        .map(|n| normalize(s(n)))
        .collect::<BTreeSet<_>>();
    titles(&row["captionCandidates"])
        .filter(|v| !events.contains(&normalize(v)))
        .collect()
}
fn label(row: &Value) -> String {
    if matches!(kind(row), "label" | "field" | "check" | "radio" | "button")
        && let Some(title) = visible_titles(row).first()
    {
        return title.to_string();
    }
    readable(s(&row["name"]))
}
fn page_title(page: &Value) -> String {
    page["caption"]
        .as_str()
        .filter(|x| !x.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| readable(s(&page["name"])))
}
fn position(row: &Value) -> Option<[i64; 4]> {
    let mut bounds = [0; 4];
    for (i, key) in ["left", "top", "right", "bottom"].iter().enumerate() {
        let n = row["geometry"][*key].as_i64()?;
        if !(-8192..=8192).contains(&n) {
            return None;
        }
        bounds[i] = n;
    }
    Some(bounds)
}
fn path(v: &Value) -> Vec<usize> {
    list(v)
        .iter()
        .filter_map(Value::as_u64)
        .map(|i| i as usize)
        .collect()
}
fn anchor(row: &Value) -> String {
    format!(
        "old-menu-{}",
        key(&path(&row["sourcePath"])).replace('/', "-")
    )
}
fn link(out: &mut Html, row: &Value) -> Check<()> {
    let text = esc(s(&row["caption"]));
    if row["submenu"] == true {
        emit!(out, "<a href=\"#{}\">{text} ▾</a>", anchor(row));
    } else {
        emit!(out, "{text}");
    }
    Ok(())
}
fn sections<'a>(rows: &[&'a Value]) -> BTreeMap<&'a str, Rows<'a>> {
    let mut groups = BTreeMap::new();
    for &r in rows {
        let k = if r["pageStatus"] == "decoded-source" {
            list(&r["pagePath"]).last().map_or("", |p| s(&p["key"]))
        } else {
            s(&r["page"])
        };
        groups.entry(k).or_insert_with(Vec::new).push(r);
    }
    groups
}
fn selected<'a>(groups: &BTreeMap<&str, Rows<'a>>, page: &Value) -> Rows<'a> {
    ["*shared*", s(&page["key"]), ""]
        .into_iter()
        .filter_map(|k| groups.get(k))
        .flatten()
        .copied()
        .collect()
}
struct View<'a> {
    children: BTreeMap<&'a str, Rows<'a>>,
    pages: BTreeMap<String, Rows<'a>>,
    active: Selection,
    embedded: BTreeSet<&'a str>,
    commands: BTreeMap<&'a str, Rows<'a>>,
    owners: Vec<&'a str>,
    submenus: BTreeSet<Vec<usize>>,
    samples: &'a Value,
}
impl<'a> View<'a> {
    fn new(report: &'a Value, obs: &'a Value) -> Self {
        let mut pages = BTreeMap::new();
        for page in list(&report["pages"]) {
            pages
                .entry(format!("control:{}", s(&page["ownerKey"])))
                .or_insert_with(Vec::new)
                .push(page);
        }
        let paths = list(&report["controls"])
            .iter()
            .map(|r| (path(&r["sourcePath"]), s(&r["key"])))
            .collect::<BTreeMap<_, _>>();
        let mut commands = BTreeMap::new();
        let mut owners = vec![];
        let mut submenus = BTreeSet::new();
        for c in list(&report["commands"]) {
            let route = path(&c["sourcePath"]);
            let owner = (1..=route.len())
                .rev()
                .find_map(|n| paths.get(&route[..n]).copied())
                .unwrap_or("");
            if !commands.contains_key(owner) {
                owners.push(owner);
            }
            commands.entry(owner).or_insert_with(Vec::new).push(c);
            if !list(&c["submenuSourcePath"]).is_empty() {
                submenus.insert(path(&c["submenuSourcePath"]));
            }
        }
        Self {
            pages,
            children: children(report),
            active: selections(&obs["activePages"]["ordinary"]),
            commands,
            owners,
            submenus,
            embedded: BTreeSet::new(),
            samples: &obs["tableSamples"]["ordinary"],
        }
    }
    fn hint(&self, out: &mut Html, r: &Value) -> Check<()> {
        let key = s(&r["key"]);
        let text = esc(&label(r));
        if self.children.contains_key(key) || self.pages.contains_key(key) {
            emit!(out, "<a href=\"#old-{}\">{text}</a>", esc(key));
        } else {
            emit!(out, "{text}");
        }
        Ok(())
    }
    fn canvas(&mut self, out: &mut Html, rows: &[&'a Value]) -> Check<()> {
        let mut hidden = vec![];
        let mut unknown = vec![];
        let mut visible = vec![];
        for &r in rows {
            if let Some(bounds) = position(r) {
                if r["geometry"]["staticVisible"] == true {
                    visible.push((r, bounds));
                } else {
                    hidden.push(r);
                }
            } else {
                unknown.push(r);
            }
        }
        if !visible.is_empty() {
            let left = visible.iter().map(|v| v.1[0]).min().unwrap_or(0).min(0);
            let top = visible.iter().map(|v| v.1[1]).min().unwrap_or(0).min(0);
            let w = visible.iter().map(|v| v.1[2]).max().unwrap_or(0) - left + 6;
            let h = visible.iter().map(|v| v.1[3]).max().unwrap_or(0) - top + 6;
            emit!(
                out,
                "<div class=\"scroll\"><div class=\"canvas\" style=\"width:{w}px;height:{h}px\">"
            );
            for (r, [x, y, right, bottom]) in visible {
                let key = s(&r["key"]);
                let name = s(&r["name"]);
                let active = if let Some(pages) = self.pages.get(key) {
                    take_active(name, pages, &mut self.active)?
                } else {
                    None
                };
                let class = if active.is_some() {
                    "group active-panel"
                } else {
                    kind(r)
                };
                let off = if r["observedEnabled"] == false {
                    " inactive"
                } else {
                    ""
                };
                emit!(
                    out,
                    "<div class=\"box {class}{off}\" style=\"left:{}px;top:{}px;width:{}px;height:{}px\" title=\"{}\">",
                    x - left,
                    y - top,
                    right - x,
                    bottom - y,
                    esc(name)
                );
                if let Some(page) = active {
                    let content = self
                        .children
                        .get(key)
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    let items = selected(&sections(content), page);
                    emit!(
                        out,
                        "<details open id=\"old-{}\"><summary>{}</summary>",
                        esc(s(&page["key"])),
                        esc(&page_title(page))
                    );
                    self.canvas(out, &items)?;
                    emit!(out, "</details>");
                    for item in items {
                        self.nested(out, item)?;
                    }
                    self.embedded.insert(key);
                } else if class == "bar"
                    && let Some(commands) = self.commands.get(key)
                {
                    emit!(out, "<div class=\"buttons\">");
                    for cmd in commands {
                        let mut parent = path(&cmd["sourcePath"]);
                        parent.pop();
                        if !self.submenus.contains(&parent) {
                            emit!(out, "<span>");
                            link(out, cmd)?;
                            emit!(out, "</span>");
                        }
                    }
                    emit!(out, "</div>");
                } else if class == "table" {
                    let (title, values) = if r["savedColumnTitles"].is_array() {
                        (
                            "Сохранённые заголовки колонок",
                            titles(&r["savedColumnTitles"]).collect(),
                        )
                    } else {
                        ("Найденные подписи", visible_titles(r))
                    };
                    if let Some(sample) = self.samples.get(name) {
                        table(out, sample, true)?;
                    } else if !values.is_empty() {
                        emit!(out, "<div class=\"headers\" aria-label=\"{title}\">");
                        for v in values {
                            emit!(out, "<span>{}</span>", esc(v));
                        }
                        emit!(out, "</div>");
                    } else {
                        self.hint(out, r)?;
                    }
                } else {
                    if class == "check" {
                        emit!(out, "☐ ");
                    } else if class == "radio" {
                        emit!(out, "◯ ");
                    }
                    self.hint(out, r)?;
                }
                emit!(out, "</div>");
            }
            emit!(out, "</div></div>");
        }
        for (text, items) in [
            ("Не определены координаты", unknown),
            ("Скрыто по исходнику", hidden),
        ] {
            if !items.is_empty() {
                emit!(
                    out,
                    "<details><summary>{text} · {}</summary><ul>",
                    items.len()
                );
                for r in items {
                    emit!(out, "<li>");
                    self.hint(out, r)?;
                    emit!(out, "</li>");
                }
                emit!(out, "</ul></details>");
            }
        }
        Ok(())
    }
    fn nested(&mut self, out: &mut Html, row: &'a Value) -> Check<()> {
        let key = s(&row["key"]);
        if self.embedded.contains(key) {
            return Ok(());
        }
        let mut content = self.children.get(key).cloned().unwrap_or_default();
        let mut pages = self.pages.get(key).cloned().unwrap_or_default();
        if content.is_empty() && pages.is_empty() {
            return Ok(());
        }
        emit!(
            out,
            "<section class=\"ordinary-group\" id=\"old-{}\"><h3>{}</h3>",
            esc(key),
            esc(&label(row))
        );
        if pages.is_empty() {
            self.canvas(out, &content)?;
        } else {
            let groups = sections(&content);
            if let Some(page) = take_active(s(&row["name"]), &pages, &mut self.active)? {
                pages = vec![page];
                content = selected(&groups, page);
            }
            nav(out, &pages, "old-", page_title)?;
            if let Some(items) = groups.get("*shared*") {
                emit!(out, "<details open><summary>Общая часть вкладок</summary>");
                self.canvas(out, items)?;
                emit!(out, "</details>");
            }
            for page in pages {
                let id = s(&page["key"]);
                emit!(
                    out,
                    "<details open id=\"old-{}\"><summary>{}</summary>",
                    esc(id),
                    esc(&page_title(page))
                );
                if let Some(items) = groups.get(id) {
                    self.canvas(out, items)?;
                } else {
                    emit!(
                        out,
                        "<p class=\"empty\">Отдельные элементы страницы не определены.</p>"
                    );
                }
                emit!(out, "</details>");
            }
            if let Some(items) = groups.get("") {
                emit!(
                    out,
                    "<details open><summary>Вкладка элементов не определена</summary>"
                );
                self.canvas(out, items)?;
                emit!(out, "</details>");
            }
        }
        for item in content {
            self.nested(out, item)?;
        }
        emit!(out, "</section>");
        Ok(())
    }
    fn menus(&self, out: &mut Html) -> Check<()> {
        for owner in &self.owners {
            let rows = &self.commands[owner];
            let mut collections = BTreeMap::new();
            for &r in rows {
                let mut p = path(&r["sourcePath"]);
                p.pop();
                collections.entry(p).or_insert_with(Vec::new).push(r);
            }
            for &r in rows {
                if r["submenu"] != true {
                    continue;
                }
                let p = path(&r["submenuSourcePath"]);
                emit!(
                    out,
                    "<details class=\"ordinary-group\" id=\"{}\"><summary>{}</summary>",
                    anchor(r),
                    esc(s(&r["caption"]))
                );
                if !p.is_empty()
                    && let Some(group) = collections.get(&p)
                {
                    emit!(out, "<ul>");
                    for item in group {
                        emit!(out, "<li>");
                        link(out, item)?;
                        emit!(out, "</li>");
                    }
                    emit!(out, "</ul>");
                } else {
                    emit!(
                        out,
                        "<p class=\"note\">Сохранённые пункты не определены.</p>"
                    );
                }
                emit!(out, "</details>");
            }
        }
        Ok(())
    }
}
pub(super) fn draw(out: &mut Html, report: &Value, obs: &Value) -> Check<()> {
    let mut view = View::new(report, obs);
    let roots = view.children.get("").cloned().unwrap_or_default();
    view.canvas(out, &roots)?;
    for item in roots {
        view.nested(out, item)?;
    }
    need(view.active.is_empty(), ACTIVE)?;
    view.menus(out)?;
    emit!(
        out,
        "<details class=\"evidence\"><summary>Элементы, координаты и найденные подписи</summary><ul>"
    );
    for r in list(&report["controls"]) {
        emit!(out, "<li>{}", esc(s(&r["name"])));
        if let Some([a, b, c, d]) = position(r) {
            emit!(out, " · ({a}, {b}, {c}, {d})");
        }
        let labels = titles(&r["captionCandidates"])
            .collect::<Vec<_>>()
            .join(" · ");
        if !labels.is_empty() {
            emit!(out, " — {}", esc(&labels));
        }
        emit!(out, "</li>");
    }
    for c in list(&report["commands"]) {
        emit!(
            out,
            "<li>{} → {}</li>",
            esc(s(&c["owner"])),
            esc(s(&c["caption"]))
        );
    }
    emit!(out, "</ul></details>");
    Ok(())
}
