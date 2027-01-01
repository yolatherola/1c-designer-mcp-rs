//! Only explicit XML children contribute controls. Missing properties stay null.
use super::*;
use roxmltree::{Document, Node, ParsingOptions};
mod bindings;
const NS: &str = "http://v8.1c.ru/8.3/xcf/logform";
pub(super) const PROPS: [&str; 19] = [
    "Visible",
    "Enabled",
    "ReadOnly",
    "Group",
    "Width",
    "Height",
    "ShowTitle",
    "Representation",
    "TitleLocation",
    "BackColor",
    "TextColor",
    "BorderColor",
    "HorizontalStretch",
    "VerticalStretch",
    "MultiLine",
    "ChoiceButton",
    "Header",
    "PagesRepresentation",
    "CurrentPage",
];
type Element<'a> = Node<'a, 'a>;
fn child<'a>(node: Element<'a>, name: &str) -> Option<Element<'a>> {
    node.children()
        .find(|c| c.is_element() && c.tag_name().name() == name)
}
fn text<'a>(node: Element<'a>, name: &str) -> Option<&'a str> {
    child(node, name)?.text()
}
fn title(node: Element<'_>) -> Option<&str> {
    caption(node, "Title")
}
fn caption<'a>(node: Element<'a>, key: &str) -> Option<&'a str> {
    let title = child(node, key)?;
    for item in title.children().filter(Node::is_element) {
        if text(item, "lang") == Some("ru") {
            return text(item, "content");
        }
    }
    title.text().map(str::trim).filter(|s| !s.is_empty())
}
fn children(node: Element<'_>, root: bool) -> Vec<Element<'_>> {
    let mut items = Vec::new();
    for c in node.children().filter(Node::is_element) {
        match c.tag_name().name() {
            "ChildItems" => items.extend(c.children().filter(Node::is_element)),
            "AutoCommandBar" => items.push(c),
            "ContextMenu" if !root => items.push(c),
            _ => {}
        }
    }
    items
}
pub(super) fn inspect(data: &[u8]) -> Check<Value> {
    parse(data, false, None)
}
pub(super) fn preview(data: &[u8]) -> Check<Value> {
    parse(data, true, None)
}
pub(super) fn commands(data: &[u8], module: Option<&[u8]>) -> Check<Value> {
    parse(data, false, Some(bindings::Bindings::new(module)))
}
fn elements<'a>(node: Element<'a>, key: &str) -> impl Iterator<Item = Element<'a>> {
    child(node, key)
        .into_iter()
        .flat_map(|x| x.children().filter(Node::is_element))
}
fn appearance(item: Element<'_>) -> Value {
    let selected = elements(item, "selection")
        .flat_map(|x| x.children())
        .filter(|n| n.is_element() && n.tag_name().name() == "field")
        .filter_map(|x| x.text())
        .collect::<Vec<_>>();
    let filters = elements(item, "filter")
        .flat_map(|x| x.descendants())
        .filter(Node::is_element)
        .filter_map(|n| {
            let k = n.tag_name().name();
            if matches!(k, "left" | "comparisonType" | "right" | "use" | "groupType") {
                Some((k, n.text()?))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    let properties = elements(item, "appearance")
        .filter_map(|n| Some((text(n, "parameter")?, text(n, "value")?)))
        .collect::<Vec<_>>();
    json!({"selected":selected,"filters":filters,"properties":properties})
}
fn parse(data: &[u8], details: bool, mut links: Option<bindings::Bindings>) -> Check<Value> {
    let xml = utf8(data).map_err(|_| BAD)?;
    let upper = xml.to_ascii_uppercase();
    need(
        !upper.contains("<!DOCTYPE") && !upper.contains("<!ENTITY"),
        "FORM_XML_DTD_REJECTED",
    )?;
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            nodes_limit: 200_000,
            ..Default::default()
        },
    )
    .map_err(|e| match e {
        roxmltree::Error::NodesLimitReached => LIMIT,
        _ => BAD,
    })?;
    let root = doc.root_element();
    need(
        root.has_tag_name((NS, "Form")),
        "MANAGED_FORM_ROOT_REQUIRED",
    )?;
    let mut nodes = vec![(root, 0)];
    let mut count = 0;
    while let Some((n, depth)) = nodes.pop() {
        count += 1;
        need(depth <= 128 && count <= 50000, LIMIT)?;
        nodes.extend(
            n.children()
                .filter(Node::is_element)
                .map(|child| (child, depth + 1)),
        );
    }
    let mut controls: Vec<Value> = Vec::new();
    if let Some(index) = &mut links {
        index.collect(root)?;
    }
    let mut commands = BTreeMap::new();
    if details {
        for node in elements(root, "Commands").filter(|n| n.tag_name().name() == "Command") {
            commands.insert(node.attribute("name").unwrap_or(""), title(node));
        }
    }
    let mut pages = vec![];
    let mut ids = BTreeSet::new();
    let mut budget = MAX_REPORT;
    let mut stack = children(root, true)
        .into_iter()
        .enumerate()
        .rev()
        .map(|(i, node)| (node, None::<usize>, vec![i]))
        .collect::<Vec<_>>();
    while let Some((n, parent, path)) = stack.pop() {
        let name = n.attribute("name").ok_or("FORM_CONTROL_NAME_REQUIRED")?;
        let tag = n.tag_name().name();
        let id = n.attribute("id");
        if let Some(v) = id.filter(|s| !s.is_empty() && !s.starts_with('-')) {
            need(ids.insert(v), "FORM_DUPLICATE_CONTROL_ID")?;
        }
        let key = format!("managed:{}", key(&path));
        let order = path.last().copied().ok_or(BAD)?;
        let mut props = json!({});
        for prop in PROPS {
            props[prop] = json!(text(n, prop));
        }
        let mut handlers = json!({});
        for events in n
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "Events")
        {
            for e in events.children().filter(Node::is_element) {
                handlers[e.attribute("name").unwrap_or("null")] = json!(e.text());
            }
        }
        let p = parent.map(|i| &controls[i]).unwrap_or(&Value::Null);
        let mut page_path = p["pagePath"].as_array().cloned().unwrap_or_default();
        if p["type"] == "Page" {
            page_path.push(json!({"owner":p["parent"],"page":p["name"],"key":p["key"]}));
        }
        let mut row = json!({"name":name,"id":id,"type":tag,"key":key,"sourcePath":path,"logicalOrder":order,
       "parent":p["name"],"parentKey":p["key"],"pagePath":page_path,"caption":title(n),
       "dataPath":text(n,"DataPath"),"command":text(n,"CommandName"),"staticProperties":props,"handlers":handlers});
        if details {
            let command = text(n, "CommandName")
                .and_then(|s| s.strip_prefix("Form.Command."))
                .and_then(|s| commands.get(s));
            let choices = elements(n, "ChoiceList")
                .filter_map(|item| {
                    caption(item, "Presentation")
                        .or_else(|| caption(child(item, "Value")?, "Presentation"))
                })
                .collect::<Vec<_>>();
            row["commandCaption"] = json!(command);
            row["choiceCaptions"] = json!(choices);
        }
        if let Some(index) = &links {
            if tag == "Button" {
                row["commandBinding"] = index.button(n)?;
            }
        }
        budget = budget
            .checked_sub(serde_json::to_vec(&row).map_err(|_| BAD)?.len())
            .ok_or(LIMIT)?;
        if tag == "Page" {
            row["ownerKey"] = p["key"].clone();
            row["order"] = json!(order);
            pages.push(row.clone());
        }
        let index = controls.len();
        controls.push(row);
        for (i, c) in children(n, false).into_iter().enumerate().rev() {
            let mut branch = path.clone();
            branch.push(i);
            stack.push((c, Some(index), branch));
        }
    }
    let mut report = json!({
        "schema":"managed-form-source-inspection/1","sha256":sha256(data),
        "controlCount":controls.len(),"visualVerified":false,
        "limits":"Explicit XML only; omitted properties/defaults, generated commands, BSL changes and user settings are unknown."
    });
    report["controls"] = Value::Array(controls);
    if let Some(index) = links {
        report["commandCheck"] = index.summary();
    }
    report["pages"] = Value::Array(pages);
    if details {
        let mut rules = Vec::new();
        for node in root.descendants().filter(|n| {
            n.is_element()
                && n.tag_name()
                    .name()
                    .eq_ignore_ascii_case("conditionalappearance")
        }) {
            for item in node.children().filter(|n| {
                n.is_element() && n.tag_name().name() == "item" && child(*n, "appearance").is_some()
            }) {
                let rule = appearance(item);
                budget = budget
                    .checked_sub(serde_json::to_vec(&rule).map_err(|_| BAD)?.len())
                    .ok_or(LIMIT)?;
                rules.push(rule);
            }
        }
        report["appearanceRules"] = Value::Array(rules);
    }
    Ok(report)
}
