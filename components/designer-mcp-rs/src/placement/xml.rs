//! Compare the complete parent descriptor, excluding only the requested
//! registration and, for a new managed form, the report's DefaultForm.
use super::{Check, Files, Hashes, SCOPE, need};
use crate::{profile::uuid, resource::utf8};
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::BTreeSet;

pub(super) mod content;
pub(crate) mod nested;
pub(crate) mod descriptor;

const MD: &str = "http://v8.1c.ru/8.3/MDClasses";
const ROOT_FILES: [&str; 4] = [
    "Ext/CommandInterface.xml", "Ext/ManagedApplicationModule.bsl",
    "Ext/OrdinaryApplicationModule.bsl", "Ext/SessionModule.bsl",
];

fn name(s: &str) -> bool {
    super::component(s) && (1..=128).contains(&s.chars().count())
        && s.chars().enumerate().all(|(i, c)| c == '_' || c.is_alphabetic() || i > 0 && c.is_ascii_digit())
}

fn document<'a>(files: &'a Files, path: &str) -> Check<Document<'a>> {
    let source = utf8(files.get(path).ok_or(SCOPE)?).map_err(|_| SCOPE)?;
    need(!source.contains("<!DOCTYPE") && !source.contains("<!ENTITY"), SCOPE)?;
    Document::parse_with_options(source, ParsingOptions {
        allow_dtd: false, nodes_limit: 100_000, ..Default::default()
    }).map_err(|_| SCOPE)
}

fn optional<'a>(item: Node<'a, 'a>, key: &str) -> Check<Option<Node<'a, 'a>>> {
    let mut matching = item.children().filter(|n| n.is_element() && n.tag_name().name() == key);
    let node = matching.next();
    need(matching.next().is_none() && node.is_none_or(|n| n.tag_name().namespace() == Some(MD)), SCOPE)?;
    Ok(node)
}

fn one<'a>(item: Node<'a, 'a>, key: &str) -> Check<Node<'a, 'a>> {
    optional(item, key)?.ok_or(SCOPE)
}

fn text<'a>(node: Node<'a, 'a>) -> Check<&'a str> {
    need(node.children().count() == 1 && node.first_child().is_some_and(|c| c.is_text()), SCOPE)?;
    node.text().ok_or(SCOPE)
}

fn object<'a>(doc: &'a Document<'a>, kind: &str) -> Check<Node<'a, 'a>> {
    let root = doc.root_element();
    need(root.has_tag_name((MD, "MetaDataObject"))
        && root.children().filter(Node::is_element).count() == 1, SCOPE)?;
    let entry = one(root, kind)?;
    need(entry.attribute("uuid").is_some_and(|id| uuid(&id.to_ascii_lowercase())), SCOPE)?;
    Ok(entry)
}

fn add(members: &mut Hashes, node: Node, selector: &str) -> Check<()> {
    let id = node.attribute("uuid").ok_or(SCOPE)?.to_ascii_lowercase();
    let actual = text(one(one(node, "Properties")?, "Name")?)?;
    need(name(actual) && (selector == "Configuration" || selector.rsplit('.').next() == Some(actual))
        && !members.values().any(|other| other == &id)
        && members.insert(selector.into(), id).is_none(), SCOPE)
}

fn significant<'a>(node: Node<'a, 'a>, skip: &'a [roxmltree::NodeId]) -> impl Iterator<Item=Node<'a, 'a>> {
    let container = node.children().any(|c| c.is_element());
    node.children().filter(move |child| {
        !skip.contains(&child.id()) && !(container && child.is_text()
            && child.text().is_some_and(|s| s.trim().is_empty()))
    })
}

fn same(a: Node, b: Node, old: &[roxmltree::NodeId], new: &[roxmltree::NodeId], depth: u8) -> Check<()> {
    need(depth < 64 && a.node_type() == b.node_type(), SCOPE)?;
    if a.is_element() {
        need(a.tag_name() == b.tag_name()
            && a.attributes().map(|x| (x.namespace(),x.name(),x.value()))
                .eq(b.attributes().map(|x| (x.namespace(),x.name(),x.value())))
            && a.namespaces().map(|x| (x.name(),x.uri()))
                .eq(b.namespaces().map(|x| (x.name(),x.uri()))), SCOPE)?;
    } else if !a.is_root() {
        return need(a.text() == b.text() && a.pi() == b.pi(), SCOPE);
    }
    let mut right = significant(b, new);
    for left in significant(a, old) {
        same(left, right.next().ok_or(SCOPE)?, old, new, depth + 1)?;
    }
    need(right.next().is_none(), SCOPE)
}

fn compare(before: &Document, saved: &Document, owner: &str, registration: &str,
           added: &str, default_form: Option<&str>) -> Check<()> {
    let a = object(before, owner)?;
    let b = object(saved, owner)?;
    let mut skip_before = Vec::new();
    let mut skip_saved = Vec::new();
    for (parent, current) in [(a,false),(b,true)] {
        let list = one(parent, "ChildObjects")?;
        for entry in list.children().filter(|n| n.has_tag_name((MD, registration))) {
            let value = text(entry)?;
            if value.to_lowercase() == added.to_lowercase() {
                need(current && value == added && entry.attributes().len() == 0, SCOPE)?;
                skip_saved.push(entry.id());
            }
        }
    }
    need(skip_saved.len() == 1, SCOPE)?;
    if let Some(expected) = default_form {
        let prev = optional(one(a, "Properties")?, "DefaultForm")?;
        let now = one(one(b, "Properties")?, "DefaultForm")?;
        need(now.attributes().len() == 0 && text(now)? == expected, SCOPE)?;
        if let Some(prev) = prev {
            need(prev.children().all(|c| c.is_text()), SCOPE)?;
            skip_before.push(prev.id());
        }
        skip_saved.push(now.id());
    }
    same(before.root(), saved.root(), &skip_before, &skip_saved, 0)
}

// inspect() has already established the one allowed registration delta.
// Match the exact pre-change report files, independently of any dump index.
pub(super) fn reconcile(current: &Files, before: &Files, saved: &Files,
    parent: &str, report_uuid: &str, root_uuid: &str) -> Check<()> {
    use super::{INVALID, MISMATCH};
    let report = parent.strip_prefix("Report.").ok_or(SCOPE)?;
    let descriptor = format!("Reports/{report}.xml");
    let module = format!("Reports/{report}/Ext/ObjectModule.bsl");
    need(current.len() == 3 && current.contains_key(&descriptor) && current.contains_key(&module),MISMATCH)?;
    let read = || -> Check<bool> {
        let config = document(current,"Configuration.xml")?;
        let root = object(&config,"Configuration")?;
        need(name(text(one(one(root,"Properties")?,"Name")?)?),SCOPE)?;
        let entries = one(root,"ChildObjects")?;
        let mut registered = false;
        let folded = report.to_lowercase();
        for item in entries.children().filter(|n| n.is_element() && n.tag_name().name() == "Report") {
            let label = text(item)?;
            need(item.has_tag_name((MD,"Report")) && item.attributes().len() == 0 && name(label),SCOPE)?;
            if label.to_lowercase() == folded {
                if label != report || registered {
                    return Ok(false);
                }
                registered = true;
            }
        }
        let doc = document(current,&descriptor)?;
        let owner = object(&doc,"Report")?;
        let props = one(owner,"Properties")?;
        let label = text(one(props,"Name")?)?;
        need(name(label),SCOPE)?;
        // This profile adds the first form. Do not repair a dangling default.
        if optional(props,"DefaultForm")?.is_some_and(|node| node.has_children()) {
            return Ok(false);
        }
        Ok(registered && label == report
            && owner.attribute("uuid").ok_or(SCOPE)?.eq_ignore_ascii_case(report_uuid)
            && root.attribute("uuid").ok_or(SCOPE)?.eq_ignore_ascii_case(root_uuid))
    };
    need(read().map_err(|_|INVALID)?
        && before.iter().all(|(path,bytes)| current.get(path) == Some(bytes))
        && current.get(&module) != saved.get(&module),MISMATCH)
}

pub(super) fn configuration(files: &Files) -> Check<String> {
    let doc = document(files, "Configuration.xml")?;
    let cfg = object(&doc, "Configuration")?;
    let label = text(one(one(cfg, "Properties")?, "Name")?)?;
    need(name(label), SCOPE)?;
    Ok(label.to_owned())
}

pub(super) fn inspect(before: &Files, saved: &Files, selectors: &[String], root: bool) -> Check<(String, Hashes)> {
    let report = selectors.iter().filter_map(|s| s.strip_prefix("Report."))
        .find(|s| name(s)).ok_or(SCOPE)?;
    let owner = format!("Report.{report}");
    let prefix = format!("Reports/{report}");
    let descriptor = format!("{prefix}.xml");
    let module = format!("{prefix}/Ext/ObjectModule.bsl");
    let mut expected = BTreeSet::from([descriptor.clone(), module.clone()]);
    let mut members = Hashes::new();
    let report_doc = document(saved, &descriptor)?;
    let item = object(&report_doc, "Report")?;
    add(&mut members, item, &owner)?;
    let child_kind = if root { "Template" } else { "Form" };
    let mut form = None;
    let mut seen = BTreeSet::new();
    for child in one(item, "ChildObjects")?.children().filter(Node::is_element) {
        let kind = child.tag_name().name();
        need(child.tag_name().namespace() == Some(MD)
            && (kind == "Template" || !root && kind == "Form"), SCOPE)?;
        let value = text(child)?;
        need(name(value) && seen.insert((kind, value.to_lowercase())), SCOPE)?;
        if kind != child_kind {
            continue;
        }
        let selector = format!("{owner}.{kind}.{value}");
        let path = format!("{prefix}/{kind}s/{value}");
        let meta = format!("{path}.xml");
        need(expected.insert(meta.clone()) && selectors.contains(&selector), SCOPE)?;
        let doc = document(saved, &meta)?;
        let child = object(&doc, kind)?;
        add(&mut members, child, &selector)?;
        let properties = one(child, "Properties")?;
        if root {
            let ext = match text(one(properties, "TemplateType")?)? {
                "TextDocument" => "txt",
                "DataCompositionSchema" | "SpreadsheetDocument" => "xml",
                _ => return Err(SCOPE),
            };
            expected.insert(format!("{path}/Ext/Template.{ext}"));
        } else {
            need(text(one(properties, "FormType")?)? == "Managed" && form.is_none(), SCOPE)?;
            expected.insert(format!("{path}/Ext/Form.xml"));
            expected.insert(format!("{path}/Ext/Form/Module.bsl"));
            form = Some((value, selector));
        }
    }

    let parent = if root {
        let path = "Configuration.xml";
        let initial = document(before, path)?;
        let current = document(saved, path)?;
        add(&mut members, object(&current, "Configuration")?, "Configuration")?;
        compare(&initial, &current, "Configuration", "Report", report, None)?;
        expected.insert(path.to_owned());
        for key in before.keys().filter(|k| k.as_str() != path) {
            need(ROOT_FILES.contains(&key.as_str()) && saved.get(key) == before.get(key), SCOPE)?;
            expected.insert(key.clone());
        }
        "Configuration".to_owned()
    } else {
        let (added, selector) = form.ok_or(SCOPE)?;
        need(before.len() == 2 && before.contains_key(&module), SCOPE)?;
        let initial = document(before, &descriptor)?;
        compare(&initial, &report_doc, "Report", "Form", added, Some(&selector))?;
        owner
    };
    need(expected.iter().eq(saved.keys()) && members.len() == selectors.len()
        && members.keys().all(|member| selectors.contains(member)), SCOPE)?;
    Ok((parent, members))
}
