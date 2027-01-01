use super::Profile;
use crate::resource::{Check, need, utf8};
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::BTreeSet;

const MD: &str = "http://v8.1c.ru/8.3/MDClasses";
const SHEET: &str = "http://v8.1c.ru/8.2/data/spreadsheet";
const DCS: &str = "http://v8.1c.ru/8.1/data-composition-system/schema";
const BAD: &str = "TEMPLATE_XML_REJECTED";
const ID: &str = "TEMPLATE_IDENTITY_REJECTED";

fn parse(raw: &[u8]) -> Check<Document<'_>> {
    let source = utf8(raw).map_err(|_| BAD)?;
    need(!source.contains("<!DOCTYPE") && !source.contains("<!ENTITY"), BAD)?;
    Document::parse_with_options(source, ParsingOptions {
        allow_dtd: false, nodes_limit: 100_000, ..Default::default()
    }).map_err(|_| BAD)
}

fn children<'a>(node: Node<'a, 'a>, name: &'static str) -> impl Iterator<Item=Node<'a, 'a>> {
    let ns = node.tag_name().namespace();
    node.children().filter(move |n| n.is_element() && n.tag_name().namespace() == ns
        && n.tag_name().name() == name)
}

fn optional<'a>(node: Node<'a, 'a>, name: &'static str) -> Check<Option<Node<'a, 'a>>> {
    let mut matches = children(node, name);
    let first = matches.next();
    need(matches.next().is_none(), BAD)?;
    Ok(first)
}

fn one<'a>(node: Node<'a, 'a>, name: &'static str) -> Check<Node<'a, 'a>> {
    optional(node, name)?.ok_or(BAD)
}

fn text<'a>(node: Node<'a, 'a>) -> Check<&'a str> {
    need(node.children().count() == 1 && node.first_child().is_some_and(|n| n.is_text()), BAD)?;
    let value = node.text().ok_or(BAD)?;
    need(!value.trim().is_empty(), BAD)?;
    Ok(value)
}

fn identity<'a>(doc: &'a Document<'a>, kind: &'static str, id: &str, name: &str) -> Check<Node<'a, 'a>> {
    let root = doc.root_element();
    need(root.has_tag_name((MD, "MetaDataObject"))
        && root.children().filter(Node::is_element).count() == 1, ID)?;
    let object = one(root, kind)?;
    need(object.attribute("uuid") == Some(id)
        && text(one(one(object, "Properties")?, "Name")?)? == name, ID)?;
    Ok(object)
}

pub(super) fn module(raw: &[u8], kind: &'static str, id: &str, name: &str) -> Check<()> {
    let doc = parse(raw)?;
    identity(&doc, kind, id, name)?;
    Ok(())
}

pub(super) fn metadata(parent: &[u8], descriptor: &[u8], p: &Profile, target: &super::batch::Target<'_>) -> Check<()> {
    let owner = parse(parent)?;
    let (root, kind) = if let Some(name) = target.owner {
        (identity(&owner, target.kind, &p.parent_uuid, name)?, "Template")
    } else {
        let wrapper = owner.root_element();
        need(wrapper.has_tag_name((MD, "MetaDataObject"))
            && wrapper.children().filter(Node::is_element).count() == 1, ID)?;
        let config = one(wrapper, "Configuration")?;
        need(config.attribute("uuid") == Some(p.parent_uuid.as_str()), ID)?;
        (config, "CommonTemplate")
    };
    let name = target.name;
    let mut found = false;
    let key = name.to_lowercase();
    for child in children(one(root, "ChildObjects")?, kind) {
        let value = text(child)?;
        if value.trim().to_lowercase() == key {
            need(!found && value == name, ID)?;
            found = true;
        }
    }
    need(found, ID)?;
    let desc = parse(descriptor)?;
    let obj = identity(&desc, kind, &p.uuid, name)?;
    need(text(one(one(obj, "Properties")?, "TemplateType")?)? == p.template_type, ID)
}

// Require a unique local name even if an extra element uses another namespace.
fn field<'a>(node: Node<'a,'a>, key: &str) -> Check<Node<'a,'a>> {
    let mut list = node.children().filter(|n| n.is_element() && n.tag_name().name() == key);
    let child = list.next().ok_or(ID)?;
    need(child.has_tag_name((MD,key)) && list.next().is_none(), ID)?;
    Ok(child)
}

fn registered(obj: Node<'_, '_>, tag: &str, leaf: &str) -> Check<()> {
    let mut found = false;
    let folded = leaf.to_lowercase();
    for n in field(obj,"ChildObjects")?.children().filter(|n| n.is_element() && n.tag_name().name() == tag) {
        need(n.has_tag_name((MD,tag)), ID)?;
        let value = text(n)?;
        if value.trim().to_lowercase() == folded {
            need(!found && value == leaf, ID)?;
            found = true;
        }
    }
    need(found, ID)
}

pub(super) fn registered_owner(raw: &[u8], id: &str, kind: &str, name: &str) -> Check<()> {
    let doc = parse(raw)?;
    let root = doc.root_element();
    need(root.has_tag_name((MD,"MetaDataObject")) && root.attribute("version")==Some(super::resources::VERSION)
        && root.children().filter(Node::is_element).count()==1, ID)?;
    let obj = field(root,"Configuration")?;
    let actual = text(field(field(obj,"Properties")?,"Name")?)?;
    need(super::valid_name(actual) && obj.attribute("uuid")==Some(id), ID)?;
    registered(obj,kind,name)
}

enum Address {
    Managed,
    Ordinary,
    Service,
}

pub(super) fn managed(parent: &[u8], descriptor: &[u8], owner: (&str, Option<&str>, &str),
    form: (&str, &str)) -> Check<String> {
    addressed(parent,descriptor,owner,form,Address::Managed)
}

pub(super) fn resource(parent: &[u8], descriptor: &[u8], owner: (&str, Option<&str>, &str),
    child: (&str,&str), service: bool) -> Check<()> {
    need(!service || owner.1.is_none(),ID)?;
    let mode = if service { Address::Service } else { Address::Ordinary };
    let v = addressed(parent,descriptor,owner,child,mode)?;
    need(v==super::resources::VERSION,ID)
}

fn addressed(parent: &[u8], descriptor: &[u8], owner: (&str, Option<&str>, &str),
    form: (&str, &str), mode: Address) -> Check<String> {
    let (kind, name, parent_id) = owner;
    let (leaf, id) = form;
    let tag = match mode {
        Address::Service => "WebService",
        _ if name.is_none() => "CommonForm",
        _ => "Form",
    };
    let parent = parse(parent)?;
    let desc = parse(descriptor)?;
    let version = parent.root_element().attribute("version").ok_or(ID)?;
    need(super::forms::VERSIONS.contains(&version), ID)?;
    for (doc, key, expected, uuid) in [(&parent,kind,name,parent_id),(&desc,tag,Some(leaf),id)] {
        let root = doc.root_element();
        need(root.has_tag_name((MD,"MetaDataObject")) && root.attribute("version") == Some(version)
            && root.children().filter(Node::is_element).count() == 1, ID)?;
        let obj = field(root,key)?;
        let props = field(obj,"Properties")?;
        let actual = text(field(props,"Name")?)?;
        need(obj.attribute("uuid") == Some(uuid) && super::valid_name(actual)
            && expected.is_none_or(|v| v == actual), ID)?;
        if key == tag {
            match mode {
                Address::Service => need(!props.children().any(|n|n.is_element()
                    && n.tag_name().name()=="FormType"),ID)?,
                Address::Ordinary => need(text(field(props,"FormType")?)? == "Ordinary", ID)?,
                Address::Managed => need(text(field(props,"FormType")?)? == "Managed", ID)?,
            }
        } else {
            registered(obj,tag,leaf)?;
        }
    }
    Ok(version.to_owned())
}

// Existing forms are identity evidence only. Their layouts and modules
// are never copied into a new form package.
pub(super) fn sibling(parent:&[u8], descriptor:&[u8], catalog:&str, parent_id:&str,
    name:&str, id:&str) -> Check<()> {
    let doc=parse(descriptor)?;
    let props=field(field(doc.root_element(),"Form")?,"Properties")?;
    let mode=match text(field(props,"FormType")?)? {
        "Managed"=>Address::Managed,
        "Ordinary"=>Address::Ordinary,
        _=>return Err(ID),
    };
    addressed(parent,descriptor,("Catalog",Some(catalog),parent_id),(name,id),mode)?;
    Ok(())
}

pub(super) fn layout(data: &[u8], module: &[u8], version: &str) -> Check<()> {
    let doc = parse(data)?;
    need(doc.root_element().attribute("version") == Some(version), ID)?;
    crate::layout::validate_package(data,module)
}

fn number(n: Node<'_, '_>) -> Check<usize> {
    text(n)?.trim().parse::<usize>().map_err(|_| BAD)
}

fn format_index(n: Node<'_, '_>, count: usize) -> Check<usize> {
    let index = number(n)?;
    need(index >= 1 && index <= count, BAD)?;
    Ok(index - 1)
}

fn spreadsheet(doc: Node<'_, '_>) -> Check<()> {
    need(doc.has_tag_name((SHEET, "document")), BAD)?;
    let fonts = children(doc, "font").count();
    let mut parameter = Vec::new();
    for format in children(doc, "format") {
        if let Some(font) = optional(format, "font")? {
            need(number(font)? < fonts, BAD)?;
        }
        let fill = optional(format, "fillType")?.map(text).transpose()?;
        parameter.push(fill == Some("Parameter"));
    }
    for n in doc.descendants().filter(|n| n.has_tag_name((SHEET, "f"))) {
        format_index(n, parameter.len())?;
    }
    let columns = one(doc, "columns")?;
    let width = number(one(columns, "size")?)?;
    let mut indexes = BTreeSet::new();
    for item in children(columns, "columnsItem") {
        let index = number(one(item, "index")?)?;
        need(index < width && indexes.insert(index), BAD)?;
        if let Some(reference) = optional(one(item, "column")?, "formatIndex")? {
            format_index(reference, parameter.len())?;
        }
    }
    need(width > 0 && width == indexes.len(), BAD)?;
    let mut rows = BTreeSet::new();
    for item in children(doc, "rowsItem") {
        need(rows.insert(number(one(item, "index")?)?), BAD)?;
        let row = one(item, "row")?;
        if let Some(reference) = optional(row, "formatIndex")? {
            format_index(reference, parameter.len())?;
        }
        for wrapper in children(row, "c") {
            let Some(cell) = optional(wrapper, "c")? else { continue };
            let index = optional(cell, "f")?.map(|n| format_index(n, parameter.len())).transpose()?;
            let value = optional(cell, "parameter")?.map(text).transpose()?;
            need(value.is_some() == index.is_some_and(|i| parameter[i]), BAD)?;
        }
    }
    for merge in children(doc, "merge") {
        number(one(merge, "r")?)?;
        let col = number(one(merge, "c")?)?;
        let span = number(one(merge, "w")?)?;
        need(col.checked_add(span).is_some_and(|end| end < width), BAD)?;
    }
    Ok(())
}

fn composition(doc: Node<'_, '_>) -> Check<()> {
    need(doc.has_tag_name((DCS, "DataCompositionSchema")), BAD)?;
    let mut sources = BTreeSet::new();
    for kind in ["dataSource", "dataSet", "parameter"] {
        let mut names = BTreeSet::new();
        for entry in children(doc, kind) {
            let name = text(one(entry, "name")?)?.trim();
            need(names.insert(name), BAD)?;
            if kind == "dataSource" {
                sources.insert(name);
            }
            if kind == "dataSet" {
                for link in children(entry, "dataSource") {
                    need(sources.contains(text(link)?.trim()), BAD)?;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn body(raw: &[u8], kind: &str) -> Check<()> {
    let doc = parse(raw)?;
    match kind {
        "SpreadsheetDocument" => spreadsheet(doc.root_element()),
        "DataCompositionSchema" => composition(doc.root_element()),
        _ => Err(BAD),
    }
}
