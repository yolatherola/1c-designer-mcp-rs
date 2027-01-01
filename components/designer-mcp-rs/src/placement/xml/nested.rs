//! Build the new default from the saved descriptor, never from a stale local copy.
use super::{MD, object, one, same, text};
use crate::{resource::{Check, need, utf8}, profile::uuid};
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::{BTreeMap, BTreeSet};

const BAD: &str = "NESTED_PARENT_SCHEMA";
const DELTA: &str = "NESTED_PARENT_DELTA";
const DRIFT: &str = "NESTED_PARENT_DRIFT";
const OCCUPIED: &str = "NESTED_FORM_CONFLICT";

fn parse(s: &str) -> Check<Document<'_>> {
    need(!s.contains("<!DOCTYPE") && !s.contains("<!ENTITY"),BAD)?;
    Document::parse_with_options(s,ParsingOptions {
        allow_dtd:false, nodes_limit:100_000, ..Default::default()
    }).map_err(|_| BAD)
}

pub(crate) struct Target<'a> {
    pub catalog: &'a str,
    pub parent_id: &'a str,
    pub form: &'a str,
    pub child_id: &'a str,
    pub siblings: &'a BTreeMap<String,String>,
}

fn simple<'a>(node:Node<'a,'a>) -> Check<&'a str> {
    need(node.attributes().len()==0 && node.children().all(|n|n.is_text())
        && node.children().count()<=1, BAD)?;
    Ok(node.text().unwrap_or(""))
}

impl Target<'_> {
    fn patch(&self, raw:&[u8], current:bool) -> Check<(Vec<u8>,[String;3])> {
        let s=utf8(raw)?;
        let doc=parse(s)?;
        let parent=object(&doc,"Catalog").map_err(|_|BAD)?;
        let props=one(parent,"Properties").map_err(|_|BAD)?;
        let version=doc.root_element().attribute("version").ok_or(BAD)?;
        need(parent.attribute("uuid")==Some(self.parent_id)
            && text(one(props,"Name")?)?==self.catalog,DRIFT)?;
        let list=one(parent,"ChildObjects").map_err(|_|BAD)?;
        need(list.attributes().len()==0 && list.children().all(|n|
            n.is_element() || n.is_text() && n.text().is_some_and(|s|s.trim().is_empty())),BAD)?;
        let mut names=BTreeSet::new();
        let mut registered=BTreeSet::new();
        for n in list.children().filter(|n| n.is_element() && n.tag_name().name()=="Form") {
            let name=simple(n)?;
            need(n.has_tag_name((MD,"Form")) && !name.is_empty()
                && name.to_lowercase()!=self.form.to_lowercase()
                && names.insert(name.to_lowercase()) && registered.insert(name),OCCUPIED)?;
        }
        if current {
            need(registered.iter().copied().eq(self.siblings.keys().map(String::as_str)),DRIFT)?;
        }
        for id in doc.descendants().filter_map(|n| n.attribute("uuid")) {
            need(!id.eq_ignore_ascii_case(self.child_id),OCCUPIED)?;
        }
        let default=one(props,"DefaultObjectForm").map_err(|_|BAD)?;
        let edit=one(props,"EditType").map_err(|_|BAD)?;
        let old=simple(default)?;
        let style=simple(edit)?;
        let prefix=format!("Catalog.{}.Form.",self.catalog);
        need(old.is_empty() || old.strip_prefix(&prefix).is_some_and(|v|registered.contains(v)),DRIFT)?;
        need(!style.is_empty(),BAD)?;

        // Only replace direct children selected by the XML parser. Keep all other
        // bytes, including BOM, namespace prefixes in xsi:type and line endings.
        let mut edits=Vec::new();
        for (node,tag,value) in [(default,"DefaultObjectForm",format!("{prefix}{}",self.form)),
                                 (edit,"EditType","InDialog".to_owned())] {
            let content=&s[node.range()];
            need(content.starts_with(&format!("<{tag}")) && (content.ends_with("/>")
                || content.ends_with(&format!("</{tag}>"))),BAD)?;
            if simple(node)?!=value {
                edits.push((node.range(),format!("<{tag}>{value}</{tag}>")));
            }
        }
        let block=&s[list.range()];
        let reg=format!("<Form>{}</Form>",self.form);
        if block=="<ChildObjects/>" || block=="<ChildObjects />" {
            edits.push((list.range(),format!("<ChildObjects>{reg}</ChildObjects>")));
        } else {
            need(block.starts_with("<ChildObjects>") && block.ends_with("</ChildObjects>"),BAD)?;
            let end=list.range().end-"</ChildObjects>".len();
            let indent=s[..end].rsplit_once('\n').map(|(_,tail)|tail)
                .filter(|tail| tail.chars().all(|c|matches!(c,' '|'\t')));
            let insert=match indent {
                Some(spaces) => {
                    let nl=if s.contains("\r\n") {"\r\n"} else {"\n"};
                    format!("\t{reg}{nl}{spaces}")
                }
                None=>reg,
            };
            edits.push((end..end,insert));
        }
        let mut patched=s.to_owned();
        edits.sort_by_key(|(range,_)|std::cmp::Reverse(range.start));
        for (range,replacement) in edits {
            patched.replace_range(range,&replacement);
        }
        let mut bytes=raw[..raw.len()-s.len()].to_vec();
        bytes.extend_from_slice(patched.as_bytes());
        Ok((bytes,[old.to_owned(),style.to_owned(),version.to_owned()]))
    }

    pub(crate) fn build(&self,before:&[u8],planned:&[u8],saved:&[u8]) -> Check<Vec<u8>> {
        need(uuid(self.child_id) && self.child_id!=self.parent_id,OCCUPIED)?;
        let (expected,original)=self.patch(before,false)?;
        let a=parse(utf8(&expected)?)?;
        let b=parse(utf8(planned)?)?;
        same(a.root(),b.root(),&[],&[],0).map_err(|_|DELTA)?;
        let (output,actual)=self.patch(saved,true)?;
        need(original==actual,DRIFT)?;
        Ok(output)
    }
}
