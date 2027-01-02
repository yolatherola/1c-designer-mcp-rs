//! Validate an explicit descriptor edit and rebuild it on the saved bytes.
pub(crate) mod tabular;
pub(crate) mod boolean;
use super::{Check, Files, Hashes, MD, document, name, need, object, one, same, text, utf8};
use crate::template::descriptor::Kind;
use roxmltree::{Document, Node};
use std::collections::{BTreeMap,BTreeSet};

const BAD:&str="DESCRIPTOR_XML";
const ID:&str="PARENT_IDENTITY_REJECTED";
const CHILD:&str="OBJECT_FORM_IDENTITY_REJECTED";
const EXTRA:&str="UNPLANNED_PARENT_CHANGE";
const SECTION:&str="NAVIGATION_SECTION_DRIFT";
const XR:&str="http://v8.1c.ru/8.3/xcf/readable";
const XSI:&str="http://www.w3.org/2001/XMLSchema-instance";

fn plain<'a>(node:Node<'a,'a>)->Check<&'a str>{
    need(node.attributes().len()==0 && node.children().count()<=1
        && node.children().all(|n|n.is_text()),BAD)?;
    Ok(node.text().unwrap_or(""))
}

pub(crate) fn safe_path(path:&str)->bool{
    path.len()<=512 && path.split('/').count()<=8 && path.split('/').all(super::super::component)
        && path.rsplit_once('.').is_some_and(|(_,ext)|matches!(ext,"xml"|"bsl"|"bin"|"html"))
}

pub(crate) fn path(target:&str)->Check<String>{
    let (kind,leaf)=target.split_once('.').ok_or(ID)?;
    need(matches!(kind,"Catalog"|"Document"|"Report"|"Subsystem") && name(leaf),ID)?;
    Ok(format!("{kind}s/{leaf}.xml"))
}

fn identity<'a>(doc:&'a Document<'a>,kind:&str,leaf:&str,pin:&str,version:&str)->Check<Node<'a,'a>>{
    let obj=object(doc,kind).map_err(|_|ID)?;
    let props=one(obj,"Properties")?;
    need(obj.attribute("uuid")==Some(pin) && text(one(props,"Name")?)?==leaf
        && doc.root_element().attribute("version")==Some(version),ID)?;
    Ok(obj)
}

fn registrations(parent:Node,tag:&str)->Check<BTreeSet<String>>{
    let mut names=BTreeSet::new();
    let mut folded=BTreeSet::new();
    let children=one(parent,"ChildObjects")?;
    for child in children.children().filter(|n|n.is_element() && n.tag_name().name()==tag) {
        let leaf=plain(child)?;
        need(child.has_tag_name((MD,tag)) && name(leaf) && folded.insert(leaf.to_lowercase())
            && names.insert(leaf.to_owned()),CHILD)?;
    }
    Ok(names)
}

fn replace(data:&mut Vec<(std::ops::Range<usize>,String)>,props:Node,tag:&str,value:&str)->Check<()>{
    let node=one(props,tag)?;
    let old=plain(node)?;
    if old!=value {
        data.push((node.range(),if value.is_empty(){format!("<{tag}/>")}else{format!("<{tag}>{value}</{tag}>")}));
    }
    Ok(())
}

fn append(raw:&str,props:Node,targets:&[String])->Check<(std::ops::Range<usize>,String)>{
    let list=one(props,"Content")?;
    need(list.lookup_namespace_uri(Some("xr"))==Some(XR)
        && list.lookup_namespace_uri(Some("xsi"))==Some(XSI),SECTION)?;
    let mut seen=BTreeSet::new();
    for item in list.children().filter(|n|n.is_element()) {
        let key=text(item)?;
        need(item.has_tag_name((XR,"Item")) && item.attributes().len()==1
            && item.attribute((XSI,"type"))==Some("xr:MDObjectRef")
            && item.lookup_namespace_uri(Some("xr"))==Some(XR)
            && !key.trim().is_empty() && seen.insert(key.to_lowercase()),SECTION)?;
    }
    need(targets[..2].iter().all(|t|seen.contains(&t.to_lowercase()))
        && targets[2..5].iter().all(|t|!seen.contains(&t.to_lowercase())),SECTION)?;
    let body=&raw[list.range()];
    need(body.ends_with("</Content>"),SECTION)?;
    let end=list.range().end-"</Content>".len();
    let indent=raw[..end].rsplit_once('\n').map(|(_,tail)|tail)
        .filter(|s|s.chars().all(|c|matches!(c,' '|'\t')));
    let nl=if raw.contains("\r\n") {"\r\n"}else{"\n"};
    let mut extra=String::new();
    for target in &targets[2..5] {
        let item=format!(r#"<xr:Item xsi:type="xr:MDObjectRef">{target}</xr:Item>"#);
        if let Some(spaces)=indent {extra.push_str(&format!("\t{item}{nl}{spaces}"));}
        else {extra.push_str(&item);}
    }
    Ok((end..end,extra))
}

fn equivalent(expected:&Document,local:&Document,reorder:bool)->Check<()> {
    if !reorder {return same(expected.root(),local.root(),&[],&[],0).map_err(|_|EXTRA);}
    // The local serializer may move Form registrations to the end of one document.
    // Compare their exact set separately. The output always keeps the saved order.
    let a=object(expected,"Document")?;
    let b=object(local,"Document")?;
    need(registrations(a,"Form")?==registrations(b,"Form")?,EXTRA)?;
    let skip=|parent:Node|->Check<Vec<roxmltree::NodeId>> {
        Ok(one(parent,"ChildObjects")?.children().filter(|n|n.has_tag_name((MD,"Form"))).map(|n|n.id()).collect())
    };
    same(expected.root(),local.root(),&skip(a)?,&skip(b)?,0).map_err(|_|EXTRA)
}

pub(crate) struct Request<'a>{
    pub kind:Kind,
    pub targets:&'a [String],
    pub ids:&'a Hashes,
    pub form:Option<&'a str>,
    pub version:&'a str,
}

pub(crate) struct Package{
    pub files:Files,
    pub selectors:Vec<String>,
}

impl Request<'_>{
    pub(crate) fn build(&self,saved:&Files,local:&Files)->Check<Package>{
        let mut files=Files::new();
        let mut selectors=self.targets.to_vec();
        let mut allowed=BTreeSet::new();
        let mut children=Vec::new();
        for (i,target) in self.targets.iter().enumerate(){
            let rel=path(target)?;
            let stem=rel.strip_suffix(".xml").ok_or(ID)?;
            let (kind,leaf)=target.split_once('.').ok_or(ID)?;
            let base=document(saved,&rel)?;
            let planned=document(local,&rel)?;
            let pin=self.ids.get(target).ok_or(ID)?;
            let parent=identity(&base,kind,leaf,pin,self.version)?;
            identity(&planned,kind,leaf,pin,self.version)?;
            let props=one(parent,"Properties")?;
            let mut types=BTreeMap::new();
            for tag in ["Form","Template"] {
                if kind=="Subsystem" || (tag=="Template" && kind=="Catalog" && self.kind==Kind::CatalogDefaultReset) {
                    continue;
                }
                for item in registrations(parent,tag)? {
                    let key=format!("{target}.{tag}.{item}");
                    let file=format!("{stem}/{tag}s/{item}");
                    let xml=format!("{file}.xml");
                    let doc=document(saved,&xml).map_err(|_|CHILD)?;
                    let obj=identity(&doc,tag,&item,self.ids.get(&key).ok_or(CHILD)?,self.version).map_err(|_|CHILD)?;
                    if tag=="Form" {
                        let ty=text(one(one(obj,"Properties")?,"FormType")?)?;
                        need(matches!(ty,"Ordinary"|"Managed"),"OBJECT_FORM_TYPE_REJECTED")?;
                        types.insert(key.clone(),ty.to_owned());
                    }
                    allowed.insert(xml);
                    children.push(format!("{file}/Ext/"));
                    selectors.push(key);
                }
            }
            let bytes=saved.get(&rel).ok_or(ID)?;
            let raw=utf8(bytes)?;
            let mut edits=Vec::new();
            match self.kind {
                Kind::Boolean|Kind::DocumentTabularSection=>return Err(BAD),
                Kind::CatalogDefaultReset=>{
                    let old=plain(one(props,"DefaultObjectForm")?)?;
                    need(old.is_empty() || types.contains_key(old),"UNREGISTERED_OBJECT_FORM")?;
                    let style=plain(one(props,"EditType")?)?;
                    need(matches!(style,"InList"|"InDialog"),"DEFAULT_RESET_REJECTED")?;
                    replace(&mut edits,props,"DefaultObjectForm","")?;
                    replace(&mut edits,props,"EditType","InList")?;
                }
                Kind::DocumentAuxiliaryObjectForm=>{
                    let default=plain(one(props,"DefaultObjectForm")?)?;
                    let form=format!("{target}.Form.{}",self.form.ok_or(CHILD)?);
                    need(types.get(default).map(String::as_str)==Some("Ordinary") && default!=form,
                        "ORDINARY_DEFAULT_REQUIRED")?;
                    need(types.get(&form).map(String::as_str)==Some("Managed"),"OBJECT_FORM_TYPE_REJECTED")?;
                    need(plain(one(props,"AuxiliaryObjectForm")?)?.is_empty(),"AUXILIARY_OBJECT_FORM_REJECTED")?;
                    replace(&mut edits,props,"AuxiliaryObjectForm",&form)?;
                }
                Kind::SectionNavigation if kind=="Subsystem"=>edits.push(append(raw,props,self.targets)?),
                Kind::SectionNavigation=>{
                    need(plain(one(props,"UseStandardCommands")?)?=="false","NAVIGATION_BASELINE_REJECTED")?;
                    replace(&mut edits,props,"UseStandardCommands","true")?;
                }
            }
            need(!edits.is_empty(),"DESCRIPTOR_NO_CHANGE")?;
            let mut patched=raw.to_owned();
            edits.sort_by_key(|(range,_)|std::cmp::Reverse(range.start));
            for (range,replacement) in edits {patched.replace_range(range,&replacement);}
            let mut output=bytes[..bytes.len()-raw.len()].to_vec();
            output.extend_from_slice(patched.as_bytes());
            files.insert(rel.clone(),output);
            let expected=document(&files,&rel)?;
            equivalent(&expected,&planned,self.kind==Kind::SectionNavigation && i==2)?;
            allowed.insert(rel.clone());
            let ext=format!("{stem}/Ext/");
            for (item,body) in saved.iter().filter(|(k,_)|k.starts_with(&ext)){
                need(matches!(&item[ext.len()..],"ObjectModule.bsl"|"ManagerModule.bsl"|
                    "CommandInterface.xml"|"Help.xml"),"DESCRIPTOR_UNEXPECTED_FILE")?;
                allowed.insert(item.clone());
                files.insert(item.clone(),body.clone());
            }
        }
        need(self.ids.len()==selectors.len() && selectors.iter().all(|k|self.ids.contains_key(k))
            && saved.keys().all(|k|allowed.contains(k) || children.iter().any(|stem|k.starts_with(stem))),
            "DESCRIPTOR_UNEXPECTED_FILE")?;
        Ok(Package{files,selectors})
    }
}
