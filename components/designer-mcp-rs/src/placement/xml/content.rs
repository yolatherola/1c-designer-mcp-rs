//! Compare the requested package with the independent 8.3.18 readback.
//! Only known initial values may appear where the draft omitted a property.
use super::{Check, Files, MD, SCOPE, document, need};
use roxmltree::{Document, Node};
use std::collections::BTreeSet;

const DRIFT: &str = "REPORT_SAVED_CONTENT_DRIFT";
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
const CORE: &str = "http://v8.1c.ru/8.1/data/core";
const APP: &str = "http://v8.1c.ru/8.2/managed-application/core";

// These are whole-document transformations of empty fixtures. Never ignore
// a subtree of a populated form, data composition schema or spreadsheet.
const FORM: (&str, &str) = (
    r#"<Form xmlns="http://v8.1c.ru/8.3/xcf/logform" version="2.11"/>"#,
    r#"<Form xmlns="http://v8.1c.ru/8.3/xcf/logform" version="2.11">
        <AutoCommandBar name="" id="-1"/><Attributes/>
    </Form>"#,
);
const SCHEMA: (&str, &str) = (
    r#"<DataCompositionSchema xmlns="http://v8.1c.ru/8.1/data-composition-system/schema"/>"#,
    r#"<DataCompositionSchema xmlns="http://v8.1c.ru/8.1/data-composition-system/schema"
        xmlns:dcsset="http://v8.1c.ru/8.1/data-composition-system/settings"
        xmlns:xs="http://www.w3.org/2001/XMLSchema"
        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
        <settingsVariant>
            <dcsset:name>Основной</dcsset:name>
            <dcsset:presentation xsi:type="xs:string">Основной</dcsset:presentation>
            <dcsset:settings/>
        </settingsVariant>
    </DataCompositionSchema>"#,
);
const SHEET: (&str, &str) = (
    r#"<document xmlns="http://v8.1c.ru/8.2/data/spreadsheet">
        <columns><size>1</size></columns><height>1</height>
    </document>"#,
    r#"<document xmlns="http://v8.1c.ru/8.2/data/spreadsheet">
        <columns><size>1</size></columns>
        <rowsItem><index>0</index><row><empty>true</empty></row></rowsItem>
        <height>1</height><vgRows>1</vgRows>
    </document>"#,
);

fn children<'a>(node: Node<'a, 'a>) -> impl Iterator<Item=Node<'a, 'a>> {
    fn blank(value: &str) -> bool {
        value.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    }
    // Whitespace in a scalar, a mixed node or a preserved subtree is data.
    let indentation = node.children().any(|c| c.is_element())
        && !node.children().any(|c| c.is_text() && !blank(c.text().unwrap_or("")))
        && node.ancestors().find_map(|p| p.attribute(("http://www.w3.org/XML/1998/namespace","space")))
            .unwrap_or("default")=="default";
    node.children().filter(move |c| !(indentation && c.is_text() && c.text().is_some_and(blank)))
}

fn purposes(node: Node) -> bool {
    let mut values = children(node);
    for expected in ["PlatformApplication", "MobilePlatformApplication"] {
        let Some(v) = values.next() else { return false };
        if !v.has_tag_name((CORE,"Value")) || v.attributes().len()!=1
            || v.attribute((XSI,"type"))!=Some("app:ApplicationUsePurpose")
            || v.lookup_namespace_uri(Some("app"))!=Some(APP)
            || super::text(v)!=Ok(expected) { return false; }
    }
    values.next().is_none()
}

fn generated(kind: &str, node: Node) -> bool {
    if !node.is_element() || node.tag_name().namespace()!=Some(MD)
        || node.attributes().len()!=0 { return false; }
    match (kind,node.tag_name().name()) {
        ("Report"|"Template"|"Form","Synonym"|"Comment")
        | ("Form"|"Report","ExtendedPresentation")
        | ("Report","AuxiliaryForm"|"DefaultSettingsForm"|"AuxiliarySettingsForm"
            |"DefaultVariantForm"|"VariantsStorage"|"SettingsStorage"|"Explanation") => !node.has_children(),
        ("Report"|"Form","IncludeHelpInContents") => super::text(node)==Ok("false"),
        ("Report","UseStandardCommands") => super::text(node)==Ok("true"),
        ("Form","UsePurposes") => purposes(node),
        _ => false,
    }
}

fn property_owner<'a>(n: Node<'a,'a>) -> Option<&'a str> {
    if !n.has_tag_name((MD,"Properties")) {return None;}
    let owner=n.parent_element()?;
    let root=owner.parent_element()?;
    (root==n.document().root_element() && root.has_tag_name((MD,"MetaDataObject"))
        && owner.tag_name().namespace()==Some(MD)).then(||owner.tag_name().name())
}

fn same(a: Node, b: Node, depth: u8, defaults: bool) -> bool {
    if depth>=64 || a.node_type()!=b.node_type() { return false; }
    if a.is_element() {
        if a.tag_name()!=b.tag_name() || a.attributes().len()!=b.attributes().len()
            || a.attributes().len()>256 || a.namespaces().len()>64 || b.namespaces().len()>64 {
            return false;
        }
        // Prefixes in type values carry meaning even if element names agree.
        if a.namespaces().any(|ns| b.lookup_namespace_uri(ns.name())!=Some(ns.uri())) {
            return false;
        }
        for attr in a.attributes() {
            if !b.attributes().any(|x| (x.namespace(),x.name(),x.value())==(attr.namespace(),attr.name(),attr.value())) { return false; }
            if attr.namespace()==Some(XSI) && attr.name()=="type" {
                let prefix=attr.value().split_once(':').map(|(p,_)|p);
                if a.lookup_namespace_uri(prefix)!=b.lookup_namespace_uri(prefix) {return false;}
            }
        }
    } else if !a.is_root() {
        return a.text()==b.text() && a.pi()==b.pi();
    }
    let kind=if defaults {property_owner(a)} else {None};
    let mut supplied=BTreeSet::new();
    if kind.is_some() {
        for p in children(a).filter(Node::is_element) {
            if !supplied.insert(p.tag_name().name()) {return false;}
        }
    }
    let mut additions=BTreeSet::new();
    let mut left=children(a);
    for right in children(b) {
        if let Some(owner)=kind {
            if generated(owner,right) && !supplied.contains(right.tag_name().name()) {
                if !additions.insert(right.tag_name().name()) {return false;}
                continue;
            }
        }
        let Some(item)=left.next() else {return false};
        if !same(item,right,depth+1,defaults) {return false;}
    }
    left.next().is_none()
}

fn equivalent(path: &str, draft: &Document, actual: &Document) -> bool {
    let alternatives: &[(&str,&str)] = if path.ends_with("/Ext/Form.xml") {
        &[FORM]
    } else if path.ends_with("/Ext/Template.xml") {
        &[SHEET,SCHEMA]
    } else {
        &[]
    };
    let descriptor=path.starts_with("Reports/") && !path.contains("/Ext/")
        && draft.root_element().attribute("version")==Some("2.11");
    same(draft.root(),actual.root(),0,descriptor) || alternatives.iter().any(|(x,y)| {
        let (Ok(first),Ok(last))=(Document::parse(x),Document::parse(y)) else {return false};
        same(first.root(),draft.root(),0,false) && same(last.root(),actual.root(),0,false)
    })
}

pub(in crate::placement) fn preflight(files: &Files) -> Check<()> {
    for name in files.keys().filter(|n| n.ends_with(".xml")) {
        let doc=document(files,name)?;
        need(same(doc.root(),doc.root(),0,true),SCOPE)?;
    }
    Ok(())
}

pub(in crate::placement) fn verify(draft: &Files, actual: &Files) -> Check<()> {
    need(draft.keys().eq(actual.keys()),DRIFT)?;
    for (name,bytes) in draft {
        if name.ends_with(".xml") {
            let a=document(draft,name).map_err(|_|DRIFT)?;
            let b=document(actual,name).map_err(|_|DRIFT)?;
            need(equivalent(name,&a,&b),DRIFT)?;
        } else {
            need(actual.get(name)==Some(bytes),DRIFT)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const R: &str = "Reports/Demo.xml";
    const F: &str = "Reports/Demo/Forms/Basic/Ext/Form.xml";
    const T: &str = "Reports/Demo/Templates/First/Ext/Template.xml";

    fn files(path: &str, text: &str) -> Files {
        Files::from([(path.to_owned(),text.as_bytes().to_vec())])
    }

    fn accepts(path: &str, draft: &str, saved: &str) -> bool {
        verify(&files(path,draft),&files(path,saved)).is_ok()
    }

    fn properties(kind: &str, inner: &str) -> String {
        format!(r#"<MetaDataObject xmlns="{MD}" version="2.11">
            <{kind} uuid="example"><Properties><Name>Demo</Name>{inner}</Properties></{kind}>
        </MetaDataObject>"#)
    }

    #[test]
    fn report_content_checks_supplied_values_and_omitted_defaults_separately() {
        let input=properties("Report","<Comment> x </Comment>");
        let expanded=properties("Report",concat!("<Synonym/><Comment> x </Comment>",
            "<UseStandardCommands>true</UseStandardCommands><IncludeHelpInContents>false</IncludeHelpInContents>"));
        assert!(accepts(R,&input,&expanded));
        for wrong in [
            expanded.replace(" x ","x"),
            expanded.replace(" x ",""),
            expanded.replace("true","false"),
            expanded.replace("example","substitute"),
            expanded.replace("<Synonym/>","<Synonym/><Synonym/>"),
            expanded.replace("<Synonym/>","<Synonym value='1'/>"),
            expanded.replace("<Synonym/>","<Synonym> </Synonym>"),
            expanded.replace("<Synonym/>","<DefaultForm/>"),
            expanded.replace("<Synonym/>","<Synonym xmlns='wrong'/>"),
            expanded.replace("<Synonym/>","<Synonym><x/></Synonym>"),
            expanded.replace("<Comment> x </Comment>",""),
        ] { assert!(!accepts(R,&input,&wrong),"{wrong}"); }
        assert!(!accepts(R,&expanded,&input));
        assert!(!accepts(R,&input,&input.replace("<Name>","<Name><Comment/>")));
        let explicit=properties("Report","<UseStandardCommands>false</UseStandardCommands>");
        assert!(!accepts(R,&explicit,&explicit.replace("false","true")));
    }

    #[test]
    fn report_content_limits_form_purposes_to_the_known_typed_pair() {
        let prefix="Reports/Demo/Forms/Basic.xml";
        let initial=properties("Form","<FormType>Managed</FormType>");
        let purpose=format!(r#"<UsePurposes xmlns:v8="{CORE}" xmlns:xsi="{XSI}" xmlns:app="{APP}">
            <v8:Value xsi:type="app:ApplicationUsePurpose">PlatformApplication</v8:Value>
            <v8:Value xsi:type="app:ApplicationUsePurpose">MobilePlatformApplication</v8:Value>
        </UsePurposes>"#);
        let full=initial.replace("</Properties>",&format!("{purpose}</Properties>"));
        assert!(accepts(prefix,&initial,&full));
        for wrong in [full.replace("MobilePlatform","Platform"),full.replace(APP,"other"),
            full.replace("Managed","Ordinary"),full.replace("app:Application","app:Other")] {
            assert!(!accepts(prefix,&initial,&wrong));
        }
        assert!(!accepts(R,&properties("Report",""),&properties("Report",&purpose)));
    }

    #[test]
    fn report_content_never_skips_custom_form_or_template_subtrees() {
        for (path,(blank,generated)) in [(F,FORM),(T,SHEET),(T,SCHEMA)] {
            assert!(accepts(path,blank,generated));
            assert!(!accepts(path,generated,blank));
            assert!(!accepts(path,blank,&generated.replacen('>',"><Extra/>",1)));
            assert!(!accepts(path,&format!("<!--requested-->{blank}"),generated));
            assert!(!accepts(R,blank,generated));
        }
        assert!(!accepts(F,FORM.0,&FORM.1.replace("-1","0")));
        assert!(!accepts(F,&FORM.1.replace("Attributes","ChildItems"),FORM.1));
        assert!(!accepts(T,SHEET.0,&SHEET.1.replace("<height>1","<height>2")));
        assert!(!accepts(T,SCHEMA.0,&SCHEMA.1.replace("Основной","Новый")));
        assert!(!accepts(T,SCHEMA.0,&SCHEMA.1.replace("2001/XMLSchema\"","2001/Other\"")));
    }

    #[test]
    fn report_content_checks_every_file_and_preserves_meaningful_whitespace() {
        assert!(accepts(F,"<f a='1' b='2'><v>&amp;</v></f>",
            "<?xml version='1.0'?><f b='2' a='1'>\r\n<v>&#38;</v>\n</f>"));
        for changed in ["<v/>","<v>  </v>","<v>\u{a0}</v>","<v><!--note--> </v>"] {
            assert!(!accepts(F,"<v> </v>",changed));
        }
        assert!(!accepts(F,"<f xmlns:t='a'>t:T</f>","<f xmlns:t='b'>t:T</f>"));
        assert!(!accepts(F,"<f xml:space='preserve'><x> <b/></x></f>",
            "<f xml:space='preserve'><x><b/></x></f>"));
        assert!(!accepts(F,"<f>text<a/> <b/></f>","<f>text<a/><b/></f>"));
        let mut package=files(F,FORM.0);
        let old=package.clone();
        package.insert("Extra.xml".into(),b"<f/>".to_vec());
        assert_eq!(verify(&old,&package),Err(DRIFT));
        assert_eq!(verify(&package,&old),Err(DRIFT));
        for path in ["Ext/Template.txt","Ext/Module.bsl"] {
            assert!(!accepts(path,"x\r\n","x\n"));
        }
    }

    #[test]
    fn report_content_preflight_rejects_malformed_or_ambiguous_documents() {
        for invalid in ["<bad>".to_owned(),"<!DOCTYPE f><f/>".to_owned(),
            format!("{}{}","<f>".repeat(65),"</f>".repeat(65)),
            properties("Form","<Comment/><Comment/>")] {
            assert!(preflight(&files(F,&invalid)).is_err());
        }
    }
}
