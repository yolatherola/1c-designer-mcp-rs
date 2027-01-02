//! Single Boolean registration. The separately pinned policy must enumerate
//! every saved role, including roles that keep their inherited access.
use super::*;
use crate::profile::uuid;
use serde::Deserialize;

const ROLE:&str="BOOLEAN_ROLE_POLICY";
const SOURCE:&str="BOOLEAN_SOURCE_DRIFT";
const ROOT:&str="Configuration.xml";
const RN:&str="http://v8.1c.ru/8.2/roles";
const CORE:&str="http://v8.1c.ru/8.1/data/core";
const XS:&str="http://www.w3.org/2001/XMLSchema";

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Policy {
    schema_version:u8,
    configuration:String,
    configuration_uuid:String,
    roles:Vec<Role>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Role {
    name:String,
    uuid:String,
    auto_grant:bool,
    access:Access,
}

#[derive(Deserialize,PartialEq)]
enum Access { ReadOnly, ReadWrite, Deny, Exempt }

pub(crate) struct Candidate {
    pub files:Files,
    pub selectors:Vec<String>,
    pub capture:Vec<String>,
    pub objects:Hashes,
    pub generated:Vec<String>,
}

fn parts<'a>(parent:Node<'a,'a>,ns:&str,keys:&[&str])->Check<Vec<Node<'a,'a>>> {
    let list=parent.children().filter(Node::is_element).collect::<Vec<_>>();
    need(list.len()==keys.len() && list.iter().zip(keys).all(|(item,key)| item.has_tag_name((ns,*key)))
        && parent.children().all(|n|n.is_element() || n.is_text() && n.text().unwrap_or("").trim().is_empty()),SOURCE)?;
    Ok(list)
}

fn descriptor(source:&Files,path:&str,leaf:&str,pin:&str,version:&str)->Check<Vec<String>> {
    let doc=document(source,path)?;
    let obj=identity(&doc,"Constant",leaf,pin,version)?;
    let nodes=parts(obj,MD,&["InternalInfo","Properties"])?;
    let types=parts(nodes[0],XR,&["GeneratedType";3])?;
    let mut ids=vec![pin.to_owned()];
    for (node,category) in types.into_iter().zip(["Manager","ValueManager","ValueKey"]) {
        let expected=format!("Constant{category}.{leaf}");
        need(node.attribute("name")==Some(expected.as_str()) && node.attribute("category")==Some(category)
            && node.attributes().len()==2,SOURCE)?;
        for child in parts(node,XR,&["TypeId","ValueId"])? {
            let id=plain(child)?;
            need(uuid(id) && !ids.iter().any(|v|v==id),ID)?;
            ids.push(id.to_owned());
        }
    }
    let props=nodes[1];
    let mut seen=BTreeSet::new();
    for child in props.children().filter(Node::is_element) {
        let tag=child.tag_name().name();
        need(child.tag_name().namespace()==Some(MD) && seen.insert(tag),SOURCE)?;
        match tag {
            "Name"=>need(plain(child)?==leaf,SOURCE)?,
            "Synonym"=>{
                let mut langs=BTreeSet::new();
                for item in child.children().filter(Node::is_element) {
                    need(item.has_tag_name((CORE,"item")),SOURCE)?;
                    let pair=parts(item,CORE,&["lang","content"])?;
                    need(langs.insert(plain(pair[0])?) && !plain(pair[1])?.is_empty(),SOURCE)?;
                }
            }
            "Type"=>{
                let ty=parts(child,CORE,&["Type"])?[0];
                need(child.attributes().len()==0 && plain(ty)?=="xs:boolean"
                    && ty.lookup_namespace_uri(Some("xs"))==Some(XS),"BOOLEAN_TYPE")?;
            }
            "UseStandardCommands"|"PasswordMode"|"MarkNegatives"|"MultiLine"|"ExtendedEdit"|
            "UpdateDataHistoryImmediatelyAfterWrite"|"ExecuteAfterWriteDataHistoryVersionProcessing"=>
                need(plain(child)?=="false",SOURCE)?,
            "MinValue"|"MaxValue"=>need(child.attribute((XSI,"nil"))==Some("true")
                && child.attributes().len()==1 && !child.has_children(),SOURCE)?,
            "FillChecking"=>need(plain(child)?=="DontCheck",SOURCE)?,
            "ChoiceFoldersAndItems"=>need(plain(child)?=="Items",SOURCE)?,
            "QuickChoice"|"CreateOnInput"|"ChoiceHistoryOnInput"=>need(plain(child)?=="Auto",SOURCE)?,
            "DataLockControlMode"=>need(plain(child)?=="Automatic",SOURCE)?,
            "DataHistory"=>need(plain(child)?=="DontUse",SOURCE)?,
            "Comment"=>{plain(child)?;}
            "DefaultForm"|"ExtendedPresentation"|"Explanation"|"Format"|"EditFormat"|"ToolTip"|
            "Mask"|"ChoiceParameterLinks"|"ChoiceParameters"|"ChoiceForm"|"LinkByType"=>
                need(plain(child)?.is_empty(),SOURCE)?,
            _=>return Err(SOURCE),
        }
    }
    need(seen.contains("Type") && seen.contains("Name"),SOURCE)?;
    Ok(ids)
}

fn with_bom(bytes:&[u8],raw:&str,new:String)->Vec<u8>{
    let mut result=bytes[..bytes.len()-raw.len()].to_vec();
    result.extend_from_slice(new.as_bytes());
    result
}

impl Role {
    fn descriptor(&self)->String {format!("Roles/{}.xml",self.name)}
    fn rights(&self)->String {format!("Roles/{}/Ext/Rights.xml",self.name)}

    fn append(&self,saved:&Files,leaf:&str,version:&str)->Check<Option<Vec<u8>>>{
        let doc=document(saved,&self.descriptor())?;
        identity(&doc,"Role",&self.name,&self.uuid,version)?;
        let file=self.rights();
        let rights=document(saved,&file)?;
        let root=rights.root_element();
        need(root.has_tag_name((RN,"Rights")) && root.default_namespace()==Some(RN)
            && root.attribute("version")==Some(version),ROLE)?;
        let target=format!("Constant.{leaf}");
        let mut flag=None;
        let mut names=BTreeSet::new();
        for n in root.children().filter(Node::is_element) {
            need(n.tag_name().namespace()==Some(RN),ROLE)?;
            match n.tag_name().name() {
                "setForNewObjects"=>need(flag.replace(plain(n)?).is_none(),ROLE)?,
                "object"=>{
                    let mut keys=n.children().filter(|v|v.is_element() && v.tag_name().name()=="name");
                    let key=keys.next().ok_or(ROLE)?;
                    need(keys.next().is_none() && key.has_tag_name((RN,"name")),ROLE)?;
                    let value=plain(key)?.trim().to_lowercase();
                    need(!value.is_empty() && value!=target.to_lowercase() && names.insert(value),ROLE)?;
                }
                "setForAttributesByDefault"|"independentRightsOfChildObjects"=>
                    need(matches!(plain(n)?,"true"|"false"),ROLE)?,
                _=>return Err(ROLE),
            }
        }
        need(flag==Some(if self.auto_grant {"true"}else{"false"}),ROLE)?;
        if self.access==Access::Exempt {return Ok(None);}
        let edit=self.access==Access::ReadWrite;
        let read=self.access!=Access::Deny;
        let mut row=format!("<object><name>{target}</name>");
        for (name,value) in [("Read",read),("Update",edit),("View",read),("Edit",edit)] {
            row.push_str(&format!("<right><name>{name}</name><value>{value}</value></right>"));
        }
        row.push_str("</object>");
        let bytes=&saved[&file];
        let raw=utf8(bytes)?;
        let pos=root.range().end.checked_sub("</Rights>".len()).ok_or(ROLE)?;
        need(raw.get(pos..root.range().end)==Some("</Rights>"),ROLE)?;
        let mut new=raw.to_owned();
        new.insert_str(pos,&row);
        Ok(Some(with_bom(bytes,raw,new)))
    }
}

impl Policy {
    pub(crate) fn paths(&self,leaf:&str,pin:&str)->Check<(BTreeSet<String>,BTreeSet<String>)>{
        need(self.schema_version==1 && name(&self.configuration) && uuid(&self.configuration_uuid)
            && name(leaf) && uuid(pin) && self.configuration_uuid!=pin && self.roles.len()<=20,ROLE)?;
        let mut names=BTreeSet::new();
        let mut ids=BTreeSet::from([pin,&self.configuration_uuid]);
        let mut saved=BTreeSet::from([ROOT.to_owned()]);
        let mut count=0;
        for r in &self.roles {
            need(name(&r.name) && names.insert(r.name.to_lowercase()) && uuid(&r.uuid) && ids.insert(&r.uuid),ROLE)?;
            saved.insert(r.descriptor());
            saved.insert(r.rights());
            if r.access!=Access::Exempt {count+=1;}
        }
        need((1..=16).contains(&count) && self.roles.len()-count<=4,ROLE)?;
        let mut selected=saved.clone();
        selected.insert(format!("Constants/{leaf}.xml"));
        Ok((saved,selected))
    }

    pub(crate) fn build(&self,saved:&Files,source:&Files,leaf:&str,pin:&str,version:&str)->Check<Candidate>{
        let path=format!("Constants/{leaf}.xml");
        let generated=descriptor(source,&path,leaf,pin,version)?;
        let mut files=Files::from([(path.clone(),source[&path].clone())]);
        for bytes in saved.values() {
            let raw=utf8(bytes)?.to_ascii_lowercase();
            need(generated.iter().all(|id|!raw.contains(id)),ID)?;
        }
        let base=document(saved,ROOT)?;
        let planned=document(source,ROOT)?;
        let before=identity(&base,"Configuration",&self.configuration,&self.configuration_uuid,version)?;
        let after=identity(&planned,"Configuration",&self.configuration,&self.configuration_uuid,version)?;
        let roles=self.roles.iter().map(|r|r.name.clone()).collect::<BTreeSet<_>>();
        need(registrations(before,"Role")?==roles,ROLE)?;
        let mut old=registrations(before,"Constant")?;
        need(!old.iter().any(|n|n.to_lowercase()==leaf.to_lowercase()),ID)?;
        old.insert(leaf.to_owned());
        need(registrations(after,"Constant")?==old,SOURCE)?;
        let planned_children=one(after,"ChildObjects")?;
        let (index,added)=planned_children.children().filter(Node::is_element).enumerate()
            .find(|(_,n)|n.has_tag_name((MD,"Constant")) && n.text()==Some(leaf)).ok_or(SOURCE)?;
        same(base.root(),planned.root(),&[],&[added.id()],0).map_err(|_|SOURCE)?;
        let children=one(before,"ChildObjects")?;
        need(children.default_namespace()==Some(MD),SOURCE)?;
        let bytes=&saved[ROOT];
        let raw=utf8(bytes)?;
        let mut new=raw.to_owned();
        let nl=if raw.contains("\r\n") {"\r\n"}else{"\n"};
        let row=format!("<Constant>{leaf}</Constant>");
        if index>0 {
            let prev=children.children().filter(Node::is_element).nth(index-1).ok_or(SOURCE)?;
            new.insert_str(prev.range().end,&format!("{nl}\t\t\t{row}"));
        } else if let Some(first)=children.children().find(Node::is_element) {
            new.insert_str(first.range().start,&format!("{row}{nl}\t\t\t"));
        } else {
            return Err(SOURCE);
        }
        files.insert(ROOT.into(),with_bom(bytes,raw,new));
        same(document(&files,ROOT)?.root(),planned.root(),&[],&[],0).map_err(|_|SOURCE)?;
        let mut selectors=vec!["Configuration".to_owned()];
        let mut capture=selectors.clone();
        let mut objects=Hashes::from([("Configuration".into(),self.configuration_uuid.clone()),
            (format!("Constant.{leaf}"),pin.to_owned())]);
        for r in &self.roles {
            let key=format!("Role.{}",r.name);
            selectors.push(key.clone());
            objects.insert(key.clone(),r.uuid.clone());
            for rel in [r.descriptor(),r.rights()] {
                need(source.get(&rel)==saved.get(&rel),ROLE)?;
            }
            if let Some(bytes)=r.append(saved,leaf,version)? {
                capture.push(key);
                files.insert(r.rights(),bytes);
            }
        }
        Ok(Candidate{files,selectors,capture,objects,generated})
    }
}

// The training platform emits only overrides of inherited role settings.
// Predict saved bytes independently of the payload before allowing a load.
impl Policy {
    pub(crate) fn saved_files(&self,base:&Files,package:&Candidate,config:&str,leaf:&str,
        old:&str,module:&str)->Check<Files> {
        need(self.configuration==config,SOURCE)?;
        let doc=document(base,ROOT)?;
        let root=identity(&doc,"Configuration",config,&self.configuration_uuid,"2.11")?;
        need(registrations(root,"Constant")?==BTreeSet::from([old.to_owned()])
            && registrations(root,"CommonModule")?.contains(module),SOURCE)?;
        let mut files=base.clone();
        files.insert(ROOT.into(),package.files.get(ROOT).ok_or(SOURCE)?.clone());
        let path=format!("Constants/{leaf}.xml");
        let raw=std::str::from_utf8(package.files.get(&path).ok_or(SOURCE)?).map_err(|_|SOURCE)?;
        let inline="<Type><v8:Type>xs:boolean</v8:Type></Type>";
        let expanded="<Type>\r\n\t\t\t\t<v8:Type>xs:boolean</v8:Type>\r\n\t\t\t</Type>";
        need(raw.matches(inline).count()+raw.matches(expanded).count()==1,SOURCE)?;
        files.insert(path,raw.replace(inline,expanded).into_bytes());
        for role in &self.roles {
            if role.access==Access::Exempt {continue;}
            let key=role.rights();
            let raw=std::str::from_utf8(base.get(&key).ok_or(ROLE)?).map_err(|_|ROLE)?;
            let prefix=raw.strip_suffix("</Rights>").ok_or(ROLE)?;
            let mut xml=format!("{prefix}\t<object>\r\n\t\t<name>Constant.{leaf}</name>\r\n");
            let read=role.access!=Access::Deny;
            let edit=role.access==Access::ReadWrite;
            let mut overrides=0;
            for (name,value) in [("Read",read),("Update",edit),("View",read),("Edit",edit)] {
                if value==role.auto_grant {continue;}
                overrides+=1;
                xml.push_str(&format!("\t\t<right>\r\n\t\t\t<name>{name}</name>\r\n\t\t\t<value>{value}</value>\r\n\t\t</right>\r\n"));
            }
            need(overrides>0,ROLE)?;
            xml.push_str("\t</object>\r\n</Rights>");
            files.insert(key,xml.into_bytes());
        }
        Ok(files)
    }
}
