//! Build a single new document section from two pinned saved objects.
use super::*;
use designer_mcp::sha256;
use serde::Deserialize;
use serde_json::{Value,json};

const INVALID:&str="TABULAR_SECTION_INVALID";
const COLLISION:&str="NEW_IDENTITY_COLLISION";

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Section {
    pub catalog:String,
    pub section_name:String,
    pub field_name:String,
}

impl Section {
    // The operation key is unique to the prepared candidate. Reopening it must
    // reproduce all six identities without an external ID service or cache.
    fn generated(&self,key:&str,parent:&str)->[String;6] {
        std::array::from_fn(|i|{
            let h=sha256(format!("document-section/v1/{key}/{parent}/{}/{i}",self.section_name).as_bytes());
            format!("{}-{}-8{}-{}{}-{}",&h[..8],&h[8..12],&h[13..16],
                &"89ab"[i%4..i%4+1],&h[17..20],&h[20..32])
        })
    }

    pub(crate) fn details(&self,key:&str,parent:&str)->Value {
        let ids=self.generated(key,parent);
        json!({"sectionUuid":ids[0],"fieldUuid":ids[1],"generatedTypeIds":&ids[2..],
            "sectionName":self.section_name,"fieldName":self.field_name,
            "referenceType":format!("cfg:CatalogRef.{}",&self.catalog["Catalog.".len()..])})
    }

    pub(crate) fn build(&self,key:&str,req:&Request,saved:&Files,local:&Files)->Check<Package>{
        need(req.kind==Kind::DocumentTabularSection && req.targets.len()==1 && req.ids.len()==2
            && local.is_empty() && saved.len()==2,INVALID)?;
        let target=&req.targets[0];
        let doc_name=target.strip_prefix("Document.").ok_or(INVALID)?;
        let catalog=self.catalog.strip_prefix("Catalog.").ok_or(INVALID)?;
        let rel=path(target)?;
        let reference=path(&self.catalog)?;
        let base=document(saved,&rel)?;
        let other=document(saved,&reference)?;
        let parent=req.ids.get(target).ok_or(ID)?;
        let doc=identity(&base,"Document",doc_name,parent,req.version)?;
        identity(&other,"Catalog",catalog,req.ids.get(&self.catalog).ok_or(ID)?,req.version)?;
        let children=one(doc,"ChildObjects")?;
        need(children.attributes().len()==0 && children.default_namespace()==Some(MD)
            && children.lookup_namespace_uri(Some("xr"))==Some(XR)
            && children.lookup_namespace_uri(Some("xsi"))==Some(XSI)
            && children.lookup_namespace_uri(Some("v8"))==Some("http://v8.1c.ru/8.1/data/core")
            && children.lookup_namespace_uri(Some("cfg"))==Some("http://v8.1c.ru/8.1/data/enterprise/current-config"),INVALID)?;
        for child in children.children().filter(|n|n.is_element()) {
            let item=if child.children().any(|n|n.has_tag_name((MD,"Properties"))) {
                text(one(one(child,"Properties")?,"Name")?)?
            } else {text(child)?};
            need(item.trim().to_lowercase()!=self.section_name.to_lowercase(),"TABULAR_SECTION_ALREADY_EXISTS")?;
        }
        let bytes=&saved[&rel];
        let raw=utf8(bytes)?;
        let ids=self.generated(key,parent);
        let all=format!("{raw}\n{}",utf8(&saved[&reference])?).to_ascii_lowercase();
        need(ids.iter().collect::<BTreeSet<_>>().len()==ids.len()
            && ids.iter().all(|id|!all.contains(id)),COLLISION)?;
        let range=children.range();
        let body=&raw[range.clone()];
        let nl=if raw.contains("\r\n") {"\r\n"}else{"\n"};
        let fragment=self.fragment(doc_name,catalog,&ids,req.version).replace('\n',nl);
        let mut result=raw.to_owned();
        if body=="<ChildObjects/>" {
            result.replace_range(range,&format!("<ChildObjects>{nl}{fragment}{nl}\t\t</ChildObjects>"));
        } else {
            need(body.starts_with("<ChildObjects>") && body.ends_with("</ChildObjects>"),INVALID)?;
            let end=range.end-"</ChildObjects>".len();
            let at=raw[..end].strip_suffix("\t\t").map_or(end,|s|s.len());
            let prefix=if raw[..at].ends_with('\n') {""} else {nl};
            result.insert_str(at,&format!("{prefix}{fragment}{nl}{}",if at==end {"\t\t"} else {""}));
        }
        let mut output=bytes[..bytes.len()-raw.len()].to_vec();
        output.extend_from_slice(result.as_bytes());
        let files=Files::from([(rel.clone(),output)]);
        let candidate=document(&files,&rel)?;
        let updated=identity(&candidate,"Document",doc_name,parent,req.version)?;
        let added=one(updated,"ChildObjects")?.children().filter(|n|n.is_element()).next_back().ok_or(INVALID)?;
        need(added.has_tag_name((MD,"TabularSection")) && added.attribute("uuid")==Some(ids[0].as_str()),INVALID)?;
        same(base.root(),candidate.root(),&[],&[added.id()],0).map_err(|_|EXTRA)?;
        Ok(Package{files,selectors:vec![target.clone(),self.catalog.clone()]})
    }

    fn fragment(&self,doc:&str,catalog:&str,ids:&[String;6],version:&str)->String {
        let [section,field,section_type,section_value,row_type,row_value]=ids;
        let section_name=&self.section_name;
        let field_name=&self.field_name;
        // XML 2.11 Designer fills these defaults on a selected load. Materialize
        // them before review so saved bytes can be checked without exclusions.
        let defaults=if version=="2.11" {r#"							<PasswordMode>false</PasswordMode>
							<Format/>
							<EditFormat/>
							<ToolTip/>
							<MarkNegatives>false</MarkNegatives>
							<Mask/>
							<MultiLine>false</MultiLine>
							<ExtendedEdit>false</ExtendedEdit>
							<MinValue xsi:nil="true"/>
							<MaxValue xsi:nil="true"/>
							<FillChecking>DontCheck</FillChecking>
							<ChoiceFoldersAndItems>Items</ChoiceFoldersAndItems>
							<ChoiceParameterLinks/>
							<ChoiceParameters/>
							<QuickChoice>Auto</QuickChoice>
							<CreateOnInput>Auto</CreateOnInput>
							<ChoiceForm/>
							<LinkByType/>
							<ChoiceHistoryOnInput>Auto</ChoiceHistoryOnInput>
							<Indexing>DontIndex</Indexing>
							<FullTextSearch>Use</FullTextSearch>
							<DataHistory>Use</DataHistory>"#}
        else {"\t\t\t\t\t\t\t<FillChecking>DontCheck</FillChecking>"};
        format!(r#"			<TabularSection uuid="{section}">
				<InternalInfo>
					<xr:GeneratedType name="DocumentTabularSection.{doc}.{section_name}" category="TabularSection">
						<xr:TypeId>{section_type}</xr:TypeId>
						<xr:ValueId>{section_value}</xr:ValueId>
					</xr:GeneratedType>
					<xr:GeneratedType name="DocumentTabularSectionRow.{doc}.{section_name}" category="TabularSectionRow">
						<xr:TypeId>{row_type}</xr:TypeId>
						<xr:ValueId>{row_value}</xr:ValueId>
					</xr:GeneratedType>
				</InternalInfo>
				<Properties>
					<Name>{section_name}</Name>
					<Synonym/>
					<Comment/>
					<ToolTip/>
					<FillChecking>DontCheck</FillChecking>
				</Properties>
				<ChildObjects>
					<Attribute uuid="{field}">
						<Properties>
							<Name>{field_name}</Name>
							<Synonym/>
							<Comment/>
							<Type>
								<v8:Type>cfg:CatalogRef.{catalog}</v8:Type>
							</Type>
{defaults}
						</Properties>
					</Attribute>
				</ChildObjects>
			</TabularSection>"#)
    }
}
