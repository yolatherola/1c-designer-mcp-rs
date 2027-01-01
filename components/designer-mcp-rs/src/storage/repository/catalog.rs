//! Narrow observations of a two-client, version-one catalog exercise.
use super::*;

const CAPTURE:&str="CATALOG_CAPTURE_DRIFT";
const LAYERS:&str="CATALOG_DB_DRIFT";
const CATALOG:&str="cf4abea6-37b2-11d4-940f-008048da11f9";
const FORM:&str="fdf816d2-1ead-11d5-b975-0050bae0a95d";
const DOCUMENT:&str="061d872a-5787-460e-95ac-ed74ea3a3e84";

pub(crate) struct Scope<'a> {
    pub root:&'a str,
    pub parent:&'a str,
    pub sibling:&'a str,
    pub child:&'a str,
    pub document:&'a str,
    pub actor:&'a str,
    pub peer:&'a str,
    pub captures:&'a [String;3],
    pub baseline:&'a [String;3],
    pub module:&'a str,
}

#[derive(Clone,Copy,PartialEq,Debug)]
pub(crate) enum Phase { Before, Loaded, Applied }

impl Scope<'_> {
    pub(crate) fn verify<R: Read+Seek>(&self,db:&mut R,other:&mut R,repo:&mut R,phase:Phase)->Check<Value> {
        let mut own=Source::new(db)?;
        let mut second=Source::new(other)?;
        let mut store=Source::new(repo)?;
        let (depot,bound)=linked(&mut own)?;
        let (same,peer)=linked(&mut second)?;
        need(same==depot && bound!=peer && self.actor!=self.peer,CAPTURE)?;
        let root=key(self.root)?;
        let actors=principal(&mut store,depot,root,bound,self.actor,Some("LabOne"),None,true)?;
        let peers=principal(&mut store,depot,root,peer,self.peer,Some("LabTwo"),None,true)?;
        need(actors==(peers.1,peers.0),CAPTURE)?;
        let (head,stamp)=history::version_records(&mut store,None)?;
        need(head==1,"CATALOG_REPOSITORY_HEAD")?;
        let (rows,index)=object_index(&mut store)?;
        let id=key(self.child)?;
        need(index.iter().all(|(item,_)| *item!=id),"CATALOG_FORM_EXISTS")?;
        for ((object,class,required),pin) in [(self.parent,CATALOG,"owned"),
                (self.sibling,FORM,"free"),(self.document,DOCUMENT,"foreign")].into_iter().zip(self.captures) {
            let target=Target{object_uuid:object.to_owned(),class_uuid:class.to_owned(),version:1};
            let object_id=key(object)?;
            let pos=index.binary_search_by_key(&object_id,|x|x.0).map_err(|_|CAPTURE)?;
            let row=rows.read(&mut store,index[pos].1*66,66)?;
            let state=decode(&row,&target,actors)?;
            need(state==required && hash(&row)==*pin,CAPTURE)?;
            stamped(&row,state)?;
        }
        store.verify()?;
        second.verify()?;
        let proof=self.layers(&mut own,phase)?;
        own.verify()?;
        Ok(json!({"repositoryHeadSha256":stamp,"resources":proof}))
    }

    fn layers<R: Read+Seek>(&self,s:&mut Source<R>,phase:Phase)->Check<Value> {
        let mut proof=Value::Null;
        for (main,name,index) in [(false,"CONFIG",INDEX),(true,"CONFIGSAVE","BYNAMENO_CONFIGSAVE")] {
            let t=Config::table(s,name,index)?;
            need(t.record(s,"DynamicallyUpdated",false)?.is_none(),LAYERS)?;
            let changed=match phase {Phase::Before=>false,Phase::Loaded=>main,Phase::Applied=>!main};
            let base=!main && !changed;
            let body=format!("{}.0",self.child);
            let old_body=format!("{}.0",self.sibling);
            for (id,parts) in [(self.parent,usize::from(!main || changed)),
                (self.sibling,if main {0}else{2}),(self.child,if changed {2}else{0})] {
                let prefix=Config::name_prefix(id)?;
                need(t.names.iter().filter(|(k,_)|k.starts_with(&prefix)).count()==parts,LAYERS)?;
            }
            if !main {
                let marker=format!("\u{feff}{{2,{},}}",self.root);
                need(t.inflate(s,"root",128)?==marker.as_bytes(),LAYERS)?;
                for (id,pin) in [(self.sibling,&self.baseline[1]),(&old_body,&self.baseline[2])] {
                    need(hash(&t.inflate(s,id,MAX_SOURCE)?)==*pin,"CATALOG_SIBLING_DRIFT")?;
                }
            }
            if base {
                need(hash(&t.inflate(s,self.parent,MAX_SOURCE)?)==self.baseline[0],LAYERS)?;
            }
            if changed {
                let parent=t.inflate(s,self.parent,MAX_SOURCE)?;
                let desc=t.inflate(s,self.child,MAX_SOURCE)?;
                let data=t.inflate(s,&body,MAX_SOURCE)?;
                let mut module=vec![0xef,0xbb,0xbf];
                module.extend(resource::managed_module(&data)?);
                need(hash(&module)==self.module,"CATALOG_MODULE_DRIFT")?;
                let contains=|v:&[u8],id:&str|v.windows(id.len()).any(|part|part==id.as_bytes());
                need(contains(&parent,self.child) && contains(&parent,self.sibling)
                    && contains(&desc,self.child) && hash(&parent)!=self.baseline[0],LAYERS)?;
                proof=json!([hash(&parent),hash(&desc),hash(&data)]);
            }
        }
        Ok(proof)
    }
}
