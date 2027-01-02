//! Exact resources and capture owners for property-only edits on a training pair.
use super::*;
use std::collections::BTreeMap;

pub(crate) use super::catalog::Phase;
const CAPTURE:&str="DESCRIPTOR_CAPTURE_DRIFT";
const LAYERS:&str="DESCRIPTOR_DB_DRIFT";
const MODULE:&str="DESCRIPTOR_MODULE_DRIFT";
type Hashes=BTreeMap<String,String>;

#[derive(Clone,Copy,PartialEq)]
pub(crate) enum Ownership { Held, Free, Acquired }

pub(crate) struct Scope<'a>{
    pub root:&'a str,
    pub added_constant:Option<&'a str>,
    pub ids:&'a Hashes,
    pub targets:&'a [String],
    pub neighbor:&'a str,
    pub neighbor_id:&'a str,
    pub actors:&'a [String;2],
    pub captures:&'a Hashes,
    pub baseline:&'a Hashes,
    pub modules:&'a Hashes,
}

fn class(name:&str)->Check<&'static str>{
    match name.split('.').collect::<Vec<_>>().as_slice() {
        ["Configuration"]=>Ok("cf4abeab-37b2-11d4-940f-008048da11f9"),
        ["Role",_]=>Ok("09736b02-9cac-4e3f-b4f7-d3e9576ab948"),
        ["Constant",_]=>Ok("0195e80c-b157-11d4-9435-004095e12fc7"),
        ["CommonModule",_]=>Ok("0fe48980-252d-11d6-a3c7-0050bae0a776"),
        ["Catalog",_]=>Ok("cf4abea6-37b2-11d4-940f-008048da11f9"),
        ["Document",_]=>Ok("061d872a-5787-460e-95ac-ed74ea3a3e84"),
        ["Catalog",_,"Form",_]=>Ok("fdf816d2-1ead-11d5-b975-0050bae0a95d"),
        ["Document",_,"Form",_]=>Ok("fb880e93-47d7-4127-9357-a20e69c17545"),
        ["Report",_]=>Ok("631b75a0-29e2-11d6-a3c7-0050bae0a776"),
        ["Subsystem",_]=>Ok("37f2fa9a-b276-11d4-9435-004095e12fc7"),
        _=>Err(CAPTURE),
    }
}

impl Scope<'_>{
    pub(crate) fn verify<R:Read+Seek>(&self,db:&mut R,other:&mut R,repo:&mut R,phase:Phase,ownership:Ownership)->Check<Value>{
        let mut own=Source::new(db)?;
        let mut second=Source::new(other)?;
        let mut store=Source::new(repo)?;
        let (depot,bound)=linked(&mut own)?;
        let (same,peer)=linked(&mut second)?;
        need(same==depot && bound!=peer,CAPTURE)?;
        let root=key(self.root)?;
        let actors=principal(&mut store,depot,root,bound,&self.actors[0],Some("LabOne"),None,true)?;
        let peers=principal(&mut store,depot,root,peer,&self.actors[1],Some("LabTwo"),None,true)?;
        need(actors==(peers.1,peers.0),CAPTURE)?;
        let (head,stamp)=history::version_records(&mut store,None)?;
        need(head==1,"DESCRIPTOR_REPOSITORY_HEAD")?;
        let (rows,index)=object_index(&mut store)?;
        need(phase==Phase::Before || ownership==Ownership::Held,CAPTURE)?;
        let mut pins=Hashes::new();
        let mut confirm=|name:&str,id:&str,want:&str|->Check<()>{
            let target=Target{object_uuid:id.to_owned(),class_uuid:class(name)?.into(),version:1};
            let object_id=key(id)?;
            let pos=index.binary_search_by_key(&object_id,|x|x.0).map_err(|_|CAPTURE)?;
            let row=rows.read(&mut store,index[pos].1*66,66)?;
            let state=decode(&row,&target,actors)?;
            need(state==want,CAPTURE)?;
            stamped(&row,state)?;
            pins.insert(name.to_owned(),hash(&row));
            // Only the owner fields and timestamp may differ from the pinned free row.
            let mut initial=row;
            if ownership==Ownership::Acquired && want=="owned" {
                initial[39..].fill(0);
            }
            need(self.captures.get(name)==Some(&hash(&initial)),CAPTURE)
        };
        confirm(self.neighbor,self.neighbor_id,"foreign")?;
        for (name,id) in self.ids {
            if self.added_constant==Some(id.as_str()) {
                need(name.starts_with("Constant.") && index.binary_search_by_key(&key(id)?,|x|x.0).is_err(),CAPTURE)?;
                continue;
            }
            confirm(name,id,if ownership==Ownership::Free || !self.targets.contains(name){"free"}else{"owned"})?;
        }
        store.verify()?;
        second.verify()?;
        let proof=self.layers(&mut own,phase)?;
        own.verify()?;
        let changes=if phase==Phase::Before {Value::Null}else{json!(proof)};
        let mut result=json!({"repositoryHeadSha256":stamp,"resources":changes});
        if ownership!=Ownership::Held {result["captures"]=json!(pins);}
        Ok(result)
    }

    fn layers<R:Read+Seek>(&self,s:&mut Source<R>,phase:Phase)->Check<Hashes>{
        let mut mutations=Hashes::new();
        for (main,name,index) in [(false,"CONFIG",INDEX),(true,"CONFIGSAVE","BYNAMENO_CONFIGSAVE")] {
            let t=Config::table(s,name,index)?;
            need(t.record(s,"DynamicallyUpdated",false)?.is_none(),LAYERS)?;
            if !main {
                let marker=format!("\u{feff}{{2,{},}}",self.root);
                need(t.inflate(s,"root",128)?==marker.as_bytes(),LAYERS)?;
            }
            let changed=match phase {Phase::Before=>false,Phase::Loaded=>main,Phase::Applied=>!main};
            if let Some(added)=self.added_constant {
                if main {
                    if changed {
                        need(t.names.len()==3+2*self.targets.len(),LAYERS)?;
                        for control in ["root","version","versions"] {t.record(s,control,true)?;}
                    } else {need(t.names.is_empty(),LAYERS)?;}
                }
                let neighbor_prefix=Config::name_prefix(self.neighbor_id)?;
                need(t.names.iter().filter(|(k,_)|k.starts_with(&neighbor_prefix)).count()
                    ==if main {0}else{2},LAYERS)?;
                if !main {
                    for id in [self.neighbor_id.to_owned(),format!("{}.0",self.neighbor_id)] {
                        need(self.baseline.get(&id)==Some(&hash(&t.inflate(s,&id,MAX_SOURCE)?)),LAYERS)?;
                    }
                }
                for (name,id) in self.ids {
                    let is_new=added==id;
                    let role=name.starts_with("Role.");
                    let paired=role || name.starts_with("CommonModule.");
                    let modified=changed && (is_new || self.targets.contains(name));
                    let present=modified || !main && !is_new;
                    let n=if present {1+usize::from(paired)}else{0};
                    let prefix=Config::name_prefix(id)?;
                    need(t.names.iter().filter(|(k,_)|k.starts_with(&prefix)).count()==n,LAYERS)?;
                    if !present {continue;}
                    for suffix in if paired {&["",".0"][..]}else{&[""][..]} {
                        let key=format!("{id}{suffix}");
                        let raw=t.inflate(s,&key,MAX_SOURCE)?;
                        let pin=hash(&raw);
                        if modified && (!role || *suffix==".0") {
                            need(self.baseline.get(&key)!=Some(&pin),LAYERS)?;
                            if is_new {need(raw.windows(id.len()).any(|part|part==id.as_bytes()),LAYERS)?;}
                            mutations.insert(key,pin);
                        } else {
                            need(self.baseline.get(&key)==Some(&pin),LAYERS)?;
                        }
                    }
                }
                continue;
            }
            for (name,id) in self.ids {
                let writable=changed && self.targets.contains(name);
                let form=name.contains(".Form.");
                let body=format!("{id}.0");
                let with_body=form || self.modules.contains_key(id);
                let present=!main || writable;
                let count=if present {1+usize::from(with_body)}else{0};
                let prefix=Config::name_prefix(id)?;
                need(t.names.iter().filter(|(k,_)|k.starts_with(&prefix)).count()==count,LAYERS)?;
                if !present {continue;}
                let descriptor=t.inflate(s,id,MAX_SOURCE)?;
                let digest=hash(&descriptor);
                if writable {
                    need(self.baseline.get(id)!=Some(&digest)
                        && descriptor.windows(id.len()).any(|part|part==id.as_bytes()),LAYERS)?;
                    mutations.insert(id.clone(),digest);
                } else {
                    need(self.baseline.get(id)==Some(&digest),LAYERS)?;
                }
                if with_body {
                    let bytes=t.inflate(s,&body,MAX_SOURCE)?;
                    let digest=hash(&bytes);
                    if !form {
                        // Designer can rewrite the surrounding container without changing BSL.
                        need(self.modules.get(id)==Some(&hash(&resource::module(&bytes)?)),MODULE)?;
                    }
                    if writable {mutations.insert(body,digest);}
                    else {need(self.baseline.get(&body)==Some(&digest),LAYERS)?;}
                }
            }
        }
        Ok(mutations)
    }
}
