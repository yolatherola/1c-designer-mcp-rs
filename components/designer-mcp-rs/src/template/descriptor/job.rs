//! One pinned descriptor package with separate Main and DB checks.
use super::{*, apply::{Authority,DENIED,UNSURE}};
use crate::{
    owner::Process,
    profile::{bounded,single_file,with_held},
    session::{after,database_id,environment,launch_in,persist_bytes},
    storage::repository::descriptor::{Scope,Phase,Ownership},
};
use std::{fs::{self,OpenOptions},os::windows::{fs::OpenOptionsExt,io::{AsRawHandle,IntoRawHandle}},path::Path};
use windows_sys::Win32::{
    Foundation::CloseHandle,Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
    System::Threading::{GetExitCodeProcess,WaitForSingleObject},
};

const OWNER:&str="DESCRIPTOR_OWNER";
const PENDING:&str="DESCRIPTOR_PENDING_SCOPE";
const SNAPSHOT:&str="DESCRIPTOR_SNAPSHOT_DRIFT";

fn exact(dir:&Path,expected:&Hashes)->Check<()> {
    load_exact(dir,expected,&mut Vec::new()).map(|_|()).map_err(|_|SNAPSHOT)
}

fn brief(data:&[u8],pending:bool,configuration:&str,kind:Kind,targets:&[String],section:Option<&xml::tabular::Section>,constant:Option<&str>)->Check<()> {
    need(data.starts_with(&[255,254]) && data.len()%2==0,PENDING)?;
    let words=data[2..].chunks_exact(2).map(|p|u16::from_le_bytes([p[0],p[1]])).collect::<Vec<_>>();
    let text=String::from_utf16(&words).map_err(|_|PENDING)?;
    let mut lines=text.lines().map(str::trim).filter(|s|!s.is_empty());
    for line in [
        "***- Объект изменен",
        "-->- Объект присутствует только в конфигурации базы данных",
        "<--- Объект присутствует только в основной конфигурации",
        "^- Порядок объекта изменен",
    ] {need(lines.next()==Some(line),PENDING)?;}
    if pending {
        let config=format!("- ***Конфигурация.{configuration}");
        need(lines.next()==Some(config.as_str()),PENDING)?;
        if let Some(leaf)=constant {
            need(kind==Kind::Boolean && targets.first().is_some_and(|s|s=="Configuration"),PENDING)?;
            let mut roles=BTreeSet::new();
            for name in &targets[1..] {
                let role=name.strip_prefix("Role.").ok_or(PENDING)?;
                need(roles.insert(format!("- ***Роль.{role}")),PENDING)?;
            }
            need(!roles.is_empty(),PENDING)?;
            while !roles.is_empty() {
                need(roles.remove(lines.next().ok_or(PENDING)?) && lines.next()==Some("- Права - Изменено"),PENDING)?;
            }
            let added=format!("- <--Константа.{leaf}");
            return need(lines.next()==Some(added.as_str()) && lines.next().is_none(),PENDING);
        }
        if let Some(section)=section {
            let doc=targets.first().and_then(|v|v.strip_prefix("Document.")).ok_or(PENDING)?;
            let table=format!("Документ.{doc}.ТабличнаяЧасть.{}",section.section_name);
            let expected=[format!("- ***Документ.{doc}"),format!("- <--{table}"),
                format!("- <--{table}.Реквизит.{}",section.field_name)];
            return need(kind==Kind::DocumentTabularSection && targets.len()==1
                && lines.eq(expected.iter().map(String::as_str)),PENDING);
        }
        let mut want=BTreeMap::new();
        for target in targets {
            let (ty,leaf)=target.split_once('.').ok_or(PENDING)?;
            let label=match ty {
                "Catalog"=>"Справочник",
                "Document"=>"Документ",
                "Report"=>"Отчет",
                "Subsystem"=>"Подсистема",
                _=>return Err(PENDING),
            };
            let changes:&[&str]=match kind {
                Kind::Boolean|Kind::DocumentTabularSection=>return Err(PENDING),
                Kind::CatalogDefaultReset=>&["Способ редактирования","Основная форма объекта"],
                Kind::DocumentAuxiliaryObjectForm=>&["Дополнительная форма объекта"],
                Kind::SectionNavigation if ty=="Subsystem"=>&["Состав"],
                Kind::SectionNavigation=>&["Использовать стандартные команды"],
            };
            need(want.insert(format!("- ***{label}.{leaf}"),changes).is_none(),PENDING)?;
        }
        while let Some(header)=lines.next(){
            for field in want.remove(header).ok_or(PENDING)? {
                let exact=format!("- {field} - Изменено");
                need(lines.next()==Some(exact.as_str()),PENDING)?;
            }
        }
        need(want.is_empty(),PENDING)?;
    }
    need(lines.next().is_none(),PENDING)
}

pub(super) struct Job<'a>{
    reader:&'a Reader,
    authority:&'a Authority,
    live:Process,
    ticket:String,
    dir:PathBuf,
    finish:bool,
    held:Vec<File>,
    before:Hashes,
    saved:Hashes,
    source:Hashes,
    observed:Value,
    journal:Hashes,
}

impl<'a> Job<'a> {
    pub(super) fn open(reader:&'a Reader,authority:&'a Authority,finish:bool,current:&Value)->Check<Self>{
        let g=&authority.g;
        let root=&g.root;
        let mut held=Vec::new();
        for path in [root.clone(),root.join("database"),root.join("peer"),root.join("repository")] {
            held.push(directory(&path)?);
        }
        locked(&authority.path(),&authority.pin,LIMIT,&mut held)?;
        locked(&reader.path,&reader.pin,LIMIT,&mut held)?;
        if let Some(c)=&authority.constant {c.lock(&reader.path,&mut held)?;}
        authority.verify_package(reader)?;
        let owner:Value=serde_json::from_slice(&locked(&root.join("apply-owner.json"),&g.owner_sha256,LIMIT,&mut held)?)
            .map_err(|_|OWNER)?;
        let pid=owner["pid"].as_u64().and_then(|v|u32::try_from(v).ok()).ok_or(OWNER)?;
        let live=Process::open(pid,&g.owner_birth,None).map_err(|_|OWNER)?;
        let ticket=std::env::var("DESIGNER_DESCRIPTOR_FIXTURE_TICKET").map_err(|_|OWNER)?;
        need(hex(&ticket,12) && owner==json!({"pid":pid,"birth":g.owner_birth,"artificial":true,
            "task":"descriptor-application","root":root,"nonce":sha256(ticket.as_bytes())}),OWNER)?;
        environment::check_private()?;
        let image=crate::platform::pilot_image(&g.platform_exe)?;
        locked(&g.platform_exe,&sha256(&image),image.len() as u64,&mut held)?;
        let p=&reader.input;
        let base=reader.out.manifest_path();
        let top=base.parent().ok_or(DENIED)?;
        held.push(directory(top)?);
        locked(&base,&g.bundle_sha256,LIMIT,&mut held)?;
        let before=authority.before(p);
        let old=load_exact(&p.saved_root,&p.saved,&mut held)?;
        let local=load_exact(&p.source_root,&p.selected,&mut held)?;
        let (source,saved)=if let Some(c)=&authority.constant {
            load_exact(&top.join("source"),&c.source,&mut held)?;
            (c.source.clone(),c.saved.clone())
        } else {
        let package=p.package(&reader.out.change,&old,&local)?;
        need(package.selectors==authority.selectors,DENIED)?;
        // A catalog update needs both changes so that the pending difference is exact.
        if p.kind==Kind::CatalogDefaultReset {
            let rel=xml::path(&p.targets[0])?;
            let text=crate::resource::utf8(old.get(&rel).ok_or(DENIED)?)?;
            let doc=roxmltree::Document::parse(text).map_err(|_|DENIED)?;
            let props=doc.root_element().first_element_child().and_then(|n|n.children()
                .find(|c|c.is_element() && c.tag_name().name()=="Properties")).ok_or(DENIED)?;
            let value=|name:&str|props.children().find(|c|c.is_element() && c.tag_name().name()==name)
                .and_then(|c|c.text()).unwrap_or_default();
            need(value("EditType")=="InDialog" && !value("DefaultObjectForm").is_empty(),DENIED)?;
        }
        let source:Hashes=package.files.iter().map(|(k,b)|(k.clone(),sha256(b))).collect();
        load_exact(&top.join("source"),&source,&mut held)?;
        let mut saved=before.clone();
        saved.extend(source.clone());
        need(saved.len()==before.len() && p.targets.iter().all(|t|
            xml::path(t).is_ok_and(|path|saved.get(&path)!=before.get(&path))),DENIED)?;
        (source,saved)
        };
        let mut dir=authority.slot();
        if finish {
            held.push(directory(&dir)?);
            locked(&dir.join("verified.json"),current["receiptSha256"].as_str().ok_or(UNSURE)?,LIMIT,&mut held)?;
            need(current["verifiedFiles"]==json!(saved),UNSURE)?;
            for (file,pin) in current["journal"].as_object().ok_or(UNSURE)? {
                locked(&dir.join(file),pin.as_str().ok_or(UNSURE)?,LIMIT,&mut held)?;
            }
            dir=dir.join("finish");
        }
        authority.check_prior(reader,&mut held)?;
        let mut job=Self{reader,authority,live,ticket,dir,finish,held,before,saved,source,
            observed:current["observation"].clone(),journal:Hashes::new()};
        job.inspect(if finish {Phase::Loaded}else{Phase::Before})?;
        Ok(job)
    }

    fn inspect(&mut self,phase:Phase)->Check<()> {
        self.verify(phase,if self.authority.capture {Ownership::Free}else{Ownership::Held})
    }

    fn verify(&mut self,phase:Phase,ownership:Ownership)->Check<()> {
        self.live.verify()?;
        let g=&self.authority.g;
        let p=&self.reader.input;
        let open=|rel:&str| {
            let path=g.root.join(rel);
            local(&path)?;
            let f=OpenOptions::new().read(true).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&path).map_err(|_|"DESCRIPTOR_BUSY")?;
            single_file(&f)?;
            Ok(f)
        };
        let observed=with_held(open("database/1Cv8.1CD")?,|db|with_held(open("peer/1Cv8.1CD")?,|other|
            with_held(open("repository/1cv8ddb.1CD")?,|repo|{
                need([database_id(db)?,database_id(other)?,database_id(repo)?]==g.files,OWNER)?;
                let added_constant=if let Some(c)=&self.authority.constant {
                    Some(p.ids.get(&format!("Constant.{}",c.leaf)).ok_or(DENIED)?.as_str())
                } else {None};
                Scope{root:&g.root_uuid,added_constant,ids:&p.ids,targets:&p.targets,neighbor:&g.neighbor,neighbor_id:&g.neighbor_uuid,
                    actors:&g.actors,captures:&g.captures,baseline:&g.baseline,
                    modules:&self.authority.modules}.verify(db,other,repo,phase,ownership)
            })))?;
        if !self.observed.is_null(){
            need(self.observed["repositoryHeadSha256"]==observed["repositoryHeadSha256"]
                && (self.observed["resources"].is_null() || self.observed==observed),DRIFT)?;
        }
        self.observed=observed;
        Ok(())
    }

    fn record(&mut self,name:&str,bytes:&[u8])->Check<()> {
        let file=self.dir.join(name);
        let digest=persist_bytes(&file,bytes)?;
        locked(&file,&digest,LIMIT,&mut self.held)?;
        need(self.journal.insert(name.to_owned(),digest).is_none(),UNSURE)
    }

    fn note(&mut self,name:&str,value:Value)->Check<()> {
        self.record(name,&serde_json::to_vec(&value).map_err(|_|UNSURE)?)
    }

    fn command(&mut self,name:&str,phase:Phase,extra:Vec<String>)->Check<()> {
        let g=&self.authority.g;
        let path=|part:&str|g.root.join(part).to_str().map(str::to_owned).ok_or(OWNER);
        let log=self.dir.join(format!("{name}.private.log"));
        need(!exists(&log)?,UNSURE)?;
        let mut args=vec!["DESIGNER".into(),"/F".into(),path("database")?,
            "/ConfigurationRepositoryF".into(),path("repository")?,"/ConfigurationRepositoryN".into(),
            "LabOne".into(),"/ConfigurationRepositoryP".into(),self.ticket.clone()];
        args.extend(extra);
        args.extend(["/UseHwLicenses+".into(),"/DisableStartupDialogs".into(),"/DisableStartupMessages".into(),
            "/DisableUnrecoverableErrorMessage".into(),"/Out".into(),log.to_str().ok_or(OWNER)?.to_owned()]);
        self.note(&format!("{name}-intent.json"),json!({"phase":name,"operationId":g.operation_id,
            "authoritySha256":self.authority.pin,"automaticRetry":false}))?;
        self.inspect(phase)?;
        if matches!(name,"load"|"update"|"capture") {
            need((name=="capture")==self.authority.capture,DENIED)?;
            if name=="load" {need(!self.finish && phase==Phase::Before,DENIED)?;}
            let p=&self.reader.input;
            exact(&p.source_root,&p.selected)?;
            self.authority.verify_package(self.reader)?;
            exact(&p.saved_root,&p.saved)?;
            exact(&self.source_dir()?,&self.source)?;
        }
        self.live.verify()?;
        let (child,pid,birth)=launch_in(&g.platform_exe,&self.dir,&args,Some(&self.dir))?;
        let info=json!({"pid":pid,"birth":birth,"phase":name});
        self.note(&format!("{name}-process.json"),info.clone())?;
        let _owned=Process::open(pid,&birth,Some(&g.platform_exe))?;
        let mut code=0;
        // SAFETY: this is the owned handle returned by launch_in for this exact step.
        let known=unsafe{WaitForSingleObject(child.as_raw_handle(),180000)==0
            && GetExitCodeProcess(child.as_raw_handle(),&mut code)!=0};
        // SAFETY: consume our handle exactly once. A timeout does not terminate the child.
        let closed=unsafe{CloseHandle(child.into_raw_handle())}!=0;
        need(known && closed,UNSURE)?;
        self.note(&format!("{name}-exit.json"),json!({"code":code,"closed":true,"phase":name}))?;
        need(code==0,UNSURE)?;
        after::gone(&info)?;
        self.live.verify()
    }

    fn source_dir(&self)->Check<PathBuf>{
        Ok(self.reader.out.manifest_path().parent().ok_or(DENIED)?.join("source"))
    }

    fn file(&self,name:&str)->Check<String>{
        self.dir.join(name).to_str().map(str::to_owned).ok_or(DENIED)
    }

    fn snapshot(&mut self,name:&str,phase:Phase)->Check<()>{
        let dir=self.dir.join(name);
        need(!exists(&dir)?,UNSURE)?;
        self.command(name,phase,vec!["/DumpConfigToFiles".into(),self.file(name)?,
            "-Format".into(),"Hierarchical".into(),"-ListFile".into(),
            self.file(if phase==Phase::Before {"before.txt"}else{"after.txt"})?])?;
        let expected=if phase==Phase::Before {&self.before}else{&self.saved};
        exact(&dir,expected)?;
        for (rel,pin) in expected {locked(&dir.join(rel),pin,SIZE,&mut self.held)?;}
        self.note(&format!("{name}-files.json"),json!(expected))
    }

    fn compare(&mut self,name:&str,phase:Phase)->Check<()> {
        let rel=format!("{name}.txt");
        let dst=self.dir.join(&rel);
        need(!exists(&dst)?,UNSURE)?;
        self.command(name,phase,vec!["/CompareCfg".into(),"-FirstConfigurationType".into(),
            "DBConfiguration".into(),"-SecondConfigurationType".into(),"MainConfiguration".into(),
            "-ReportType".into(),"Brief".into(),"-IncludeChangedObjects".into(),
            "-IncludeDeletedObjects".into(),"-IncludeAddedObjects".into(),
            "-ReportFormat".into(),"txt".into(),"-ReportFile".into(),self.file(&rel)?])?;
        let data=bounded(&dst,LIMIT)?;
        let pin=sha256(&data);
        locked(&dst,&pin,LIMIT,&mut self.held)?;
        let p=&self.reader.input;
        brief(&data,phase==Phase::Loaded,&self.authority.g.configuration,p.kind,&p.targets,p.tabular.as_ref(),
            self.authority.constant.as_ref().map(|c|c.leaf.as_str()))?;
        self.journal.insert(rel,pin);
        Ok(())
    }

    pub(super) fn run(&mut self,current:&Value)->Check<Value> {
        self.held.push(directory(&self.dir)?);
        for dir in ["temp","local","roaming"] {
            let d=self.dir.join(dir);
            fs::create_dir(&d).map_err(|_|UNSURE)?;
            self.held.push(directory(&d)?);
        }
        let p=&self.reader.input;
        let list=self.authority.list(false);
        if self.authority.capture {
            need(!self.finish && current["state"]=="NotStarted",DENIED)?;
            let objects=capture::objects(&p.targets)?;
            self.record("before.txt",list.as_bytes())?;
            self.record("targets.xml",objects.as_bytes())?;
            self.snapshot("baseline",Phase::Before)?;
            self.compare("initial",Phase::Before)?;
            self.command("capture",Phase::Before,vec!["/ConfigurationRepositoryLock".into(),
                "-Objects".into(),self.file("targets.xml")?])?;
            self.verify(Phase::Before,Ownership::Acquired)?;
            return Ok(json!({"state":"Succeeded","captureObjects":p.targets,"captureOwnerSha256":self.authority.g.actors[0],
                "journal":self.journal,"observation":self.observed,"verifiedFiles":self.before,
                "databaseApplied":false,"configurationWrites":0,"captureReleased":false,
                "childrenUnchanged":true,"recursive":false,"fullExports":0}));
        }
        self.record("after.txt",self.authority.list(true).as_bytes())?;
        if !self.finish {
            self.record("before.txt",list.as_bytes())?;
            self.record("metadata.txt",self.authority.metadata(p)?.as_bytes())?;
            self.snapshot("baseline",Phase::Before)?;
            self.compare("initial",Phase::Before)?;
            self.command("load",Phase::Before,vec!["/LoadConfigFromFiles".into(),
                self.source_dir()?.to_str().ok_or(DENIED)?.into(),"-Format".into(),"Hierarchical".into(),
                "-ListFile".into(),self.file("metadata.txt")?])?;
        }
        self.snapshot("saved",Phase::Loaded)?;
        self.compare("pending",Phase::Loaded)?;
        let apply=self.finish || !self.authority.g.load_only;
        if apply {
            self.command("update",Phase::Loaded,vec!["/UpdateDBCfg".into(),"-Dynamic-".into(),
                "-WarningsAsErrors".into()])?;
            self.snapshot("final",Phase::Applied)?;
            self.compare("equal",Phase::Applied)?;
            self.inspect(Phase::Applied)?;
        } else {self.inspect(Phase::Loaded)?;}
        let mut result=json!({"state":if apply {"Succeeded"}else{"Loaded"},"databaseApplied":apply,
            "loadedReceipt":current["receiptSha256"],"observation":self.observed,
            "journal":self.journal,"verifiedFiles":self.saved,"captureReleased":false,
            "loadedThisRequest":!self.finish,"captureObjects":p.targets,"fullExports":0,"childrenUnchanged":p.tabular.is_none() && self.authority.constant.is_none()});
        if let Some(c)=&self.authority.constant {
            result["constantUuid"]=json!(p.ids[&format!("Constant.{}",c.leaf)]);
        }
        if let Some(t)=&p.tabular {
            result["added"]=t.details(&self.reader.out.change,&p.ids[&p.targets[0]]);
            result["existingChildrenUnchanged"]=json!(true);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(diff:&str)->Vec<u8>{
        let mut bytes=vec![255,254];
        let head=["***- Объект изменен","-->- Объект присутствует только в конфигурации базы данных",
            "<--- Объект присутствует только в основной конфигурации","^- Порядок объекта изменен"];
        let text=format!("{}\r\n{}",head.join("\r\n"),diff);
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        bytes
    }

    #[test]
    fn exact_constant_rights_and_no_other_pending_changes(){
        let targets=["Configuration","Role.Writer","Role.Viewer"].map(str::to_owned);
        let check=|s:&str|brief(&report(s),true,"Demo",Kind::Boolean,&targets,None,Some("Enabled"));
        let diff="- ***Конфигурация.Demo\n- ***Роль.Viewer\n- Права - Изменено\n- ***Роль.Writer\n- Права - Изменено\n- <--Константа.Enabled";
        check(diff).unwrap();
        for bad in [diff.replace("Viewer","Writer"),diff.replace("Writer","Admin"),
            diff.replace("Права","Имя"),diff.replace("Enabled","Other"),format!("{diff}\n- ***Документ.Order")]{
            assert!(check(&bad).is_err());
        }
    }

    #[test]
    fn one_changed_parent_cannot_hide_a_neighbor_or_child(){
        let targets=["Catalog.Demo".to_owned()];
        let diff="- ***Конфигурация.Demo\n- ***Справочник.Demo\n- Способ редактирования - Изменено\n- Основная форма объекта - Изменено";
        let check=|s:&str,pending|brief(&report(s),pending,"Demo",Kind::CatalogDefaultReset,&targets,None,None);
        check(diff,true).unwrap();
        check("",false).unwrap();
        for other in [format!("{diff}\n- ***Справочник.Other"),format!("{diff}\n- <--Справочник.Demo.Форма.New"),
            diff.replace("Основная форма","Дополнительная форма"),diff.replace("Конфигурация.Demo","Конфигурация.Other"),
            diff.replace("- Способ редактирования - Изменено","")] {
            assert!(check(&other,true).is_err());
        }
        assert!(check(diff,false).is_err());
        assert!(check("",true).is_err());
    }

    #[test]
    fn only_the_planned_section_and_field_can_be_pending(){
        let targets=["Document.Order".to_owned()];
        let section=xml::tabular::Section{catalog:"Catalog.Goods".into(),section_name:"Lines".into(),field_name:"Item".into()};
        let check=|s:&str|brief(&report(s),true,"Demo",Kind::DocumentTabularSection,&targets,Some(&section),None);
        let diff="- ***Конфигурация.Demo\n- ***Документ.Order\n- <--Документ.Order.ТабличнаяЧасть.Lines\n- <--Документ.Order.ТабличнаяЧасть.Lines.Реквизит.Item";
        check(diff).unwrap();
        for other in [format!("{diff}\n- ***Справочник.Goods"),diff.replace("Lines","Other"),
            diff.replace("Item","Other"),diff.rsplit_once('\n').unwrap().0.to_owned(),
            format!("{diff}\n- <--Документ.Order.ТабличнаяЧасть.Lines.Реквизит.More")]{
            assert!(check(&other).is_err());
        }
    }

    #[test]
    fn membership_change_requires_every_selected_parent_exactly_once(){
        let targets=["Catalog.A","Document.B","Document.C","Document.D","Report.E","Subsystem.F"].map(str::to_owned);
        let mut diff="- ***Конфигурация.Demo\n- ***Подсистема.F\n- Состав - Изменено".to_owned();
        for name in ["Отчет.E","Документ.B","Документ.C","Справочник.A","Документ.D"] {
            diff.push_str(&format!("\n- ***{name}\n- Использовать стандартные команды - Изменено"));
        }
        let check=|s:&str|brief(&report(s),true,"Demo",Kind::SectionNavigation,&targets,None,None);
        check(&diff).unwrap();
        for bad in [diff.replace("Документ.D","Документ.C"),diff.replace("Состав","Имя"),
            diff.split("\n- ***Отчет").next().unwrap().to_owned()]{
            assert!(check(&bad).is_err());
        }
    }
}
