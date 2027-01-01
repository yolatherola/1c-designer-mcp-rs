//! Fixed commands for a single owned catalog. No root selection, Get, Put or release.
use super::{*, apply::{Authority,DENIED,UNSURE}};
use crate::{
    owner::Process,
    profile::{bounded,single_file,with_held},
    session::{after,database_id,environment,launch_in,persist_bytes},
    storage::repository::catalog::{Scope,Phase},
};
use std::{fs::{self,OpenOptions},os::windows::{fs::OpenOptionsExt,io::{AsRawHandle,IntoRawHandle}},path::Path};
use windows_sys::Win32::{
    Foundation::CloseHandle,Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
    System::Threading::{GetExitCodeProcess,WaitForSingleObject},
};

type Hashes=BTreeMap<String,String>;
const OWNER:&str="CATALOG_OWNER";
const PENDING:&str="CATALOG_PENDING_SCOPE";
const SNAPSHOT:&str="CATALOG_SNAPSHOT_DRIFT";

// The only admitted live transition has an empty previous default and no
// change of editor mode. Broader offline plans require a different Brief.
fn supported(raw:&[u8])->Check<()> {
    let text=crate::resource::utf8(raw)?;
    let doc=roxmltree::Document::parse_with_options(text,roxmltree::ParsingOptions{
        allow_dtd:false,nodes_limit:100_000,..Default::default()
    }).map_err(|_|DENIED)?;
    let ns="http://v8.1c.ru/8.3/MDClasses";
    let mut node=doc.root_element();
    need(node.attribute("version")==Some("2.11"),DENIED)?;
    for tag in ["Catalog","Properties"] {
        let mut fields=node.children().filter(|n|n.has_tag_name((ns,tag)));
        node=fields.next().ok_or(DENIED)?;
        need(fields.next().is_none(),DENIED)?;
    }
    for (field,expected) in [("EditType",Some("InDialog")),("DefaultObjectForm",None)] {
        let mut matches=node.children().filter(|n|n.has_tag_name((ns,field)));
        let value=matches.next().ok_or(DENIED)?;
        need(matches.next().is_none() && value.text()==expected && value.children().all(|n|n.is_text()),DENIED)?;
    }
    Ok(())
}

fn exact(dir:&Path,expected:&Hashes)->Check<()> {
    let mut entries=BTreeSet::new();
    let mut dirs=BTreeSet::from([dir.to_owned()]);
    for (rel,pin) in expected {
        let path=dir.join(rel);
        pinned(&path,pin,SIZE).map_err(|_|SNAPSHOT)?;
        dirs.extend(path.ancestors().skip(1).take_while(|p|*p!=dir).map(Path::to_owned));
        entries.insert(path);
    }
    entries.extend(dirs.iter().filter(|d|*d!=dir).cloned());
    for path in dirs {
        local(&path)?;
        for item in fs::read_dir(path).map_err(|_|SNAPSHOT)? {
            need(entries.remove(&item.map_err(|_|SNAPSHOT)?.path()),SNAPSHOT)?;
        }
    }
    need(entries.is_empty(),SNAPSHOT)
}

fn brief(data:&[u8],pending:bool,configuration:&str,catalog:&str,form:&str)->Check<()> {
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
        for line in [
            format!("- ***Конфигурация.{configuration}"),
            format!("- ***Справочник.{catalog}"),
            "- Основная форма объекта - Изменено".to_owned(),
            format!("- <--Справочник.{catalog}.Форма.{form}"),
        ] {need(lines.next()==Some(line.as_str()),PENDING)?;}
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
        locked(&root.join("grant.json"),&authority.pin,LIMIT,&mut held)?;
        let owner:Value=serde_json::from_slice(&locked(&root.join("catalog-owner.json"),&g.owner_sha256,LIMIT,&mut held)?)
            .map_err(|_|OWNER)?;
        let pid=owner["pid"].as_u64().and_then(|v|u32::try_from(v).ok()).ok_or(OWNER)?;
        let live=Process::open(pid,&g.owner_birth,None).map_err(|_|OWNER)?;
        let ticket=std::env::var("DESIGNER_CATALOG_FIXTURE_TICKET").map_err(|_|OWNER)?;
        need(hex(&ticket,12) && owner==json!({"pid":pid,"birth":g.owner_birth,"artificial":true,
            "task":"catalog-creation","root":root,"nonce":sha256(ticket.as_bytes())}),OWNER)?;
        environment::check_private()?;
        let image=crate::platform::pilot_image(&g.platform_exe)?;
        locked(&g.platform_exe,&sha256(&image),image.len() as u64,&mut held)?;
        let p=&reader.input;
        let status=reader.execute(STATUS,json!({"requestKey":reader.out.change}))?;
        need(status["status"]=="verified" && status["fingerprint"]==g.bundle_sha256
            && status["bundleSha256"]==g.bundle_sha256,DENIED)?;
        let candidate=reader.candidate()?;
        need(fingerprint(&candidate.manifest)?==g.bundle_sha256,DENIED)?;
        held.extend(candidate._held);
        let source:Hashes=candidate.files.iter().map(|(name,data)|(name.clone(),sha256(data))).collect();
        let base=reader.out.manifest_path();
        let top=base.parent().ok_or(DENIED)?;
        let src=top.join("source");
        let mut dirs=BTreeSet::new();
        for rel in source.keys() {
            output::protect(&mut dirs,src.join(rel).parent().ok_or(DENIED)?)?;
        }
        for d in dirs {held.push(directory(&d)?);}
        for (rel,pin) in &source {locked(&src.join(rel),pin,SIZE,&mut held)?;}
        locked(&base,&g.bundle_sha256,LIMIT,&mut held)?;
        locked(&reader.out.form_intent_path(),&sha256(g.bundle_sha256.as_bytes()),64,&mut held)?;
        locked(&reader.out.form_plan_path(),&fingerprint(&candidate.plan)?,LIMIT,&mut held)?;
        let sibling=&p.siblings[0];
        let stem=format!("Catalogs/{}/Forms/{}",p.catalog,sibling.name);
        let before=Hashes::from([(p.paths()[0].clone(),p.saved_parent_sha256.clone()),
            (format!("{stem}.xml"),sibling.descriptor_sha256.clone()),
            (format!("{stem}/Ext/Form.xml"),g.sibling_files[0].clone()),
            (format!("{stem}/Ext/Form/Module.bsl"),g.sibling_files[1].clone())]);
        exact(&p.saved_root,&before)?;
        supported(&pinned(&p.saved_root.join(&p.paths()[0]),&p.saved_parent_sha256,SIZE)?)?;
        for (rel,pin) in &before {locked(&p.saved_root.join(rel),pin,SIZE,&mut held)?;}
        let mut saved=before.clone();
        saved.extend(source.clone());
        need(saved.len()==7 && source.len()==4,DENIED)?;
        let mut dir=authority.slot();
        if finish {
            held.push(directory(&dir)?);
            locked(&dir.join("verified.json"),current["receiptSha256"].as_str().ok_or(UNSURE)?,LIMIT,&mut held)?;
            need(current["verifiedFiles"]==json!(saved),UNSURE)?;
            exact(&dir.join("baseline"),&before)?;
            exact(&dir.join("saved"),&saved)?;
            for (file,pin) in current["journal"].as_object().ok_or(UNSURE)? {
                locked(&dir.join(file),pin.as_str().ok_or(UNSURE)?,LIMIT,&mut held)?;
            }
            brief(&bounded(&dir.join("initial.txt"),LIMIT)?,false,&g.configuration,&p.catalog,&p.form)?;
            brief(&bounded(&dir.join("pending.txt"),LIMIT)?,true,&g.configuration,&p.catalog,&p.form)?;
            dir=dir.join("finish");
        }
        let mut job=Self{reader,authority,live,ticket,dir,finish,held,before,saved,source,
            observed:current["observation"].clone(),journal:Hashes::new()};
        job.inspect(if finish {Phase::Loaded}else{Phase::Before})?;
        Ok(job)
    }

    fn inspect(&mut self,phase:Phase)->Check<()> {
        self.live.verify()?;
        let g=&self.authority.g;
        let p=&self.reader.input;
        let open=|rel:&str| {
            let path=g.root.join(rel);
            local(&path)?;
            let f=OpenOptions::new().read(true).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&path).map_err(|_|"CATALOG_BUSY")?;
            single_file(&f)?;
            Ok(f)
        };
        let observed=with_held(open("database/1Cv8.1CD")?,|db|with_held(open("peer/1Cv8.1CD")?,|other|
            with_held(open("repository/1cv8ddb.1CD")?,|repo|{
                need([database_id(db)?,database_id(other)?,database_id(repo)?]==g.files,OWNER)?;
                Scope{root:&g.root_uuid,parent:&p.parent_uuid,sibling:&p.siblings[0].uuid,child:&p.form_uuid,
                    document:&g.document_uuid,actor:&g.actors[0],peer:&g.actors[1],captures:&g.captures,
                    baseline:&g.baseline,module:&p.module_sha256}.verify(db,other,repo,phase)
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
        if name=="load" {
            need(!self.finish && phase==Phase::Before,DENIED)?;
            exact(&self.reader.input.saved_root,&self.before)?;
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
        brief(&data,phase==Phase::Loaded,&self.authority.g.configuration,&p.catalog,&p.form)?;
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
        let parent=format!("Catalog.{}",p.catalog);
        let old=format!("\u{feff}{parent}\r\n{parent}.Form.{}\r\n",p.siblings[0].name);
        self.record("after.txt",format!("{old}{parent}.Form.{}\r\n",p.form).as_bytes())?;
        if !self.finish {
            self.record("before.txt",old.as_bytes())?;
            let [catalog,form,_,_]=p.paths();
            self.record("metadata.txt",format!("\u{feff}{catalog}\n{form}\n").as_bytes())?;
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
        Ok(json!({"state":if apply {"Succeeded"}else{"Loaded"},"databaseApplied":apply,
            "loadedReceipt":current["receiptSha256"],"observation":self.observed,
            "journal":self.journal,"verifiedFiles":self.saved,"captureReleased":false,
            "loadedThisRequest":!self.finish,"siblingUnchanged":true}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_change_must_be_only_the_expected_parent_and_child() {
        let header=concat!("\u{feff}***- Объект изменен\n",
            "-->- Объект присутствует только в конфигурации базы данных\n",
            "<--- Объект присутствует только в основной конфигурации\n",
            "^- Порядок объекта изменен\n");
        let diff=concat!("- ***Конфигурация.Lab\n- ***Справочник.Demo\n",
            "- Основная форма объекта - Изменено\n- <--Справочник.Demo.Форма.New\n");
        let check=|changes:&str,pending| {
            let raw=format!("{header}{changes}").encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
            brief(&raw,pending,"Lab","Demo","New")
        };
        check("",false).unwrap();
        check(diff,true).unwrap();
        assert!(check("",true).is_err() && check(diff,false).is_err());
        for bad in [diff.replace("New","Sibling"),diff.replace("Lab","Other"),
            format!("{diff}- ***Документ.Other\n"),format!("{diff}{diff}")] {
            assert!(check(&bad,true).is_err());
        }
    }

    #[test]
    fn refuse_unsupported_edit_type_and_existing_default_before_load() {
        let raw=r#"<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.11"><Catalog><Properties><EditType>InDialog</EditType><DefaultObjectForm/></Properties></Catalog></MetaDataObject>"#;
        supported(raw.as_bytes()).unwrap();
        for bad in [raw.replace("InDialog","InList"),raw.replace("2.11","2.20"),
            raw.replace("<DefaultObjectForm/>","<DefaultObjectForm>Old</DefaultObjectForm>")] {
            assert!(supported(bad.as_bytes()).is_err());
        }
    }
}
