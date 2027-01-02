//! Optional single scoped read of an explicitly owned training FileDB.
use super::*;
use crate::{
    owner::Process,
    profile::{bounded,single_file,with_held},
    session::{after,database_id,environment,launch_in,persist_bytes},
};
use std::{fs::OpenOptions,os::windows::{fs::OpenOptionsExt,io::{AsRawHandle,IntoRawHandle}}};
use windows_sys::Win32::{
    Foundation::CloseHandle,Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
    System::Threading::{GetExitCodeProcess,WaitForSingleObject},
};

const OWNER:&str="DESCRIPTOR_OWNER";

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(super) struct Grant {
    root:PathBuf,
    owner_sha256:String,
    owner_birth:String,
    platform_exe:PathBuf,
    database_id:[u64;2],
}

impl Grant {
    pub(super) fn validate(&self,r:&Reader)->Check<()> {
        let stage=match r.input.kind {
            Kind::Boolean=>return Err("BOOLEAN_PROFILE"),
            Kind::CatalogDefaultReset=>"catalog",
            Kind::DocumentAuxiliaryObjectForm=>"document",
            Kind::SectionNavigation=>"materials",
            Kind::DocumentTabularSection=>"tabular",
        };
        self.paths(stage,&r.path,&r.input.saved_root,&r.input.source_root,&r.input.version,&r.out)
    }

    pub(super) fn paths(&self,stage:&str,path:&Path,saved:&Path,source:&Path,version:&str,out:&output::Destination)->Check<()> {
        let root=&self.root;
        local(root)?;
        need(root.parent().and_then(Path::file_name).is_some_and(|s|s=="descriptor-acceptance")
            && root.file_name().and_then(|s|s.to_str()).is_some_and(|s|hex(s,32))
            && path==root.join(format!("{stage}-profile.json"))
            && saved==root.join(stage) && version=="2.11"
            && source==root.join(format!("{stage}-selected"))
            && out.manifest_path()==root.join(format!("{stage}-out")).join(&out.change).join("bundle.json")
            && hex(&self.owner_sha256,64) && hex(&self.owner_birth,16)
            && !self.database_id.contains(&0),OWNER)
    }

    pub(super) fn slot(&self,r:&Reader)->PathBuf {
        self.read_slot(&r.out)
    }

    pub(super) fn read_slot(&self,out:&output::Destination)->PathBuf {
        self.root.join(format!("read-{}",out.change))
    }

    fn inspect(&self,live:&Process)->Check<()>{
        live.verify()?;
        need(!exists(&self.root.join("repository"))?,OWNER)?;
        let db=self.root.join("database/1Cv8.1CD");
        local(&db)?;
        let f=OpenOptions::new().read(true).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&db).map_err(|_|"DESCRIPTOR_BUSY")?;
        single_file(&f)?;
        with_held(f,|file|{
            need(database_id(file)?==self.database_id,OWNER)?;
            Ok(Value::Null)
        }).map(|_|())
    }

    fn launch(&self,dir:&Path,live:&Process,held:&mut Vec<File>)->Check<()> {
        environment::check_private()?;
        let image=crate::platform::pilot_image(&self.platform_exe)?;
        locked(&self.platform_exe,&sha256(&image),image.len() as u64,held)?;
        held.push(directory(&self.root.join("database"))?);
        for name in ["temp","local","roaming","snapshot"] {
            let path=dir.join(name);
            fs::create_dir(&path).map_err(|_|UNKNOWN)?;
            held.push(directory(&path)?);
        }
        let arg=|file:PathBuf|file.to_str().map(str::to_owned).ok_or(OWNER);
        let args=vec!["DESIGNER".into(),"/F".into(),arg(self.root.join("database"))?,
            "/DumpConfigToFiles".into(),arg(dir.join("snapshot"))?,"-Format".into(),"Hierarchical".into(),
            "-ListFile".into(),arg(dir.join("list.txt"))?,"/UseHwLicenses+".into(),
            "/DisableStartupDialogs".into(),"/DisableStartupMessages".into(),
            "/DisableUnrecoverableErrorMessage".into(),"/Out".into(),arg(dir.join("read.private.log"))?];
        need(!exists(&dir.join("read.private.log"))?,UNKNOWN)?;
        self.inspect(live)?;
        let (child,pid,birth)=launch_in(&self.platform_exe,dir,&args,Some(dir))?;
        let info=json!({"pid":pid,"birth":birth,"phase":"read"});
        let data=serde_json::to_vec(&info).map_err(|_|UNKNOWN)?;
        let pin=persist_bytes(&dir.join("process.json"),&data)?;
        locked(&dir.join("process.json"),&pin,LIMIT,held)?;
        let _owned=Process::open(pid,&birth,Some(&self.platform_exe))?;
        let mut code=0;
        // SAFETY: this is the owned handle returned for this one read.
        let known=unsafe{WaitForSingleObject(child.as_raw_handle(),180000)==0
            && GetExitCodeProcess(child.as_raw_handle(),&mut code)!=0};
        // SAFETY: consume the owned handle exactly once, including on timeout.
        let closed=unsafe{CloseHandle(child.into_raw_handle())}!=0;
        need(known && closed && code==0,UNKNOWN)?;
        after::gone(&info)?;
        self.inspect(live)
    }

    pub(super) fn verify(&self,r:&Reader,selectors:&[String],intent:&str,claimed:bool,
        held:&mut Vec<File>)->Check<Value>{
        self.read_selected(&r.out,&r.input.saved,selectors,intent,claimed,held)
    }

    pub(super) fn read_selected(&self,out:&output::Destination,saved:&Hashes,selectors:&[String],
        intent:&str,claimed:bool,held:&mut Vec<File>)->Check<Value>{
        let dir=self.read_slot(out);
        let owner:Value=serde_json::from_slice(&locked(&self.root.join("owner.json"),
            &self.owner_sha256,LIMIT,held)?).map_err(|_|OWNER)?;
        let pid=owner["owner"].as_u64().and_then(|v|u32::try_from(v).ok()).ok_or(OWNER)?;
        need(owner["birth"]==self.owner_birth && owner["artificial"]==true
            && owner["root"]==json!(self.root) && owner["image"]==crate::profile::PLATFORM,OWNER)?;
        if !claimed {fs::create_dir(&dir).map_err(|_|UNKNOWN)?;}
        held.push(directory(&dir)?);
        let record=|key:&str,data:&[u8],held:&mut Vec<File>|->Check<String>{
            let path=dir.join(key);
            if !claimed {persist_bytes(&path,data)?;}
            let hash=sha256(data);
            locked(&path,&hash,LIMIT,held)?;
            Ok(hash)
        };
        let list=format!("\u{feff}{}\n",selectors.join("\n"));
        let list_pin=record("list.txt",list.as_bytes(),held)?;
        if !claimed {
            let live=Process::open(pid,&self.owner_birth,None).map_err(|_|OWNER)?;
            self.launch(&dir,&live,held)?;
        }
        let process=dir.join("process.json");
        let pin=sha256(&bounded(&process,LIMIT)?);
        locked(&process,&pin,LIMIT,held)?;
        load_exact(&dir.join("snapshot"),saved,held)?;
        inventory(&dir.join("snapshot"),saved,held)?;
        let receipt=json!({"intent":intent,"listSha256":list_pin,"processSha256":pin,
            "exitCode":0,"closed":true,"saved":saved,"fullExports":0,"configurationWrites":0});
        let data=serde_json::to_vec(&receipt).map_err(|_|UNKNOWN)?;
        Ok(json!(record("verified.json",&data,held)?))
    }
}
