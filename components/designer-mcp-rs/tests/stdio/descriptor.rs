use super::*;

const TOOLS:[&str;3]=["prepare_catalog_default_reset","prepare_document_auxiliary_object_form",
    "prepare_materials_section_navigation"];
const STATUS:&str="mixed_package_status";
const KEY:&str="87654321876543218765432187654321";
const MOD:&str="Catalogs/Demo/Ext/ObjectModule.bsl";
const PARENT:&str="Catalogs/Demo.xml";
const UNKNOWN:&str="DESCRIPTOR_PREPARATION_UNKNOWN";

struct Case {dir:PathBuf,profile:Value,args:Value,tool:&'static str}

impl Case {
    fn new(i:usize,v:&str)->Self {
        let dir=env::temp_dir().join(format!("desc-{:032x}",windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir(&dir).unwrap();
        let out=dir.join("out");
        fs::create_dir(&out).unwrap();
        let base=dir.join("saved");
        let src=dir.join("selected");
        let wrap=|data:String|format!(r#"{}<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xr="http://v8.1c.ru/8.3/xcf/readable" version="{v}">{data}</MetaDataObject>"#,"\u{feff}");
        let mut ids=json!({});
        let mut files=json!({});
        let mut selected=json!({});
        let mut pins=json!({});
        let mut args=json!({"requestKey":KEY});
        let all=["Catalog.Demo","Document.Заказ","Document.Receipt","Document.Sale","Report.Test","Subsystem.Demo"];
        let targets=match i {0=>&all[..1],1=>&all[1..2],_=>&all[..]};
        let kind=["CatalogDefaultReset","DocumentAuxiliaryObjectForm","SectionNavigation"][i];
        let put=|root:&PathBuf,files:&mut Value,path:&str,data:&str|{
            let p=root.join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p,data).unwrap();
            files[path]=json!(hash(data.as_bytes()));
        };
        let item=|target:&str|format!(r#"<xr:Item xsi:type="xr:MDObjectRef">{target}</xr:Item>"#);
        for (j,&target) in targets.iter().enumerate() {
            let (ty,leaf)=target.split_once('.').unwrap();
            let stem=format!("{ty}s/{leaf}");
            let path=format!("{stem}.xml");
            let id=format!("aba0000{j}-1111-2222-3333-444444444444");
            ids[target]=json!(id);
            let mut children=String::new();
            if i<2 {
                for (n,(name,class)) in [("Old","Ordinary"),("New","Managed")].iter().enumerate(){
                    let child=format!("cba0000{n}-1111-2222-3333-444444444444");
                    ids[format!("{target}.Form.{name}")]=json!(child);
                    children.push_str(&format!("<Form>{name}</Form>"));
                    put(&base,&mut files,&format!("{stem}/Forms/{name}.xml"),&wrap(format!(
                        r#"<Form uuid="{child}"><Properties><Name>{name}</Name><FormType>{class}</FormType></Properties></Form>"#)));
                    if i==1 && n==1 {
                        args["formName"]=json!(name);
                        args["formUuid"]=json!(child);
                    }
                }
            }
            let default=format!("<DefaultObjectForm>{target}.Form.Old</DefaultObjectForm>");
            let (before,after)=match i {
                0=>(format!("{default}<EditType>InDialog</EditType>"),"<DefaultObjectForm/><EditType>InList</EditType>".to_owned()),
                1=>(format!("{default}<AuxiliaryObjectForm/>"),format!("{default}<AuxiliaryObjectForm>{target}.Form.New</AuxiliaryObjectForm>")),
                _ if j==5=>{
                    let old=format!("{}{}{}",item(all[0]),item("Document.Other"),item(all[1]));
                    (format!("<Content>{old}</Content>"),format!("<Content>{old}{}{}{}</Content>",item(all[2]),item(all[3]),item(all[4])))
                }
                _=>("<UseStandardCommands>false</UseStandardCommands>".into(),"<UseStandardCommands>true</UseStandardCommands>".into()),
            };
            let old=wrap(format!(r#"<{ty} uuid="{id}"><Properties><Name>{leaf}</Name><Comment>keep</Comment>{before}</Properties><ChildObjects>{children}</ChildObjects></{ty}>"#));
            put(&base,&mut files,&path,&old);
            put(&src,&mut selected,&path,&old.replace(&before,&after));
            pins[target]=files[&path].clone();
            if i<2 {
                args["objectName"]=json!(target);
                args["expectedDescriptorSha256"]=files[&path].clone();
            }
            if j==0 {put(&base,&mut files,&format!("{stem}/Ext/ObjectModule.bsl"),"// keep\r\n");}
        }
        if i==2 {args["savedPins"]=pins;}
        let mut profile=json!({"schemaVersion":1,"input":{"kind":kind,"version":v,"targets":targets,
            "ids":ids,"sourceRoot":src,"savedRoot":base,"saved":files,"selected":selected},
            "output":{"directory":out,"changeId":KEY}});
        if i==1 {profile["input"]["form"]=json!("New");}
        Self{dir,profile,args,tool:TOOLS[i]}
    }

    fn command(&self,review:bool)->Command {
        let file=self.dir.join("profile.json");
        let bytes=serde_json::to_vec(&self.profile).unwrap();
        fs::write(&file,&bytes).unwrap();
        let mut cmd=command();
        cmd.arg(if review {"--review-descriptor-change"} else {"--descriptor-change"})
            .arg(file).args(["--sha256",&hash(&bytes)]);
        cmd
    }

    fn change(&mut self,domain:&str,path:&str,old:&str,new:&str){
        let file=self.dir.join(domain).join(path);
        let original=fs::read_to_string(&file).unwrap();
        assert!(original.contains(old));
        let data=original.replace(old,new);
        fs::write(&file,&data).unwrap();
        self.profile["input"][domain][path]=json!(hash(data.as_bytes()));
    }

    fn start(&self,review:bool)->Client{Client::start(&mut self.command(review))}
    fn out(&self)->PathBuf{self.dir.join("out").join(KEY)}
    fn refuse(&self){
        let mut c=self.start(false);
        let r=c.call(self.tool,self.args.clone(),true);
        assert_eq!(r["automaticRetry"],false);
        assert_eq!(r["writeAuthorized"],false);
        c.finish();
        assert_eq!(fs::read_dir(self.dir.join("out")).unwrap().count(),0);
    }
}

impl Drop for Case {
    fn drop(&mut self){fs::remove_dir_all(&self.dir).unwrap();}
}

#[test]
fn three_operations_two_formats_reopen_without_resuming(){
    for v in ["2.11","2.20"] {
        for i in 0..3 {
            let f=Case::new(i,v);
            let mut c=f.start(true);
            let status=json!({"requestKey":KEY});
            assert_eq!(c.call(STATUS,status.clone(),false)["state"],"NotStarted");
            assert_eq!(c.call(f.tool,f.args.clone(),true)["code"],"DESCRIPTOR_NOT_PREPARED");
            c.finish();
            let mut c=f.start(false);
            let mut args=f.args.clone();
            args["force"]=json!(true);
            assert_eq!(c.call(f.tool,args.clone(),true)["code"],"DESCRIPTOR_ARGUMENTS");
            assert!(!f.out().exists());
            let result=c.call(f.tool,f.args.clone(),false);
            assert_eq!(result["inputFiles"],[2,2,7][i]);
            assert_eq!(result["captureObjects"],f.profile["input"]["targets"]);
            assert_eq!(result["baselineVerified"],false);
            assert_eq!(result["configurationWrites"],0);
            assert_eq!(result["fullExports"],0);
            assert_eq!(result["databaseApplied"],false);
            assert_eq!(result["writeAuthorized"],false);
            assert_eq!(result["captureAuthorized"],false);
            assert_eq!(c.call(f.tool,args,true)["code"],"REQUEST_KEY_CONFLICT");
            c.finish();
            for entry in result["payload"].as_array().unwrap(){
                let rel=entry["path"].as_str().unwrap();
                assert!(!rel.contains("/Forms/"));
                let domain=if rel.ends_with(".bsl") {"saved"} else {"selected"};
                assert_eq!(fs::read(f.out().join("source").join(rel)).unwrap(),
                    fs::read(f.dir.join(domain).join(rel)).unwrap());
            }
            let mut c=f.start(true);
            let reviewed=c.call(STATUS,status,false);
            assert_eq!(reviewed["status"],"verified");
            assert_eq!(reviewed["bundleSha256"],result["fingerprint"]);
            c.finish();
        }
    }
}

#[test]
fn pinned_proposal_cannot_smuggle_another_edit(){
    for (i,path,old,new) in [
        (0,PARENT,"keep","extra"),
        (0,PARENT,"<EditType>","<EditType>InList</EditType><EditType>"),
        (1,"Documents/Заказ.xml","Form.Old","Form.New"),
        (2,"Subsystems/Demo.xml","Document.Other","Document.Unplanned"),
        (2,"Subsystems/Demo.xml","8.3/xcf/readable","8.3/other"),
        (2,"Documents/Sale.xml","true","false"),
    ]{
        let mut f=Case::new(i,"2.20");
        f.change("selected",path,old,new);
        f.refuse();
    }
}

#[test]
fn form_types_parent_identity_and_exact_inventory_are_required(){
    for (leaf,old,new) in [("New","Managed","Ordinary"),("Old","Ordinary","Managed"),
        ("Old","cba00000","aaa00000")] {
        let mut f=Case::new(1,"2.11");
        f.change("saved",&format!("Documents/Заказ/Forms/{leaf}.xml"),old,new);
        f.refuse();
    }
    let mut f=Case::new(0,"2.11");
    f.change("selected",PARENT,"aba00000","abc00000");
    f.refuse();
    let f=Case::new(0,"2.11");
    fs::create_dir(f.dir.join("saved/Unexpected")).unwrap();
    f.refuse();
    let f=Case::new(0,"2.11");
    fs::hard_link(f.dir.join("saved").join(MOD),f.dir.join("alias")).unwrap();
    f.refuse();
    let f=Case::new(0,"2.11");
    fs::write(f.dir.join("selected").join(PARENT),"drift").unwrap();
    f.refuse();
}

#[test]
fn incomplete_or_modified_output_is_never_repaired(){
    for mode in 0..4 {
        let f=Case::new(0,"2.11");
        if mode!=0 {
            let mut c=f.start(false);
            c.call(f.tool,f.args.clone(),false);
            c.finish();
        }
        let intent=f.dir.join("out").join(format!("{KEY}.intent"));
        let module=f.out().join("source").join(MOD);
        match mode {
            0=>fs::write(&intent,"partial").unwrap(),
            1=>fs::write(&module,"changed").unwrap(),
            2=>fs::remove_file(&intent).unwrap(),
            _=>fs::create_dir(f.out().join("source/extra")).unwrap(),
        }
        let mut c=f.start(false);
        assert_eq!(c.call(STATUS,json!({"requestKey":KEY}),true)["code"],UNKNOWN);
        assert_eq!(c.call(f.tool,f.args.clone(),true)["state"],"NeedsReview");
        c.finish();
        if mode==0 {assert!(!f.out().exists());}
        if mode==1 {assert_eq!(fs::read_to_string(module).unwrap(),"changed");}
        if mode==2 {assert!(!intent.exists());}
    }
}

#[test]
fn invalid_authorities_and_unsafe_paths_refused_on_open(){
    for mode in 0..6 {
        let mut f=Case::new(0,"2.11");
        match mode {
            0=>f.profile["native"]=Value::Null,
            1=>f.profile["input"]["saved"]["../unsafe.xml"]=json!("a".repeat(64)),
            2=>f.profile["input"]["saved"]["Catalogs/Demo/Ext/NUL.xml"]=json!("a".repeat(64)),
            3=>f.profile["input"]["ids"]["Catalog.Demo.Form.New"]=f.profile["input"]["ids"]["Catalog.Demo"].clone(),
            4=>f.profile["input"]["sourceRoot"]=f.profile["input"]["savedRoot"].clone(),
            _=>f.profile["native"]=json!({"root":f.dir,"ownerSha256":"a".repeat(64),
                "ownerBirth":"a".repeat(16),"platformExe":f.dir.join("unknown.exe"),"databaseId":[1,2]}),
        }
        assert!(!f.command(false).output().unwrap().status.success());
        assert_eq!(fs::read_dir(f.dir.join("out")).unwrap().count(),0);
    }
}
