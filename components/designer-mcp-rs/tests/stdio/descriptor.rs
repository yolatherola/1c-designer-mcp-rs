use super::*;

const APPLY:&str="apply_mixed_package";
const FINISH:&str="finish_loaded_descriptor_change";
const OP:&str="operation_status";
const REQUEST:&str="10000000000000000000000000000001";

struct Application {
    _fixture:Case,
    root:PathBuf,
    grant:Value,
    args:Value,
}

impl Application {
    fn new(index:usize,split:bool)->Self {
        let mut f=if index==3 {tabular("2.11",false)} else {Case::new(index,"2.11")};
        let stage=["catalog","document","materials","tabular"][index];
        let root=f.dir.join("descriptor-application").join(KEY);
        let base=root.join("mcp");
        fs::create_dir_all(&base).unwrap();
        for dir in ["database","repository","peer"] {fs::create_dir(root.join(dir)).unwrap();}
        fs::write(root.join("apply-owner.json"),"{}").unwrap();
        let saved=base.join(stage);
        let source=base.join(format!("{stage}-selected"));
        let out=base.join(format!("{stage}-out"));
        for (dir,path) in [("saved",&saved),("selected",&source),("out",&out)] {
            fs::rename(f.dir.join(dir),path).unwrap();
        }
        f.profile["input"]["savedRoot"]=json!(saved);
        f.profile["input"]["sourceRoot"]=json!(source);
        f.profile["output"]["directory"]=json!(out);
        let mut prep=f.start(false);
        let result=prep.call(f.tool,f.args.clone(),false);
        prep.finish();
        let data=fs::read(f.dir.join("profile.json")).unwrap();
        fs::write(base.join(format!("{stage}-profile.json")),&data).unwrap();
        let mut captures=json!({"Document.Peer":"a".repeat(64)});
        let mut baseline=json!({});
        for (name,id) in f.profile["input"]["ids"].as_object().unwrap(){
            let id=id.as_str().unwrap();
            captures[name]=json!("b".repeat(64));
            baseline[id]=json!("c".repeat(64));
            if name.contains(".Form.") || index!=3 && f.profile["input"]["targets"][0]==*name {
                baseline[format!("{id}.0")]=json!("d".repeat(64));
            }
        }
        let grant=json!({"root":root,"ownerSha256":hash(b"{}"),"ownerBirth":"e".repeat(16),
            "platformExe":root.join("missing.exe"),"operationId":REQUEST,"configuration":"Demo",
            "rootUuid":"00112233-0000-1111-2222-333344445555","stage":stage,"neighbor":"Document.Peer",
            "neighborUuid":"11002233-0000-1111-2222-333344445555","actors":["a".repeat(64),"b".repeat(64)],
            "captures":captures,"baseline":baseline,"profileSha256":hash(&data),"bundleSha256":result["fingerprint"],
            "files":[[1,2],[1,3],[1,4]],"allowLoad":true,"allowUpdate":true,"loadOnly":split});
        let args=json!({"requestKey":REQUEST,"fingerprint":result["fingerprint"],"candidateId":KEY,
            "confirmedDeployPermission":true,"confirmedOrdinaryMaintenanceWindow":true,"confirmedUpdatePermission":!split});
        Self{_fixture:f,root,grant,args}
    }

    fn command(&self,review:bool)->Command{
        let file=self.root.join("grant.json");
        let bytes=serde_json::to_vec(&self.grant).unwrap();
        fs::write(&file,&bytes).unwrap();
        let mut cmd=command();
        cmd.arg(if review {"--review-descriptor-application"}else{"--apply-descriptor-change"})
            .arg(file).args(["--sha256",&hash(&bytes)]);
        cmd
    }

    fn start(&self,review:bool)->Client{Client::start(&mut self.command(review))}
}

#[test]
fn same_bundle_in_both_profiles_refuses_missing_owner_and_detects_tampering(){
    for index in 0..3 {
        let a=Application::new(index,index==0);
        let mut c=a.start(false);
        // Only a valid package can reach the owner check. This fixture has no owner.
        assert_eq!(c.call(APPLY,a.args.clone(),true)["code"],"DESCRIPTOR_OWNER");
        assert_eq!(c.call(STATUS,json!({"requestKey":REQUEST}),false)["state"],"NotStarted");
        c.finish();
        let file=a.root.join("mcp").join(format!("{}-out",a.grant["stage"].as_str().unwrap())).join(KEY).join("bundle.json");
        fs::write(file,b"{}").unwrap();
        let mut c=a.start(false);
        assert_eq!(c.call(APPLY,a.args.clone(),true)["code"],"DESCRIPTOR_CANDIDATE_DRIFT");
        c.finish();
        assert!(!a.root.join("descriptor-load.intent").exists());
    }
}

#[test]
fn load_and_update_are_distinct_and_review_has_no_commands_for_writing(){
    for split in [true,false]{
        let a=Application::new(0,split);
        for review in [true,false] {
            let mut c=a.start(review);
            let listed=c.rpc("tools/list",json!({}));
            let tools=listed["result"]["tools"].as_array().unwrap();
            for name in [OP,STATUS,APPLY,FINISH] {
                let found=tools.iter().find(|t|t["name"]==name);
                let read=matches!(name,STATUS|OP);
                assert_eq!(found.is_some(),read || !review && (name==APPLY || split));
                if let Some(t)=found {
                    assert_eq!(t["annotations"]["readOnlyHint"],read);
                    assert_eq!(t["annotations"]["destructiveHint"],!read);
                }
            }
            if !review {
                for (field,val) in [("force",json!(true)),("confirmedDeployPermission",json!(false)),
                    ("confirmedUpdatePermission",json!(split)),("confirmedOrdinaryMaintenanceWindow",json!(false)),
                    ("candidateId",json!(REQUEST)),("fingerprint",json!("f".repeat(64)))] {
                    let mut args=a.args.clone();
                    args[field]=val;
                    assert_eq!(c.call(APPLY,args,true)["code"],"DESCRIPTOR_PERMISSION");
                }
                if split {
                    let args=json!({"requestKey":REQUEST,"loadedReceipt":"f".repeat(64),"confirmedUpdatePermission":true});
                    assert_eq!(c.call(FINISH,args,true)["code"],"DESCRIPTOR_PERMISSION");
                }
            }
            c.finish();
            assert!(!a.root.join("descriptor-load.intent").exists());
        }
    }
}

#[test]
fn interrupted_journal_never_becomes_a_new_operation(){
    for name in ["descriptor-load.intent","descriptor-load.receipt","descriptor-load"]{
        let a=Application::new(0,false);
        let slot=a.root.join(name);
        if name=="descriptor-load"{fs::create_dir(&slot).unwrap();}else{fs::write(&slot,"partial").unwrap();}
        for review in [true,false] {
            let mut c=a.start(review);
            let row=c.call(OP,json!({"operationId":REQUEST}),true);
            assert_eq!(row["state"],"Unknown");
            assert_eq!(row["automaticRetry"],false);
            if !review {assert_eq!(c.call(APPLY,a.args.clone(),true),row);}
            c.finish();
        }
        if name=="descriptor-load"{assert_eq!(fs::read_dir(slot).unwrap().count(),0);}
        else {assert_eq!(fs::read_to_string(slot).unwrap(),"partial");}
    }
}

#[test]
fn authority_is_bound_to_the_exact_objects_and_files(){
    for i in 0..6 {
        let mut a=Application::new(0,false);
        match i {
            0=>a.grant["allowLoad"]=json!(false),
            1=>a.grant["allowUpdate"]=json!(false),
            2=>a.grant["captures"]["Report.Extra"]=json!("0".repeat(64)),
            3=>a.grant["neighborUuid"]=a.grant["rootUuid"].clone(),
            4=>a.grant["files"][0]=a.grant["files"][1].clone(),
            _=>a.grant["baseline"]["Extra"]=json!("0".repeat(64)),
        }
        assert!(!a.command(false).output().unwrap().status.success());
    }
}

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

const CAPTURE:&str="capture_repository_object";
const REQUIRE:&str="capture_requirements";

impl Application {
    fn capture(&self,review:bool)->Command {
        let path=self.root.join("capture.json");
        let mut grant=self.grant.clone();
        grant["allowCapture"]=json!(true);
        grant["allowLoad"]=json!(false);
        grant["allowUpdate"]=json!(false);
        let bytes=serde_json::to_vec(&grant).unwrap();
        fs::write(&path,&bytes).unwrap();
        let mut cmd=command();
        cmd.arg(if review {"--review-descriptor-capture"}else{"--capture-descriptor-change"})
            .arg(path).args(["--sha256",&hash(&bytes)]);
        cmd
    }

    fn lock_args(&self)->Value {
        json!({"requestKey":REQUEST,"candidateId":KEY,"fingerprint":self.grant["bundleSha256"],
            "objects":self._fixture.profile["input"]["targets"],"confirmedCapturePermission":true})
    }
}

#[test]
fn capture_is_an_exact_independent_permission() {
    for index in 0..3 {
        let a=Application::new(index,false);
        for review in [false,true] {
            let mut c=Client::start(&mut a.capture(review));
            let tools=c.rpc("tools/list",json!({}));
            for name in [CAPTURE,REQUIRE,APPLY,FINISH,OP,STATUS] {
                let tool=tools["result"]["tools"].as_array().unwrap().iter().find(|t|t["name"]==name);
                assert_eq!(tool.is_some(),matches!(name,OP|STATUS) || !review && matches!(name,CAPTURE|REQUIRE),"{name}");
                if let Some(t)=tool {
                    assert_eq!(t["annotations"]["readOnlyHint"],name!=CAPTURE);
                    assert_eq!(t["annotations"]["destructiveHint"],name==CAPTURE);
                }
            }
            if !review {
                let mut extra=a.lock_args()["objects"].clone();
                extra.as_array_mut().unwrap().push(json!("Document.Peer"));
                for (key,value) in [("objects",extra),("objects",json!([])),("recursive",json!(true)),
                    ("confirmedCapturePermission",json!(false)),("force",json!(false)),("confirmedDeployPermission",json!(true)),
                    ("candidateId",json!(REQUEST)),("requestKey",json!(KEY)),("fingerprint",json!("f".repeat(64)))] {
                    let mut args=a.lock_args();
                    args[key]=value;
                    assert_eq!(c.call(CAPTURE,args,true)["code"],"DESCRIPTOR_PERMISSION");
                }
                let check=json!({"candidateId":KEY,"fingerprint":a.grant["bundleSha256"]});
                assert_eq!(c.call(REQUIRE,check,true)["code"],"DESCRIPTOR_OWNER");
                assert_eq!(c.call(CAPTURE,a.lock_args(),true)["code"],"DESCRIPTOR_OWNER");
            }
            assert_eq!(c.call(OP,json!({"operationId":REQUEST}),false)["state"],"NotStarted");
            c.finish();
            assert!(!a.root.join("descriptor-capture.intent").exists());
        }
    }
}

#[test]
fn lost_capture_intent_or_missing_receipt_never_allows_replay() {
    for file in ["descriptor-capture.intent","descriptor-capture.receipt","descriptor-capture"] {
        let a=Application::new(1,false);
        let slot=a.root.join(file);
        if file=="descriptor-capture" {fs::create_dir(&slot).unwrap();} else {fs::write(&slot,"partial").unwrap();}
        for review in [true,false] {
            let mut c=Client::start(&mut a.capture(review));
            let row=c.call(OP,json!({"operationId":REQUEST}),true);
            assert_eq!(row["state"],"Unknown");
            assert_eq!(row["automaticRetry"],false);
            if !review {assert_eq!(c.call(CAPTURE,a.lock_args(),true),row);}
            c.finish();
        }
        assert!(!a.root.join("descriptor-load.intent").exists());
    }
}

#[test]
fn mixed_capture_and_application_grants_are_rejected() {
    let a=Application::new(0,true);
    assert!(!a.capture(false).output().unwrap().status.success());
    let mut a=Application::new(1,false);
    a.grant["allowCapture"]=json!(true);
    assert!(!a.command(false).output().unwrap().status.success());
    a.grant["captureReceipt"]=json!("f".repeat(64));
    assert!(!a.capture(true).output().unwrap().status.success());
}

const TABULAR:&str="prepare_document_tabular_section";
const DEPLOY_SECTION:&str="apply_document_tabular_section";
const DOC:&str="Documents/Заказ.xml";
const CAT:&str="Catalogs/Товары.xml";

fn tabular(version:&str,existing:bool)->Case {
    let dir=env::temp_dir().join(format!("section-{:032x}",windows::core::GUID::new().unwrap().to_u128()));
    fs::create_dir(&dir).unwrap();
    let saved=dir.join("saved");
    for d in ["selected","out","saved","saved/Documents","saved/Catalogs"] {
        fs::create_dir(dir.join(d)).unwrap();
    }
    let doc="aba00000-1111-2222-3333-444444444444";
    let cat="cba00000-1111-2222-3333-444444444444";
    let children=if existing {
        "<ChildObjects><TabularSection><Properties><Name>Old</Name></Properties><ChildObjects/></TabularSection></ChildObjects>"
    } else {"<ChildObjects/>"};
    let head=format!(r#"{}<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xr="http://v8.1c.ru/8.3/xcf/readable" xmlns:cfg="http://v8.1c.ru/8.1/data/enterprise/current-config" xmlns:v8="http://v8.1c.ru/8.1/data/core" version="{version}">"#,"\u{feff}");
    let sheet=format!("{head}\r\n<Document uuid=\"{doc}\"><Properties><Name>Заказ</Name></Properties>{children}</Document></MetaDataObject>");
    let reference=format!("{head}<Catalog uuid=\"{cat}\"><Properties><Name>Товары</Name></Properties><ChildObjects/></Catalog></MetaDataObject>");
    fs::write(saved.join(DOC),&sheet).unwrap();
    fs::write(saved.join(CAT),&reference).unwrap();
    let profile=json!({"schemaVersion":1,"output":{"directory":dir.join("out"),"changeId":KEY},
        "input":{"kind":"DocumentTabularSection","version":version,"targets":["Document.Заказ"],
            "ids":{"Document.Заказ":doc,"Catalog.Товары":cat},"selected":{},
            "saved":{(DOC):hash(sheet.as_bytes()),(CAT):hash(reference.as_bytes())},
            "sourceRoot":dir.join("selected"),"savedRoot":saved,
            "tabular":{"catalog":"Catalog.Товары","sectionName":"Строки","fieldName":"Товар"}}});
    let args=json!({"requestKey":KEY,"objectUuid":doc,"catalogUuid":cat,"sectionName":"Строки","fieldName":"Товар"});
    Case{dir,profile,args,tool:TABULAR}
}

#[test]
fn section_preserves_existing_nodes_and_has_one_write_target(){
    for version in ["2.11","2.20"] {
        for existing in [false,true] {
            let f=tabular(version,existing);
            let mut c=f.start(false);
            let result=c.call(TABULAR,f.args.clone(),false);
            c.finish();
            assert_eq!(result["captureObjects"],json!(["Document.Заказ"]));
            assert_eq!(result["sourceFiles"],json!([DOC]));
            assert_eq!(result["referencePaths"],json!([CAT]));
            assert_eq!(result["inputFiles"],1);
            assert_eq!(result["planId"],KEY);
            let root=f.out().join("source");
            assert!(!root.join(CAT).exists());
            let xml=fs::read_to_string(root.join(DOC)).unwrap();
            assert!(xml.starts_with('\u{feff}') && !xml.replace("\r\n","").contains('\n'));
            assert_eq!(xml.matches("<TabularSection").count(),if existing {2}else{1});
            assert_eq!(xml.contains("<Name>Old</Name>"),existing);
            assert_eq!(xml.matches("<Attribute ").count(),1);
            assert!(xml.contains("<v8:Type>cfg:CatalogRef.Товары</v8:Type>"));
            assert_eq!(xml.contains("<Indexing>DontIndex</Indexing>"),version=="2.11");
            let added=&result["added"];
            let mut ids=added["generatedTypeIds"].as_array().unwrap().clone();
            ids.extend([added["sectionUuid"].clone(),added["fieldUuid"].clone()]);
            assert_eq!(ids.len(),6);
            for id in ids {assert_eq!(xml.matches(id.as_str().unwrap()).count(),1);}
            let mut review=f.start(true);
            let row=review.call(STATUS,json!({"requestKey":KEY}),false);
            assert_eq!(row["added"],result["added"]);
            assert_eq!(row["fingerprint"],result["fingerprint"]);
            review.finish();
        }
    }
}

#[test]
fn section_rejects_stale_references_and_name_conflicts(){
    for i in 0..6 {
        let mut f=tabular("2.11",true);
        match i {
            0=>fs::write(f.dir.join("saved").join(CAT),"changed").unwrap(),
            1=>f.change("saved",DOC,"Old","сТрОкИ"),
            2=>f.change("saved",CAT,"Товары","Другой"),
            3=>f.change("saved",DOC,"8.1/data/enterprise/current-config","8.1/data/other"),
            4=>fs::write(f.dir.join("selected/extra.xml"),"extra").unwrap(),
            _=>f.change("saved",DOC,"aba00000","aaa00000"),
        }
        f.refuse();
    }
    for (name,value) in [("fieldName","СсЫлка"),("fieldName","REF"),("fieldName","НомерСтроки"),
        ("fieldName","lineNumber"),("sectionName","Дата"),("sectionName","Number")] {
        let mut f=tabular("2.11",true);
        f.profile["input"]["tabular"][name]=json!(value);
        assert!(!f.command(false).output().unwrap().status.success());
        assert!(!f.out().exists());
    }
    for i in 0..5 {
        let mut f=tabular("2.11",false);
        match i {
            0=>f.profile["input"]["tabular"]["sectionName"]=json!("bad.name"),
            1=>f.profile["input"]["tabular"]["fieldName"]=json!("1Wrong"),
            2=>f.profile["input"]["targets"]=json!(["Document.Заказ","Catalog.Товары"]),
            3=>f.profile["input"]["tabular"]["catalog"]=json!("Catalog.Other"),
            _=>f.profile["input"]["selected"]=f.profile["input"]["saved"].clone(),
        }
        assert!(!f.command(false).output().unwrap().status.success());
    }
}

#[test]
fn section_cannot_load_the_catalog_or_bypass_approval(){
    for split in [true,false] {
        let a=Application::new(3,split);
        let mut c=a.start(false);
        let names=c.rpc("tools/list",json!({}));
        let list=names["result"]["tools"].as_array().unwrap();
        assert!(!list.iter().any(|t|t["name"]==APPLY));
        let tool=list.iter().find(|t|t["name"]==DEPLOY_SECTION).unwrap();
        assert_eq!(tool["annotations"]["destructiveHint"],true);
        let mut req=a.args.clone();
        let id=req.as_object_mut().unwrap().remove("candidateId").unwrap();
        req["planId"]=id;
        for (field,val) in [("writePaths",json!([DOC,CAT])),("confirmedUpdatePermission",json!(split)),
            ("planId",json!(REQUEST)),("confirmedDeployPermission",json!(false)),("force",json!(true))] {
            let mut bad=req.clone();
            bad[field]=val;
            assert_eq!(c.call(DEPLOY_SECTION,bad,true)["code"],"DESCRIPTOR_PERMISSION");
        }
        assert_eq!(c.call(DEPLOY_SECTION,req,true)["code"],"DESCRIPTOR_OWNER");
        c.finish();
        assert!(!a.root.join("descriptor-load.intent").exists());
    }
}
