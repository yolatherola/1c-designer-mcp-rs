use super::*;

const PREPARE:&str="prepare_boolean_constant_from_plan";
const OP:&str="operation_status";
const KEY:&str="87654321876543218765432187654321";
const PLAN:&str="10000000000000000000000000000001";
const ROOT:&str="Configuration.xml";
const NEW:&str="Constants/Flag.xml";

fn id(n:u32)->String {format!("00000000-1111-2222-3333-{n:012}")}
fn rights(name:&str)->String {format!("Roles/{name}/Ext/Rights.xml")}

struct Case {dir:PathBuf,profile:Value,policy:Value,plan:Value}

impl Case {
    fn new(v:&str)->Self {
        let dir=env::temp_dir().join(format!("bool-{:032x}",windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir(&dir).unwrap();
        fs::create_dir(dir.join("out")).unwrap();
        let base=dir.join("saved");
        let src=dir.join("local");
        let wrap=|data:String|format!(r#"<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:xr="http://v8.1c.ru/8.3/xcf/readable" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:v8="http://v8.1c.ru/8.1/data/core" version="{v}">{data}</MetaDataObject>"#);
        let mut policy=json!({"schemaVersion":1,"configuration":"Demo","configurationUuid":id(1),"roles":[]});
        let mut saved=json!({});
        let mut selected=json!({});
        let put=|root:&PathBuf,files:&mut Value,path:&str,data:&str|{
            let p=root.join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p,data).unwrap();
            files[path]=json!(hash(data.as_bytes()));
        };
        let mut children=String::new();
        for (i,(name,access,auto)) in [("Viewer","ReadOnly",true),("Writer","ReadWrite",false),("Admin","Exempt",true)].into_iter().enumerate() {
            let uid=id(2+i as u32);
            children.push_str(&format!("<Role>{name}</Role>"));
            policy["roles"].as_array_mut().unwrap().push(json!({"name":name,"uuid":uid,"access":access,"autoGrant":auto}));
            let desc=wrap(format!(r#"<Role uuid="{uid}"><Properties><Name>{name}</Name></Properties></Role>"#));
            let grant=format!(r#"<Rights xmlns="http://v8.1c.ru/8.2/roles" version="{v}"><setForNewObjects>{auto}</setForNewObjects><object><name>Constant.Existing</name></object></Rights>"#);
            for (root,map) in [(&base,&mut saved),(&src,&mut selected)] {
                put(root,map,&format!("Roles/{name}.xml"),&desc);
                put(root,map,&rights(name),&grant);
            }
        }
        let root=wrap(format!(r#"<Configuration uuid="{}"><Properties><Name>Demo</Name></Properties><ChildObjects>{children}<Constant>Existing</Constant></ChildObjects></Configuration>"#,id(1)));
        put(&base,&mut saved,ROOT,&root);
        put(&src,&mut selected,ROOT,&root.replace("</ChildObjects>","<Constant>Flag</Constant></ChildObjects>"));
        let mut types=String::new();
        for (i,key) in ["Manager","ValueManager","ValueKey"].into_iter().enumerate(){
            let n=10+2*i as u32;
            types.push_str(&format!(r#"<xr:GeneratedType name="Constant{key}.Flag" category="{key}"><xr:TypeId>{}</xr:TypeId><xr:ValueId>{}</xr:ValueId></xr:GeneratedType>"#,id(n),id(n+1)));
        }
        let descriptor=wrap(format!(r#"<Constant uuid="{}"><InternalInfo>{types}</InternalInfo><Properties><Name>Flag</Name><Type><v8:Type>xs:boolean</v8:Type></Type></Properties></Constant>"#,id(9)));
        put(&src,&mut selected,NEW,&descriptor);
        let plan=json!({"complete":false,"unsupportedChanges":[],"renamedChanges":[],"deletedChanges":[],
            "authorizationsGranted":[],"manifestDeclarationsAreNotAuthorizations":true,"lockCandidates":["Configuration"],
            "inputChanges":[{"path":ROOT,"status":"M"},{"path":NEW,"status":"A"}],
            "manifests":[{"repositoryObjects":["Configuration"],"requiresRepositoryConnection":true,
                "allowRootConfigurationChanges":true,"targetPatterns":["Configuration","Constant.Flag"],
                "sourceFiles":[NEW,ROOT],"changedFiles":[ROOT,NEW],"updateMode":"ordinary",
                "newTopLevelObjects":["Constant.Flag"],"newTopLevelDumpObjects":["Constant.Flag"]}]});
        let profile=json!({"schemaVersion":1,"version":v,"constantName":"Flag","constantUuid":id(9),
            "planOperationId":PLAN,"saved":saved,"savedRoot":base,"selected":selected,"sourceRoot":src,
            "output":{"changeId":KEY,"directory":dir.join("out")}});
        Self{dir,policy,plan,profile}
    }

    fn change(&mut self,domain:&str,path:&str,old:&str,new:&str){
        let key=if domain=="saved" {"saved"} else {"selected"};
        let file=self.dir.join(domain).join(path);
        let bytes=fs::read_to_string(&file).unwrap();
        assert!(bytes.contains(old));
        let changed=bytes.replace(old,new);
        fs::write(&file,&changed).unwrap();
        self.profile[key][path]=json!(hash(changed.as_bytes()));
    }

    fn command(&mut self,review:bool)->Command{
        let policy=serde_json::to_vec(&self.policy).unwrap();
        fs::write(self.dir.join("boolean-policy.json"),&policy).unwrap();
        let mut plan=serde_json::to_vec(&self.plan).unwrap();
        fs::write(self.dir.join("plan.json"),&plan).unwrap();
        self.profile["planSha256"]=json!(hash(&plan));
        for file in [ROOT,NEW] {
            plan.extend_from_slice(format!("\0{file}\0").as_bytes());
            plan.extend(fs::read(self.dir.join("local").join(file)).unwrap());
        }
        self.profile["fingerprint"]=json!(hash(&plan));
        let bytes=serde_json::to_vec(&self.profile).unwrap();
        let p=self.dir.join("profile.json");
        fs::write(&p,&bytes).unwrap();
        let mut cmd=command();
        cmd.arg(if review {"--review-boolean-constant"} else {"--boolean-constant-plan"})
            .arg(p).args(["--sha256",&hash(&bytes),"--policy-sha256",&hash(&policy)]);
        cmd
    }

    fn args(&self)->Value {
        json!({"requestKey":KEY,"planOperationId":PLAN,"fingerprint":self.profile["fingerprint"]})
    }
    fn out(&self)->PathBuf {self.dir.join("out").join(KEY)}
    fn reject(&mut self){
        let mut client=Client::start(&mut self.command(false));
        let result=client.call(PREPARE,self.args(),true);
        assert_eq!(result["state"],"Failed");
        assert_eq!(result["writeAuthorized"],false);
        client.finish();
        assert_eq!(fs::read_dir(self.dir.join("out")).unwrap().count(),0);
    }
}

impl Drop for Case {fn drop(&mut self){fs::remove_dir_all(&self.dir).unwrap();}}

#[test]
fn boolean_plan_is_local_and_reopens_under_the_same_policy(){
    for version in ["2.11","2.20"] {
        let mut f=Case::new(version);
        let mut c=Client::start(&mut f.command(false));
        let op=json!({"operationId":KEY});
        assert_eq!(c.call(OP,op.clone(),false)["state"],"NotStarted");
        for (key,value) in [("force",json!(true)),("roleRights",json!({})),("planOperationId",json!(KEY)),
            ("requestKey",json!(PLAN)),("fingerprint",json!("0".repeat(64))),("allowRoot",json!(true))] {
            let mut bad=f.args();
            bad[key]=value;
            assert_eq!(c.call(PREPARE,bad,true)["code"],"BOOLEAN_ARGUMENTS");
        }
        assert!(!f.out().exists());
        let reply=c.call(PREPARE,f.args(),false);
        assert_eq!(reply["captureObjects"],json!(["Configuration","Role.Viewer","Role.Writer"]));
        assert_eq!(reply["payload"].as_array().unwrap().len(),4);
        for flag in ["baselineVerified","captureAuthorized","databaseApplied","automaticRetry","writeAuthorized"] {
            assert_eq!(reply[flag],false);
        }
        assert_eq!(c.call(OP,op.clone(),false),reply);
        c.finish();
        let source=f.out().join("source");
        assert!(!source.join(rights("Admin")).exists());
        assert_eq!(fs::read(source.join(NEW)).unwrap(),fs::read(f.dir.join("local").join(NEW)).unwrap());
        assert!(fs::read_to_string(source.join(ROOT)).unwrap().contains("<Constant>Existing</Constant>\n\t\t\t<Constant>Flag</Constant>"));
        for (name,edit) in [("Viewer",false),("Writer",true)] {
            let grants=fs::read_to_string(source.join(rights(name))).unwrap();
            assert!(grants.contains("Constant.Existing") && grants.contains("Constant.Flag"));
            for (right,value) in [("Read",true),("View",true),("Update",edit),("Edit",edit)] {
                assert!(grants.contains(&format!("<name>{right}</name><value>{value}</value>")));
            }
        }
        let mut r=Client::start(&mut f.command(true));
        let list=r.rpc("tools/list",json!({}));
        assert!(!list["result"]["tools"].as_array().unwrap().iter().any(|t|t["name"]==PREPARE));
        let status=r.call(OP,op.clone(),false);
        assert_eq!(status["fingerprint"],reply["fingerprint"]);
        assert_eq!(status["reviewOnly"],true);
        r.finish();
    }
}

#[test]
fn boolean_rejects_resealed_drift_before_reservation(){
    for mode in 0..18 {
        let mut f=Case::new("2.11");
        match mode {
            0=>f.plan["complete"]=json!(true),
            1=>f.plan["manifests"][0]["sourceRoot"]=json!("extra"),
            2=>f.plan["authorizationsGranted"]=json!(["load"]),
            3=>f.plan["inputChanges"][0]["status"]=json!("D"),
            4=>f.plan["manifests"][0]["repositoryObjects"]=json!(["Role.Admin"]),
            5=>f.plan["manifests"][0]["sourceFiles"]=json!([NEW,NEW]),
            6=>f.policy["roles"][0]["uuid"]=json!(id(32)),
            7=>f.policy["roles"][0]["autoGrant"]=json!(false),
            8=>{f.policy["roles"].as_array_mut().unwrap().pop();}
            9=>f.change("local",NEW,"xs:boolean","xs:string"),
            10=>f.change("local",NEW,&id(12),&id(2)),
            11=>f.change("local",NEW,&id(10),&id(11)),
            12=>f.change("local",ROOT,"Existing","Other"),
            13=>f.change("local",&rights("Admin"),"Existing","Bad"),
            14=>f.change("local",NEW,"2001/XMLSchema","2001/Other"),
            15=>f.change("local",NEW,"</Properties>","<Other/></Properties>"),
            16=>f.change("local",NEW,"ConstantManager.Flag","ConstantManager.Other"),
            _=>for layer in ["local","saved"] {f.change(layer,&rights("Viewer"),"Existing","FLAG");}
        }
        f.reject();
    }
}

#[test]
fn boolean_missing_or_changed_receipts_are_never_repaired(){
    for i in 0..8 {
        let mut f=Case::new("2.11");
        let mut c=Client::start(&mut f.command(false));
        let intent=f.dir.join("out").join(format!("{KEY}.intent"));
        if i==0 {fs::write(&intent,"partial").unwrap();} else {
            c.call(PREPARE,f.args(),false);
            match i {
                1=>fs::write(f.out().join("source").join(NEW),"drift").unwrap(),
                2=>fs::remove_file(&intent).unwrap(),
                3=>fs::write(f.out().join("source/extra.xml"),"extra").unwrap(),
                4=>fs::write(f.dir.join("plan.json"),"drift").unwrap(),
                5=>fs::write(f.dir.join("profile.json"),"drift").unwrap(),
                6=>fs::write(f.dir.join("boolean-policy.json"),"drift").unwrap(),
                _=>fs::write(f.dir.join("saved").join(rights("Admin")),"drift").unwrap(),
            }
        }
        let result=c.call(OP,json!({"operationId":KEY}),true);
        assert_eq!(result["code"],"BOOLEAN_PREPARATION_UNKNOWN");
        assert_eq!(result["automaticRetry"],false);
        assert_eq!(c.call(PREPARE,f.args(),true)["state"],"NeedsReview");
        if i==0 {assert!(!f.out().exists());}
        if i==2 {assert!(!intent.exists());}
        if i==1 {assert_eq!(fs::read(f.out().join("source").join(NEW)).unwrap(),b"drift");}
        c.finish();
    }
}

#[test]
fn boolean_policy_and_draft_are_pinned_separately(){
    for mode in 0..6 {
        let mut f=Case::new("2.11");
        let mut command=f.command(false);
        let mut c=Client::start(&mut command);
        match mode {
            0=>fs::write(f.dir.join("plan.json"),"other").unwrap(),
            1=>fs::write(f.dir.join("boolean-policy.json"),"other").unwrap(),
            2=>fs::write(f.dir.join("local/extra.xml"),"extra").unwrap(),
            3=>fs::write(f.dir.join("saved").join(rights("Writer")),"other").unwrap(),
            4=>fs::write(f.dir.join("local").join(NEW),"other").unwrap(),
            _=>fs::write(f.dir.join("profile.json"),"other").unwrap(),
        }
        let result=c.call(PREPARE,f.args(),true);
        assert_eq!(result["state"],"Failed");
        assert_eq!(result["automaticRetry"],false);
        assert_eq!(result["captureAuthorized"],false);
        assert!(!f.out().exists());
        assert_eq!(fs::read_dir(f.dir.join("out")).unwrap().count(),0);
        c.finish();
    }
}

// These command-contract tests cannot launch Designer. There is deliberately
// no database, owner ticket or executable in the isolated fixture.
fn training(capture:bool)->(Case,PathBuf,Value) {
    let mut f=Case::new("2.11");
    let pair=f.dir.join("descriptor-application").join("11223344556677889900112233445566");
    let home=pair.join("mcp");
    fs::create_dir_all(&home).unwrap();
    for dir in ["saved","local"] {
        f.change(dir,ROOT,"<ChildObjects>","<ChildObjects><CommonModule>Helper</CommonModule>");
    }
    let _=f.command(false);
    for (from,to) in [("saved","boolean"),("local","boolean-selected"),("out","boolean-out"),
        ("plan.json","plan.json"),("boolean-policy.json","boolean-policy.json")] {
        fs::rename(f.dir.join(from),home.join(to)).unwrap();
    }
    f.profile["savedRoot"]=json!(home.join("boolean"));
    f.profile["sourceRoot"]=json!(home.join("boolean-selected"));
    f.profile["output"]["directory"]=json!(home.join("boolean-out"));
    let data=serde_json::to_vec(&f.profile).unwrap();
    let path=home.join("boolean-profile.json");
    fs::write(&path,&data).unwrap();
    let policy=hash(&fs::read(home.join("boolean-policy.json")).unwrap());
    let mut cmd=command();
    cmd.arg("--boolean-constant-plan").arg(path).args(["--sha256",&hash(&data),"--policy-sha256",&policy]);
    let mut client=Client::start(&mut cmd);
    let sealed=client.call(PREPARE,f.args(),false);
    client.finish();
    let mut grant=json!({"root":pair,"ownerSha256":"a".repeat(64),"ownerBirth":"1".repeat(16),
        "platformExe":pair.join("not-installed.exe"),"operationId":"3".repeat(32),
        "profileSha256":hash(&data),"bundleSha256":sealed["fingerprint"],"rootUuid":id(1),
        "configuration":"Demo","stage":"boolean","neighbor":"Document.Control","neighborUuid":id(33),
        "files":[[1,2],[1,3],[1,4]],"actors":["1".repeat(64),"2".repeat(64)],"captures":{},"baseline":{},
        "allowCapture":capture,"allowLoad":!capture,"allowUpdate":!capture,"loadOnly":!capture,
        "boolean":{"allowRoot":true,"policySha256":policy,"referenceName":"Existing","referenceUuid":id(31),
            "referenceSha256":"e".repeat(64),"moduleName":"Helper","moduleUuid":id(32)}});
    if !capture {grant["captureReceipt"]=json!("c".repeat(64));}
    for (key,n,body) in [("Configuration",1,false),("Role.Viewer",2,true),("Role.Writer",3,true),
        ("Role.Admin",4,true),("Constant.Existing",31,false),("CommonModule.Helper",32,true),("Document.Control",33,true)] {
        grant["captures"][key]=json!("b".repeat(64));
        grant["baseline"][id(n)]=json!("d".repeat(64));
        if body {grant["baseline"][format!("{}.0",id(n))]=json!("e".repeat(64));}
    }
    grant["captures"]["Document.Control"]=json!("f".repeat(64));
    (f,pair,grant)
}

fn deploy(pair:&std::path::Path,grant:&Value,capture:bool,review:bool)->Command {
    let name=match (capture,review) {
        (true,true)=>"--review-descriptor-capture",
        (false,true)=>"--review-descriptor-application",
        (true,false)=>"--capture-descriptor-change",
        (false,false)=>"--apply-descriptor-change",
    };
    let path=pair.join(if capture {"capture.json"}else{"grant.json"});
    let bytes=serde_json::to_vec(grant).unwrap();
    fs::write(&path,&bytes).unwrap();
    let mut cmd=command();
    cmd.arg(name).arg(path).args(["--sha256",&hash(&bytes)]);
    cmd
}

#[test]
fn boolean_requires_root_policy_owner_and_separate_update() {
    for capture in [true,false] {
        let (_f,pair,grant)=training(capture);
        for i in 0..10 {
            let mut bad=grant.clone();
            match i {
                0=>bad["boolean"]["allowRoot"]=json!(false),
                1=>bad["boolean"]["policySha256"]=json!("a".repeat(64)),
                2=>bad["boolean"]["referenceUuid"]=json!(id(9)),
                3=>bad["boolean"]["moduleName"]=json!("Other"),
                4=>bad["stage"]=json!("tabular"),
                5=>bad["rootUuid"]=json!(id(31)),
                6=>bad["baseline"][id(9)]=json!("0".repeat(64)),
                7=>bad["allowUpdate"]=json!(capture),
                8=>bad["loadOnly"]=json!(capture),
                _=>bad["captureReceipt"]=if capture {json!("3".repeat(64))}else{Value::Null},
            }
            assert!(!deploy(&pair,&bad,capture,false).output().unwrap().status.success(),"{i}");
        }
        let mut c=Client::start(&mut deploy(&pair,&grant,capture,false));
        let op=json!({"operationId":grant["operationId"]});
        let action=if capture {"capture_repository_object"}else{"apply_boolean_constant_from_plan"};
        let mut args=if capture {json!({"candidateId":KEY,"confirmedCapturePermission":true,
            "objects":["Configuration","Role.Viewer","Role.Writer"]})}else{json!({"preparedPlanId":KEY})};
        args["requestKey"]=grant["operationId"].clone();
        args["fingerprint"]=grant["bundleSha256"].clone();
        for field in ["allowRoot","force","recursive","roleRights","confirmedUpdatePermission"] {
            let mut bad=args.clone();
            bad[field]=json!(true);
            assert_eq!(c.call(action,bad,true)["code"],"DESCRIPTOR_PERMISSION");
        }
        assert_eq!(c.call(OP,op.clone(),false)["state"],"NotStarted");
        if capture {
            let mut extra=args.clone();
            extra["objects"].as_array_mut().unwrap().push(json!("Document.Control"));
            assert_eq!(c.call(action,extra,true)["code"],"DESCRIPTOR_PERMISSION");
        }
        assert_eq!(c.call(action,args,true)["state"],"Refused");
        c.finish();
        let slot=pair.join(if capture {"descriptor-capture"}else{"descriptor-load"});
        assert!(!slot.exists() && !slot.with_extension("intent").exists());
        fs::write(slot.with_extension("intent"),"partial").unwrap();
        let mut r=Client::start(&mut deploy(&pair,&grant,capture,true));
        let list=r.rpc("tools/list",json!({}));
        for tool in list["result"]["tools"].as_array().unwrap() {
            assert_ne!(tool["name"],action);
            assert_ne!(tool["name"],"finish_loaded_descriptor_change");
        }
        let status=r.call(OP,op.clone(),true);
        assert_eq!(status["state"],"Unknown");
        assert_eq!(status["automaticRetry"],false);
        assert!(!slot.exists());
        r.finish();
        fs::remove_file(pair.join("mcp/boolean-selected").join(NEW)).unwrap();
        let mut r=Client::start(&mut deploy(&pair,&grant,capture,true));
        let list=r.rpc("tools/list",json!({}));
        let tools=list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(),2);
        assert!(tools.iter().any(|t|t["name"]=="designer_status"));
        assert!(tools.iter().any(|t|t["name"]==OP));
        assert_eq!(r.call(OP,json!({"operationId":KEY}),true)["state"],"Refused");
        let lost=r.call(OP,op,true);
        assert_eq!(lost["state"],"Unknown");
        assert_eq!(lost["automaticRetry"],false);
        assert_eq!(lost["resourcesReleased"],false);
        assert!(!slot.exists());
        r.finish();
    }
}
