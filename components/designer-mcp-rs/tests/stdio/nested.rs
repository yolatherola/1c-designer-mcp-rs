use super::*;

const PLAN:&str="plan_change";
const PREP:&str="prepare_nested_form_creation";
const STATUS:&str="nested_form_creation_status";
const KEY:&str="abcdef0123456789abcdef0123456789";
const PARENT:&str="Catalogs/Demo.xml";
const DESC:&str="Catalogs/Demo/Forms/Добавить.xml";
const OLD:&str="Catalogs/Demo/Forms/Previous.xml";
const XML:&str="Catalogs/Demo/Forms/Добавить/Ext/Form.xml";
const BSL:&str="Catalogs/Demo/Forms/Добавить/Ext/Form/Module.bsl";
const UNKNOWN:&str="NESTED_PREPARATION_UNKNOWN";

struct Case { dir:PathBuf, profile:Value, args:Value, expected:String }

impl Case {
    fn new(v:&str)->Self {
        let dir=env::temp_dir().join(format!("nested-{:032x}",windows::core::GUID::new().unwrap().to_u128()));
        Self::at(v,dir)
    }

    fn at(v:&str,dir:PathBuf)->Self {
        fs::create_dir(&dir).unwrap();
        let source=dir.join("source");
        let saved=dir.join("saved");
        let out=dir.join("out");
        fs::create_dir(&out).unwrap();
        let md="http://v8.1c.ru/8.3/MDClasses";
        let parent="aaaa1111-1111-2222-3333-444444444444";
        let child="bbbb1111-1111-2222-3333-444444444444";
        let sibling="cccc1111-1111-2222-3333-444444444444";
        let wrap=|s:String|format!("\u{feff}<MetaDataObject xmlns=\"{md}\" version=\"{v}\">{s}</MetaDataObject>");
        let form=|id:&str,name:&str|wrap(format!(r#"<Form uuid="{id}"><Properties><Name>{name}</Name><FormType>Managed</FormType></Properties></Form>"#));
        let before=wrap(format!(r#"<Catalog uuid="{parent}"><Properties><Name>Demo</Name><Comment>base</Comment><EditType>InList</EditType><DefaultObjectForm/></Properties><ChildObjects><Form>Previous</Form></ChildObjects></Catalog>"#));
        let plan=before.replace("InList","InDialog")
            .replace("<DefaultObjectForm/>","<DefaultObjectForm>Catalog.Demo.Form.Добавить</DefaultObjectForm>")
            .replace("</ChildObjects>","<Form>Добавить</Form></ChildObjects>");
        let expected=plan.replace(">base<",">сохранённый<");
        let layout=format!(r#"<Form xmlns="http://v8.1c.ru/8.3/xcf/logform" version="{v}"/>"#);
        let write=|root:&PathBuf,path:&str,data:&str|{
            let p=root.join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p,data).unwrap();
            hash(data.as_bytes())
        };
        let git="d".repeat(40);
        let profile=json!({"schemaVersion":1,"input":{
            "planName":"Demo","validationBaseCommit":git,"catalog":"Demo","form":"Добавить",
            "sourceRoot":source,"savedRoot":saved,"parentUuid":parent,"formUuid":child,
            "beforeParentSha256":write(&source,"parent-before.xml",&before),
            "plannedParentSha256":write(&source,PARENT,&plan),
            "savedParentSha256":write(&saved,PARENT,&before.replace(">base<",">сохранённый<")),
            "descriptorSha256":write(&source,DESC,&form(child,"Добавить")),
            "layoutSha256":write(&source,XML,&layout),"moduleSha256":write(&source,BSL,"// demo\r\n"),
            "siblings":[{"name":"Previous","uuid":sibling,"descriptorSha256":write(&saved,OLD,&form(sibling,"Previous"))}]
        },"output":{"directory":out,"changeId":KEY}});
        let args=json!({"name":"Demo","gitBase":git,"changedPaths":[PARENT,XML,BSL,DESC]});
        Self{dir,profile,args,expected}
    }

    fn start(&self,review:bool)->Client {
        let file=self.dir.join("profile.json");
        let bytes=serde_json::to_vec(&self.profile).unwrap();
        fs::write(&file,&bytes).unwrap();
        Client::start(command().arg(if review {"--review-nested-form-creation"} else {"--nested-form-creation"})
            .arg(file).args(["--sha256",&hash(&bytes)]))
    }

    fn out(&self)->PathBuf {self.dir.join("out").join(KEY)}

    fn plan(&self,c:&mut Client)->Value {
        let row=c.call(PLAN,self.args.clone(),false);
        assert_eq!(row["plan"]["captureObjects"],json!(["Catalog.Demo"]));
        assert_eq!(row["plan"]["changedObjects"],json!(["Catalog.Demo","Catalog.Demo.Form.Добавить"]));
        assert_eq!(row["plan"]["gitBaseVerified"],false);
        json!({"requestKey":KEY,"planOperationId":row["operationId"],"fingerprint":row["fingerprint"]})
    }
}

fn rejected(c:&mut Client,op:&str,args:Value)->Value {
    let r=c.call(op,args,true);
    for flag in ["automaticRetry","writeAuthorized","captureAuthorized"] { assert_eq!(r[flag],false); }
    assert_eq!(r["configurationWrites"],0);
    r["code"].clone()
}

#[test]
fn catalog_keeps_saved_fields_and_checks_the_same_bundle_after_restart() {
    for version in ["2.11","2.20"] {
        let case=Case::new(version);
        let status=json!({"requestKey":KEY});
        let mut c=case.start(true);
        assert_eq!(c.call(STATUS,status.clone(),false)["state"],"NotStarted");
        assert_eq!(rejected(&mut c,PLAN,case.args.clone()),"NESTED_PLAN_REQUIRED");
        c.finish();
        let mut c=case.start(false);
        for bad in [vec![PARENT,XML,BSL,OLD],vec![PARENT,XML,BSL,XML],vec![PARENT,XML,BSL,DESC,OLD]] {
            let mut a=case.args.clone();
            a["changedPaths"]=json!(bad);
            assert_eq!(rejected(&mut c,PLAN,a),"NESTED_ARGUMENTS");
        }
        let a=case.plan(&mut c);
        assert_eq!(c.call(STATUS,status.clone(),false)["state"],"Planned");
        c.finish();
        let mut c=case.start(true);
        assert_eq!(rejected(&mut c,PREP,a.clone()),"NESTED_NOT_PREPARED");
        c.finish();
        let mut c=case.start(false);
        let mut bad=a.clone();
        bad["fingerprint"]=json!("0".repeat(64));
        assert_eq!(rejected(&mut c,PREP,bad),"NESTED_ARGUMENTS");
        assert!(!case.out().exists());
        let reply=c.call(PREP,a.clone(),false);
        c.finish();
        assert_eq!(reply["payload"].as_array().unwrap().len(),4);
        let root=case.out().join("source");
        assert_eq!(fs::read_to_string(root.join(PARENT)).unwrap(),case.expected);
        assert!(!root.join(OLD).exists());
        assert_eq!(reply["fingerprint"],hash(&fs::read(case.out().join("bundle.json")).unwrap()));
        let mut c=case.start(true);
        assert_eq!(case.plan(&mut c),a);
        let verified=c.call(PREP,a,false);
        assert_eq!(verified["status"],"verified");
        assert_eq!(verified,c.call(STATUS,status.clone(),false));
        fs::write(root.join(OLD),"extra").unwrap();
        assert_eq!(rejected(&mut c,STATUS,status),UNKNOWN);
        c.finish();
    }
}

#[test]
fn catalog_never_resumes_a_partial_or_missing_output() {
    for mode in ["reserved","partial","missing","plan","payload"] {
        let case=Case::new("2.11");
        let mut c=case.start(false);
        let a=case.plan(&mut c);
        if matches!(mode,"missing"|"payload") {c.call(PREP,a.clone(),false);}
        c.finish();
        let out=case.out();
        match mode {
            "reserved"=>fs::write(out.with_extension("intent"),"incomplete").unwrap(),
            "partial"=>fs::create_dir(&out).unwrap(),
            "missing"=>fs::rename(&out,out.with_extension("aside")).unwrap(),
            "plan"=>fs::write(out.with_extension("plan.json"),"{}").unwrap(),
            _=>fs::write(out.join("source").join(BSL),"changed").unwrap(),
        }
        let mut c=case.start(false);
        assert_eq!(rejected(&mut c,STATUS,json!({"requestKey":KEY})),UNKNOWN);
        assert_eq!(rejected(&mut c,PREP,a),UNKNOWN);
        assert_eq!(rejected(&mut c,PLAN,case.args.clone()),UNKNOWN);
        c.finish();
        assert_eq!(out.join("bundle.json").exists(),mode=="payload");
    }
}

#[test]
fn catalog_blocks_unrelated_parent_edits_wrong_form_identity_and_version_mixing() {
    for (root,file,field,from,to) in [
        ("source",PARENT,"plannedParentSha256",">base<",">other<"),
        ("saved",PARENT,"savedParentSha256","InList","InDialog"),
        ("saved",PARENT,"savedParentSha256","<DefaultObjectForm/>","<DefaultObjectForm>Catalog.Demo.Form.Previous</DefaultObjectForm>"),
        ("saved",PARENT,"savedParentSha256","aaaa1111","dddd1111"),
        ("source",DESC,"descriptorSha256","Добавить","Other"),
        ("source",DESC,"descriptorSha256","Managed","Ordinary"),
        ("source",BSL,"moduleSha256","demo","\0"),
        ("source",XML,"layoutSha256","2.11","2.20"),
        ("source",XML,"layoutSha256","logform","other"),
    ] {
        let mut case=Case::new("2.11");
        let path=case.dir.join(root).join(file);
        let data=fs::read_to_string(&path).unwrap().replace(from,to);
        fs::write(path,&data).unwrap();
        case.profile["input"][field]=json!(hash(data.as_bytes()));
        let mut c=case.start(false);
        rejected(&mut c,PLAN,case.args.clone());
        c.finish();
        assert_eq!(fs::read_dir(case.dir.join("out")).unwrap().count(),0);
    }
}

#[test]
fn catalog_rechecks_saved_parent_sibling_and_absence_before_sealing() {
    for mode in ["occupied","folder","sibling","parent","link","module"] {
        let case=Case::new("2.20");
        let mut c=case.start(false);
        let a=case.plan(&mut c);
        let saved=case.dir.join("saved");
        match mode {
            "occupied"=>fs::write(saved.join(DESC),"occupied").unwrap(),
            "folder"=>fs::create_dir(saved.join(DESC).with_extension("")).unwrap(),
            "sibling"=>fs::write(saved.join(OLD),"changed").unwrap(),
            "parent"=>fs::write(saved.join(PARENT),"changed").unwrap(),
            "link"=>fs::hard_link(saved.join(OLD),case.dir.join("alias")).unwrap(),
            _=>fs::write(case.dir.join("source").join(BSL),"changed").unwrap(),
        }
        let code=if matches!(mode,"occupied"|"folder") {"NESTED_FORM_CONFLICT"} else {"NESTED_SOURCE_DRIFT"};
        assert_eq!(rejected(&mut c,PREP,a),code);
        assert!(!case.out().exists());
        c.finish();
    }
}

const APPLY:&str="apply_nested_form_creation";
const FINISH:&str="finish_loaded_nested_form_creation";
const OP:&str="operation_status";
const ACTION:&str="11112222333344445555666677778888";

struct Lab {
    root:PathBuf,
    grant:Value,
    apply:Value,
}

impl Lab {
    fn new(split:bool)->Self {
        let root=env::temp_dir().join("catalog-acceptance").join(format!("{:032x}",windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir_all(&root).unwrap();
        let case=Case::at("2.11",root.join("mcp"));
        let mut c=case.start(false);
        let args=case.plan(&mut c);
        let row=c.call(PREP,args,false);
        c.finish();
        let bundle=&row["bundleSha256"];
        let profile=hash(&fs::read(case.dir.join("profile.json")).unwrap());
        let h="b".repeat(64);
        let grant=json!({"root":root,"profileSha256":profile,"bundleSha256":bundle,"ownerSha256":h,
            "ownerBirth":"a".repeat(16),"platformExe":root.join("missing.exe"),"operationId":ACTION,
            "rootUuid":"dddd1111-1111-2222-3333-444444444444","configuration":"Lab",
            "documentUuid":"eeee1111-1111-2222-3333-444444444444",
            "files":[[1,2],[1,3],[1,4]],"actors":[h,"c".repeat(64)],"captures":[h,h,h],
            "baseline":[h,h,h],"siblingFiles":[h,h],"allowLoad":true,"allowUpdate":true,"loadOnly":split});
        let apply=json!({"requestKey":ACTION,"candidateFingerprint":bundle,
            "confirmedLoadPermission":true,"confirmedUpdatePermission":!split});
        Self{root,grant,apply}
    }

    fn command(&self)->Command {
        let path=self.root.join("grant.json");
        let bytes=serde_json::to_vec(&self.grant).unwrap();
        fs::write(&path,&bytes).unwrap();
        let mut cmd=command();
        cmd.arg("--apply-nested-form-creation").arg(path).args(["--sha256",&hash(&bytes)]);
        cmd
    }
}

#[test]
fn catalog_application_requires_distinct_files_users_and_immutable_permissions(){
    let mut lab=Lab::new(false);
    let valid=lab.grant.clone();
    for (field,value) in [("allowUpdate",json!(false)),("allowLoad",json!(false)),
        ("files",json!([[1,2],[1,2],[1,4]])),("actors",json!(["b".repeat(64),"b".repeat(64)])),
        ("force",json!(true)),("rootUuid",valid["documentUuid"].clone())] {
        lab.grant=valid.clone();
        lab.grant[field]=value;
        let output=lab.command().output().unwrap();
        assert!(!output.status.success() && output.stdout.is_empty());
    }
    assert!(!lab.root.join("catalog-creation").exists());
}

#[test]
fn catalog_application_is_separate_from_preparation_and_cannot_start_with_finish(){
    for split in [true,false] {
        let lab=Lab::new(split);
        let mut c=Client::start(&mut lab.command());
        let listing=c.rpc("tools/list",json!({}));
        let mut names=listing["result"]["tools"].as_array().unwrap().iter().map(|t|{
            let name=t["name"].as_str().unwrap();
            if name!="designer_status" {
                assert_eq!(t["annotations"]["readOnlyHint"],matches!(name,OP|STATUS));
                assert_eq!(t["annotations"]["destructiveHint"],matches!(name,APPLY|FINISH));
            }
            name
        }).collect::<Vec<_>>();
        let mut expected=vec![APPLY,OP,STATUS,"designer_status"];
        if split {expected.push(FINISH);}
        names.sort();expected.sort();
        assert_eq!(names,expected);
        assert_eq!(c.call(OP,json!({"operationId":ACTION}),false)["state"],"NotStarted");
        if split {
            let r=c.call(FINISH,json!({"requestKey":ACTION,"loadedReceipt":"a".repeat(64),
                "confirmedUpdatePermission":true}),true);
            assert_eq!(r["code"],"CATALOG_PERMISSION");
        }
        for (field,value) in [("force",json!(true)),("path",json!("somewhere")),("requestKey",json!(KEY)),
            ("candidateFingerprint",json!("c".repeat(64))),("confirmedLoadPermission",json!(false)),
            ("confirmedUpdatePermission",json!(split))] {
            let mut args=lab.apply.clone();
            args[field]=value;
            let row=c.call(APPLY,args,true);
            assert_eq!(row["code"],"CATALOG_PERMISSION");
            assert_eq!(row["automaticRetry"],false);
        }
        assert_eq!(c.call(APPLY,lab.apply.clone(),true)["state"],"Refused");
        c.finish();
        assert!(!lab.root.join("catalog-creation.intent").exists());
    }
}

#[test]
fn catalog_partial_claim_survives_restart_without_replay_or_automatic_finish(){
    for mode in ["intent","empty","partial","receipt"] {
        let lab=Lab::new(true);
        let slot=lab.root.join("catalog-creation");
        let intent=slot.with_extension("intent");
        let grant=serde_json::to_vec(&lab.grant).unwrap();
        let bytes=serde_json::to_vec(&json!({"operationId":ACTION,"authoritySha256":hash(&grant),
            "candidateFingerprint":lab.grant["bundleSha256"],"finish":false,"automaticRetry":false})).unwrap();
        fs::write(&intent,&bytes).unwrap();
        if mode!="intent" {fs::create_dir(&slot).unwrap();}
        if mode=="partial" {fs::write(slot.join("load-intent.json"),"{}").unwrap();}
        if mode=="receipt" {
            let data=serde_json::to_vec(&json!({"state":"Loaded","automaticRetry":false,"databaseApplied":false,
                "operationId":ACTION,"authoritySha256":hash(&grant),"journal":{},
                "candidateFingerprint":lab.grant["bundleSha256"]})).unwrap();
            fs::write(slot.with_extension("receipt"),hash(&data)).unwrap();
            fs::write(slot.join("verified.json"),data).unwrap();
        }
        for _ in 0..2 {
            let mut c=Client::start(&mut lab.command());
            for (name,args) in [(OP,json!({"operationId":ACTION})),(STATUS,json!({"requestKey":ACTION})),
                (APPLY,lab.apply.clone()),(FINISH,json!({"requestKey":ACTION,"loadedReceipt":"a".repeat(64),
                    "confirmedUpdatePermission":true}))] {
                let err=c.call(name,args,true);
                assert_eq!(err["code"],"CATALOG_APPLY_UNKNOWN");
                assert_eq!(err["state"],"Unknown");
                assert_eq!(err["automaticRetry"],false);
            }
            c.finish();
        }
        assert_eq!(fs::read(&intent).unwrap(),bytes);
        assert!(!slot.join("finish.intent").exists() && !slot.join("update-intent.json").exists());
    }
}
