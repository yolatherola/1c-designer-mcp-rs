use super::*;

const SINGLE:&str="prepare_resource_module_change";
const BATCH:&str="prepare_resource_module_batch";
const CHANGE:&str="0123456789abcdef0123456789abcdef";
const OLD:&[u8]=b"\xef\xbb\xbf// initial\r\n";
const NEW:&[u8]="\u{feff}// Изменение 🧪\r\n".as_bytes();

fn guid(n:usize)->String {format!("{:08}-1111-2222-3333-{n:012}",1)}
fn block(data:&mut Vec<u8>,bytes:&[u8]){
    let n=bytes.len();
    data.extend_from_slice(format!("\r\n{n:08x} {n:08x} 7fffffff \r\n").as_bytes());
    data.extend_from_slice(bytes);
}

fn binary(module:&[u8])->Vec<u8>{
    let mut dst=Vec::new();
    for word in [0x7fffffffu32,512,2,0] {dst.extend_from_slice(&word.to_le_bytes());}
    dst.extend_from_slice(b"\r\n00000018 00000200 7fffffff \r\n");
    dst.resize(559,0);
    // Duplicate the original text within the layout. Searching for the BSL
    // bytes instead of following the directory would corrupt this stream.
    let layout=[b"{".as_slice(),OLD,b"}"].concat();
    for (offset,name,body) in [(47,"form",layout.as_slice()),(59,"module",module)] {
        let header=dst.len() as u32;
        let mut attrs=vec![0;20];
        attrs.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        attrs.extend([0;4]);
        block(&mut dst,&attrs);
        let start=dst.len() as u32;
        block(&mut dst,body);
        for (i,n) in [header,start,0x7fffffff].iter().enumerate(){
            let at=offset+4*i;
            dst[at..at+4].copy_from_slice(&n.to_le_bytes());
        }
    }
    dst
}

fn descriptor(kind:&str,name:&str,id:&str,form:bool,children:&str)->String{
    let model=if form {"<FormType>Ordinary</FormType>"}else{""};
    format!(r#"<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.11"><{kind} uuid="{id}"><Properties><Name>{name}</Name>{model}</Properties><ChildObjects>{children}</ChildObjects></{kind}></MetaDataObject>"#)
}
struct Fixture {
    dir:PathBuf, profile:Value, args:Value, files:Vec<String>,
}

impl Fixture {
    fn new(kinds:&[&str])->Self{
        let dir=env::temp_dir().join(format!("resource-{:032x}",windows::core::GUID::new().unwrap().to_u128()));
        fs::create_dir(&dir).unwrap();
        let source=dir.join("candidate");
        let saved=dir.join("saved");
        let out=dir.join("out");
        for path in [&saved,&source,&out]{fs::create_dir(path).unwrap();}
        let config=guid(1000);
        let mut children=String::new();
        for (n,&kind) in kinds.iter().enumerate(){
            if matches!(kind,"WebService"|"CommonForm"){
                children.push_str(&format!("<{kind}>Item{n:02}</{kind}>"));
            }else if !kinds[..n].contains(&kind){
                children.push_str(&format!("<{kind}>Parent</{kind}>"));
            }
        }
        let root=descriptor("Configuration","Demo",&config,false,&children);
        let config_hash=hash(root.as_bytes());
        fs::write(saved.join("Configuration.xml"),root).unwrap();
        let mut members=vec![];
        let mut rows=vec![];
        let mut files=vec![];
        for (n,&kind) in kinds.iter().enumerate(){
            let service=kind=="WebService";
            let id=guid(n);
            let name=format!("Item{n:02}");
            let (base,key,tag,parent,parent_hash)=if service || kind=="CommonForm" {
                (format!("{kind}s/{name}"),format!("{kind}.{name}"),kind,config.clone(),config_hash.clone())
            }else{
                let parent=guid(100+kinds.iter().position(|v|*v==kind).unwrap());
                let entries=kinds.iter().enumerate().filter(|(_,k)| **k==kind)
                    .map(|(i,_)|format!("<Form>Item{i:02}</Form>")).collect::<String>();
                let owner=descriptor(kind,"Parent",&parent,false,&entries);
                fs::create_dir_all(saved.join(format!("{kind}s"))).unwrap();
                fs::write(saved.join(format!("{kind}s/Parent.xml")),&owner).unwrap();
                (format!("{kind}s/Parent/Forms/{name}"),format!("{kind}.Parent.Form.{name}"),
                    "Form",parent,hash(owner.as_bytes()))
            };
            let xml=descriptor(tag,&name,&id,!service,"");
            let body=if service {OLD.to_vec()}else{binary(OLD)};
            let rel=format!("{base}/Ext/{}",if service {"Module.bsl"}else{"Form.bin"});
            fs::create_dir_all(saved.join(&base).join("Ext")).unwrap();
            fs::write(saved.join(format!("{base}.xml")),&xml).unwrap();
            fs::write(saved.join(&rel),&body).unwrap();
            fs::write(source.join(format!("{id}.bsl")),NEW).unwrap();
            let row=json!({"objectName":key,"uuid":id,"parentUuid":parent,"savedFileSha256":hash(&body),
                "savedModuleSha256":hash(OLD),"candidateModuleSha256":hash(NEW)});
            let mut item=row.clone();
            item["descriptorSha256"]=json!(hash(xml.as_bytes()));
            item["parentSha256"]=json!(parent_hash);
            rows.push(row);
            members.push(item);
            files.push(rel);
        }
        let single=kinds.len()==1;
        let mode=if single {"single"}else{"batch"};
        let profile=json!({"schemaVersion":1,"configurationUuid":config,"configurationSha256":config_hash,
            "sourceRoot":source,"savedRoot":saved,"mode":mode,"members":members,
            "output":{"directory":out,"changeId":CHANGE}});
        let mut args=if single {rows.remove(0)}else{json!({"members":rows})};
        args["sourceRoot"]=json!(source);
        args["configurationUuid"]=json!(config);
        Self{dir,profile,args,files}
    }
    fn cmd(&self,review:bool)->Command{
        let mut cmd=command();
        let profile=self.dir.join("profile.json");
        let raw=serde_json::to_vec(&self.profile).unwrap();
        fs::write(&profile,&raw).unwrap();
        cmd.arg(if review {"--review-resource-modules"}else{"--resource-modules"})
            .arg(profile).args(["--sha256",&hash(&raw)]);
        cmd
    }
    fn start(&self,review:bool)->Client{Client::start(&mut self.cmd(review))}
    fn bundle(&self)->PathBuf{self.dir.join("out").join(CHANGE)}
    fn reject(&self){
        let mut c=self.start(false);
        let error=c.call(SINGLE,self.args.clone(),true);
        assert_eq!(error["code"],"RESOURCE_PACKAGE_DRIFT");
        assert_eq!(error["automaticRetry"],false);
        assert!(!self.bundle().exists());
        c.finish();
    }
}

impl Drop for Fixture{
    fn drop(&mut self){fs::remove_dir_all(&self.dir).unwrap();}
}

#[test]
fn resources_preserve_layout_and_exact_inventory_after_restart(){
    for kind in ["Document","Report","DataProcessor","CommonForm","WebService"] {
        let f=Fixture::new(&[kind]);
        let mut c=f.start(false);
        let list=c.rpc("tools/list",json!({}));
        let tools=list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(),2);
        let item=tools.iter().find(|t|t["name"]==SINGLE).unwrap();
        assert_eq!(item["annotations"]["readOnlyHint"],false);
        assert!(!f.bundle().exists());
        let reply=c.call(SINGLE,f.args.clone(),false);
        assert_eq!(reply["captureObjects"],json!([f.args["objectName"]]));
        assert_eq!(reply["writeAuthorized"],false);
        assert_eq!(reply["configurationWrites"],0);
        assert_eq!(reply["baselineVerified"],false);
        let file=f.bundle().join("source").join(&f.files[0]);
        let expected=if kind=="WebService" {NEW.to_vec()}else{binary(NEW)};
        assert_eq!(fs::read(&file).unwrap(),expected);
        assert_eq!(reply["payload"][0]["sha256"],hash(&expected));
        let raw=fs::read(f.bundle().join("bundle.json")).unwrap();
        assert_eq!(reply["bundleSha256"],hash(&raw));
        assert_eq!(c.call(SINGLE,f.args.clone(),false),reply);
        c.finish();
        let mut c=f.start(true);
        assert_eq!(c.call(SINGLE,f.args.clone(),false)["status"],"verified");
        fs::write(&file,b"drift").unwrap();
        assert_eq!(c.call(SINGLE,f.args.clone(),true)["code"],"RESOURCE_PACKAGE_MISMATCH");
        assert_eq!(fs::read(&file).unwrap(),b"drift");
        c.finish();
    }
}

#[test]
fn resources_shrink_or_grow_the_tail_across_page_sizes(){
    for len in [6,511,512,513,1058] {
        let mut f=Fixture::new(&["CommonForm"]);
        let mut next=b"\xef\xbb\xbf//".to_vec();
        next.resize(len,b'x');
        fs::write(f.dir.join(format!("candidate/{}.bsl",guid(0))),&next).unwrap();
        f.profile["members"][0]["candidateModuleSha256"]=json!(hash(&next));
        f.args["candidateModuleSha256"]=json!(hash(&next));
        let mut c=f.start(false);
        assert_eq!(c.call(SINGLE,f.args.clone(),false)["status"],"prepared");
        c.finish();
        let file=f.bundle().join("source").join(&f.files[0]);
        assert_eq!(fs::read(file).unwrap(),binary(&next));
    }
}

#[test]
fn resources_mixed_batch_exact_preflight_and_siblings(){
    let mut kinds=vec!["Report";32];
    kinds[..4].copy_from_slice(&["WebService","Document","CommonForm","DataProcessor"]);
    let f=Fixture::new(&kinds);
    let mut c=f.start(false);
    for key in ["configurationUuid","force","sourceRoot"] {
        let mut a=f.args.clone();
        a[key]=json!("wrong");
        assert_eq!(c.call(BATCH,a,true)["code"],"RESOURCE_PACKAGE_ARGUMENTS");
    }
    for key in ["uuid","parentUuid","objectName","savedFileSha256","candidateModuleSha256","savedModuleSha256"]{
        let mut a=f.args.clone();
        a["members"][31][key]=json!("other");
        assert_eq!(c.call(BATCH,a,true)["code"],"RESOURCE_PACKAGE_ARGUMENTS");
    }
    let extra=f.dir.join("candidate/extra.bsl");
    fs::write(&extra,b"x").unwrap();
    assert_eq!(c.call(BATCH,f.args.clone(),true)["code"],"RESOURCE_PACKAGE_DRIFT");
    fs::remove_file(extra).unwrap();
    for file in [f.dir.join("saved").join(&f.files[31]),f.dir.join("saved/Configuration.xml"),
        f.dir.join(format!("candidate/{}.bsl",guid(31))),f.dir.join("profile.json")]{
        let bytes=fs::read(&file).unwrap();
        fs::write(&file,b"x").unwrap();
        assert_eq!(c.call(BATCH,f.args.clone(),true)["code"],"RESOURCE_PACKAGE_DRIFT");
        assert!(!f.bundle().exists());
        fs::write(file,bytes).unwrap();
    }
    let r=c.call(BATCH,f.args.clone(),false);
    assert_eq!(r["payload"].as_array().unwrap().len(),32);
    assert_eq!(r["captureObjects"][0],"CommonForm.Item02");
    let mut reversed=f.args.clone();
    reversed["members"].as_array_mut().unwrap().reverse();
    assert_eq!(c.call(BATCH,reversed,false),r);
    c.finish();
    let mut review=f.start(true);
    assert_eq!(review.call(BATCH,f.args.clone(),false)["status"],"verified");
    fs::write(f.bundle().join("source/Configuration.xml"),b"x").unwrap();
    assert_eq!(review.call(BATCH,f.args.clone(),true)["code"],"RESOURCE_PACKAGE_MISMATCH");
    review.finish();
}

#[test]
fn resources_reject_unsupported_pages_even_if_the_file_hash_matches(){
    for n in 0..14 {
        let mut f=Fixture::new(&["Document"]);
        let mut data=binary(OLD);
        match n {
            0..=10=>data[[0,8,47,51,59,63,67,559,559+51,559+63+20,559+63+31+OLD.len()+2+51][n]]^=1,
            11=>data.push(0),
            12=>{data.pop();}
            _=>{let i=data.len()-OLD.len()-11;data[i]^=1;}
        }
        fs::write(f.dir.join("saved").join(&f.files[0]),&data).unwrap();
        f.profile["members"][0]["savedFileSha256"]=json!(hash(&data));
        f.args["savedFileSha256"]=json!(hash(&data));
        f.reject();
    }
}

#[test]
fn resources_reject_wrong_model_registration_and_descriptor_with_new_pins(){
    for n in 0..9 {
        let mut f=Fixture::new(&["Document"]);
        let (file,key)=match n {
            0..=1=>("Configuration.xml","configurationSha256"),
            2..=3=>("Documents/Parent.xml","parentSha256"),
            _=>("Documents/Parent/Forms/Item00.xml","descriptorSha256"),
        };
        let path=f.dir.join("saved").join(file);
        let s=fs::read_to_string(&path).unwrap();
        let data=match n {
            0=>s.replace("Parent","Foreign"),
            1=>s.replace("</Document>","</Document><Document>parent</Document>"),
            2=>s.replace("Item00","Foreign"),
            3=>s.replace("1111","9999"),
            4=>s.replace("Ordinary","Managed"),
            5=>s.replace("Item00","Sibling"),
            6=>s.replace("1111","9999"),
            7=>s.replace("2.11","2.20"),
            _=>s.replace("</Name>","</Name><Name>Extra</Name>"),
        };
        assert_ne!(s,data);
        fs::write(path,&data).unwrap();
        let pin=json!(hash(data.as_bytes()));
        if n<2 { f.profile[key]=pin; }else{ f.profile["members"][0][key]=pin; }
        f.reject();
    }
}

#[test]
fn resources_reject_invalid_bsl_and_newline_only_edits(){
    for bytes in [b"".as_slice(),b"\xff",b"// lost marker",b"\xef\xbb\xbf// initial\n",
        b"\xef\xbb\xbf// x\0",b"\xef\xbb\xbf// x\r",b"\xef\xbb\xbf  "]{
        let mut f=Fixture::new(&["CommonForm"]);
        fs::write(f.dir.join(format!("candidate/{}.bsl",guid(0))),bytes).unwrap();
        f.profile["members"][0]["candidateModuleSha256"]=json!(hash(bytes));
        f.args["candidateModuleSha256"]=json!(hash(bytes));
        f.reject();
    }
}

#[test]
fn resources_profile_scope_failures_and_no_retry(){
    let f=Fixture::new(&["CommonForm","Document","Report"]);
    let mut invalid=Fixture::new(&["CommonForm","Document","Report"]);
    for n in 0..9{
        invalid.profile=f.profile.clone();
        let p=&mut invalid.profile;
        match n{
            0=>p["members"][0]["uuid"]=json!(guid(1000)),
            1=>p["members"][1]["parentUuid"]=p["members"][2]["parentUuid"].clone(),
            2=>p["members"][0]["parentSha256"]=json!("0".repeat(64)),
            3=>p["members"][2]["objectName"]=json!("Catalog.Parent.Form.Item02"),
            4=>p["members"][1]["objectName"]=json!("Document.Parent.Form.NUL"),
            5=>p["members"][1]["objectName"]=json!("Document.Parent.Form.XX/../../Y"),
            6=>p["members"]=json!(vec![p["members"][0].clone();33]),
            7=>p["output"]["directory"]=p["sourceRoot"].clone(),
            _=>p["mode"]=json!("single"),
        }
        assert!(!invalid.cmd(false).output().unwrap().status.success());
        assert!(!f.bundle().exists());
    }
    fs::create_dir(f.bundle()).unwrap();
    let mut c=f.start(false);
    assert_eq!(c.call(BATCH,f.args.clone(),true)["code"],"RESOURCE_PACKAGE_DESTINATION_UNAVAILABLE");
    assert_eq!(c.call(BATCH,f.args.clone(),true)["code"],"RESOURCE_PACKAGE_OUTCOME_UNKNOWN");
    assert_eq!(fs::read_dir(f.bundle()).unwrap().count(),0);
    c.finish();
}
