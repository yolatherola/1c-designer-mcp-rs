//! Parent-only capture for a sealed descriptor candidate. No implicit deployment.
use super::{*,apply::{Authority,DENIED,UNSURE}};
use crate::profile::bounded;

pub(super) const REQUIRE:&str="capture_requirements";
pub(super) const LOCK:&str="capture_repository_object";

pub(super) fn objects(targets:&[String])->Check<String> {
    need(!targets.is_empty() && targets.len()<=6,DENIED)?;
    let mut list=String::from("\u{feff}<Objects xmlns=\"http://v8.1c.ru/8.3/config/objects\" version=\"1.0\">");
    for name in targets {
        match name.split_once('.') {
            None if name=="Configuration"=>(),
            Some(("Role",leaf)) if valid_name(leaf)=>(),
            _=>{xml::path(name)?;}
        }
        list.push_str(&format!("<Object fullName=\"{name}\" includeChildObjects=\"false\"/>"));
    }
    list.push_str("</Objects>");
    Ok(list)
}

impl Authority {
    pub(super) fn path(&self)->PathBuf {
        self.g.root.join(if self.capture {"capture.json"}else{"grant.json"})
    }

    pub(super) fn check_prior(&self,reader:&Reader,held:&mut Vec<File>)->Check<()> {
        let g=&self.g;
        let slot=g.root.join(if self.capture {"descriptor-load"}else{"descriptor-capture"});
        let untouched=!exists(&slot)? && !exists(&slot.with_extension("intent"))?
            && !exists(&slot.with_extension("receipt"))?;
        if self.capture {
            return need(untouched && !exists(&g.root.join("grant.json"))?,DENIED);
        }
        let path=g.root.join("capture.json");
        if untouched && !exists(&path)? {
            // Pre-existing captures have their own actor and raw-row checks in Job.
            return need(self.constant.is_none() && g.capture_receipt.is_none(),DENIED);
        }
        let pin=sha256(&bounded(&path,LIMIT).map_err(|_|UNSURE)?);
        locked(&path,&pin,LIMIT,held).map_err(|_|UNSURE)?;
        let before=Reader::application(&["--review-descriptor-capture".into(),path.into_os_string(),
            "--sha256".into(),pin.into()]).map_err(|_|UNSURE)?;
        let capture=before.application.as_ref().ok_or(UNSURE)?;
        let result=capture.observed(&before).map_err(|_|UNSURE)?;
        let digest=result["receiptSha256"].as_str().ok_or(UNSURE)?;
        locked(&slot.join("verified.json"),digest,LIMIT,held).map_err(|_|UNSURE)?;
        locked(&slot.with_extension("receipt"),&sha256(digest.as_bytes()),64,held).map_err(|_|UNSURE)?;
        let prev=&capture.g;
        need(g.capture_receipt.as_deref()==Some(digest) && prev.operation_id!=g.operation_id
            && prev.boolean==g.boolean && prev.files==g.files && prev.actors==g.actors && prev.owner_sha256==g.owner_sha256
            && prev.owner_birth==g.owner_birth && prev.root_uuid==g.root_uuid
            && prev.configuration==g.configuration && prev.platform_exe==g.platform_exe
            && prev.neighbor==g.neighbor && prev.neighbor_uuid==g.neighbor_uuid
            && prev.baseline==g.baseline && prev.profile_sha256==reader.pin
            && prev.bundle_sha256==g.bundle_sha256 && result["observation"]["captures"]==json!(g.captures),DENIED)
    }

    pub(super) fn captured(&self,reader:&Reader,dir:&Path)->Check<Value> {
        let data=bounded(&dir.join("verified.json"),LIMIT)?;
        let digest=sha256(&data);
        need(!exists(&dir.join("interrupted.json"))? &&
            bounded(&dir.with_extension("receipt"),64)?==digest.as_bytes(),UNSURE)?;
        let mut row:Value=serde_json::from_slice(&data).map_err(|_|UNSURE)?;
        let p=&reader.input;
        let g=&self.g;
        let before=self.before(p);
        let bundle:Value=serde_json::from_slice(&pinned(&reader.out.manifest_path(),
            &g.bundle_sha256,LIMIT)?).map_err(|_|UNSURE)?;
        need(bundle["profileSha256"]==reader.pin && bundle["saved"]==json!(p.saved)
            && bundle["selectors"]==json!(self.selectors) && bundle["captureObjects"]==json!(p.targets)
            && row["operationId"]==g.operation_id && row["authoritySha256"]==self.pin
            && row["candidateFingerprint"]==g.bundle_sha256 && row["state"]=="Succeeded"
            && row["verifiedFiles"]==json!(before) && row["captureObjects"]==json!(p.targets)
            && row["captureOwnerSha256"]==g.actors[0] && row["childrenUnchanged"]==true
            && row["recursive"]==false && row["automaticRetry"]==false && row["writeAuthorized"]==false
            && row["configurationWrites"]==0 && row["fullExports"]==0 && row["repositoryCommit"]==false
            && row["databaseApplied"]==false && row["captureReleased"]==false,UNSURE)?;
        let observed=&row["observation"];
        let after=observed["captures"].as_object().ok_or(UNSURE)?;
        need(after.len()==g.captures.len() && observed["repositoryHeadSha256"].as_str()
            .is_some_and(|s|hex(s,64)) && observed["resources"].is_null(),UNSURE)?;
        for (name,old) in &g.captures {
            let pin=after.get(name).and_then(Value::as_str).ok_or(UNSURE)?;
            need(hex(pin,64) && (pin!=old)==p.targets.contains(name),UNSURE)?;
        }
        let journal=row["journal"].as_object().ok_or(UNSURE)?;
        let files=["before.txt","initial.txt","targets.xml","baseline-files.json"];
        self.check_journal(dir,journal,files.map(str::to_owned).into_iter().collect(),
            vec!["baseline","initial","capture"])?;
        let selected=self.list(false);
        need(journal["before.txt"]==sha256(selected.as_bytes()) &&
            journal["targets.xml"]==sha256(objects(&p.targets)?.as_bytes()) &&
            journal["baseline-files.json"]==sha256(&serde_json::to_vec(&before).map_err(|_|UNSURE)?),UNSURE)?;
        load_exact(&dir.join("baseline"),&before,&mut Vec::new())?;
        row["receiptSha256"]=json!(digest);
        Ok(row)
    }
}
