//! An opt-in Rust ledger for one owned, artificial CommonModule edit.
//! The owner relays a binary response. Rust verifies it before creating any
//! completion receipt. The owner has no SQL mutation role in this mode.
use super::*;
use crate::session::{SingleEdit, persist};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    seal: String,
    module: String,
    authority: String,
    #[serde(default)]
    response: Option<Protocol>,
}

#[derive(Deserialize)]
enum Protocol { WireV2 }

// Old sealed profiles still support offline inspection. Refuse an old live
// peer before it can reserve or send a command, even when it reports success.
pub(super) fn live_protocol(binding: Option<&Binding>) -> Check<bool> {
    let Some(binding) = binding else { return Ok(false) };
    need(binding.response.is_some(), "COORD_PROTOCOL")?;
    Ok(true)
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Header {
    challenge: String,
    sequence: u64,
    step: String,
    key: String,
    operation: String,
    authority: String,
    intent_sha256: String,
    packet_sha256: String,
    receipt: Receipt,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Receipt {
    code: u32,
    source_writes: u32,
    before_flags: u32,
    after_flags: u32,
}

pub(super) fn header(line: &[u8]) -> Check<Value> {
    let h: Header = serde_json::from_slice(line).map_err(|_| "COORD_HEADER")?;
    need(hex(&h.packet_sha256, 64) && h.step == "apply", "COORD_HEADER")?;
    serde_json::to_value(h).map_err(|_| "COORD_HEADER")
}

fn descriptor(raw: &[u8], name: &str, uid: &str) -> Check<()> {
    let source = std::str::from_utf8(raw).map_err(|_| BAD)?;
    let xml = roxmltree::Document::parse(source).map_err(|_| BAD)?;
    let element = xml.root_element();
    let mut objects = element.children().filter(|n| n.is_element());
    let object = objects.next().ok_or(BAD)?;
    let mut names = object.children().filter(|v| v.has_tag_name("Properties"))
        .flat_map(|v| v.children().filter(|n| n.has_tag_name("Name")));
    need(element.has_tag_name("MetaDataObject")
        && objects.next().is_none() && object.has_tag_name("CommonModule")
        && object.attribute("uuid") == Some(uid)
        && names.next().and_then(|n| n.text()) == Some(name)
        && names.next().is_none(), "COORD_DESCRIPTOR")
}

impl Binding {
    fn target<T>(&self, b: &Bound<T>) -> Check<Value> {
        need(control::server(&b.plan) && hex(&self.seal, 64) && hex(&self.authority, 64)
            && !self.module.is_empty() && self.module.len() <= 128
            && self.module.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'),
            "COORD_PROFILE")?;
        let manifest = file(&b.stage.join("manifest.json"), &b.plan.manifest)?;
        let process = file(&b.root.join("process.json"), &b.plan.process)?;
        let profile = file(&b.root.join("save-profile.json"), &self.seal)?;
        let binding = file(&b.root.join("binding.json"), field(&profile, "binding")?)?;
        need(binding["expected"]["root"] == b.root_uuid && manifest["artificial"] == true
            && manifest["wireVersion"] == 2 && hex(field(&manifest, "nonce")?, 32),
            "COORD_OWNER")?;
        let xml = format!("CommonModules/{}.xml", self.module);
        let text = format!("CommonModules/{}/Ext/Module.bsl", self.module);
        for (dir, group) in [("seed", "seed"), ("saved-baseline", "saved")] {
            let root = b.root.join(dir);
            let seals = &profile[group];
            let bytes = pinned(&root.join(&xml), field(seals, &xml)?, 524288)?;
            descriptor(&bytes, &self.module, &b.uid)?;
            let raw = pinned(&root.join(&text), field(seals, &text)?, 524288)?;
            let body = std::str::from_utf8(&raw).map_err(|_| BAD)?;
            let body = body.strip_prefix('\u{feff}').unwrap_or(body).replace("\r\n", "\n");
            need(sha256(body.as_bytes()) == b.plan.expected, "COORD_SOURCE")?;
        }
        let wire = &b.plan.wire;
        let target = json!({"uid":b.uid,"name":format!("CommonModule.{}",self.module),
            "adapter":wire["adapter_id"],"class_id":wire["class_uuid"],
            "property_id":wire["property_uuid"],"parent":wire["parent_uuid"],
            "source":b.plan.expected,"metadata":field(&profile["seed"], &xml)?});
        let owner = json!({"pid":process["pid"],"birth":process["birth"],
            "nonce":manifest["nonce"],"seal":self.seal,"targets":[target],"artificial":true});
        need(control::digest(&owner) == self.authority, "COORD_AUTHORITY")?;
        Ok(target)
    }

    fn record<T>(&self, b: &Bound<T>, i: &Intent) -> Check<Value> {
        let p = &b.plan;
        need(p.approved && i.uid == b.uid && i.version == 1 && i.flags == 32
            && i.sequence == p.initial_sequence + 3 && i.expected == p.expected
            && i.candidate == p.candidate && i.start == p.start && i.stop == p.end
            && i.replacement == sha256(p.replacement.as_bytes()), "COORD_SCOPE")?;
        let target = self.target(b)?;
        Ok(json!({"key":i.key,"target":target,"sequence":i.sequence,"version":i.version,
            "expected":i.expected,"candidate":i.candidate,"start":i.start,"stop":i.stop,
            "units":p.replacement.encode_utf16().count()}))
    }
}

pub(super) fn initial<T>(b: &Bound<T>) -> Check<()> {
    if let Some(binding) = &b.plan.coordination {
        binding.target(b)?;
        owner::no_file(&b.root.join("coordination"))?;
    }
    Ok(())
}

pub(super) fn claim(b: &Bound, i: &Intent) -> Check<Option<SingleEdit>> {
    let Some(binding) = &b.plan.coordination else { return Ok(None) };
    let record = binding.record(b, i)?;
    owner::no_file(&b.stage.join(format!("edit-{}.json", i.key)))?;
    witness::prefix(b, 2)?;
    need(b.observe()?, "OWN_REQUIRED")?;
    SingleEdit::claim(&b.root, &binding.authority, &record).map(Some)
}

fn receipt(operation: &str, i: &Intent) -> Value {
    let result = json!({"status":"applied","operation_id":operation,"sha256":i.candidate,
        "native_code":0,"sourceWrites":1,"resultKnown":true,
        "configurationSaves":0,"databaseUpdates":0});
    json!({"state":"completed","operationId":operation,"expected":i.expected,
        "candidate":i.candidate,"sourceBodyPersisted":false,"result":result})
}

pub(super) fn ack(b: &Bound, claim: &SingleEdit, i: &Intent,
                  reply: &Value, row: &Value, pin: &str, packet: &[u8]) -> Check<()> {
    claim.verify()?;
    let binding = b.plan.coordination.as_ref().ok_or(BAD)?;
    binding.record(b, i)?;
    need(reply["key"] == i.key && reply["operation"] == claim.operation()
        && reply["authority"] == binding.authority
        && witness::prefix(b, 3)?.last() == Some(row), "COORD_ACK")?;
    let manifest = file(&b.stage.join("manifest.json"), &b.plan.manifest)?;
    owner::verify_edit_frame(packet, field(&manifest, "nonce")?, &b.plan.wire, i,
                             b.plan.replacement.encode_utf16().count())?;
    let proof = receipt(claim.operation(), i);
    verify_ack(i, row, &proof)?;
    control::ack(pin, reply, row, &proof)?;
    persist(&b.stage.join(format!("edit-{}.json", i.key)), proof)?;
    Ok(())
}

pub(super) fn confirm(b: &Bound, i: &Intent, proof: &Value, row: &Value) -> Check<()> {
    b.plan.coordination.as_ref().ok_or(BAD)?.record(b, i)?;
    need(b.receipt(i.sequence, 2)? == *row, "COORD_COMMAND")?;
    verify_ack(i, row, proof)?;
    let read = b.receipt(i.sequence + 1, 1)?;
    witness::check_read(&read, &i.candidate, 2, 36)?;
    owner::no_file(&b.path(i.sequence + 2))?;
    pinned(&b.stage.join(format!("edit-{}.json", i.key)), &control::digest(proof), 65536)?;
    pinned(&b.root.join("open.bsl"), &i.expected, 524288)?;
    pinned(&b.root.join("confirm.bsl"), &i.candidate, 524288)?;
    need(b.observe()?, "OWN_REQUIRED")
}

pub(super) fn review(b: &Bound<()>, i: &Intent, proof: &Value) -> Check<()> {
    let binding = b.plan.coordination.as_ref().ok_or(BAD)?;
    let record = binding.record(b, i)?;
    need(receipt(field(proof, "operationId")?, i) == *proof, "COORD_HISTORY")?;
    SingleEdit::review(&b.root, &binding.authority, &record, proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn old_bindings_are_offline_only_and_success_summaries_do_not_replace_packets() {
        let mut v = json!({"seal":"s","module":"m","authority":"a"});
        let parse = |v| serde_json::from_value::<Binding>(v).unwrap();
        assert!(!live_protocol(None).unwrap());
        assert!(live_protocol(Some(&parse(v.clone()))).is_err());
        v["response"] = json!("WireV2");
        assert!(live_protocol(Some(&parse(v))).unwrap());
        let mut h = json!({"challenge":"c","sequence":5,"step":"apply","key":"k",
            "operation":"op","authority":"a","intentSha256":"i","packetSha256":"a".repeat(64),
            "receipt":{"code":0,"beforeFlags":32,"afterFlags":36,"sourceWrites":1}});
        let line = h.to_string();
        assert_eq!(header(line.as_bytes()).unwrap(), h);
        for duplicate in ["sequence", "sourceWrites"] {
            let key = format!(r#""{duplicate}":"#);
            assert!(header(line.replace(&key, &format!("{key}1,{key}")).as_bytes()).is_err());
        }
        h["validated"] = json!({"native_code":0,"sourceWrites":1});
        assert!(header(h.to_string().as_bytes()).is_err());
        h.as_object_mut().unwrap().remove("packetSha256");
        assert!(header(h.to_string().as_bytes()).is_err());
    }

    #[test]
    fn descriptor_binds_one_name_and_uuid() {
        let xml = r#"<MetaDataObject><CommonModule uuid="u"><Properties><Name>Lab</Name></Properties></CommonModule></MetaDataObject>"#;
        descriptor(xml.as_bytes(), "Lab", "u").unwrap();
        assert!(descriptor(xml.as_bytes(), "Other", "u").is_err());
        assert!(descriptor(xml.as_bytes(), "Lab", "v").is_err());
        for bad in [xml.replace("CommonModule", "Report"),
                    xml.replace("</Name>", "</Name><Name>Lab</Name>"),
                    xml.replace("</CommonModule>", "</CommonModule><Report/>")] {
            assert!(descriptor(bad.as_bytes(), "Lab", "u").is_err());
        }
    }
}
