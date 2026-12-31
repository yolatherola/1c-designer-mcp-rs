//! Bind the offline BSL review to one installation before opening a write intent.
use super::*;
use crate::template::modules::Reader as Modules;

const V2: &str = "rust-common-bundle-v2";
const MISMATCH: &str = "CHANGE_BUNDLE_MISMATCH";

pub(super) fn valid(scope: &Value) -> bool {
    match (scope["mode"].as_str(), scope.get("bundle")) {
        (Some("rust-common-v1"), None) => true,
        (Some(V2), Some(b)) => {
            only(b, &["changeId", "fingerprint", "profileSha256", "bundleSha256"])
                && b["changeId"].as_str().is_some_and(|id| hex(id, 32) && id != "0".repeat(32))
                && ["profileSha256", "bundleSha256", "fingerprint"]
                    .iter().all(|k| b[k].as_str().is_some_and(|s| hex(s, 64)))
        }
        _ => false,
    }
}

pub(super) struct Verified {
    pub source: PathBuf,
    pub review: Value,
    _guards: Vec<File>,
}

impl Scope {
    pub(super) fn sealed(&self) -> bool {
        self.binding["scope"]["mode"] == V2
    }

    pub(super) fn arguments(&self, root: &Path) -> Value {
        let expected = if self.sealed() { &self.original[&self.bsl] } else { &self.initial };
        json!({"objectName":self.name, "expectedUuid":self.uid,
            "sourceRoot":root.join(PACKAGE), "expectedGoldModuleSha256":expected})
    }

    pub(super) fn review(&self, root: &Path) -> Check<Option<Verified>> {
        if !self.sealed() {
            return Ok(None);
        }
        self.verify_seal(root).map(Some).map_err(|_| MISMATCH)
    }

    fn verify_seal(&self, root: &Path) -> Check<Verified> {
        let b = &self.binding["scope"]["bundle"];
        let id = field(b, "changeId")?;
        let pin = field(b, "profileSha256")?;
        let profile = root.join("change-profile.json");
        let saved = root.join("change-baseline");
        let candidate = root.join(PACKAGE);
        let out = root.join("change-bundles");
        let package = out.join(id);
        let source = package.join("source");
        let manifest = package.join("bundle.json");

        // No path from the incoming call or unverified profile is opened.
        // Keep all three pairs, the profile, manifest and parent directories
        // protected against replacement through readback and receipt creation.
        let mut guards = vec![directory(root)?, held(&profile)?, directory(&out)?,
            directory(&package)?, held(&manifest)?];
        for dir in [&saved, &candidate, &source] {
            for ancestor in dir.join(&self.bsl).ancestors().skip(1).take_while(|p| *p != root) {
                guards.push(directory(ancestor)?);
            }
            guards.push(held(&dir.join(&self.xml))?);
            guards.push(held(&dir.join(&self.bsl))?);
        }
        let profile_value: Value = serde_json::from_slice(&pinned(&profile, pin, 65536)?)
            .map_err(|_| MISMATCH)?;
        let expected = json!({"schemaVersion":1, "mode":"single", "component":"CommonModule",
            "sourceRoot":candidate, "savedRoot":saved, "output":{"directory":out,"changeId":id},
            "members":[{"objectName":self.name,"uuid":self.uid,
                "descriptorSha256":self.original[&self.xml],
                "savedSha256":self.original[&self.bsl],"candidateSha256":self.proposed[&self.bsl]}]});
        need(profile_value == expected, MISMATCH)?;
        self.main(&saved, false)?;
        self.main(&candidate, true)?;
        self.main(&source, true)?;
        let reader = Modules::open(&["--review-bsl-modules".into(), profile.into_os_string(),
            "--sha256".into(), pin.into()])?;
        let review = reader.call(PREPARE, self.arguments(root))?;
        need(review["status"] == "verified" && review["reviewOnly"] == true
            && review["writeAuthorized"] == false && review["bundlePath"] == json!(manifest)
            && review["changeId"] == id && review["bundleSha256"] == b["bundleSha256"]
            && review["fingerprint"] == b["fingerprint"], MISMATCH)?;
        Ok(Verified { source, review, _guards: guards })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_review_binds_the_exact_package_and_holds_all_inputs() {
        let root = std::env::temp_dir().join(format!(
            "change-bundle-{:032x}", windows::core::GUID::new().unwrap().to_u128()
        ));
        fs::create_dir(&root).unwrap();
        let uid = "00000000-1111-2222-3333-444444444444";
        let name = "CommonModule.Example";
        let xml = "CommonModules/Example.xml";
        let bsl = "CommonModules/Example/Ext/Module.bsl";
        let desc = format!(r#"<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses"><CommonModule uuid="{uid}"><Properties><Name>Example</Name></Properties></CommonModule></MetaDataObject>"#);
        let old = b"// old\r\n";
        let new = "\u{feff}// new\r\n".as_bytes();
        let id = "1".repeat(32);
        let saved = root.join("change-baseline");
        let candidate = root.join(PACKAGE);
        let out = root.join("change-bundles");
        fs::create_dir(&out).unwrap();
        for (dir, data) in [(&saved, old.as_slice()), (&candidate, new)] {
            fs::create_dir_all(dir.join(bsl).parent().unwrap()).unwrap();
            fs::write(dir.join(xml), &desc).unwrap();
            fs::write(dir.join(bsl), data).unwrap();
        }
        let descriptor = sha256(desc.as_bytes());
        let profile = root.join("change-profile.json");
        let raw = serde_json::to_vec(&json!({"schemaVersion":1,"component":"CommonModule",
            "mode":"single","sourceRoot":candidate,"savedRoot":saved,
            "output":{"directory":out,"changeId":id},
            "members":[{"objectName":name,"uuid":uid,"descriptorSha256":descriptor,
                "savedSha256":sha256(old),"candidateSha256":sha256(new)}]})).unwrap();
        fs::write(&profile, &raw).unwrap();
        let pin = sha256(&raw);
        let prepared = Modules::open(&["--bsl-modules".into(), profile.clone().into_os_string(),
            "--sha256".into(), pin.clone().into()]).unwrap()
            .call(PREPARE, json!({"sourceRoot":candidate,"objectName":name,
                "expectedUuid":uid,"expectedGoldModuleSha256":sha256(old)})).unwrap();
        let pair = |body: &[u8]| Pins::from([
            (xml.into(), descriptor.clone()), (bsl.into(), sha256(body))
        ]);
        let mut s = Scope {
            name:name.into(), uid:uid.into(), xml:xml.into(), bsl:bsl.into(),
            initial:normalized(old).unwrap(), next:normalized(new).unwrap(),
            original:pair(old), proposed:pair(new), save:false, update:false,
            binding:json!({"scope":{"mode":V2,"bundle":{"profileSha256":pin,"changeId":id,
                "bundleSha256":prepared["bundleSha256"],"fingerprint":prepared["fingerprint"]}}}),
        };
        let verified = s.review(&root).unwrap().unwrap();
        let package = out.join(&id);
        assert_eq!(verified.source, package.join("source"));
        let payload = verified.source.join(bsl);
        for file in [profile, saved.join(xml), saved.join(bsl), candidate.join(xml),
            candidate.join(bsl), package.join("bundle.json"), payload.clone(), verified.source.join(xml)] {
            assert!(OpenOptions::new().write(true).open(file).is_err());
        }
        drop(verified);
        let plan = s.plan(None).unwrap();
        assert_ne!(plan.id, id);
        s.binding["scope"]["bundle"]["fingerprint"] = json!("2".repeat(64));
        assert_ne!(plan.stamp, s.plan(None).unwrap().stamp);
        assert!(s.review(&root).is_err());
        s.binding["scope"]["bundle"]["fingerprint"] = prepared["fingerprint"].clone();
        fs::write(&payload, b"// new\n").unwrap();
        assert_eq!(normalized(&fs::read(&payload).unwrap()).unwrap(), s.next);
        assert!(s.review(&root).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn version_and_all_four_bindings_are_mandatory() {
        let mut a = json!({"mode":V2,"bundle":{"changeId":"a".repeat(32),
            "fingerprint":"b".repeat(64),"profileSha256":"c".repeat(64),"bundleSha256":"d".repeat(64)}});
        assert!(valid(&a));
        for key in ["changeId","fingerprint","profileSha256","bundleSha256"] {
            let mut other = a.clone();
            other["bundle"].as_object_mut().unwrap().remove(key);
            assert!(!valid(&other));
            other["bundle"][key] = json!("../another");
            assert!(!valid(&other));
        }
        a["bundle"]["force"] = json!(true);
        assert!(!valid(&a));
        assert!(!valid(&json!({"mode":V2})));
        assert!(!valid(&json!({"mode":"rust-common-v1","bundle":null})));
        assert!(valid(&json!({"mode":"rust-common-v1"})));
    }
}
