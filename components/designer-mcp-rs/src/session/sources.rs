//! Derive a bounded fixture plan from two independently sealed sets of saved sources.
//! This command has no write authority. The caller must still pin the launch profile.
use super::*;
use crate::{
    profile::uuid,
    resource::{ordinary_module, utf8},
};
use roxmltree::{Document, Node, ParsingOptions};

const NS: &str = "http://v8.1c.ru/8.3/MDClasses";
const NIL: &str = "00000000-0000-0000-0000-000000000000";
type Pins = BTreeMap<String, String>;

fn one<'a>(node: Node<'a, '_>, tag: &str) -> Check<Node<'a, 'a>> {
    let mut found = node.children().filter(|n| n.has_tag_name((NS, tag)));
    let item = found.next().ok_or("SOURCE_XML_NODE")?;
    need(found.next().is_none(), "SOURCE_XML_REPEAT")?;
    Ok(item)
}

fn plain(node: Node<'_, '_>, text: &str) -> bool {
    node.children().count() == 1
        && node
            .first_child()
            .is_some_and(|n| n.is_text() && n.text() == Some(text))
}

fn descriptor(
    raw: &[u8],
    kind: &str,
    name: &str,
    model: &Value,
    child: Option<&str>,
) -> Check<String> {
    let doc = Document::parse_with_options(
        utf8(raw)?,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 16384,
            ..Default::default()
        },
    )
    .map_err(|_| "SOURCE_XML")?;
    let root = doc.root_element();
    need(
        root.has_tag_name((NS, "MetaDataObject"))
            && root.children().filter(Node::is_element).count() == 1,
        "SOURCE_ROOT",
    )?;
    let item = one(root, kind)?;
    let uid = item.attribute("uuid").ok_or("SOURCE_UUID")?;
    let props = one(item, "Properties")?;
    need(
        uuid(uid) && plain(one(props, "Name")?, name),
        "SOURCE_IDENTITY",
    )?;
    if kind == "CommonModule" {
        for (key, value) in [
            ("Server", "true"),
            ("ClientOrdinaryApplication", "false"),
            ("ClientManagedApplication", "false"),
            ("ExternalConnection", "false"),
        ] {
            need(plain(one(props, key)?, value), "SOURCE_CONTEXT")?;
        }
    }
    if let Some(expected) = model.as_str() {
        need(plain(one(props, "FormType")?, expected), "SOURCE_MODEL")?;
    } else {
        need(
            !props.children().any(|n| n.has_tag_name((NS, "FormType"))),
            "SOURCE_MODEL",
        )?;
    }
    if let Some(form) = child {
        need(
            one(item, "ChildObjects")?
                .children()
                .filter(|n| n.has_tag_name((NS, "Form")) && plain(*n, form))
                .count()
                == 1,
            "SOURCE_MEMBERSHIP",
        )?;
    }
    Ok(uid.to_owned())
}

fn ident(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && name.chars().all(|c| c.is_alphanumeric() || c == '_')
}

fn body(raw: &[u8], binary: bool) -> Check<String> {
    let module;
    let bytes = if binary {
        module = ordinary_module(raw)?;
        module.as_slice()
    } else {
        raw
    };
    let text = utf8(bytes)?.replace("\r\n", "\n");
    need(
        !text.contains(['\r', '\0']) && text.encode_utf16().count() <= 524288,
        "SOURCE_TEXT",
    )?;
    Ok(text)
}

fn read(root: &Path, pins: &Pins, name: &str) -> Check<Vec<u8>> {
    checked_name(name)?;
    pinned(
        &root.join(name),
        pins.get(name).ok_or("SOURCE_UNSEALED")?,
        8 * M,
    )
}

fn view(
    root: &Path,
    pins: &Pins,
    list: &Value,
    registry: &Value,
    install: &Value,
    seed: bool,
) -> Check<Value> {
    exact_files(root, pins)?;
    let adapters = registry["adapters"].as_array().ok_or("SOURCE_REGISTRY")?;
    let items = list.as_array().ok_or("SOURCE_LIST")?;
    need(
        items.len() == 13
            && adapters.len() == 9
            && install["pins"].as_object().is_some_and(|p| p.len() == 13),
        "SOURCE_COUNT",
    )?;
    let mut remaining = pins.keys().map(String::as_str).collect::<BTreeSet<_>>();
    if seed {
        need(
            remaining.remove("Configuration.xml") && remaining.len() == 31,
            "SOURCE_SEED",
        )?;
        let languages: Vec<_> = remaining
            .iter()
            .copied()
            .filter(|n| {
                n.starts_with("Languages/") && n.ends_with(".xml") && n.matches('/').count() == 1
            })
            .collect();
        need(
            languages.len() == 1 && remaining.remove(languages[0]),
            "SOURCE_LANGUAGE",
        )?;
    }
    let mut targets = serde_json::Map::new();
    let mut variants = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    let mut parents = Vec::new();
    for item in items {
        let (uid, kind, full) = (
            field(item, "uuid")?,
            field(item, "kind")?,
            field(item, "name")?,
        );
        let model = &item["model"];
        let (id, parent, folder, module) = match kind {
            "WebService" => (1, None, "WebServices", "Ext/Module.bsl"),
            "CommonModule" => (2, None, "CommonModules", "Ext/Module.bsl"),
            "Document" => (3, None, "Documents", "Ext/ObjectModule.bsl"),
            "Report" => (4, None, "Reports", "Ext/ObjectModule.bsl"),
            "DataProcessor" => (5, None, "DataProcessors", "Ext/ObjectModule.bsl"),
            "DataProcessor.Form" => (
                6,
                Some("DataProcessor"),
                "DataProcessors",
                "Ext/Form/Module.bsl",
            ),
            "Document.Form" => (7, Some("Document"), "Documents", "Ext/Form/Module.bsl"),
            "Report.Form" => (8, Some("Report"), "Reports", "Ext/Form/Module.bsl"),
            "CommonForm" => (9, None, "CommonForms", "Ext/Form/Module.bsl"),
            _ => return Err("SOURCE_KIND"),
        };
        let spec = adapters
            .iter()
            .find(|a| a["kind"] == kind)
            .ok_or("SOURCE_ADAPTER")?;
        need(
            spec["folder"] == folder
                && spec["id"] == id
                && spec["module"] == module
                && spec["parentKind"] == json!(parent)
                && uuid(field(spec, "classUuid")?)
                && uuid(field(spec, "propertyUuid")?),
            "SOURCE_ADAPTER",
        )?;
        let form = parent.is_some() || kind == "CommonForm";
        need(
            if form {
                matches!(model.as_str(), Some("Managed" | "Ordinary"))
            } else {
                model.is_null()
            },
            "SOURCE_MODEL",
        )?;
        need(variants.insert((id, model.as_str())), "SOURCE_VARIANT")?;
        let (name, stem, class, owner) = if let Some(parent) = parent {
            let (top, name) = full.split_once(".Form.").ok_or("SOURCE_NAME")?;
            need(ident(top) && ident(name), "SOURCE_NAME")?;
            let parent_xml = read(root, pins, &format!("{folder}/{top}.xml"))?;
            let owner = descriptor(&parent_xml, parent, top, &Value::Null, Some(name))?;
            parents.push((owner.clone(), parent));
            (name, format!("{folder}/{top}/Forms/{name}"), "Form", owner)
        } else {
            need(ident(full), "SOURCE_NAME")?;
            (full, format!("{folder}/{full}"), kind, NIL.to_owned())
        };
        let path = format!("{stem}.xml");
        need(
            remaining.remove(path.as_str())
                && descriptor(&read(root, pins, &path)?, class, name, model, None)? == uid,
            "SOURCE_UUID",
        )?;
        let binary = model == "Ordinary";
        if model == "Managed" {
            need(
                remaining.remove(format!("{stem}/Ext/Form.xml").as_str()),
                "SOURCE_LAYOUT",
            )?;
        }
        let path = format!("{stem}/{}", if binary { "Ext/Form.bin" } else { module });
        need(remaining.remove(path.as_str()), "SOURCE_MODULE")?;
        let text = body(&read(root, pins, &path)?, binary)?;
        let marker = format!("// Проба 🧪 {uid}\n");
        let initial = sha256(text.as_bytes());
        let candidate = sha256(format!("{marker}{text}").as_bytes());
        need(
            !text.contains(&marker)
                && install["pins"][uid] == initial
                && hashes.insert(initial.clone())
                && hashes.insert(candidate.clone()),
            "SOURCE_DIGEST",
        )?;
        let wire = json!({"adapter_id":id,"class_uuid":spec["classUuid"],
            "property_uuid":spec["propertyUuid"],"parent_uuid":owner});
        let target = json!({"kind":kind,"form_type":model,"wire":wire,"initial":initial,
            "changes":[{"start":0,"stop":0,"replacement":sha256(marker.as_bytes()),"candidate":candidate},
            {"start":0,"stop":marker.encode_utf16().count(),"replacement":sha256(b""),"candidate":initial}]});
        need(
            targets.insert(uid.to_owned(), target).is_none(),
            "SOURCE_DUPLICATE",
        )?;
    }
    need(
        remaining.is_empty()
            && parents
                .iter()
                .all(|(uid, kind)| targets.get(uid).is_some_and(|t| t["kind"] == *kind)),
        "SOURCE_SCOPE",
    )?;
    let syntax = field(install, "syntax")?;
    need(
        targets
            .get(syntax)
            .is_some_and(|t| t["kind"] == "CommonModule" && t["initial"] == install["saved"]),
        "SOURCE_SYNTAX",
    )?;
    Ok(Value::Object(targets))
}

pub(super) struct Seed {
    pub install: Value,
    pub dir: PathBuf,
    pub assets: Pins,
    pub files: Pins,
    pub targets: Value,
    pub grants: Value,
    registry: Value,
}

impl Seed {
    fn root_uuid(&self) -> Check<String> {
        let data = read(&self.dir.join("seed"), &self.files, "Configuration.xml")?;
        descriptor(&data, "Configuration", "EditorFixture", &Value::Null, None)
    }

    // view() already matched each descriptor's class, Name and UUID to
    // the pinned target list. Keep names outside the editor write grants.
    fn common_names(&self) -> Check<BTreeMap<String, String>> {
        let mut names = BTreeMap::new();
        for item in self.targets.as_array().ok_or("SOURCE_LIST")? {
            if item["kind"] == "CommonModule" {
                let id = field(item, "uuid")?;
                let name = field(item, "name")?;
                need(self.grants[id]["kind"] == "CommonModule" && ident(name)
                    && names.insert(id.to_owned(), name.to_owned()).is_none(), "SOURCE_NAME")?;
            }
        }
        Ok(names)
    }

    pub(super) fn saved_identity(&self) -> Check<(String, Value)> {
        let mut grants = self.grants.clone();
        for (id, name) in self.common_names()? {
            grants[&id]["metadata_name"] = json!(name);
        }
        Ok((self.root_uuid()?, grants))
    }
    // Both prepared and verified-exit readers use the same validated allowlist.
    // The two independently derived source sets must have agreed before this call.
    pub(super) fn module_source(&self, db: [u64; 2], id: &str, main: Option<bool>) -> Check<Value> {
        self.module_with_check(db, id, main, |_| Ok(()))
    }

    pub(super) fn module_target(&self, id: &str) -> Check<crate::storage::Module<'_>> {
        let grant = self.grants.get(id).ok_or("APPLIED_SCOPE")?;
        let spec = self
            .targets
            .as_array()
            .ok_or("SOURCE_LIST")?
            .iter()
            .find(|t| t["uuid"] == id)
            .ok_or("APPLIED_SCOPE")?;
        need(
            spec["kind"] == grant["kind"] && spec["model"] == grant["form_type"],
            "SOURCE_GRANTS",
        )?;
        Ok(crate::storage::Module {
            kind: field(spec, "kind")?,
            model: spec["model"].as_str(),
            full: field(spec, "name")?,
            expected: field(grant, "initial")?,
        })
    }

    pub(super) fn module_with_check(
        &self,
        db: [u64; 2],
        id: &str,
        main: Option<bool>,
        check: impl FnOnce(&File) -> Check<()>,
    ) -> Check<Value> {
        let target = self.module_target(id)?;
        let file = database(&self.dir.join("database/1Cv8.1CD"), db, true)?;
        crate::profile::with_held(file, |held| {
            let body = crate::storage::selected_source(held, id, PLATFORM, Some(target), main)?;
            check(held)?;
            need(database_id(held)? == db, "SESSION_DATABASE_CHANGED")?;
            Ok(body)
        })
    }

    pub(super) fn baseline(&self, files: &Pins) -> Check<()> {
        let second = view(
            &self.dir.join("baseline"),
            files,
            &self.targets,
            &self.registry,
            &self.install,
            false,
        )?;
        need(self.grants == second, "SOURCE_DIFFERENCE")
    }

    pub(super) fn configuration(&self) -> Check<()> {
        let root = self.dir.join("seed");
        let cfg = read(&root, &self.files, "Configuration.xml")?;
        descriptor(&cfg, "Configuration", "EditorFixture", &Value::Null, None)?;
        let language = self
            .files
            .keys()
            .find(|k| k.starts_with("Languages/"))
            .ok_or("SOURCE_LANGUAGE")?;
        let name = language
            .strip_prefix("Languages/")
            .and_then(|s| s.strip_suffix(".xml"))
            .ok_or("SOURCE_LANGUAGE")?;
        need(ident(name), "SOURCE_LANGUAGE")?;
        descriptor(
            &read(&root, &self.files, language)?,
            "Language",
            name,
            &Value::Null,
            None,
        )?;
        let xml = Document::parse_with_options(
            utf8(&cfg)?,
            ParsingOptions {
                allow_dtd: false,
                nodes_limit: 16384,
                ..Default::default()
            },
        )
        .map_err(|_| "SOURCE_XML")?;
        let children = one(one(xml.root_element(), "Configuration")?, "ChildObjects")?;
        let mut expected = BTreeSet::from([("Language", name)]);
        for t in self.targets.as_array().ok_or("SOURCE_LIST")? {
            let kind = field(t, "kind")?;
            if !kind.contains('.') {
                need(
                    expected.insert((kind, field(t, "name")?)),
                    "SOURCE_DUPLICATE",
                )?;
            }
        }
        for n in children.children().filter(Node::is_element) {
            let text = n.text().ok_or("SOURCE_CHILD")?;
            need(
                n.tag_name().namespace() == Some(NS)
                    && plain(n, text)
                    && expected.remove(&(n.tag_name().name(), text)),
                "SOURCE_CHILD",
            )?;
        }
        need(expected.is_empty(), "SOURCE_CHILD")
    }
}

pub(crate) fn live_identity(root: &Path, seal: &str) -> Check<(String, Value, BTreeMap<String, String>)> {
    let seed = seed(root, seal)?;
    let names = seed.common_names()?;
    Ok((seed.root_uuid()?, seed.grants, names))
}

pub(super) fn seed(root: &Path, seal: &str) -> Check<Seed> {
    let install = pin_json(&root.join("install.json"), seal)?;
    let stand = field(&install, "stand")?;
    let stage = field(&install, "stage")?;
    need(
        install["version"] == 2
            && install["platform"] == PLATFORM
            && component(stand, "owned-existing-designer-")
            && component(stage, "designer-v43-"),
        "SOURCE_INSTALL",
    )?;
    let dir = root.join("build").join(stand);
    let assets = manifest(&install["assets"], 512)?;
    let asset = |name: &str| pin_json(&root.join(name), assets.get(name).ok_or("SOURCE_ASSET")?);
    let owner = asset(&format!("build/{stand}/owner.json"))?;
    need(
        owner["artificial"] == true
            && Path::new(field(&owner, "root")?) == dir
            && Path::new(field(&owner, "database")?) == dir.join("database"),
        "SOURCE_OWNER",
    )?;
    let targets = asset(&format!("build/{stand}/targets.json"))?;
    let registry = asset(&format!("build/{stage}/existing_module_adapters.json"))?;
    need(
        registry == asset("tools/1c/designer-bridge/research/existing_module_adapters.json")?,
        "SOURCE_REGISTRY",
    )?;
    let prefix = format!("build/{stand}/seed/");
    let seed: Pins = assets
        .iter()
        .filter_map(|(name, pin)| {
            name.strip_prefix(&prefix)
                .map(|p| (p.to_owned(), pin.clone()))
        })
        .collect();
    let first = view(
        &dir.join("seed"),
        &seed,
        &targets,
        &registry,
        &install,
        true,
    )?;
    Ok(Seed {
        install,
        dir,
        assets,
        files: seed,
        targets,
        registry,
        grants: first,
    })
}

pub(super) fn derive(root: &Path, seal: &str, prepared_pin: &str) -> Check<Value> {
    let prepared = pin_json(&root.join("prepared.json"), prepared_pin)?;
    need(prepared["install"] == seal, "SOURCE_INSTALL")?;
    let data = seed(root, seal)?;
    if data.install.get("preparation").is_some() {
        super::prepare::receipts(&data.dir, &data.install, &prepared)?;
    }
    data.baseline(&manifest(&prepared["files"], 256)?)?;
    Ok(data.grants)
}

pub(super) fn check(scope: &Scope) -> Check<()> {
    let c = &scope.config;
    need(
        derive(&c.root, &c.seal, &c.prepared)? == json!(c.targets),
        "SOURCE_GRANTS",
    )
}

pub(crate) fn plan(args: &[OsString]) -> Check<Value> {
    let [cmd, path, tag, seal, other, prepared] = args else {
        return Err("SOURCE_ARGS");
    };
    let path = Path::new(path);
    need(
        cmd == "--plan-owned-sources"
            && tag == "--sha256"
            && other == "--prepared"
            && path.file_name().is_some_and(|s| s == "install.json"),
        "SOURCE_ARGS",
    )?;
    let targets = derive(
        path.parent().ok_or("SOURCE_ROOT")?,
        seal.to_str().ok_or("SOURCE_PIN")?,
        prepared.to_str().ok_or("SOURCE_PIN")?,
    )?;
    Ok(json!({"targets":targets,"launched":false,"writes":0}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn descriptors_match_by_membership_and_namespace() {
        let xml = format!(
            r#"<MetaDataObject xmlns="{NS}"><Report uuid="aaaabbbb-1111-2222-3333-444455556666"><Properties><Name>Top</Name></Properties><ChildObjects><Form>F</Form></ChildObjects></Report></MetaDataObject>"#
        );
        let valid =
            |s: &str| descriptor(s.as_bytes(), "Report", "Top", &Value::Null, Some("F")).is_ok();
        assert!(valid(&xml));
        for change in [
            xml.replace(NS, "other"),
            xml.replace(">F<", ">G<"),
            xml.replace("<Form>", "<Form>F</Form><Form>"),
            xml.replace(">Top<", ">Other<"),
            format!("<!DOCTYPE a [<!ENTITY x 'test'>]>{xml}"),
        ] {
            assert!(!valid(&change));
        }
    }
    #[test]
    fn text_rejects_bad_encodings_and_non_container() {
        assert_eq!(body(b"\xef\xbb\xbfX\r\n", false).unwrap(), "X\n");
        assert!(body(b"x\r", false).is_err());
        assert!(body(b"x\0", false).is_err());
        assert!(body(b"\xff", false).is_err());
        assert!(body(b"not a form", true).is_err());
    }
}
