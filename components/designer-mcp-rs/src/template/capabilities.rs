//! Compiled rules shared by local package preparation and discovery.
//! No path, profile, running session or authorization is consulted.
use super::{BATCH, PREPARE, batch::MAX, modules::*};
use serde_json::{Value, json};

pub(crate) const TOOL: &str = "prepared_capabilities";
pub(super) const FORMS: &[&str] = &["Document","Catalog","DataProcessor","Report"];
pub(super) const ORDINARY: &[&str] = &["Document","DataProcessor","Report"];
pub(super) const CONTENT: [&str; 2] = ["SpreadsheetDocument", "DataCompositionSchema"];
pub(super) const TEMPLATES: &[&str] = &[
    "Document", "Catalog", "Report", "InformationRegister", "DataProcessor",
];
const DIRECTORIES: &[(&str, &str)] = &[
    ("CommonModule", "CommonModules"),
    ("Document", "Documents"),
    ("Catalog", "Catalogs"),
    ("Report", "Reports"),
    ("DataProcessor", "DataProcessors"),
    ("InformationRegister", "InformationRegisters"),
    ("CommonTemplate", "CommonTemplates"),
    ("CommonForm", "CommonForms"),
    ("WebService", "WebServices"),
];

pub(super) fn owner(kind: &str, allowed: &[&str]) -> Option<(&'static str, &'static str)> {
    DIRECTORIES.iter().copied().find(|&(key, _)| key == kind && allowed.contains(&key))
}

pub(super) struct Family {
    pub name: &'static str,
    component: &'static str,
    pub file: &'static str,
    pub kinds: &'static [&'static str],
    pub single: &'static str,
    pub batch: &'static str,
}

const MODULES: &[Family] = &[
    Family {
        name: "common-module", component: "CommonModule", file: "Module.bsl",
        kinds: &["CommonModule"], single: COMMON, batch: COMMON_BATCH,
    },
    Family {
        name: "object-module", component: "ObjectModule", file: "ObjectModule.bsl",
        kinds: &["Document", "Catalog", "Report", "DataProcessor"],
        single: OBJECT, batch: OBJECT_BATCH,
    },
    Family {
        name: "manager-module", component: "ManagerModule", file: "ManagerModule.bsl",
        kinds: &["Document", "Catalog"], single: BSL, batch: BSL_BATCH,
    },
    Family {
        name: "recordset-module", component: "RecordSetModule", file: "RecordSetModule.bsl",
        kinds: &["InformationRegister"], single: BSL, batch: BSL_BATCH,
    },
];

impl Family {
    pub(super) fn find(component: &str) -> Option<&'static Self> {
        MODULES.iter().find(|spec| spec.component == component)
    }
}

fn registry() -> Value {
    let mut types = json!({});
    for &(kind, directory) in DIRECTORIES {
        types[kind] = json!({"directory":directory});
    }
    let mut families = json!({});
    for spec in MODULES {
        families[spec.name] = json!({
            "types":spec.kinds, "component":spec.file, "profileComponent":spec.component,
            "descriptor":"{directory}/{name}.xml",
            "module":format!("{{directory}}/{{name}}/Ext/{}",spec.file),
            "singleTool":spec.single, "batchTool":spec.batch, "batchMaximum":MAX,
        });
    }
    for (name, kinds, base) in [
        ("xml-template", TEMPLATES, "{directory}/{name}/Templates/{template}"),
        ("common-xml-template", &["CommonTemplate"][..], "{directory}/{name}"),
    ] {
        families[name] = json!({
            "types":kinds, "component":"Template.xml", "contentTypes":CONTENT,
            "descriptor":format!("{base}.xml"), "module":format!("{base}/Ext/Template.xml"),
            "singleTool":PREPARE, "batchTool":BATCH, "batchMaximum":MAX,
            "validation":{"syntaxTarget":null},
        });
    }
    for (name, kinds, base) in [
        ("managed-form", FORMS, "{directory}/{name}/Forms/{form}"),
        ("common-managed-form", &["CommonForm"][..], "{directory}/{name}"),
    ] {
        families[name] = json!({
            "types":kinds, "component":"Form.xml+Module.bsl", "versions":super::forms::VERSIONS,
            "descriptor":format!("{base}.xml"), "module":format!("{base}/Ext/Form/Module.bsl"),
            "form":format!("{base}/Ext/Form.xml"), "singleTool":super::forms::TOOLS[0],
            "batchTool":super::forms::TOOLS[1], "batchMaximum":MAX,
        });
    }
    for (name,kinds,base,file) in [
        ("ordinary-form-module",ORDINARY,"{directory}/{name}/Forms/{form}","Form.bin"),
        ("common-ordinary-form-module",&["CommonForm"][..],"{directory}/{name}","Form.bin"),
        ("web-service-module",&["WebService"][..],"{directory}/{name}","Module.bsl"),
    ] {
        families[name] = json!({
            "types":kinds, "component":file, "versions":[super::resources::VERSION],
            "descriptor":format!("{base}.xml"), "module":format!("{base}/Ext/{file}"),
            "source":"{uuid}.bsl", "singleTool":super::resources::TOOLS[0],
            "batchTool":super::resources::TOOLS[1], "batchMaximum":MAX,
            "format":if file=="Form.bin" {"format15-final-module-v1"} else {"utf8-bsl"},
        });
    }
    json!({"schemaVersion":1,"scope":"rust-offline-existing-packages",
        "types":types,"families":families,"existingObjectsOnly":true,
        "requiresProfile":true,"permissionGranted":false})
}

pub(crate) fn catalogue() -> Value {
    let registry = registry();
    let hash = designer_mcp::sha256(registry.to_string().as_bytes());
    json!({"schemaVersion":1,"sourceDomain":"compiled-code","permissionGranted":false,
        "registry":registry,"registrySha256":hash,"writeAuthorized":false,"automaticRetry":false})
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::batch::Target;

    #[test]
    fn each_published_template_owner_resolves_to_the_advertised_paths() {
        let reg = registry();
        for &(kind, dir) in DIRECTORIES {
            let common = kind == "CommonTemplate";
            let family = if common { "common-xml-template" } else { "xml-template" };
            let entry = &reg["families"][family];
            let name = if common { "CommonTemplate.Example".into() }
                else { format!("{kind}.Example.Template.Test") };
            let parsed = Target::parse(&name);
            let listed = entry["types"].as_array().unwrap().iter().any(|k| k == kind);
            assert_eq!(parsed.is_ok(),listed);
            if let Ok(target) = parsed {
                let expand = |key: &str| entry[key].as_str().unwrap()
                    .replace("{directory}",dir).replace("{name}","Example").replace("{template}","Test");
                assert_eq!(format!("{}.xml",target.base),expand("descriptor"));
                assert_eq!(format!("{}/Ext/Template.xml",target.base),expand("module"));
            }
        }
        assert!(Target::parse("CommonTemplate.Example.Template.Test").is_err());
        assert!(Target::parse("Report.Example.Form.Test").is_err());
    }
}
