//! Resolve only explicit, local form commands in a pinned XML snapshot.
use super::*;

struct Command {
    action: Option<String>,
    problem: Option<&'static str>,
}

pub(super) struct Bindings {
    commands: BTreeMap<String, Command>,
    methods: Option<BTreeMap<String, Value>>,
    digest: Option<String>,
}

fn identifier(s: &str) -> bool {
    let mut chars = s.chars();
    s.len() <= 1024 && chars.next().is_some_and(|c| c == '_' || c.is_alphabetic())
        && chars.all(|c| c == '_' || c.is_alphanumeric())
}

// Reject split text, multiple properties or a same-named foreign node.
// A local-name match alone must not establish a binding.
fn scalar<'a>(parent: Element<'a>, name: &str) -> Check<Option<&'a str>> {
    let mut nodes = parent.children().filter(|n| n.is_element() && n.tag_name().name() == name);
    let Some(node) = nodes.next() else { return Ok(None) };
    need(node.has_tag_name((NS, name)) && nodes.next().is_none(), "FORM_COMMAND_PROPERTY")?;
    let mut children = node.children();
    let Some(item) = children.next() else { return Ok(None) };
    need(item.is_text() && children.next().is_none(), "FORM_COMMAND_PROPERTY")?;
    let value = item.text().unwrap_or("").trim();
    need(value.len() <= 1024, LIMIT)?;
    Ok((!value.is_empty()).then_some(value))
}

impl Bindings {
    pub(super) fn new(module: Option<&[u8]>) -> Self {
        let methods = module.and_then(|data| {
            let text = utf8(data).ok()?;
            crate::saved::form_methods(text).ok()
        });
        Self { commands: BTreeMap::new(), methods, digest: module.map(sha256) }
    }

    pub(super) fn collect(&mut self, root: Element<'_>) -> Check<()> {
        let mut blocks = root.children().filter(|n| n.is_element() && n.tag_name().name() == "Commands");
        let Some(block) = blocks.next() else { return Ok(()) };
        need(block.has_tag_name((NS, "Commands")) && blocks.next().is_none(), "FORM_COMMAND_LIST")?;
        for node in block.children().filter(|n| n.is_element() && n.tag_name().name() == "Command") {
            let name = node.attribute("name").unwrap_or("");
            need(node.has_tag_name((NS, "Command")) && identifier(name), "FORM_COMMAND_DECLARATION")?;
            let action = scalar(node, "Action")?;
            let problem = match action {
                None => Some("missing_action"),
                Some(s) if !identifier(s) => Some("unsupported_action"),
                _ => None,
            };
            let entry = Command { action: action.map(str::to_owned), problem };
            self.commands.entry(name.to_lowercase())
                .and_modify(|c| {
                    c.problem = Some("ambiguous_command");
                    c.action = None;
                })
                .or_insert(entry);
        }
        Ok(())
    }

    pub(super) fn button(&self, node: Element<'_>) -> Check<Value> {
        need(node.ancestors().filter(Node::is_element).all(|n| n.tag_name().namespace() == Some(NS)),
            "FORM_BUTTON_NAMESPACE")?;
        let Some(target) = scalar(node, "CommandName")? else {
            return Ok(json!({"status":"no_command"}));
        };
        let Some(name) = target.strip_prefix("Form.Command.") else {
            return Ok(json!({"status":"outside_form_commands"}));
        };
        if !identifier(name) {
            return Ok(json!({"status":"unsupported_reference"}));
        }
        let Some(command) = self.commands.get(&name.to_lowercase()) else {
            return Ok(json!({"status":"missing_command"}));
        };
        if let Some(reason) = command.problem {
            return Ok(json!({"status":reason}));
        }
        let action = command.action.as_deref().ok_or(BAD)?;
        let mut result = match &self.methods {
            None if self.digest.is_none() => json!({"status":"module_not_supplied"}),
            None => json!({"status":"module_unverified"}),
            Some(index) => index.get(&action.to_lowercase()).cloned()
                .unwrap_or_else(|| json!({"status":"handler_not_found"})),
        };
        result["action"] = json!(action);
        Ok(result)
    }

    pub(super) fn summary(&self) -> Value {
        json!({"schema":"managed-form-command-check/1","moduleSha256":self.digest,
            "moduleIndexed":self.methods.is_some(),"lineBase":1,"source":"pinned_files",
            "lexicalOnly":true,"executionVerified":false,"liveEditorVerified":false,
            "writeAuthorized":false})
    }
}
