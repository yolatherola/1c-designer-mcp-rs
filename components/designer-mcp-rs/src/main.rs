//! Standalone Designer MCP. Only explicit owned modes start local Designer.
#[cfg(not(all(windows, target_pointer_width = "64")))]
compile_error!("The standalone FileDB reader requires 64-bit Windows.");
mod editor;
mod inspect;
mod journal;
mod layout;
mod owner;
mod placement;
mod platform;
mod profile;
mod repository;
mod resource;
mod runtime;
mod saved;
mod session;
mod storage;
mod template;
#[cfg(test)]
mod tests;
use resource::extension;
use resource::performance;
use profile::Profile;
use template::capabilities;
use editor::live::change as live_change;
use repository::actions;
use rmcp::{
    ErrorData as McpError, ServerHandler, ServiceExt,
    model::*,
    service::{RequestContext, RoleServer},
};
use serde_json::{Value, json};
use session::prepare::{change, metadata};
use std::sync::atomic::{AtomicBool, Ordering};

const STATUS: &str = "designer_status";
const READ: &str = "read_applied_common_module";
const MODULE: &str = "read_applied_module";
const CAPTURE: &str = "read_repository_capture";
const VERSION: &str = env!("CARGO_PKG_VERSION");
enum ReadProfile {
    LiveChange(Box<std::sync::Mutex<live_change::Session>>, bool),
    Saved(Box<saved::Reader>),
    Clients(platform::Clients),
    Extension(Box<extension::Reader>),
    ExtensionState(Box<storage::extension::Probe>),
    ExtensionTrial(Box<storage::extension::trial::Trial>),
    Layout(layout::Reader),
    Performance(performance::Reader),
    Template(Box<template::Reader>),
    Modules(Box<template::modules::Reader>),
    Forms(Box<template::forms::Reader>),
    Nested(Box<template::nested::Reader>),
    Role(Box<template::descriptor::role::Reader>),
    Boolean(Box<template::descriptor::boolean::Reader>),
    Descriptor(Box<template::descriptor::Reader>),
    Unavailable(template::descriptor::Unavailable),
    Resources(Box<template::resources::Reader>),
    Placement(Box<placement::Reader>),
    Head(Box<repository::head::Reader>),
    Repository(Box<repository::Reader>),
    Closed(Profile),
    Prepared(session::prepare::Reader),
    Verified(session::after::Reader),
}
impl ReadProfile {
    fn tool(&self) -> &'static str {
        match self {
            Self::LiveChange(..) => live_change::APPLY,
            Self::Saved(_) => saved::HEALTH,
            Self::Verified(_) => MODULE,
            Self::Extension(_) => extension::COMPARE,
            Self::ExtensionState(_) => storage::extension::NAME,
            Self::ExtensionTrial(_) => storage::extension::NAME,
            Self::Layout(_) => layout::INSPECT,
            Self::Performance(_) => performance::NAME,
            Self::Template(reader) => reader.primary(),
            Self::Modules(reader) => reader.primary(),
            Self::Forms(reader) => reader.primary(),
            Self::Nested(_) => template::nested::PLAN,
            Self::Role(reader) => reader.primary(),
            Self::Boolean(reader) => reader.primary(),
            Self::Descriptor(reader) => reader.primary(),
            Self::Unavailable(_) => "operation_status",
            Self::Resources(reader) => reader.primary(),
            Self::Placement(_) => placement::PLAN,
            Self::Head(_) => repository::head::READ,
            Self::Clients(_) => platform::RESOLVE,
            Self::Repository(_) => CAPTURE,
            Self::Prepared(p) if p.modules => MODULE,
            Self::Prepared(p) if p.deployment() => change::deployment::PREPARE,
            _ => READ,
        }
    }

    fn read(&self, id: &str) -> resource::Check<Value> {
        match self {
            Self::LiveChange(..) => Err("EDITOR_SCOPE"),
            Self::Saved(_) => Err("SAVED_SCOPE"),
            Self::Closed(p) => p.read(id),
            Self::Extension(_) => Err("CFE_ARGUMENTS_REJECTED"),
            Self::ExtensionState(_) => Err("CFE_ARGUMENTS_REJECTED"),
            Self::ExtensionTrial(_) => Err("CFE_ARGUMENTS_REJECTED"),
            Self::Layout(_) => Err("FORM_LAYOUT_ARGUMENTS_OR_SOURCE_REJECTED"),
            Self::Performance(_) => Err("PFF_SCOPE"),
            Self::Template(_) => Err("TEMPLATE_SCOPE"),
            Self::Modules(_) => Err("MODULE_PACKAGE_SCOPE"),
            Self::Forms(_) => Err("FORM_PACKAGE_SCOPE"),
            Self::Nested(_) => Err("NESTED_SCOPE"),
            Self::Role(_) => Err("ROLE_SCOPE"),
            Self::Boolean(_) => Err("BOOLEAN_SCOPE"),
            Self::Descriptor(_) | Self::Unavailable(_) => Err("DESCRIPTOR_SCOPE"),
            Self::Resources(_) => Err("RESOURCE_PACKAGE_SCOPE"),
            Self::Placement(_) => Err("PLACEMENT_SCOPE"),
            Self::Head(_) => Err("HEAD_SCOPE"),
            Self::Clients(_) => Err("CLIENT_ARGUMENTS"),
            Self::Prepared(p) => p.read(id),
            Self::Verified(p) => p.read(id),
            Self::Repository(p) => p.read(id),
        }
    }
}
struct Server {
    identity: Option<runtime::Identity>,
    profile: Option<ReadProfile>,
    editor: Option<std::sync::Mutex<editor::Editor>>,
    unknown: AtomicBool,
}

fn tool(name: &str) -> Option<Tool> {
    let (name, description, schema) = match name {
        capabilities::TOOL => (
            capabilities::TOOL,
            "Read compiled rules for offline preparation of existing BSL modules and XML templates. No profile access, platform acceptance or permission.",
            json!({"type":"object","properties":{},"additionalProperties":false}),
        ),
        runtime::TOOL => (
            runtime::TOOL,
            "Check the pinned Rust server executable and process. No profile, client path or permissions.",
            json!({"type":"object","properties":{},"additionalProperties":false}),
        ),
        STATUS => (
            STATUS,
            "Report this local server's capabilities without opening a database.",
            json!({
                "type":"object","properties":{"operation_id":{"type":"string","minLength":1},
                "nocache":{"type":"boolean","const":true}},"additionalProperties":false
            }),
        ),
        READ | MODULE | CAPTURE => (
            match name {
                MODULE => MODULE,
                CAPTURE => CAPTURE,
                _ => READ,
            },
            if name == CAPTURE {
                "Check one versioned capture in an exclusive artificial file repository. Read only, no write authorization."
            } else if name == MODULE {
                "Read one sealed module from DBConfiguration in an exclusive, closed artificial FileDB."
            } else {
                "Read one approved applied common module from an exclusively opened artificial FileDB."
            },
            json!({
                "type":"object","properties":{
                    "objectUuid":{"type":"string","pattern":"^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$"},
                    "nocache":{"type":"boolean","const":true}},
                "required":["objectUuid","nocache"],"additionalProperties":false
            }),
        ),
        _ => return None,
    };
    Some(
        Tool::new(name, description, schema.as_object()?.clone()).with_annotations(
            ToolAnnotations::new()
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        ),
    )
}

impl Server {
    fn change(&self) -> Option<&session::prepare::Reader> {
        match &self.profile {
            Some(ReadProfile::Prepared(p)) if p.change => Some(p),
            _ => None,
        }
    }
    fn metadata(&self) -> Option<&session::prepare::Reader> {
        match &self.profile {
            Some(ReadProfile::Prepared(p)) if p.metadata => Some(p),
            _ => None,
        }
    }

    fn call(&self, name: &str, a: Value) -> Result<Value, Value> {
        if name == editor::identity::TOOL {
            let editor = self.editor.as_ref().ok_or_else(|| json!({"code":"EDITOR_UNAVAILABLE"}))?;
            return editor.try_lock()
                .map_err(|_| json!({"code":"EDITOR_BUSY","automaticRetry":false}))?
                .session_identity(&a);
        }
        if matches!(name, runtime::TOOL | capabilities::TOOL) {
            return self.identity.as_ref().ok_or("RUNTIME_IDENTITY_DISABLED")
                .and_then(|identity| if name == capabilities::TOOL {
                    identity.capabilities(&a)
                } else {
                    identity.report(&a)
                })
                .map_err(|code| json!({"code":code,"automaticRetry":false}));
        }
        if let Some(ReadProfile::LiveChange(session, _)) = &self.profile {
            if name != STATUS {
                return session.try_lock().map_err(|_| json!({"code":"EDITOR_BUSY"}))?.call(name, a);
            }
        }
        if let Some(ReadProfile::Saved(reader)) = &self.profile {
            if name != STATUS {
                return reader.call(name, a);
            }
        }
        if let Some(ReadProfile::Clients(clients)) = &self.profile {
            if name != STATUS {
                return clients.call(name, a);
            }
        }
        if let Some(ReadProfile::Head(reader)) = &self.profile && name != STATUS {
            return reader.call(name, a);
        }
        if let Some(ReadProfile::Nested(reader)) = &self.profile && name != STATUS {
            return reader.call(name,a);
        }
        if let Some(ReadProfile::Role(reader)) = &self.profile && name != STATUS {
            return reader.call(name,a);
        }
        if let Some(ReadProfile::Boolean(reader)) = &self.profile && name != STATUS {
            return reader.call(name,a);
        }
        if let Some(ReadProfile::Unavailable(review)) = &self.profile && name != STATUS {
            return review.call(name,a);
        }
        if let Some(ReadProfile::Descriptor(reader)) = &self.profile && name != STATUS {
            return reader.call(name,a);
        }
        if let Some(ReadProfile::Placement(reader)) = &self.profile {
            if name != STATUS {
                return reader.call(name, a);
            }
        }
        if let Some(ReadProfile::Resources(reader)) = &self.profile && name != STATUS {
            return reader.call(name, a).map_err(|code| json!({"code":code,"automaticRetry":false}));
        }
        if let Some(ReadProfile::Forms(reader)) = &self.profile && name != STATUS {
            return reader.call(name, a).map_err(|code| json!({"code":code,"automaticRetry":false}));
        }
        if let Some(ReadProfile::Modules(reader)) = &self.profile {
            if name != STATUS {
                return reader.call(name, a).map_err(|code| json!({"code":code,"automaticRetry":false}));
            }
        }
        if let Some(ReadProfile::Template(reader)) = &self.profile {
            if name != STATUS {
                return reader.call(name, a).map_err(|code| json!({"code":code}));
            }
        }
        if let Some(ReadProfile::ExtensionTrial(reader)) = &self.profile && name != STATUS {
            return reader.invoke(name,a);
        }
        if let Some(ReadProfile::ExtensionState(reader)) = &self.profile && name != STATUS {
            return if name == storage::extension::NAME { reader.call(&a) } else { Err("CFE_ARGUMENTS_REJECTED") }
                .map_err(|code| json!({"code":code,"status":"refused","resultKnown":true,
                    "resourcesReleased":true,"automaticRetry":false}));
        }
        if let Some(ReadProfile::Extension(reader)) = &self.profile {
            if name != STATUS {
                return if name == extension::COMPARE { reader.call(&a) } else { Err("CFE_ARGUMENTS_REJECTED") }
                    .map_err(|code| json!({"code":code,"status":"refused","resultKnown":true,
                        "resourcesReleased":true,"automaticRetry":false}));
            }
        }
        if let Some(ReadProfile::Layout(reader)) = &self.profile {
            if name != STATUS {
                return reader.call(name, a);
            }
        }
        if let Some(ReadProfile::Performance(reader)) = &self.profile && name != STATUS {
            return reader.call(name, a);
        }
        if let Some(ReadProfile::Repository(reader)) = &self.profile {
            if reader.latest_enabled() && name != STATUS {
                return reader.latest(name, &a).map_err(actions::failure);
            }
            if reader.actions_enabled()
                && matches!(
                    name,
                    actions::LOCK
                        | actions::RELEASE
                        | actions::STATUS
                        | actions::SAVE
                        | actions::COMMIT
                        | actions::GET
                )
            {
                if self.unknown.load(Ordering::Acquire) && name != actions::STATUS {
                    return Err(actions::failure("REPOSITORY_CLOSE_UNKNOWN"));
                }
                let result = reader.dispatch(name, &a);
                if result == Err("APPLIED_COMMON_MODULE_CLOSE_UNKNOWN") {
                    self.unknown.store(true, Ordering::Release);
                }
                return result.map_err(actions::failure);
            }
        }
        if let Some(reader) = self.change().filter(|_| name != STATUS) {
            if self.unknown.load(Ordering::Acquire) {
                return Err(
                    json!({"code":"CHANGE_CLOSE_UNKNOWN","status":"needs-review","automaticRetry":false}),
                );
            }
            let result = reader.change_call(name, a);
            if result
                .as_ref()
                .is_err_and(|e| e["code"] == "APPLIED_COMMON_MODULE_CLOSE_UNKNOWN")
            {
                self.unknown.store(true, Ordering::Release);
            }
            return result;
        }
        if metadata::TOOLS.contains(&name) {
            if self.unknown.load(Ordering::Acquire) {
                return Err(
                    json!({"code":"METADATA_PREVIOUS_CLOSE_UNKNOWN","status":"needs-review","resourcesClosed":false,"automaticRetry":false}),
                );
            }
            let result = self
                .metadata()
                .ok_or_else(|| json!({"code":"METADATA_DISABLED"}))?
                .selected(name, a);
            if result
                .as_ref()
                .is_err_and(|e| e["code"] == "APPLIED_COMMON_MODULE_CLOSE_UNKNOWN")
            {
                self.unknown.store(true, Ordering::Release);
            }
            return result;
        }
        if editor::TOOLS.contains(&name)
            || name == editor::COMPILE
            || editor::live::TOOLS.contains(&name)
        {
            let Some(editor) = &self.editor else {
                return Err(json!({"code":"EDITOR_UNAVAILABLE"}));
            };
            return editor
                .try_lock()
                .map_err(|_| json!({"code":"EDITOR_BUSY"}))?
                .call(name, a);
        }
        if name == STATUS {
            if !a.as_object().is_some_and(|o| {
                o.keys()
                    .all(|k| matches!(k.as_str(), "operation_id" | "nocache"))
            }) || a.get("nocache").is_some_and(|v| v != true)
                || a.get("operation_id")
                    .is_some_and(|v| !v.as_str().is_some_and(|s| !s.is_empty()))
            {
                return Err(json!({"code":"INVALID_STATUS_ARGUMENTS"}));
            }
            if a.get("operation_id").is_some() {
                return Err(json!({"code":"OPERATION_STATUS_DISABLED"}));
            }
            let modules = self.profile.as_ref().is_some_and(|p| p.tool() == MODULE);
            let captures = self.profile.as_ref().is_some_and(|p| p.tool() == CAPTURE);
            let mut status = json!({
                "server":"1c-designer-mcp","version":VERSION,"runtime":"rust","backends":{},
                "existing_editor":self.editor.as_ref().map(|e|e.lock().map(|e|e.status()).unwrap_or_else(|_|json!({"configured":true,"needs_review":true}))).unwrap_or_else(||json!({"configured":false})),
                "selected_metadata":{"configured":false},
                "repository_operations":{"configured":false,"durable_status_tool":null},
                "common_module_operations":{"process_id":std::process::id(),"tools":{
                    "read_applied_common_module":{"configured":self.profile.as_ref().is_some_and(|p| p.tool()==READ),"outcomeUnknown":self.unknown.load(Ordering::Acquire),"unknownOperationId":null}
                }},
                "inflight":[],"native_owner_attached_by_status":false,"automatic_retries":false
            });
            if self
                .editor
                .as_ref()
                .is_some_and(|e| e.lock().is_ok_and(|e| e.compiler()))
            {
                status["common_module_operations"]["tools"][editor::COMPILE] =
                    json!({"configured":true,"context":"Server","automaticRetry":false});
            }
            if let Some(ReadProfile::LiveChange(session, _)) = &self.profile {
                status["existing_editor"] = session.try_lock().map(|s| s.status())
                    .unwrap_or_else(|_| json!({"configured":true,"needs_review":true}));
            }
            if let Some(ReadProfile::Clients(clients)) = &self.profile {
                status["clientPlatforms"] = clients.status();
            }
            if matches!(self.profile, Some(ReadProfile::ExtensionTrial(_))) {
                status["extensionTrial"]=json!({"configured":true,"scoped":true,"automaticRetry":false});
            }
            if matches!(self.profile, Some(ReadProfile::ExtensionState(_))) {
                status["extensionState"]=json!({"configured":true,"readOnly":true,"applyAuthorized":false});
            }
            if matches!(self.profile, Some(ReadProfile::Extension(_))) {
                status["extensionComparison"] = json!({"configured":true,"offline":true,"applyAuthorized":false});
            }
            if let Some(ReadProfile::Layout(reader)) = &self.profile {
                status["form_layout"] = reader.status();
            }
            if let Some(ReadProfile::Performance(reader)) = &self.profile {
                status["performanceFile"] = reader.status();
            }
            if let Some(ReadProfile::Resources(reader)) = &self.profile {
                status["resourcePackage"] = reader.status();
            }
            if let Some(ReadProfile::Forms(reader)) = &self.profile {
                status["formPackage"] = reader.status();
            }
            if let Some(ReadProfile::Nested(reader)) = &self.profile {
                status["nestedForm"] = reader.status();
            }
            if let Some(ReadProfile::Role(reader)) = &self.profile {status[reader.domain()]=reader.status();}
            if let Some(ReadProfile::Boolean(reader)) = &self.profile {
                status["booleanConstant"] = reader.status();
            }
            if let Some(ReadProfile::Unavailable(_)) = &self.profile {
                status["descriptorChange"] = json!({"reviewOnly":true,"automaticRetry":false,"state":"Unknown"});
            }
            if let Some(ReadProfile::Descriptor(reader)) = &self.profile {
                status["descriptorChange"] = reader.status();
            }
            if let Some(ReadProfile::Modules(reader)) = &self.profile {
                status["modulePackage"] = reader.status();
            }
            if let Some(ReadProfile::Template(reader)) = &self.profile {
                status[reader.status_key()] = reader.status();
            }
            if let Some(ReadProfile::Placement(reader)) = &self.profile {
                status["reportPlacement"] = reader.status();
            }
            if matches!(self.profile, Some(ReadProfile::Head(_))) {
                status["repository_operations"] = repository::head::status();
            }
            if self.change().is_some_and(|p| p.deployment()) {
                status["moduleDeployment"] = json!({"configured":true,"artificialFileDB":true,
                    "preparationOnly":!self.change().is_some_and(|p| p.deployment_apply()),
                    "automaticRetry":false,"durableStatusTool":"mixed_package_status",
                    "writeAuthorized":false,"repository":false});
            } else if self.change().is_some() {
                status["prepared_source_change"] = json!({"configured":true,"artificialFileDB":true,
                    "automaticRetry":false,"durableStatusTool":"operation_status","repository":false});
            }
            if captures {
                status["repository_operations"] = json!({"configured":true,"readOnly":true,"artificialFileDB":true,"durable_status_tool":null,"tools":[CAPTURE],"automaticRetry":false,"closeUnknown":self.unknown.load(Ordering::Acquire)});
                if let Some(ReadProfile::Repository(reader)) = &self.profile {
                    if reader.latest_enabled() {
                        status["repository_operations"]=json!({"configured":true,"artificialFileDB":true,"readOnly":false,
                            "tools":actions::latest::TOOLS,"automaticRetry":false,"durable_status_tool":actions::latest::STATUS});
                    }
                    if let Some(mut actions) = reader.action_status() {
                        actions["closeUnknown"] = self.unknown.load(Ordering::Acquire).into();
                        status["repository_operations"] = actions;
                    }
                }
            }
            if modules {
                status["applied_module_operations"] = json!({"tools":{
                    "read_applied_module":{"configured":true,"outcomeUnknown":self.unknown.load(Ordering::Acquire)}
                }});
            }
            if self.metadata().is_some() {
                status["common_module_operations"]["tools"][READ]["configured"] = json!(false);
                status["selected_metadata"] = json!({"configured":true,"sourceDomains":["MainConfiguration"],"closeUnknown":self.unknown.load(Ordering::Acquire),
                    "readOnly":true,"durable_status_tool":"read_metadata_status","automaticRetry":false});
            }
            if let Some(ReadProfile::Saved(reader)) = &self.profile {
                status["saved_operations"] = reader.status();
            }
            return Ok(status);
        }
        let id = a["objectUuid"].as_str().unwrap_or("").to_ascii_lowercase();
        let fail = |code: &str, known: bool| {
            json!({
                "status":if known {"unavailable"} else {"unknown"},"code":code,
                "objectUuid":id,"resultKnown":known,"resourcesReleased":known,"automaticRetry":false
            })
        };
        if !matches!(name, READ | MODULE | CAPTURE)
            || a["nocache"] != true
            || a.as_object().map(|o| o.len()) != Some(2)
            || !profile::uuid(&id)
        {
            let code = if name == CAPTURE {
                "REPOSITORY_ARGUMENTS"
            } else if name == READ {
                "COMMON_MODULE_ARGUMENTS"
            } else {
                "MODULE_ARGUMENTS"
            };
            return Err(json!({"code":code,"status":"refused","automaticRetry":false}));
        }
        let Some(p) = self
            .profile
            .as_ref()
            .filter(|p| p.tool() == name && self.metadata().is_none())
        else {
            return Err(fail("COMMON_MODULE_BACKEND_UNAVAILABLE", true));
        };
        self.guarded_read(|| p.read(&id)).map_err(|code| {
            fail(
                code,
                code != actions::UNKNOWN && !self.unknown.load(Ordering::Acquire),
            )
        })
    }

    // The current-thread server completes a read synchronously before dispatching another.
    fn guarded_read(
        &self,
        read: impl FnOnce() -> Result<Value, &'static str>,
    ) -> Result<Value, &'static str> {
        if self.unknown.load(Ordering::Acquire) {
            return Err("COMMON_MODULE_PREVIOUS_OUTCOME_UNKNOWN");
        }
        let result = read();
        if result == Err("APPLIED_COMMON_MODULE_CLOSE_UNKNOWN") {
            self.unknown.store(true, Ordering::Release);
        }
        result
    }
}

impl ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("1c-designer-mcp", VERSION))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        if name == editor::identity::TOOL {
            let editor = self.editor.as_ref()?.try_lock().ok()?;
            return editor.identity_enabled().then(editor::identity::tool);
        }
        if matches!(name, runtime::TOOL | capabilities::TOOL) {
            return self.identity.as_ref().and_then(|_| tool(name));
        }
        if let Some(ReadProfile::LiveChange(_, syntax)) = &self.profile {
            if name != STATUS {
                return live_change::tool(name, *syntax);
            }
        }
        if matches!(self.profile, Some(ReadProfile::Saved(_))) && name != STATUS {
            return saved::tool(name);
        }
        if matches!(self.profile, Some(ReadProfile::Clients(_))) && name != STATUS {
            return platform::tool(name);
        }
        if matches!(self.profile, Some(ReadProfile::Head(_))) && name != STATUS {
            return repository::head::tool(name);
        }
        if let Some(ReadProfile::Placement(reader)) = &self.profile && name != STATUS {
            if name == placement::COMMIT && !reader.can_commit()
                || name == placement::RECONCILE && !reader.has_saved_parent()
                || name == placement::GET && !reader.can_receive()
                || name == placement::OPERATION && !reader.can_commit() && !reader.can_stage() && !reader.can_receive()
                || matches!(name,placement::LOCK | placement::SAVE) && !reader.can_stage()
                || name == placement::VERIFY && !reader.has_history()
                || name == placement::PREPARE && !reader.can_prepare() {
                return None;
            }
            return placement::tool(name);
        }
        if let Some(ReadProfile::Resources(reader)) = &self.profile && name != STATUS {
            return reader.tool(name);
        }
        if let Some(ReadProfile::Forms(reader)) = &self.profile && name != STATUS {
            return reader.tool(name);
        }
        if let Some(ReadProfile::Nested(reader)) = &self.profile && name != STATUS {
            return reader.tool(name);
        }
        if let Some(ReadProfile::Role(reader)) = &self.profile && name != STATUS {
            return reader.tool(name);
        }
        if let Some(ReadProfile::Boolean(reader)) = &self.profile && name != STATUS {
            return reader.tool(name);
        }
        if let Some(ReadProfile::Unavailable(review)) = &self.profile && name != STATUS {
            return review.tool(name);
        }
        if let Some(ReadProfile::Descriptor(reader)) = &self.profile && name != STATUS {
            return reader.tool(name);
        }
        if let Some(ReadProfile::Modules(reader)) = &self.profile {
            if name != STATUS {
                return reader.tool(name);
            }
        }
        if let Some(ReadProfile::Template(reader)) = &self.profile {
            if name != STATUS {
                return reader.tool(name);
            }
        }
        if let Some(ReadProfile::ExtensionTrial(reader)) = &self.profile && name != STATUS {
            return reader.trial_tool(name);
        }
        if matches!(self.profile, Some(ReadProfile::ExtensionState(_))) && name != STATUS {
            return (name == storage::extension::NAME).then(storage::extension::tool);
        }
        if matches!(self.profile, Some(ReadProfile::Extension(_))) && name != STATUS {
            return (name == extension::COMPARE).then(extension::tool);
        }
        if let Some(ReadProfile::Layout(reader)) = &self.profile {
            if name != STATUS {
                return reader.tool(name);
            }
        }
        if let Some(ReadProfile::Performance(_)) = &self.profile && name != STATUS {
            return (name == performance::NAME).then(performance::tool);
        }
        if let Some(ReadProfile::Repository(reader)) = &self.profile {
            if reader.latest_enabled() && name != STATUS {
                return actions::latest::tool(name);
            }
            if reader.actions_enabled() && name != STATUS && name != CAPTURE {
                return reader.action_tool(name);
            }
        }
        if self.change().is_some_and(|p| p.deployment()) && name != STATUS {
            if self.change().is_some_and(|p| p.deployment_apply()) {
                if name == change::deployment::APPLY {
                    return Some(change::deployment::application_tool());
                }
                if let Some(t) = change::deployment::recovery::tool(name) {
                    return Some(t);
                }
            }
            return change::deployment::tool(name);
        }
        if self.change().is_some() && name != STATUS {
            return if name == READ {
                tool(READ)
            } else {
                change::tool(name)
            };
        }
        if self.metadata().is_some() && name != STATUS {
            return metadata::tool(name);
        }
        if name == editor::COMPILE
            && self
                .editor
                .as_ref()
                .is_some_and(|e| e.lock().is_ok_and(|e| e.compiler()))
        {
            return editor::tool(name);
        }
        if self.editor.is_some() && editor::TOOLS.contains(&name) {
            return editor::tool(name);
        }
        if editor::live::TOOLS.contains(&name)
            && self
                .editor
                .as_ref()
                .is_some_and(|e| e.lock().is_ok_and(|e| e.live_enabled(name)))
        {
            return editor::live::tool(name);
        }
        if matches!(name, READ | MODULE | CAPTURE)
            && !self.profile.as_ref().is_some_and(|p| p.tool() == name)
        {
            return None;
        }
        tool(name)
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        if request.is_some_and(|r| r.cursor.is_some()) {
            return Err(McpError::invalid_params("Unexpected cursor", None));
        }
        Ok(ListToolsResult::with_all_items(
            [STATUS, READ, MODULE, CAPTURE]
                .into_iter()
                .chain([runtime::TOOL, capabilities::TOOL, editor::identity::TOOL])
                .chain(actions::latest::TOOLS)
                .chain(editor::TOOLS)
                .chain(editor::live::TOOLS)
                .chain([live_change::APPLY])
                .chain([editor::COMPILE])
                .chain(metadata::TOOLS)
                .chain([extension::COMPARE,storage::extension::NAME])
                .chain([storage::extension::trial::APPLY])
                .chain(layout::TOOLS)
                .chain([performance::NAME])
                .chain(template::TOOLS)
                .chain(template::modules::ADDITIONAL)
                .chain(template::forms::TOOLS)
                .chain(template::nested::TOOLS)
                .chain(template::descriptor::TOOLS)
                .chain([template::descriptor::role::APPLY,template::descriptor::role::EVENT,template::descriptor::role::SCHEDULE])
                .chain([template::descriptor::boolean::PREPARE])
                .chain([template::descriptor::FINISH,template::descriptor::APPLY_SECTION,template::descriptor::APPLY_BOOLEAN])
                .chain(template::resources::TOOLS)
                .chain(placement::TOOLS)
                .chain(repository::head::TOOLS)
                .chain([placement::VERIFY, placement::PREPARE, placement::COMMIT, placement::GET])
                .chain(saved::TOOLS)
                .chain([platform::RESOLVE])
                .chain(change::TOOLS)
                .chain(change::deployment::TOOLS)
                .chain([change::deployment::APPLY, change::deployment::recovery::INSPECT,
                    change::deployment::recovery::FINISH])
                .chain([
                    actions::LOCK,
                    actions::RELEASE,
                    actions::SAVE,
                    actions::COMMIT,
                    actions::GET,
                ])
                .filter_map(|k| self.get_tool(k))
                .collect(),
        ))
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        if self.get_tool(&request.name).is_none() {
            return Err(McpError::invalid_params("Unknown tool", None));
        }
        Ok(match self.call(
            &request.name,
            Value::Object(request.arguments.unwrap_or_default()),
        ) {
            Ok(v) => CallToolResult::structured(v),
            Err(v) => CallToolResult::structured_error(v),
        }
        .into())
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|s| {
        s == "--prepare-owned-fixture"
            || s == "--check-owned-fixture"
            || s == "--review-owned-preparation"
    }) {
        println!("{}", session::prepare::run(&args)?);
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "--supervise-owned") {
        session::dispatch::supervisor::run(&args)?;
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "--plan-owned-sources") {
        println!("{}", session::sources::plan(&args)?);
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "--editor-change-witness") {
        println!("{}", editor::live::change::witness::run(&args)?);
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "--observe-editor-capture") {
        println!("{}", repository::observation::run(&args)?);
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "--observe-owned-edit") {
        println!("{}", session::observe_edit(&args)?);
        return Ok(());
    }
    if args.first().is_some_and(|s| {
        s == "--verify-owned-exit"
            || s == "--review-owned-exit"
            || s == "--close-owned-editor"
            || s == "--answer-owned-prompt"
    }) {
        let report = session::after::run(&args)?;
        println!("{report}");
        return Ok(());
    }
    if args
        .first()
        .is_some_and(|s| s == "--qualify-filedb" || s == "--review-filedb-qualification")
    {
        let report = session::qualify::run(&args)?;
        println!("{report}");
        if report["report"]["passed"] != true {
            return Err("QUALIFICATION_FAILED".into());
        }
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "--check-owned-bootstrap"
        || s == "--check-assigned-bootstrap" || s == "--plan-assigned-bootstrap") {
        println!("{}", session::bootstrap::check(&args)?);
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "--check-owned-editor") {
        let report = session::check(&args)?;
        println!("{report}");
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "--inspect-editor-change") {
        println!("{}", live_change::inspect::run(&args)?);
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "--inspect-editor") {
        let report = inspect::run(&args)?;
        println!("{report}");
        return Ok(());
    }
    let mut args = args;
    let identity = runtime::Identity::take(&mut args)?;
    let mut supervisor = None;
    let (profile, editor) = if args.first().is_some_and(|s| s == "--live-change") {
        let session = live_change::Session::open(&args)?;
        let syntax = session.syntax_enabled();
        (Some(ReadProfile::LiveChange(Box::new(std::sync::Mutex::new(session)), syntax)), None)
    } else if args
        .first()
        .is_some_and(|s| s == "--editor" || s == "--owned-editor" || s == "--live-modules")
    {
        let (editor, child) = editor::Editor::open(&args)?;
        supervisor = child;
        (None, Some(std::sync::Mutex::new(editor)))
    } else {
        if args.first().is_some_and(|s| {
            s == "--repository-captures"
                || s == "--repository-actions"
                || s == "--repository-change"
                || s == "--repository-latest"
        }) {
            if args[0] == "--repository-latest" && identity.is_none() {
                return Err("LATEST_RUNTIME_REQUIRED".into());
            }
            (
                Some(ReadProfile::Repository(Box::new(repository::Reader::open(
                    &args,
                )?))),
                None,
            )
        } else if args.first().is_some_and(|s| s == "--client-platforms") {
            (
                Some(ReadProfile::Clients(platform::Clients::open(&args)?)),
                None,
            )
        } else if args.first().is_some_and(|s| s == "--saved-modules") {
            (
                Some(ReadProfile::Saved(Box::new(saved::Reader::open(&args)?))),
                None,
            )
        } else if args.first().is_some_and(|s| {
            s == "--report-template" || s == "--xml-template"
                || s == "--template-batch" || s == "--review-template-batch"
        }) {
            (
                Some(ReadProfile::Template(Box::new(template::Reader::open(&args)?))),
                None,
            )
        } else if args.first().is_some_and(|s| s == "--resource-modules" || s == "--review-resource-modules") {
            (Some(ReadProfile::Resources(Box::new(template::resources::Reader::open(&args)?))), None)
        } else if args.first().is_some_and(|s| matches!(s.to_str(), Some("--role-application" | "--review-role-application" | "--event-application" | "--review-event-application" | "--schedule-application" | "--review-schedule-application"))) {
            (Some(ReadProfile::Role(Box::new(template::descriptor::role::Reader::open(&args)?))),None)
        } else if args.first().is_some_and(|s| s == "--boolean-constant-plan" || s == "--review-boolean-constant") {
            (Some(ReadProfile::Boolean(Box::new(template::descriptor::boolean::Reader::open(&args)?))), None)
        } else if args.first().is_some_and(|s| s == "--apply-descriptor-change" || s == "--review-descriptor-application"
            || s == "--capture-descriptor-change" || s == "--review-descriptor-capture") {
            let profile=match template::descriptor::Reader::application(&args) {
                Ok(reader)=>ReadProfile::Descriptor(Box::new(reader)),
                Err(code)=>ReadProfile::Unavailable(template::descriptor::Unavailable::review(&args).ok_or(code)?),
            };
            (Some(profile),None)
        } else if args.first().is_some_and(|s| s == "--descriptor-change" || s == "--review-descriptor-change") {
            (Some(ReadProfile::Descriptor(Box::new(template::descriptor::Reader::open(&args)?))), None)
        } else if args.first().is_some_and(|s| s == "--apply-nested-form-creation") {
            (Some(ReadProfile::Nested(Box::new(template::nested::Reader::application(&args)?))), None)
        } else if args.first().is_some_and(|s| s == "--nested-form-creation" || s == "--review-nested-form-creation") {
            (Some(ReadProfile::Nested(Box::new(template::nested::Reader::open(&args)?))), None)
        } else if args.first().is_some_and(|s| s == "--managed-forms" || s == "--review-managed-forms") {
            (Some(ReadProfile::Forms(Box::new(template::forms::Reader::open(&args)?))), None)
        } else if args.first().is_some_and(|s| s == "--bsl-modules" || s == "--review-bsl-modules") {
            (Some(ReadProfile::Modules(Box::new(template::modules::Reader::open(&args)?))), None)
        } else if args.first().is_some_and(|s| s == "--repository-head") {
            (Some(ReadProfile::Head(Box::new(repository::head::Reader::open(&args)?))), None)
        } else if args.first().is_some_and(|s| s == "--report-placement") {
            (Some(ReadProfile::Placement(Box::new(placement::Reader::open(&args)?))), None)
        } else if args.first().is_some_and(|s| s == "--extension-trial") {
            if identity.is_none() {
                return Err("CFE_TRIAL_RUNTIME_REQUIRED".into());
            }
            (Some(ReadProfile::ExtensionTrial(Box::new(storage::extension::trial::Trial::open(&args)?))), None)
        } else if args.first().is_some_and(|s| s == "--extension-state") {
            (Some(ReadProfile::ExtensionState(Box::new(storage::extension::Probe::open(&args)?))), None)
        } else if args.first().is_some_and(|s| s == "--extension-compare") {
            (Some(ReadProfile::Extension(Box::new(extension::Reader::open(&args)?))), None)
        } else if args.first().is_some_and(|s| s == "--performance-file") {
            (Some(ReadProfile::Performance(performance::Reader::open(&args)?)), None)
        } else if args.first().is_some_and(|s| s == "--form-layout") {
            (
                Some(ReadProfile::Layout(layout::Reader::open(&args)?)),
                None,
            )
        } else if args.first().is_some_and(|s| s == "--verified-modules") {
            (
                Some(ReadProfile::Verified(session::after::Reader::open(&args)?)),
                None,
            )
        } else if args.first().is_some_and(|s| {
            s == "--prepared-filedb"
                || s == "--prepared-modules"
                || s == "--prepared-metadata"
                || s == "--prepared-change"
        }) {
            (
                Some(ReadProfile::Prepared(session::prepare::Reader::open(
                    &args,
                )?)),
                None,
            )
        } else {
            (Profile::load(args)?.map(ReadProfile::Closed), None)
        }
    };
    let server = Server {
        identity,
        profile,
        editor,
        unknown: AtomicBool::new(false),
    };
    let result = server.serve(rmcp::transport::stdio()).await?.waiting().await;
    if let Some(child) = supervisor {
        child.finish()?;
    }
    result?;
    Ok(())
}
