//! Public shape and strict server-side checks for the two capture protocols.
use super::*;

pub(super) const HEALTH: &str = "live_health";
pub(super) const OPEN: &str = "live_open_live_session";
pub(super) const REFRESH: &str = "live_refresh_observed";
pub(super) const OBSERVE: &str = "live_observe_module";
pub(super) const READ_PAGE: &str = "live_read_module_slice";
pub(super) const SEARCH: &str = "live_search_symbols";
pub(super) const CONTEXT: &str = "live_get_context";
pub(super) const ANALYZE: &str = "live_analyze_syntax";
pub(super) const CLOSE: &str = "live_close_live_session";
pub(super) const OPEN_EDITOR: &str = "live_open_editor_session";
pub(super) const REFRESH_EDITOR: &str = "live_refresh_editor_module";
pub(super) const OBSERVE_EDITOR: &str = "live_observe_editor_module";
pub(super) const EDITOR_PAGE: &str = "live_read_editor_module_slice";
pub(super) const SEARCH_EDITOR: &str = "live_search_editor_symbols";
pub(super) const EDITOR_CONTEXT: &str = "live_get_editor_context";
pub(super) const CLOSE_EDITOR: &str = "live_close_editor_session";
pub(crate) const APPLY: &str = "live_apply_editor_change";
pub(super) const END_COMMON: &str = "live_close_live_connection";
pub(super) const END_EDITOR: &str = "live_close_editor_connection";
pub(crate) const TOOLS: [&str; 18] = [
    HEALTH,
    OPEN,
    REFRESH,
    OBSERVE,
    READ_PAGE,
    SEARCH,
    CONTEXT,
    ANALYZE,
    CLOSE,
    OPEN_EDITOR,
    REFRESH_EDITOR,
    OBSERVE_EDITOR,
    EDITOR_PAGE,
    SEARCH_EDITOR,
    EDITOR_CONTEXT,
    CLOSE_EDITOR,
    END_COMMON,
    END_EDITOR,
];

fn schema(name: &str) -> Option<Value> {
    let identity = |title: &str| json!({"title":title,"type":"string","pattern":"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$"});
    let mut result = json!({"type":"object","additionalProperties":false,
       "title":format!("{}Arguments",name.strip_prefix("live_")?),
       "properties":{"nocache":{"type":"boolean","title":"Nocache","default":true}}});
    if matches!(name, HEALTH | END_COMMON | END_EDITOR) {
        return Some(result);
    }
    let p = &mut result["properties"];
    p["source_domain"] = json!({"type":"string","const":DOMAIN,"title":"Source Domain"});
    let mut required = if matches!(name, OPEN | OPEN_EDITOR) {
        p["object_uuid"] = identity("Object Uuid");
        if name == OPEN_EDITOR {
            p["property_uuid"] = identity("Property Uuid");
            vec!["object_uuid", "property_uuid", "source_domain"]
        } else {
            vec!["object_uuid", "source_domain"]
        }
    } else {
        p["capture_id"] = json!({"maxLength":32,"minLength":32,"pattern":"^[0-9a-f]{32}$","title":"Capture Id","type":"string"});
        vec!["capture_id", "source_domain"]
    };
    if matches!(name, OBSERVE | READ_PAGE | CONTEXT | ANALYZE) {
        p["object_uuid"] = identity("Object Uuid");
        p["property_uuid"] = identity("Property Uuid");
        required.extend(["object_uuid", "property_uuid"]);
    }
    let pattern = r"^[^\x00-\x1f\x7f]*$";
    match name {
        APPLY => {
            p["change_id"] = json!({"maxLength":32,"minLength":32,"pattern":"^[0-9a-f]{32}$","title":"Change Id","type":"string"});
            p["expected_sha256"] =
                json!({"pattern":"^[0-9a-f]{64}$","title":"Expected Sha256","type":"string"});
            required.extend(["change_id", "expected_sha256"]);
        }
        ANALYZE => {
            p["expected_sha256"] =
                json!({"pattern":"^[0-9a-f]{64}$","title":"Expected Sha256","type":"string"});
            required.push("expected_sha256");
        }
        READ_PAGE | EDITOR_PAGE => {
            p["offset"] =
                json!({"default":0,"maximum":131072,"minimum":0,"title":"Offset","type":"integer"});
            p["count"] = json!({"default":4096,"maximum":16384,"minimum":1,"title":"Count","type":"integer"});
            p["expected_sha256"] = json!({"anyOf":[{"pattern":"^[0-9a-f]{64}$","type":"string"},{"type":"null"}],"default":null,"title":"Expected Sha256"});
        }
        SEARCH | SEARCH_EDITOR => {
            p["query"] = json!({"default":"","maxLength":256,"pattern":pattern,"title":"Query","type":"string"});
            p["limit"] =
                json!({"default":25,"maximum":100,"minimum":1,"title":"Limit","type":"integer"});
            p["offset"] =
                json!({"default":0,"maximum":100000,"minimum":0,"title":"Offset","type":"integer"});
        }
        CONTEXT | EDITOR_CONTEXT => {
            if name == CONTEXT {
                p["incoming"] = crate::saved::incoming::schema();
            }
            p["method_name"] = json!({"maxLength":256,"minLength":1,"pattern":pattern,"title":"Method Name","type":"string"});
            required.push("method_name");
        }
        _ => {}
    }
    result["required"] = json!(required);
    Some(result)
}

pub(super) fn change_tool(name: &str) -> Option<Tool> {
    let description = match name {
        APPLY => "Consume the single controller-approved edit after a fresh read and repository observation. Changes RAM only. No Save or database update.",
        OPEN_EDITOR => "Capture the single bound editor module. Only the approved change can be applied.",
        _ => return tool(name),
    };
    Some(Tool::new(if name == APPLY { APPLY } else { OPEN_EDITOR }, description,
        schema(name)?.as_object()?.clone()).with_annotations(
            ToolAnnotations::new().read_only(false).destructive(name == APPLY)
                .idempotent(false).open_world(false)))
}

pub(crate) fn tool(name: &str) -> Option<Tool> {
    let &name = TOOLS.iter().find(|&&k| k == name)?;
    let description = match name {
        HEALTH => "Report local capture state. No attachment or native read.",
        OPEN | OPEN_EDITOR => {
            "Read one granted module from the explicitly attached editor into a read-only RAM snapshot."
        }
        REFRESH | REFRESH_EDITOR => "Read the same target once and retire the previous snapshot.",
        OBSERVE | OBSERVE_EDITOR => "Inspect one live snapshot without a native read.",
        ANALYZE => {
            "Check BSL syntax on one captured common module with the pinned Rust parser. UTF-16 ranges, no native read, platform compilation, semantic checks or execution."
        }
        READ_PAGE | EDITOR_PAGE => {
            "Read Unicode code points from this RAM snapshot. Continuation requires the exact source SHA-256."
        }
        SEARCH | SEARCH_EDITOR => "Search lexical declarations within this RAM snapshot.",
        CONTEXT => "Get common-module context. Optional incoming searches other current captures for qualified call candidates. No new read or semantic resolution.",
        EDITOR_CONTEXT => {
            "Get bounded lexical context within this RAM snapshot. No cross-module resolution."
        }
        CLOSE | CLOSE_EDITOR => "Forget this RAM snapshot without disconnecting the editor.",
        END_COMMON | END_EDITOR => {
            "Disconnect the explicitly attached supervised channel after closing all snapshots. Requires a native acknowledgement and a verified helper exit. Leaves Designer running."
        }
        _ => return None,
    };
    Some(
        Tool::new(name, description, schema(name)?.as_object()?.clone()).with_annotations(
            ToolAnnotations::new()
                .read_only(!matches!(
                    name,
                    OPEN | OPEN_EDITOR
                        | REFRESH
                        | REFRESH_EDITOR
                        | CLOSE
                        | CLOSE_EDITOR
                        | END_COMMON
                        | END_EDITOR
                ))
                .destructive(false)
                .idempotent(false)
                .open_world(false),
        ),
    )
}

pub(super) fn validate(name: &str, args: &Value) -> Check<()> {
    need(name == APPLY || TOOLS.contains(&name), BAD)?;
    let input = schema(name).ok_or(BAD)?;
    let a = args.as_object().ok_or(BAD)?;
    for key in input["required"].as_array().into_iter().flatten() {
        need(a.contains_key(key.as_str().ok_or(BAD)?), BAD)?;
    }
    for (key, v) in a {
        let field = input["properties"].get(key).ok_or(BAD)?;
        let ok = match key.as_str() {
            "nocache" => v == true,
            "source_domain" => v == DOMAIN,
            "incoming" => crate::saved::incoming::valid(v),
            "object_uuid" | "property_uuid" => v.as_str().is_some_and(crate::profile::uuid),
            "capture_id" | "change_id" => v.as_str().is_some_and(|s| hex(s, 32)),
            "expected_sha256" => {
                (!matches!(name, ANALYZE | APPLY) && v.is_null()) || v.as_str().is_some_and(|s| hex(s, 64))
            }
            "offset" | "count" | "limit" => v.as_u64().is_some_and(|n| {
                field["minimum"].as_u64().is_some_and(|min| min <= n)
                    && field["maximum"].as_u64().is_some_and(|max| n <= max)
            }),
            "query" | "method_name" => v.as_str().is_some_and(|s| {
                (key == "query" || !s.is_empty())
                    && s.chars().count() <= 256
                    && !s.chars().any(|c| c.is_ascii_control())
            }),
            _ => false,
        };
        need(ok, BAD)?;
    }
    Ok(())
}
