//! Read-only snapshots over the same authenticated editor READ and receipts.
//! A snapshot handle never grants EDIT rights or closes the native connection.
use super::*;
use crate::saved::{LiveIndex, now};
use std::collections::VecDeque;
mod schema;
pub(crate) mod change;
mod syntax;
use schema::*;
pub(crate) use schema::{TOOLS, tool};
#[cfg(test)]
mod tests;

const DOMAIN: &str = "editor_live_at_capture";
const BAD: &str = "LIVE_REQUEST_REFUSED";
const EXPIRED: &str = "LIVE_CAPTURE_EXPIRED";
const TOO_LONG: &str = "LIVE_SOURCE_TOO_LONG";

#[derive(Default)]
pub(super) struct Bank {
    analyzer: Option<syntax::Parser>,
    pub(super) direct_terminal: bool,
    closed: Option<(bool, String)>,
    entries: VecDeque<Entry>,
    edited: HashSet<String>,
    seen: HashSet<String>,
    last_time: Option<f64>,
}
struct Entry {
    common_name: Option<String>,
    meta: Value,
    snapshot: Option<Snapshot>,
    index: Option<LiveIndex>,
    deadline: f64,
    common: bool,
}
enum Action {
    Read(String),
    Reply(Value),
}

fn bounded(value: Value) -> Check<Value> {
    need(
        serde_json::to_vec(&value).is_ok_and(|v| v.len() <= 131072),
        "LIVE_RESPONSE_BOUND",
    )?;
    Ok(value)
}
fn field<'a>(v: &'a Value, k: &str) -> Check<&'a str> {
    v[k].as_str().ok_or(BAD)
}

impl Entry {
    fn expire(&mut self, at: f64) {
        if at >= self.deadline || self.snapshot.as_ref().is_some_and(|s| !s.text.fresh()) {
            self.snapshot = None;
            self.index = None;
            self.meta["body_retained"] = json!(false);
        }
    }

    fn cached(&self, name: &str, a: &Value, at: f64) -> Check<Value> {
        let snap = self.snapshot.as_ref().ok_or(EXPIRED)?;
        let text = snap.text.snapshot_text().map_err(|_| EXPIRED)?;
        let mut row = self.meta.clone();
        row["native_read_performed"] = json!(false);
        match name {
            OBSERVE => row["status"] = json!("CAPTURE_OBSERVED"),
            OBSERVE_EDITOR => {}
            READ_PAGE | EDITOR_PAGE => {
                let offset = a["offset"].as_u64().unwrap_or(0) as usize;
                let count = a["count"].as_u64().unwrap_or(4096) as usize;
                let expected = a["expected_sha256"].as_str();
                need(
                    (offset == 0 && expected.is_none()) || expected == Some(snap.source.as_str()),
                    "LIVE_SOURCE_HASH",
                )?;
                let total = text.chars().count();
                need(offset <= total, "LIVE_PAGE_RANGE")?;
                let end = (offset + count).min(total);
                let body: String = text.chars().skip(offset).take(count).collect();
                row["source_body_included"] = json!(true);
                row["offset"] = json!(offset);
                if self.common {
                    row["status"] = json!("SOURCE_SLICE");
                    row["position_unit"] = json!("unicode_code_points");
                    row["offset_base"] = json!(0);
                    row["total_code_points"] = json!(total);
                    row["next_offset"] = json!((end < total).then_some(end));
                    row["text"] = json!(body);
                } else {
                    row["body"] = json!(body);
                    row["next_offset"] = json!(end);
                    row["complete"] = json!(end == total);
                }
            }
            SEARCH | SEARCH_EDITOR => {
                let mut result = self
                    .index
                    .as_ref()
                    .ok_or("LIVE_UNINDEXABLE")?
                    .search(a, at)?;
                row["total"] = result["total"].take();
                if self.common {
                    row["matches"] = result["matches"].take();
                    row["status"] = json!("SYMBOLS");
                    row["coverage"] = json!("captured_module_only");
                } else {
                    row["symbols"] = result["matches"].take();
                    row["offset"] = json!(a["offset"].as_u64().unwrap_or(0));
                }
            }
            CONTEXT | EDITOR_CONTEXT => {
                let context = self.index.as_ref().ok_or("LIVE_UNINDEXABLE")?.context(
                    field(a, "method_name")?,
                    text,
                    at,
                )?;
                if self.common {
                    row["status"] = context["status"].clone();
                }
                row["source_body_included"] = context["body_included"].clone();
                row["context"] = context;
            }
            _ => return Err(BAD),
        }
        bounded(row)
    }
}

impl Bank {
    fn enabled(&self, name: &str) -> bool {
        TOOLS.contains(&name)
            && (name != ANALYZE || self.analyzer.is_some())
            && (!matches!(name, END_COMMON | END_EDITOR) || self.direct_terminal)
    }

    fn terminal_request(&self, name: &str, args: &Value, pin: &str, sid: &str) -> Check<()> {
        validate(name, args)?;
        need(
            matches!(name, END_COMMON | END_EDITOR) && self.direct_terminal,
            "LIVE_TERMINAL_DISABLED",
        )?;
        need(self.entries.is_empty(), "LIVE_CAPTURE_OPEN")?;
        let op = sha256(format!("{pin}:{sid}").as_bytes());
        need(
            self.closed
                .as_ref()
                .is_some_and(|(common, id)| *common == (name == END_COMMON) && id == &op[..32]),
            "LIVE_TERMINAL_BINDING",
        )
    }

    pub(super) fn open(args: &[OsString]) -> Check<(Self, &[OsString])> {
        let mut bank = Self::default();
        let args = if args.first().is_some_and(|a| a == "--syntax-sha256") {
            let pin = args.get(1).and_then(|s| s.to_str()).ok_or(BAD)?;
            bank.analyzer = Some(syntax::Parser::new(pin)?);
            &args[2..]
        } else {
            args
        };
        need(
            args.first().is_some_and(|s| s == "--owned-editor"),
            "LIVE_OWNER_REQUIRED",
        )?;
        Ok((bank, args))
    }

    // Historical reads by capture ID remain available. A known edit excludes
    // the old version from new multi-module queries until its next capture.
    pub(super) fn mark_edited(&mut self, uid: &str) {
        self.edited.insert(uid.to_owned());
    }

    pub(super) fn retire(&mut self) {
        self.edited.clear();
        self.closed = None;
        self.entries.clear();
        self.seen.clear();
    }
    fn prune(&mut self, at: f64) -> Check<()> {
        if !at.is_finite() || at < 0. || self.last_time.is_some_and(|t| t > at) {
            self.closed = None;
            self.entries.clear();
            return Err("LIVE_CLOCK");
        }
        self.last_time = Some(at);
        for entry in &mut self.entries {
            entry.expire(at);
        }
        Ok(())
    }

    fn plan(
        &mut self,
        name: &str,
        a: &Value,
        cfg: &Settings,
        sid: Option<&str>,
        at: f64,
    ) -> Check<Action> {
        validate(name, a)?;
        self.prune(at)?;
        if name == HEALTH {
            let attached = sid.is_some();
            let captures: Vec<_> = self.entries.iter().map(|e| &e.meta).collect();
            let status = if !attached {
                "DISCONNECTED"
            } else if self.seen.len() >= 64 {
                "BUDGET_EXHAUSTED"
            } else {
                "READY"
            };
            return bounded(json!({"status":status,"source_domain":DOMAIN,"attached":attached,
                "native_connection_closed":false,"writer_authorized":false,"source_body_included":false,
                "retry_authorized":false,"native_read_performed":false,"captures":captures,
                "body_retained":self.entries.iter().any(|e|e.snapshot.is_some())})).map(Action::Reply);
        }
        need(sid.is_some(), "LIVE_ATTACH_REQUIRED")?;
        if matches!(name, OPEN | OPEN_EDITOR) {
            let id = field(a, "object_uuid")?;
            let target = cfg.targets.get(id).ok_or(BAD)?;
            let common = target.kind == "CommonModule";
            need(
                common == (name == OPEN)
                    && (common || target.wire["property_uuid"] == a["property_uuid"]),
                BAD,
            )?;
            need(self.seen.len() < 64, "LIVE_READ_BUDGET")?;
            return Ok(Action::Read(id.into()));
        }
        let common = matches!(
            name,
            OBSERVE | READ_PAGE | SEARCH | CONTEXT | REFRESH | CLOSE | ANALYZE
        );
        let id = field(a, "capture_id")?;
        let i = self
            .entries
            .iter()
            .position(|e| e.common == common && e.meta["capture_id"] == id)
            .ok_or(BAD)?;
        let entry = &self.entries[i];
        if matches!(name, OBSERVE | READ_PAGE | CONTEXT | ANALYZE) {
            need(
                entry.meta["object_uuid"] == a["object_uuid"]
                    && entry.meta["property_uuid"] == a["property_uuid"],
                BAD,
            )?;
        }
        if name == ANALYZE {
            return self
                .analyzer
                .as_ref()
                .ok_or("LIVE_SYNTAX_DISABLED")?
                .report(entry, a)
                .map(Action::Reply);
        }
        if matches!(name, CLOSE | CLOSE_EDITOR) {
            let mut row = if common {
                json!({"status":"LIVE_CAPTURE_CLOSED","capture_id":id})
            } else {
                let mut row = entry.meta.clone();
                row["status"] = json!("CAPTURE_CLOSED");
                for key in ["capture_id", "source_sha256", "revision", "owner_version"] {
                    row[key] = Value::Null;
                }
                row["index_status"] = json!("NOT_CAPTURED");
                row
            };
            row["body_retained"] = json!(false);
            row["native_connection_closed"] = json!(false);
            row["binding_retired"] = json!(false);
            self.closed = Some((common, field(&entry.meta, "operation_id")?.into()));
            self.entries.remove(i);
            return Ok(Action::Reply(row));
        }
        if matches!(name, REFRESH | REFRESH_EDITOR) {
            need(common || entry.snapshot.is_some(), EXPIRED)?;
            need(self.seen.len() < 64, "LIVE_READ_BUDGET")?;
            return Ok(Action::Read(field(&entry.meta, "object_uuid")?.into()));
        }
        let mut row = entry.cached(name, a, at)?;
        if name == CONTEXT && a.get("incoming").is_some() {
            let pin = field(&entry.meta, "scope_sha256")?;
            let session = sid.ok_or(BAD)?;
            let operation = sha256(format!("{pin}:{session}").as_bytes());
            need(entry.meta["operation_id"] == operation[..32], "BSL_INCOMING_SCOPE")?;
            need(!self.edited.contains(field(&entry.meta, "object_uuid")?), "BSL_INCOMING_STALE")?;
            let sources = self.entries.iter().filter_map(|e| {
                if self.edited.contains(e.meta["object_uuid"].as_str()?) {
                    return None;
                }
                e.index.as_ref().map(|index| (index, &e.meta["capture_id"], e.common_name.as_deref()))
            });
            let extra = entry.index.as_ref().ok_or("LIVE_UNINDEXABLE")?
                .incoming(a, sources, cfg.targets.len(), at, entry.common_name.as_deref().ok_or(BAD)?)?;
            row["incoming"] = extra;
        }
        Ok(Action::Reply(bounded(row)?))
    }

    fn publish(
        &mut self,
        cfg: &Settings,
        root: &str,
        pin: &str,
        sid: &str,
        id: String,
        snap: Snapshot,
        common_name: Option<String>,
        at: f64,
    ) -> Check<Value> {
        let target = cfg.targets.get(&snap.uid).ok_or(BAD)?;
        let common = target.kind == "CommonModule";
        need(common == common_name.is_some(), "LIVE_IDENTITY")?;
        need(
            hex(&id, 32)
                && hex(sid, 32)
                && hex(pin, 64)
                && crate::profile::uuid(root)
                && self.seen.len() < 64
                && self.seen.insert(id.clone()),
            "LIVE_IDENTITY",
        )?;
        let body = snap.text.snapshot_text().map_err(|_| EXPIRED)?;
        need(sha256(body.as_bytes()) == snap.source, "LIVE_SOURCE_HASH")?;
        // A valid continuation must always fit the public offset schema,
        // even for clients requesting one Unicode scalar at a time.
        need(body.chars().count() <= 131072, TOO_LONG)?;
        let operation = sha256(format!("{pin}:{sid}").as_bytes());
        let deadline = at + 60.0;
        let mut meta = json!({
            "status":"READY","source_domain":DOMAIN,"capture_id":id,"operation_id":&operation[..32],
            "object_uuid":snap.uid,"property_uuid":target.wire["property_uuid"],
            "root_uuid":root,"source_sha256":snap.source,"sequence":snap.sequence,
            "capture_version":snap.sequence,"native_capture_version":snap.version,
            "captured_at":at,"valid_until":deadline,"body_retained":true,
            "source_body_included":false,"current_editor_unchanged_verified":false,
            "writer_authorized":false,"binding_retired":false,"retry_authorized":false,
            "native_read_performed":false,"native_connection_closed":false,
            "capture_read_verified":true,"state_preservation_verified":true,
            "configuration_saves_authorized":false,"database_updates_authorized":false,
            "repository_mutations_authorized":false});
        if common {
            meta["scope_sha256"] = json!(pin);
            meta["class_uuid"] = target.wire["class_uuid"].clone();
            meta["process_id"] = json!(cfg.pid);
            meta["birth"] = json!(cfg.birth);
            meta["byte_count"] = json!(body.len());
            meta["utf16_units"] = json!(body.encode_utf16().count());
            meta["bom_present"] = json!(body.starts_with('\u{feff}'));
            meta["crlf_count"] = json!(body.matches("\r\n").count());
            meta["ends_lf"] = json!(body.ends_with('\n'));
            meta["document_modified_at_capture"] = json!(snap.text.dirty());
            meta["document_readonly_at_capture"] = json!(!snap.text.writable());
            meta["native_attestation_performed"] = json!(false);
            meta["installation_remains_resident"] = json!(true);
        } else {
            meta["metadata_class_id"] = target.wire["class_uuid"].clone();
            meta["revision"] = json!(snap.sequence);
            meta["owner_version"] = Value::Null;
            meta["change_id"] = Value::Null;
            meta["read_only"] = json!(true);
            meta["applied"] = json!(false);
            for k in [
                "approved_edits",
                "completed_edits",
                "attempted_edits",
                "remaining_edits",
            ] {
                meta[k] = json!(0);
            }
        }
        let index = LiveIndex::build(&meta, body, snap.sequence).ok();
        meta["index_status"] = json!(if index.is_some() {
            "INDEXED"
        } else {
            "UNINDEXABLE"
        });
        self.entries.retain(|e| e.meta["object_uuid"] != snap.uid);
        self.edited.remove(&snap.uid);
        if self.entries.len() >= 8 {
            self.entries.pop_front();
        }
        self.closed = None;
        self.entries.push_back(Entry {
            common_name,
            meta: meta.clone(),
            snapshot: Some(snap),
            index,
            deadline,
            common,
        });
        if common {
            meta["status"] = json!("LIVE_CAPTURE_OBSERVED");
        }
        meta["native_read_performed"] = json!(true);
        bounded(meta)
    }
}

impl Editor {
    fn close_live_channel(&mut self, name: &str, args: &Value) -> Result<Value, Value> {
        let connection = self.state.sessions.len();
        let before = self.state.sequence;
        let prepare = (|| {
            let sid = self
                .state
                .session
                .as_deref()
                .ok_or("LIVE_ATTACH_REQUIRED")?;
            need(self.state.readback.is_none(), "EDITOR_READBACK_REQUIRED")?;
            let owner = self.owner.live_terminal().ok_or("LIVE_TERMINAL_DISABLED")?;
            let (_, pin, _) = self.owner.live_identity(&self.cfg)?;
            self.live
                .as_ref()
                .ok_or(BAD)?
                .terminal_request(name, args, &pin, sid)?;
            owner.check_live_disconnect(before, self.state.open_commands, connection)?;
            Ok(json!({"session_id":sid}))
        })();
        let request = prepare.map_err(|code| self.refuse(code))?;
        // Use the canonical DETACH once. It retires captures, releases our
        // lease only on acknowledgement and latches ambiguous outcomes.
        let body = self.call(DETACH, request)?;
        let proof = (|| {
            need(
                self.state.session.is_none()
                    && self.state.sequence == before + 1
                    && body["status"] == "disconnected"
                    && body["originalProcessClosed"] == false
                    && body["nativeBindingsRetainedUntilOriginalExit"] == true,
                "LIVE_TERMINAL",
            )?;
            self.owner
                .live_terminal()
                .ok_or("LIVE_TERMINAL")?
                .terminal_receipt(self.state.sequence, connection)
        })()
        .map_err(|_| self.state.hold())?;
        let status = if name == END_COMMON {
            "LIVE_RESIDENT_RESOURCES_CLOSED"
        } else {
            "LIVE_EDITOR_OPERATION_RESOURCES_CLOSED"
        };
        Ok(
            json!({"status":status,"knownTerminal":true,"resourcesClosed":true,
            "native_connection_closed":true,"binding_retired":true,"workerResult":0,
            "hostExitCode":0,"terminal_sha256":proof,"sourceWrites":0,
            "originalProcessClosed":false,"nativeBindingsRetainedUntilOriginalExit":true,
            "session_may_have_unsaved_changes":self.state.dirty,"resultKnown":true,
            "automaticRetry":false}),
        )
    }

    pub(crate) fn live_enabled(&self, name: &str) -> bool {
        self.live.as_ref().is_some_and(|b| b.enabled(name))
    }
    pub(super) fn live_call(&mut self, name: &str, args: Value) -> Result<Value, Value> {
        if self.state.held {
            if let Some(bank) = &mut self.live {
                bank.retire();
            }
            return Err(self.state.hold());
        }
        if matches!(name, END_COMMON | END_EDITOR) {
            return self.close_live_channel(name, &args);
        }
        let plan = now().and_then(|at| {
            self.live.as_mut().ok_or(BAD)?.plan(
                name,
                &args,
                &self.cfg,
                self.state.session.as_deref(),
                at,
            )
        });
        let uid = match plan.map_err(|code| self.refuse(code))? {
            Action::Reply(row) => {
                if !matches!(name, HEALTH | CLOSE | CLOSE_EDITOR) {
                    let end = now().map_err(|code| self.refuse(code))?;
                    if !row["valid_until"].as_f64().is_some_and(|deadline| {
                        end < deadline && row["captured_at"].as_f64().is_some_and(|t| t <= end)
                            && row.get("incoming").is_none_or(|v| {
                                v["valid_until"].as_f64().is_some_and(|until| end < until)
                            })
                    }) {
                        if let Some(bank) = &mut self.live {
                            bank.prune(end).map_err(|code| self.refuse(code))?;
                        }
                        return Err(self.refuse(EXPIRED));
                    }
                }
                return Ok(row);
            }
            Action::Read(uid) => uid,
        };
        let sid = self.state.session.clone().ok_or_else(|| self.refuse(BAD))?;
        let (root, pin, mut names) = self
            .owner
            .live_identity(&self.cfg)
            .map_err(|code| self.refuse(code))?;
        let common_name = names.remove(&uid);
        if !self.cfg.targets.get(&uid).is_some_and(|target|
            (target.kind == "CommonModule") == common_name.is_some())
        {
            return Err(self.refuse("LIVE_IDENTITY"));
        }
        let expected = self
            .state
            .source(&self.cfg, &uid)
            .map_err(|code| self.refuse(code))?
            .to_owned();
        let request =
            json!({"session_id":sid,"object_uuid":uid,"expected_sha256":expected,"count":1});
        let public_id = crate::saved::token().map_err(|code| self.refuse(code))?;
        let at = now().map_err(|code| self.refuse(code))?;
        // Never reissue a native read. Move its verified body out of the
        // edit-capable map so this read-only handle cannot authorize a change.
        let reply = self.call(READ, request)?;
        let result = (|| -> Check<Value> {
            let id = field(&reply, "capture_id")?;
            let snap = self.state.captures.remove(id).ok_or(BAD)?;
            need(
                snap.uid == uid && snap.source == expected && snap.sequence == self.state.sequence,
                BAD,
            )?;
            let bank = self.live.as_mut().ok_or(BAD)?;
            need(
                id != public_id && !self.state.captures.contains_key(&public_id),
                BAD,
            )?;
            let row = bank.publish(&self.cfg, &root, &pin, &sid, public_id, snap, common_name, at)?;
            let end = now()?;
            bank.prune(end)?;
            need(end < at + 60., EXPIRED)?;
            Ok(row)
        })();
        result.map_err(|code| {
            if matches!(code, EXPIRED | TOO_LONG) {
                return self.refuse(code);
            }
            if let Some(bank) = &mut self.live {
                bank.retire();
            }
            self.state.hold()
        })
    }
}
