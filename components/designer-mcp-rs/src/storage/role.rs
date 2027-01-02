//! Exact selected resources of one unbound training FileDB. No full configuration reads.
use super::*;
use crate::profile::{hex, uuid};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Scope {
    configuration: String,
    admin: Option<String>,
    denied: Option<String>,
    counter: Option<String>,
    catalog: Option<String>,
    managed_application: Option<String>,
    applied_job_sha256: Option<String>,
    hooks: String,
    hook_text_sha256: String,
    before: BTreeMap<String, String>,
    applied_rights_sha256: Option<String>,
    applied_event_sha256: Option<String>,
}
const DRIFT: &str = "ROLE_LAYER_DRIFT";
#[derive(PartialEq, Copy, Clone)]
pub(crate) enum Phase {
    Before,
    Loaded,
    Applied,
}

impl Scope {
    pub(crate) fn event(&self) -> bool {
        self.counter.is_some() && !self.scheduled()
    }
    pub(crate) fn scheduled(&self) -> bool {
        self.managed_application.is_some()
    }
    fn target(&self, id: &str) -> Check<(String, &str)> {
        if self.scheduled() {
            need(
                self.applied_event_sha256.is_none() && self.applied_rights_sha256.is_none(),
                DRIFT,
            )?;
            return Ok((
                id.to_owned(),
                self.applied_job_sha256.as_deref().ok_or(DRIFT)?,
            ));
        }
        need(self.applied_job_sha256.is_none(), DRIFT)?;
        match (
            &self.applied_rights_sha256,
            &self.applied_event_sha256,
            self.event(),
        ) {
            (Some(hash), None, false) => Ok((format!("{id}.0"), hash)),
            (None, Some(hash), true) => Ok((id.to_owned(), hash)),
            _ => Err(DRIFT),
        }
    }
    pub(crate) fn validate(&self, id: &str) -> Check<()> {
        let mut keys: Vec<&str> = vec![id, &self.configuration, &self.hooks];
        match (&self.catalog, &self.managed_application) {
            (Some(c), None) => keys.push(c),
            (None, Some(a)) if self.counter.is_some() => keys.push(a),
            _ => return Err(DRIFT),
        }
        match (&self.admin, &self.denied, &self.counter) {
            (Some(admin), Some(denied), None) => keys.extend([admin.as_str(), denied.as_str()]),
            (None, None, Some(counter)) => keys.push(counter),
            _ => return Err(DRIFT),
        }
        let distinct = keys.iter().copied().collect::<BTreeSet<_>>();
        need(
            distinct.len() == keys.len()
                && distinct
                    .iter()
                    .all(|s| uuid(s) && *s != "00000000-0000-0000-0000-000000000000"),
            DRIFT,
        )?;
        let mut expected = BTreeSet::new();
        for name in keys {
            if Some(name) == self.managed_application.as_deref() {
                expected.insert(format!("{name}.6"));
                continue;
            }
            expected.insert(name.to_string());
            if name == self.hooks
                || (self.scheduled() && name == id)
                || (self.admin.is_some()
                    && name != self.configuration
                    && Some(name) != self.catalog.as_deref())
            {
                expected.insert(format!("{name}.0"));
            }
        }
        let (key, pin) = self.target(id)?;
        need(
            self.before.keys().eq(expected.iter())
                && self.before.values().all(|p| hex(p, 64))
                && hex(&self.hook_text_sha256, 64)
                && hex(pin, 64)
                && self.before[&key] != pin,
            DRIFT,
        )
    }
    pub(crate) fn inspect<R: Read + Seek>(&self, f: &mut R, id: &str, phase: Phase) -> Check<()> {
        self.validate(id)?;
        let mut s = Source::new(f)?;
        let files = Config::table(&mut s, "FILES", "BYNAMENO_FILES")?;
        need(
            files.record(&mut s, "depot.nfo", false)?.is_none(),
            "ROLE_REPOSITORY",
        )?;
        let (changed, applied) = self.target(id)?;
        for (saved, table, idx) in [
            (false, "CONFIG", INDEX),
            (true, "CONFIGSAVE", "BYNAMENO_CONFIGSAVE"),
        ] {
            let t = Config::table(&mut s, table, idx)?;
            need(
                t.record(&mut s, "DynamicallyUpdated", false)?.is_none(),
                DRIFT,
            )?;
            if saved {
                let pending = phase == Phase::Loaded;
                need(
                    t.names.len()
                        == if pending {
                            if self.event() { 4 } else { 5 }
                        } else {
                            0
                        },
                    DRIFT,
                )?;
                if !pending {
                    continue;
                }
                for k in ["root", "version", "versions"] {
                    t.record(&mut s, k, true)?;
                }
            } else {
                let marker = format!("\u{feff}{{2,{},}}", self.configuration);
                need(t.inflate(&mut s, "root", 128)? == marker.as_bytes(), DRIFT)?;
            }
            for (name, old) in &self.before {
                if saved
                    && name != id
                    && name != &changed
                    && !(self.scheduled() && name == &format!("{id}.0"))
                {
                    continue;
                }
                let expected: &str = if name == &changed && (saved || phase == Phase::Applied) {
                    applied
                } else {
                    old
                };
                let raw = t.inflate(&mut s, name, MAX_SOURCE)?;
                need(hash(&raw) == expected, DRIFT)?;
                if let Some(app) = &self.managed_application {
                    if name == &self.configuration {
                        let marker = format!("{{1,0,{app}}},\"MetadataAccessEventsFixture\"");
                        need(
                            raw.windows(marker.len())
                                .filter(|w| *w == marker.as_bytes())
                                .count()
                                == 1,
                            DRIFT,
                        )?;
                    }
                    if name == &format!("{app}.6") {
                        check_job_module(&raw, WAITER)?;
                    }
                    if name == &format!("{}.0", self.hooks) {
                        check_job_module(&raw, HANDLER)?;
                    }
                }
                if name == &self.hooks {
                    need(
                        resource::module_name(&raw, &self.hooks)? == "FixtureHooks",
                        DRIFT,
                    )?;
                } else if name == &format!("{}.0", self.hooks) {
                    let module = resource::module(&raw)?;
                    let normalized = utf8(&module)?.replace("\r\n", "\n");
                    if self.event() {
                        need(event_hooks(&normalized), DRIFT)?;
                    }
                    need(
                        !normalized.contains('\r')
                            && hash(normalized.as_bytes()) == self.hook_text_sha256,
                        DRIFT,
                    )?;
                }
            }
        }
        s.verify()?;
        Ok(())
    }
}

// Fixed teaching modules: the client observes the schedule and exits. Only the
// scheduled procedure increments FixtureHits. A fresh grant cannot change either.
const WAITER: &str = "0ae985028f30a1f18fdd569106d884e0a2e84e7d03abbccd3ac87a48603e567c";
const HANDLER: &str = "f37eaff81694b94d8806299219d15a37bc887b9309be056aee67e3e3948ffedb";
fn check_job_module(raw: &[u8], expected: &str) -> Check<()> {
    let code = resource::module(raw)?;
    let normalized = utf8(&code)?.replace("\r\n", "\n");
    need(
        !normalized.contains('\r') && hash(normalized.as_bytes()) == expected,
        DRIFT,
    )
}

fn event_hooks(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .eq([
            "Procedure IgnoreFixtureWrite(Source, Cancel) Export",
            "EndProcedure",
            "Procedure OnFixtureWrite(Source, Cancel) Export",
            "Constants.FixtureHits.Set(Constants.FixtureHits.Get() + 1);",
            "EndProcedure",
        ])
}
#[cfg(test)]
#[test]
fn event_hook_cannot_add_a_second_action() {
    let body = "Procedure IgnoreFixtureWrite(Source, Cancel) Export\nEndProcedure\nProcedure OnFixtureWrite(Source, Cancel) Export\nConstants.FixtureHits.Set(Constants.FixtureHits.Get() + 1);\nEndProcedure";
    assert!(event_hooks(body));
    assert!(!event_hooks(&body.replace("+ 1", "+ 2")));
    assert!(!event_hooks(
        &body.replace("EndProcedure", "Other();\nEndProcedure")
    ));
}
