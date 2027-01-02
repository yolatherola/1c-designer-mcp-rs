//! Exact selected resources of one unbound training FileDB. No full configuration reads.
use super::*;
use crate::profile::{hex, uuid};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Scope {
    configuration: String,
    admin: String,
    denied: String,
    catalog: String,
    hooks: String,
    hook_text_sha256: String,
    before: BTreeMap<String, String>,
    applied_rights_sha256: String,
}
const DRIFT: &str = "ROLE_LAYER_DRIFT";
#[derive(PartialEq, Copy, Clone)]
pub(crate) enum Phase {
    Before,
    Loaded,
    Applied,
}

impl Scope {
    pub(crate) fn validate(&self, id: &str) -> Check<()> {
        let keys = [
            id,
            &self.configuration,
            &self.admin,
            &self.denied,
            &self.catalog,
            &self.hooks,
        ];
        let distinct = keys.into_iter().collect::<BTreeSet<_>>();
        need(
            distinct.len() == 6
                && distinct
                    .iter()
                    .all(|s| uuid(s) && *s != "00000000-0000-0000-0000-000000000000"),
            DRIFT,
        )?;
        let mut expected = BTreeSet::new();
        for name in keys {
            expected.insert(name.to_string());
            if name != self.configuration && name != self.catalog {
                expected.insert(format!("{name}.0"));
            }
        }
        need(
            self.before.keys().eq(expected.iter())
                && self.before.values().all(|p| hex(p, 64))
                && hex(&self.hook_text_sha256, 64)
                && hex(&self.applied_rights_sha256, 64)
                && self.before.get(&format!("{id}.0")) != Some(&self.applied_rights_sha256),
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
        let changed = format!("{id}.0");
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
                need(t.names.len() == if pending { 5 } else { 0 }, DRIFT)?;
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
                if saved && name != id && name != &changed {
                    continue;
                }
                let expected = if name == &changed && (saved || phase == Phase::Applied) {
                    &self.applied_rights_sha256
                } else {
                    old
                };
                let raw = t.inflate(&mut s, name, MAX_SOURCE)?;
                need(&hash(&raw) == expected, DRIFT)?;
                if name == &self.hooks {
                    need(
                        resource::module_name(&raw, &self.hooks)? == "FixtureHooks",
                        DRIFT,
                    )?;
                } else if name == &format!("{}.0", self.hooks) {
                    let module = resource::module(&raw)?;
                    let normalized = utf8(&module)?.replace("\r\n", "\n");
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
