//! Explicit refresh of already observed modules. Pins identify the prior
//! observation, not the expected content of the new read.
use super::*;
use std::collections::BTreeSet;

const LIMIT: usize = 4;
const CHANGED: &str = "SAVED_REFRESH_PIN";

pub(super) fn schema() -> Value {
    let id = json!({"type":"string","pattern":"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"});
    json!({"type":"array","minItems":1,"maxItems":LIMIT,
        "description":"Only these prior observations. Pin each by its last indexed hash and revision.",
        "items":{"type":"object","additionalProperties":false,
            "required":["object_uuid","property_uuid","revision","expected_sha256"],
            "properties":{"object_uuid":id,"property_uuid":id,
                "revision":{"type":"integer","minimum":1,"maximum":MAX},
                "expected_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"}}}})
}

pub(super) fn valid(value: &Value) -> bool {
    let Some(rows) = value.as_array() else { return false };
    let mut ids = BTreeSet::new();
    (1..=LIMIT).contains(&rows.len()) && rows.iter().all(|row| {
        row.as_object().is_some_and(|o| o.len() == 4)
            && row["object_uuid"].as_str().is_some_and(|id| uuid(id) && ids.insert(id))
            && row["property_uuid"].as_str().is_some_and(uuid)
            && row["revision"].as_u64().is_some_and(|r| (1..=MAX).contains(&r))
            && row["expected_sha256"].as_str().is_some_and(|s| hex(s, 64))
    })
}

impl Reader {
    pub(super) fn refresh_selected(&self, s: &mut State, value: &Value) -> Check<Value> {
        let rows = value.as_array().ok_or(BAD)?;
        // The binding mutex stays held from preflight through the final result.
        // Expiry alone is a reason to refresh. Never accept pins from a
        // different binding or a superseded revision.
        let mut selected = Vec::new();
        for row in rows {
            let id = row["object_uuid"].as_str().ok_or(BAD)?;
            let prop = self.properties.get(id).ok_or("SAVED_TARGET")?;
            need(row["property_uuid"] == *prop, "SAVED_TARGET")?;
            let item = s.records.iter().find(|r| r.id == id).ok_or(CHANGED)?;
            need(item.property == *prop && item.parsed.is_some()
                && row["revision"] == item.revision && row["expected_sha256"] == item.digest, CHANGED)?;
            selected.push(id);
        }
        need(s.sequence <= MAX - selected.len() as u64, "SAVED_REVISION")?;

        let mut results = Vec::new();
        let (mut indexed, mut reused, mut failed, mut unindexed) = (0, 0, 0, 0);
        let mut deadline = s.until;
        for id in selected {
            let report = match self.obtain(s, id, None) {
                Ok(row) if row["index_fresh"] == true => {
                    let item = s.records.iter().find(|r| r.id == id).ok_or(CHANGED)?;
                    deadline = deadline.min(item.fresh_until);
                    if row["index_status"] == "UNCHANGED" {
                        reused += 1;
                    } else {
                        indexed += 1;
                    }
                    json!({"object_uuid":id,"property_uuid":item.property,
                        "revision":item.revision,"source_sha256":item.digest,
                        "index_status":row["index_status"],"index_fresh":true})
                }
                Ok(row) => {
                    unindexed += 1;
                    json!({"object_uuid":id,"property_uuid":row["property_uuid"],
                        "index_status":"UNINDEXABLE","index_fresh":false,"code":row["index_reason"]})
                }
                Err(e) if unknown(e) || e == STALE => return Err(e),
                Err(e) => {
                    failed += 1;
                    json!({"object_uuid":id,"property_uuid":self.properties[id],
                        "index_status":"REFUSED","index_fresh":false,"code":e})
                }
            };
            results.push(report);
        }
        let end = now()?;
        need(end < deadline, "SAVED_SNAPSHOT_EXPIRED")?;
        Ok(json!({"mode":"selected","refresh_budget":LIMIT,"refreshed":indexed+reused,
            "reindexed":indexed,"reused":reused,"refused":failed,"unindexable":unindexed,
            "remaining_stale":s.records.iter().filter(|r| r.stale(end)).count(),
            "observations":results,"body_retained":false,"valid_until":deadline}))
    }
}
