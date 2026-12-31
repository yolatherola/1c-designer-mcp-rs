//! Qualified call sites inside the current binding. The qualifier is a
//! search term, never proof that a receiver resolves to a metadata object.
use super::*;

const ARG: &str = "BSL_INCOMING_ARGUMENTS";
const MAX_RESULTS: usize = 64;

pub(crate) fn schema() -> Value {
    json!({"type":"object","additionalProperties":false,
        "required":["qualifier","expected_sha256","revision"],
        "properties":{
            "qualifier":{"type":"string","minLength":1,"maxLength":128},
            "expected_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
            "revision":{"type":"integer","minimum":1,"maximum":MAX}
        }})
}

fn identifier(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 128
        && s.starts_with(|c: char| c == '_' || c.is_alphabetic()) && s.chars().all(ident)
}

pub(crate) fn valid(v: &Value) -> bool {
    v.as_object().is_some_and(|o| o.len() == 3)
        && v["qualifier"].as_str().is_some_and(identifier)
        && v["expected_sha256"].as_str().is_some_and(|s| hex(s, 64))
        && v["revision"].as_u64().is_some_and(|n| (1..=MAX).contains(&n))
}

pub(super) struct Site {
    receiver: String,
    callee: String,
    line: usize,
}

// Stream through the already masked lines. Keep only the last four tokens.
// A.B.C() must not match B.C(). Comments and newlines may split a call.
pub(super) fn collect(code: &[String], begin: usize, end: usize, budget: &mut usize) -> Vec<Site> {
    let mut result = Vec::new();
    let mut prev = [""; 4];
    let mut last_line = 0;
    for (n, line) in code.iter().enumerate().take(end).skip(begin) {
        let mut tail = line.trim_start();
        while let Some(c) = tail.chars().next() {
            let (token, rest) = if ident(c) { word(tail) } else { tail.split_at(c.len_utf8()) };
            if token == "(" && prev[0] != "." && prev[2] == "."
                && identifier(prev[1]) && identifier(prev[3])
            {
                if *budget == 0 {
                    return Vec::new();
                }
                *budget -= 1;
                result.push(Site {
                    receiver: prev[1].to_lowercase(), callee: prev[3].to_lowercase(),
                    line: last_line,
                });
            }
            prev.rotate_left(1);
            prev[3] = token;
            last_line = n + 1;
            tail = rest.trim_start();
        }
    }
    result
}

pub(in crate::saved) fn query<'a>(
    a: &Value,
    target: &Observation,
    others: impl Iterator<Item = (&'a Observation, Option<&'a Value>)>,
    allowed: usize,
    at: f64,
) -> Check<Value> {
    let request = &a["incoming"];
    need(valid(request) && a["include_stale"] != true, ARG)?;
    need(!target.stale(at) && request["expected_sha256"] == target.digest
        && request["revision"] == target.revision, "BSL_INCOMING_STALE")?;
    let name = a["method_name"].as_str().filter(|s| identifier(s)).ok_or(ARG)?.to_lowercase();
    let qualifier = request["qualifier"].as_str().ok_or(ARG)?.to_lowercase();
    let module = target.parsed.as_ref().ok_or("BSL_INCOMING_UNINDEXABLE")?;
    let mut definitions = module.methods.iter().filter(|m| m.name.to_lowercase() == name);
    need(definitions.next().is_some_and(|m| m.exported) && definitions.next().is_none(),
        "BSL_INCOMING_UNIQUE_EXPORT_REQUIRED")?;

    let mut until = target.fresh_until;
    let mut count = 0;
    let mut rows = Vec::new();
    let mut inputs = Vec::new();
    for (other, capture) in others {
        if other.id == target.id || other.stale(at) {
            continue;
        }
        let Some(parsed) = other.parsed.as_ref().filter(|p| p.sites_complete) else {
            continue;
        };
        until = until.min(other.fresh_until);
        let source = json!({"object_uuid":other.id,"property_uuid":other.property,
            "source_sha256":other.digest,"revision":other.revision,"capture_id":capture});
        inputs.push(source.clone());
        for method in &parsed.methods {
            for site in &method.sites {
                if site.receiver == qualifier && site.callee == name {
                    count += 1;
                    if rows.len() < MAX_RESULTS {
                        need(identifier(&method.name), "BSL_INCOMING_UNINDEXABLE")?;
                        rows.push(json!({"source":source,"caller":method.name,
                            "line":site.line,"declaration_line":method.start}));
                    }
                }
            }
        }
    }
    let scanned = inputs.len();
    let possible = allowed.checked_sub(1).ok_or(ARG)?;
    need(scanned <= possible, ARG)?;
    Ok(json!({"qualifier":request["qualifier"],"method_name":a["method_name"],
        "match_kind":"qualified_lexical_candidate","global_resolution":"UNVERIFIED",
        "target":target.target(),"source_sha256":target.digest,"revision":target.revision,
        "valid_until":until,"line_base":1,"total":count,"truncated":count>rows.len(),
        "matches":rows,"inputs":inputs,"other_granted_modules":possible,
        "other_scanned_modules":scanned,"omitted_modules":possible-scanned,
        "configuration_wide":false,"source_read_performed":false,"writer_authorized":false}))
}
