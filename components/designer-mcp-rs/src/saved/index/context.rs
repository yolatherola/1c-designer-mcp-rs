//! One lexical hop inside a single, still-owned RAM snapshot.
use super::*;

const LIMIT: usize = 24 * 1024;
const BOUND: &str = "LIVE_CONTEXT_BOUND";

fn size(item: &Value) -> Check<usize> {
    Ok(serde_json::to_vec(item).map_err(|_| BOUND)?.len())
}
fn add(used: &mut usize, to: &mut Value, v: Value) -> Check<bool> {
    let dest = to.as_array_mut().ok_or(BOUND)?;
    let next = *used + size(&v)? + usize::from(!dest.is_empty());
    if next > LIMIT - 512 {
        return Ok(false);
    }
    *used = next;
    dest.push(v);
    Ok(true)
}
fn omit(row: &mut Value, key: &str, count: usize) {
    let n = row["omissions"][key].as_u64().unwrap_or(0);
    row["omissions"][key] = json!(n + count as u64);
}

// A receiver split by whitespace, comments or a line break must never
// turn into a local call merely because an unqualified name also exists.
fn qualified(body: &str) -> BTreeSet<(usize, String)> {
    let mut result = BTreeSet::new();
    let mut block = false;
    let mut dot = false;
    for (i, line) in body.lines().enumerate() {
        let mut rest = line;
        while !rest.is_empty() {
            if block {
                if let Some((_, tail)) = rest.split_once("*/") {
                    block = false;
                    rest = tail;
                    continue;
                }
                break;
            }
            rest = rest.trim_start();
            if rest.is_empty() || rest.starts_with("//") {
                break;
            }
            if let Some(tail) = rest.strip_prefix("/*") {
                block = true;
                rest = tail;
                continue;
            }
            let (name, tail) = word(rest);
            if name.is_empty() {
                dot = rest.starts_with('.');
                rest = &rest[rest.chars().next().unwrap().len_utf8()..];
            } else {
                if dot && tail.trim_start().starts_with('(') {
                    result.insert((i + 1, name.to_lowercase()));
                }
                dot = false;
                rest = tail;
            }
        }
    }
    result
}

fn snippet(
    m: &Method,
    role: &str,
    body: &str,
    lines: &[(usize, usize)],
    max: usize,
) -> Check<Value> {
    let &(start, offset) = lines
        .get(m.start.checked_sub(1).ok_or(BOUND)?)
        .ok_or(BOUND)?;
    let end = lines.get(m.end).ok_or(BOUND)?.0;
    let input = body.get(start..end).ok_or(BOUND)?;
    let mut bytes = 0;
    let mut spent = 0;
    for ch in input.chars() {
        let cost = match ch {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
            c if c < ' ' => 6,
            c => c.len_utf8(),
        };
        if spent + cost > max {
            break;
        }
        spent += cost;
        bytes += ch.len_utf8();
    }
    if input[..bytes].ends_with('\r') && input[bytes..].starts_with('\n') {
        bytes -= 1
    }
    let text = &input[..bytes];
    Ok(
        json!({"name":m.name,"role":role,"method_start_line":m.start,"method_end_line":m.end,
        "start_line":m.start,"end_line":m.start+text.lines().count().saturating_sub(1),"line_base":1,
        "start_offset":offset,"end_offset":offset+text.chars().count(),"offset_base":0,
        "position_unit":"unicode_code_points","text":text,"utf8_bytes":bytes,"truncated":bytes<input.len()}),
    )
}

fn finish(mut row: Value) -> Check<Value> {
    let fragments = row["snippets"].as_array().ok_or(BOUND)?;
    let included = fragments
        .iter()
        .any(|f| f["text"].as_str().is_some_and(|s| !s.is_empty()));
    let cut = fragments.iter().any(|f| f["truncated"] == true)
        || row["omissions"]
            .as_object()
            .ok_or(BOUND)?
            .values()
            .any(|n| n != 0);
    row["truncated"] = json!(cut);
    row["body_included"] = json!(included);
    row["body_available"] = json!(included);
    for _ in 0..4 {
        let n = size(&row)?;
        need(n <= LIMIT, BOUND)?;
        if row["budget"]["used_utf8_bytes"] == n {
            return Ok(row);
        }
        row["budget"]["used_utf8_bytes"] = json!(n);
    }
    Err(BOUND)
}

pub(in crate::saved) fn build(
    r: &Observation,
    scope: &Value,
    name: &str,
    body: &str,
    at: f64,
) -> Check<Value> {
    let methods = &r.parsed.as_ref().ok_or(BOUND)?.methods;
    let mut names: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, m) in methods.iter().enumerate() {
        names.entry(m.name.to_lowercase()).or_default().push(i);
    }
    let folded = name.to_lowercase();
    let selected = names.get(&folded).map(Vec::as_slice).unwrap_or_default();
    let unique = selected.len() == 1;
    let status = match selected.len() {
        0 => "NOT_FOUND",
        1 => "FOUND",
        _ => "AMBIGUOUS",
    };
    let mut row = json!({"status":status,"entries":[],"callers":[],"neighbors":[],"unresolved":[],"snippets":[],
        "stale":false,"body_available":false,"body_included":false,
        "coverage":{"scope":scope,"cache_epoch":1,"coverage":"observed_modules_only",
          "observed_modules":1,"fresh_modules":1,"stale_targets":[],"body_retained":false,
          "semantic_validation":"UNVERIFIED","global_resolution":"UNVERIFIED","native_provider_integrated":false,"writer_authorized":false},
        "neighborhood_coverage":"captured_module_only","lexical_only":true,
        "resolution_kind":"lexical_direct_calls","semantic_validation":"UNVERIFIED",
        "global_resolution":"UNVERIFIED","writer_authorized":false,"truncated":false,
        "omissions":{"entries":0,"direct_calls":0,"callers":0,"neighbors":0,"unresolved":0,
            "snippets":0,"candidate_definitions":0,"call_sites":0,"symbol_metadata":0},
        "budget":{"limit_utf8_bytes":LIMIT,"used_utf8_bytes":0,"method_text_limit_utf8_bytes":8192,"max_neighbors":8}});
    if selected.is_empty() {
        return finish(row);
    }
    let mut used = size(&row)?;
    let mut lines = vec![(0, 0)];
    let (mut bytes, mut points) = (0, 0);
    for line in body.split_inclusive('\n') {
        bytes += line.len();
        points += line.chars().count();
        lines.push((bytes, points));
    }
    let veto = qualified(body);
    let mut neighbors = Vec::new();
    let mut roles = vec![BTreeSet::new(); methods.len()];
    let mut callers: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut edges = Vec::new();
    let mut neighbor = |i: usize, role: &'static str| {
        if selected.binary_search(&i).is_err() {
            if roles[i].is_empty() {
                neighbors.push(i);
            }
            roles[i].insert(role);
        }
    };
    for (i, m) in methods.iter().enumerate() {
        for (callee, line) in &m.calls {
            let key = callee.to_lowercase();
            let external = key.contains('.');
            let uncertain = !external && veto.contains(&(*line, key.clone()));
            if selected.binary_search(&i).is_ok() {
                let options = if external || uncertain {
                    &[][..]
                } else {
                    names.get(&key).map(Vec::as_slice).unwrap_or_default()
                };
                if let [j] = options {
                    neighbor(*j, "callee");
                }
                edges.push((i, callee, *line, options, uncertain));
            }
            if !external && !uncertain && key == folded {
                callers.entry(i).or_default().push(*line);
                neighbor(i, "caller");
            }
        }
    }
    let sym = |i: usize| symbol(r, &methods[i], scope, at);
    let mut positions = BTreeMap::new();
    for &i in selected.iter().take(4) {
        let mut s = sym(i);
        if !add(
            &mut used,
            &mut row["entries"],
            json!({"symbol":s,"direct_calls":[]}),
        )? {
            s.as_object_mut().ok_or(BOUND)?.retain(|k, _| {
                matches!(
                    k.as_str(),
                    "target"
                        | "source_sha256"
                        | "revision"
                        | "name"
                        | "kind"
                        | "start_line"
                        | "end_line"
                        | "line_base"
                        | "semantic_validation"
                        | "writer_authorized"
                )
            });
            s["metadata_truncated"] = json!(true);
            if !add(
                &mut used,
                &mut row["entries"],
                json!({"symbol":s,"direct_calls":[]}),
            )? {
                continue;
            }
            omit(&mut row, "symbol_metadata", 1);
        }
        positions.insert(i, positions.len());
    }
    omit(&mut row, "entries", selected.len() - positions.len());
    if unique
        && !add(
            &mut used,
            &mut row["snippets"],
            snippet(&methods[selected[0]], "requested", body, &lines, 8192)?,
        )?
    {
        omit(&mut row, "snippets", 1);
    }
    omit(&mut row, "neighbors", neighbors.len().saturating_sub(8));
    for i in neighbors.into_iter().take(8) {
        if !add(
            &mut used,
            &mut row["neighbors"],
            json!({"symbol":sym(i),"relations":roles[i]}),
        )? {
            omit(&mut row, "neighbors", 1);
        } else if unique
            && !add(
                &mut used,
                &mut row["snippets"],
                snippet(&methods[i], "neighbor", body, &lines, 1024)?,
            )?
        {
            omit(&mut row, "snippets", 1);
        }
    }
    omit(&mut row, "callers", callers.len().saturating_sub(8));
    for (i, sites) in callers.into_iter().take(8) {
        let caller = json!({"symbol":sym(i),"call_sites":&sites[..sites.len().min(4)],"line_base":1,
            "resolution":if unique{"local"}else{"ambiguous_local"},"global_resolution":"UNVERIFIED","writer_authorized":false});
        if !add(&mut used, &mut row["callers"], caller)? {
            omit(&mut row, "callers", 1)
        }
        omit(&mut row, "call_sites", sites.len().saturating_sub(4));
    }
    let mut considered = 0;
    for (i, callee, line, options, uncertain) in edges {
        let resolution = match options.len() {
            0 => "unresolved",
            1 => "local",
            _ => "ambiguous_local",
        };
        if let Some(&j) = positions.get(&i).filter(|_| considered < 32) {
            considered += 1;
            let candidates: Vec<_> = options.iter().take(4).map(|&k| sym(k)).collect();
            let mut edge = json!({"callee":callee,"line":line,"line_base":1,"resolution":resolution,
                "candidates":candidates,"global_resolution":"UNVERIFIED","writer_authorized":false});
            if uncertain {
                edge["resolution_reason"] = json!("qualified_callsite_uncertain")
            }
            if !add(&mut used, &mut row["entries"][j]["direct_calls"], edge)? {
                omit(&mut row, "direct_calls", 1)
            }
            omit(
                &mut row,
                "candidate_definitions",
                options.len().saturating_sub(4),
            );
        } else {
            omit(&mut row, "direct_calls", 1)
        }
        if resolution != "local" {
            let class = if uncertain {
                "qualified_callsite_uncertain"
            } else if callee.contains('.') {
                "qualified_unresolved"
            } else if !options.is_empty() {
                "ambiguous_local"
            } else {
                "unresolved_unqualified"
            };
            let dep = json!({"callee":callee,"line":line,"line_base":1,"resolution":resolution,
                "classification":class,"module_identity_verified":false,"global_resolution":"UNVERIFIED"});
            if row["unresolved"].as_array().ok_or(BOUND)?.len() >= 16
                || !add(&mut used, &mut row["unresolved"], dep)?
            {
                omit(&mut row, "unresolved", 1)
            }
        }
    }
    finish(row)
}
