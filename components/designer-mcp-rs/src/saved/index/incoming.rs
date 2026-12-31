//! Qualified call sites inside the current binding. The qualifier is a
//! search term, never proof that a receiver resolves to a metadata object.
use super::*;

const ARG: &str = "BSL_INCOMING_ARGUMENTS";
const MAX_RESULTS: usize = 64;
const MAX_DEPTH: u64 = 4;

pub(crate) fn schema() -> Value {
    json!({"type":"object","additionalProperties":false,
        "required":["qualifier","expected_sha256","revision"],
        "properties":{
            "qualifier":{"type":"string","minLength":1,"maxLength":128},
            "expected_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
            "revision":{"type":"integer","minimum":1,"maximum":MAX},
            "max_depth":{"type":"integer","minimum":1,"maximum":MAX_DEPTH,
                "description":"Return the bounded graph of qualified callers within the current snapshots."}
        }})
}

fn identifier(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 128
        && s.starts_with(|c: char| c == '_' || c.is_alphabetic()) && s.chars().all(ident)
}

pub(crate) fn valid(v: &Value) -> bool {
    v.as_object().is_some_and(|o| o.len() == 3 + usize::from(o.contains_key("max_depth")))
        && v.get("max_depth").is_none_or(|d| d.as_u64().is_some_and(|n| (1..=MAX_DEPTH).contains(&n)))
        && v["qualifier"].as_str().is_some_and(identifier)
        && v["expected_sha256"].as_str().is_some_and(|s| hex(s, 64))
        && v["revision"].as_u64().is_some_and(|n| (1..=MAX).contains(&n))
}

pub(super) struct Site {
    receiver: String,
    callee: String,
    line: usize,
    conflict: Option<&'static str>,
}

// Each module owns its own reverse index. Replacing an observation or
// retiring a capture drops exactly its sites. Never cache resolved edges
// across changes of scope, expiry or revision.
pub(super) struct Callers(Vec<(usize, Site)>);

impl Site {
    fn key(&self) -> (&str, &str) {
        (&self.receiver, &self.callee)
    }
}

impl Callers {
    pub(super) fn index(methods: &mut [Method], complete: bool) -> Self {
        let mut rows = Vec::new();
        for (i, method) in methods.iter_mut().enumerate() {
            let sites = std::mem::take(&mut method.sites);
            if complete {
                rows.extend(sites.into_iter().map(|site| (i, site)));
            }
        }
        // Stable sort preserves declaration and source order for a given key.
        rows.sort_by(|a, b| a.1.key().cmp(&b.1.key()));
        Self(rows)
    }

    fn matching(&self, receiver: &str, callee: &str) -> &[(usize, Site)] {
        let key = (receiver, callee);
        let start = self.0.partition_point(|(_, s)| s.key() < key);
        let tail = &self.0[start..];
        &tail[..tail.partition_point(|(_, s)| s.key() == key)]
    }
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
                    conflict: None,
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

// Record evidence only for names used as receivers. The map is bounded by
// the call-site budget. Missing evidence does not establish a global binding.
fn declarations<'a>(
    lines: impl Iterator<Item = &'a String>,
    names: &BTreeSet<&str>,
    bindings: &mut BTreeMap<String, &'static str>,
    scope: &'static str,
) {
    let mut list = false;
    for line in lines {
        for statement in line.split_inclusive(';') {
            let (head, rest) = word(statement.trim_start());
            let keyword = head.to_lowercase();
            let decl = matches!(keyword.as_str(), "перем" | "var");
            if list || decl {
                for part in (if decl { rest } else { statement }).split(',') {
                    let name = word(part.trim_start()).0.to_lowercase();
                    if names.contains(name.as_str()) {
                        bindings.entry(name).or_insert(scope);
                    }
                }
                list = !statement.ends_with(';');
            } else if matches!(keyword.as_str(), "для" | "for") {
                let (first, rest) = word(rest.trim_start());
                let name = if matches!(first.to_lowercase().as_str(), "каждого" | "each") {
                    word(rest.trim_start()).0
                } else {
                    first
                }.to_lowercase();
                if names.contains(name.as_str()) {
                    bindings.entry(name).or_insert("loop_variable");
                }
            } else if rest.trim_start().starts_with('=') {
                let name = head.to_lowercase();
                if names.contains(name.as_str()) {
                    bindings.entry(name).or_insert("assignment");
                }
            }
        }
    }
}

pub(super) fn annotate(code: &[String], methods: &mut [Method]) {
    let names: BTreeSet<_> = methods.iter().flat_map(|m| &m.sites)
        .map(|site| site.receiver.as_str()).collect();
    if names.is_empty() {
        return;
    }
    let mut module = BTreeMap::new();
    let mut start = 0;
    for method in methods.iter() {
        declarations(code[start..method.start - 1].iter(), &names, &mut module, "module_variable");
        start = method.end;
    }
    declarations(code[start..].iter(), &names, &mut module, "module_variable");
    for method in methods.iter_mut().filter(|m| !m.sites.is_empty()) {
        let names: BTreeSet<_> = method.sites.iter().map(|s| s.receiver.as_str()).collect();
        let mut local = BTreeMap::new();
        let body = &code[method.start - 1..method.end];
        let close = body.iter().position(|line| line.contains(')')).unwrap_or(0);
        // Use the masked signature. Defaults may contain commas and comments.
        let header = body[..=close].join(" ");
        if let Some((_, params)) = header.split_once('(') {
            for param in params.split(')').next().unwrap_or("").split(',') {
                let (head, rest) = word(param.trim_start());
                let name = if matches!(head.to_lowercase().as_str(), "знач" | "val") {
                    word(rest.trim_start()).0
                } else {
                    head
                }.to_lowercase();
                if names.contains(name.as_str()) {
                    local.insert(name, "parameter");
                }
            }
        }
        declarations(body[close + 1..].iter(), &names, &mut local, "local_variable");
        for site in &mut method.sites {
            site.conflict = local.get(&site.receiver).or_else(|| module.get(&site.receiver)).copied();
        }
    }
}

pub(in crate::saved) fn query<'a>(
    a: &Value,
    target: &Observation,
    others: impl Iterator<Item = (&'a Observation, Option<&'a Value>, Option<&'a str>)>,
    allowed: usize,
    at: f64,
    common_name: &str,
) -> Check<Value> {
    let request = &a["incoming"];
    need(valid(request) && a["include_stale"] != true, ARG)?;
    need(!target.stale(at) && request["expected_sha256"] == target.digest
        && request["revision"] == target.revision, "BSL_INCOMING_STALE")?;
    let name = a["method_name"].as_str().filter(|s| identifier(s)).ok_or(ARG)?.to_lowercase();
    let qualifier = request["qualifier"].as_str().ok_or(ARG)?.to_lowercase();
    let name_matches = qualifier == common_name.to_lowercase();
    let module = target.parsed.as_ref().ok_or("BSL_INCOMING_UNINDEXABLE")?;
    let mut definitions = module.methods.iter().filter(|m| m.name.to_lowercase() == name);
    let root = definitions.next().filter(|m| m.exported && definitions.next().is_none())
        .ok_or("BSL_INCOMING_UNIQUE_EXPORT_REQUIRED")?;
    let depth = request["max_depth"].as_u64();
    let mut sources = Vec::new();
    if depth.is_some() {
        need(name_matches, "BSL_INCOMING_QUALIFIER_MISMATCH")?;
        sources.push(Source { obs:target, module, common:Some(common_name), capture:a.get("capture_id") });
    }

    let mut until = target.fresh_until;
    let mut count = 0;
    let mut candidates = 0;
    let mut rows = Vec::new();
    let mut inputs = Vec::new();
    for (other, capture, common) in others {
        if other.id == target.id || other.stale(at) {
            continue;
        }
        let Some(parsed) = other.parsed.as_ref().filter(|p| p.sites_complete) else {
            continue;
        };
        until = until.min(other.fresh_until);
        if depth.is_some() {
            sources.push(Source { obs:other, module:parsed, common, capture });
        }
        let source = json!({"object_uuid":other.id,"property_uuid":other.property,
            "source_sha256":other.digest,"revision":other.revision,"capture_id":capture});
        inputs.push(source.clone());
        for (index, site) in parsed.callers.matching(&qualifier, &name) {
            let method = &parsed.methods[*index];
            count += 1;
            if name_matches && site.conflict.is_none() {
                candidates += 1;
            }
            if rows.len() < MAX_RESULTS {
                need(identifier(&method.name), "BSL_INCOMING_UNINDEXABLE")?;
                let mut row = json!({"source":source,"caller":method.name,
                    "line":site.line,"declaration_line":method.start});
                if let Some(reason) = site.conflict {
                    row["receiver_conflict"] = json!(reason);
                }
                rows.push(row);
            }
        }
    }
    let scanned = inputs.len();
    let possible = allowed.checked_sub(1).ok_or(ARG)?;
    need(scanned <= possible, ARG)?;
    let mut result = json!({"qualifier":request["qualifier"],"method_name":a["method_name"],
        "match_kind":"qualified_lexical_candidate","global_resolution":"UNVERIFIED",
        "qualifier_matches_metadata":name_matches,"metadata_candidates":candidates,
        "target":target.target(),"source_sha256":target.digest,"revision":target.revision,
        "valid_until":until,"line_base":1,"total":count,"truncated":count>rows.len(),
        "matches":rows,"inputs":inputs,"other_granted_modules":possible,
        "other_scanned_modules":scanned,"omitted_modules":possible-scanned,
        "configuration_wide":false,"source_read_performed":false,"writer_authorized":false});
    if let Some(depth) = depth {
        result["graph"] = graph(&sources, root, depth, possible - scanned)?;
    }
    Ok(result)
}

// All borrows belong to the same locked query. No text, cross-request graph
// cache or implicit refresh is needed. A node is a declaration, not a name.
struct Source<'a> {
    obs: &'a Observation,
    module: &'a Module,
    common: Option<&'a str>,
    capture: Option<&'a Value>,
}

const MAX_NODES: usize = 32;
const MAX_CHECKS: usize = 65_536;

fn graph(sources: &[Source<'_>], root: &Method, max_depth: u64, omitted: usize) -> Check<Value> {
    let mut names = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for s in sources {
        need(ids.insert(&s.obs.id), "BSL_INCOMING_SCOPE")?;
        if let Some(name) = s.common {
            need(identifier(name), "BSL_INCOMING_UNINDEXABLE")?;
            *names.entry(name.to_lowercase()).or_insert(0usize) += 1;
        }
    }

    // Breadth first, so an already discovered declaration has at least as
    // much remaining depth as a later path to it. Keep the closing edge.
    let mut queue = vec![(0usize, root, 0u64)];
    let mut seen = BTreeMap::from([((0usize, root.start), 0usize)]);
    let mut edges = Vec::new();
    let mut cursor = 0;
    let mut checks = 0;
    let mut conflicts = 0;
    let mut cut = None;
    let mut depth_limited = false;
    let mut ambiguous = 0;
    'walk: while cursor < queue.len() {
        let to = cursor;
        let (target, method, depth) = queue[to];
        cursor += 1;
        let s = &sources[target];
        let Some(qualifier) = s.common.filter(|_| method.exported) else { continue };
        let qualifier = qualifier.to_lowercase();
        let name = method.name.to_lowercase();
        if names[&qualifier] != 1
            || s.module.methods.iter().filter(|m| m.name.to_lowercase() == name).take(2).count() != 1
        {
            ambiguous += 1;
            continue;
        }
        if depth == max_depth {
            depth_limited = true;
            continue;
        }
        for (i, source) in sources.iter().enumerate() {
            if i == target || !source.module.sites_complete {
                continue;
            }
            for (index, site) in source.module.callers.matching(&qualifier, &name) {
                let caller = &source.module.methods[*index];
                if checks == MAX_CHECKS {
                    cut = Some("site_budget");
                    break 'walk;
                }
                checks += 1;
                if site.conflict.is_some() {
                    conflicts += 1;
                    continue;
                }
                if edges.len() == MAX_RESULTS {
                    cut = Some("edge_limit");
                    break 'walk;
                }
                let key = (i, caller.start);
                let from = if let Some(&known) = seen.get(&key) {
                    known
                } else {
                    if queue.len() == MAX_NODES {
                        cut = Some("node_limit");
                        break 'walk;
                    }
                    need(identifier(&caller.name), "BSL_INCOMING_UNINDEXABLE")?;
                    let idx = queue.len();
                    queue.push((i, caller, depth + 1));
                    seen.insert(key, idx);
                    idx
                };
                edges.push(json!({"from":from,"to":to,"line":site.line}));
            }
        }
    }
    let nodes: Vec<_> = queue.iter().map(|&(i, method, depth)| {
        let s = &sources[i];
        json!({"object_uuid":s.obs.id,"property_uuid":s.obs.property,
            "source_sha256":s.obs.digest,"revision":s.obs.revision,"capture_id":s.capture,
            "common_module":s.common,"method":method.name,"declaration_line":method.start,"depth":depth})
    }).collect();
    Ok(json!({"root":0,"nodes":nodes,"edges":edges,"direction":"caller_to_callee",
        "max_depth":max_depth,"depth_limited":depth_limited,"limit":cut,"sites_checked":checks,
        "ambiguous_targets":ambiguous,"excluded_conflicts":conflicts,
        "omitted_modules":omitted,"target_sites_complete":sources[0].module.sites_complete,
        "configuration_wide":false,"global_resolution":"UNVERIFIED"}))
}
