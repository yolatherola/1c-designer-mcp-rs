//! Match explicit source objects, preserving ambiguity and unknown properties.
use super::*;
type Index<'a> = BTreeMap<&'a str, usize>;
fn text<'a>(v: &'a Value, k: &str) -> Check<&'a str> {
    v[k].as_str().ok_or(BAD)
}
fn members<'a>(v: &'a Value, k: &str) -> Check<&'a [Value]> {
    v[k].as_array().map(Vec::as_slice).ok_or(BAD)
}
fn objects(v: &mut Value, ordinary: bool) -> Check<Vec<Value>> {
    let mut out = vec![];
    for mut row in v["controls"].take().as_array_mut().ok_or(BAD)?.drain(..) {
        if ordinary || row["type"] != "Page" {
            row["kind"] = json!("control");
            out.push(row);
        }
    }
    for mut page in v["pages"].take().as_array_mut().ok_or(BAD)?.drain(..) {
        page["kind"] = json!("page");
        if ordinary {
            page["parent"] = page["owner"].clone();
        }
        page["parentKey"] = page["ownerKey"].clone();
        page["logicalOrder"] = page["order"].clone();
        out.push(page);
    }
    if ordinary {
        let mut counter = BTreeMap::new();
        for mut cmd in v["commands"].take().as_array_mut().ok_or(BAD)?.drain(..) {
            let order = counter.entry(text(&cmd, "owner")?.to_owned()).or_insert(0);
            cmd["kind"] = json!("command");
            cmd["key"] = json!(format!(
                "command:{}",
                members(&cmd, "sourcePath")?
                    .iter()
                    .map(Value::to_string)
                    .collect::<Vec<_>>()
                    .join("/")
            ));
            cmd["parent"] = cmd["owner"].clone();
            cmd["parentKey"] = cmd["owner"].clone();
            cmd["logicalOrder"] = json!(*order);
            *order += 1;
            cmd["pagePath"] = Value::Null;
            out.push(cmd);
        }
    }
    Ok(out)
}
fn target_kind(kind: &str) -> &str {
    if kind == "command" { "control" } else { kind }
}
fn index(rows: &[Value]) -> Check<Index<'_>> {
    rows.iter()
        .enumerate()
        .map(|(i, row)| Ok((text(row, "key")?, i)))
        .collect()
}
const SCHEMA: &str = "FORM_MAPPING_DRIFT_OR_SCHEMA";
const ENTRY: &str = "FORM_MAPPING_ENTRY_REJECTED";
fn mapping<'a>(
    m: &'a Value,
    old: &[Value],
    new: &[Value],
    keys: &Index<'_>,
    a: &Value,
    b: &Value,
) -> Check<BTreeMap<usize, (&'a str, Vec<usize>)>> {
    let old_keys = index(old)?;
    need(
        m.as_object().is_some_and(|o| o.len() == 4)
            && m["schema"] == "form-layout-map/1"
            && m["ordinarySha256"] == *a
            && m["managedSha256"] == *b,
        SCHEMA,
    )?;
    let entries = m["entries"].as_array().ok_or(SCHEMA)?;
    need(entries.len() <= 10000, SCHEMA)?;
    let mut result = BTreeMap::new();
    let mut count = 0usize;
    for item in entries {
        need(item.as_object().is_some_and(|o| o.len() == 3), ENTRY)?;
        let source = *old_keys
            .get(item["source"].as_str().ok_or(ENTRY)?)
            .ok_or(ENTRY)?;
        let reason = item["reason"].as_str().ok_or(ENTRY)?;
        let targets = item["targets"].as_array().ok_or(ENTRY)?;
        need(
            !result.contains_key(&source)
                && (1..=1000).contains(&reason.chars().count())
                && (1..=100).contains(&targets.len()),
            ENTRY,
        )?;
        let mut seen = BTreeSet::new();
        let mut list = vec![];
        for key in targets {
            let target = *keys.get(key.as_str().ok_or(ENTRY)?).ok_or(ENTRY)?;
            need(seen.insert(target), ENTRY)?;
            list.push(target);
        }
        let kind = target_kind(text(&old[source], "kind")?);
        need(
            list.iter().all(|i| new[*i]["kind"] == kind),
            "FORM_MAPPING_KIND_REJECTED",
        )?;
        count += list.len();
        need(count <= 100000, LIMIT)?;
        result.insert(source, (reason, list));
    }
    Ok(result)
}
fn page_names(v: &Value) -> Vec<&str> {
    v["pagePath"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p["page"].as_str())
        .collect()
}
fn differences(
    s: &Value,
    t: &Value,
    diff: &mut BTreeSet<&'static str>,
    unknown: &mut BTreeSet<&'static str>,
) {
    if s["pagePath"].is_null()
        || !s["pagePathComplete"]
            .as_bool()
            .unwrap_or(s["kind"] == "page")
    {
        unknown.insert("source-page-path");
    } else if page_names(s) != page_names(t) {
        diff.insert("page-path-changed");
    }
    if s["parent"] != t["parent"] {
        diff.insert("parent-changed");
    }
    match (
        s["geometry"]["staticVisible"].as_bool(),
        t["staticProperties"]["Visible"].as_str(),
    ) {
        (Some(v), Some(visible @ ("true" | "false"))) => {
            if v != (visible == "true") {
                diff.insert("static-visibility-changed");
            }
        }
        _ => {
            unknown.insert("static-visibility");
        }
    }
    if s["logicalOrder"].is_null() {
        unknown.insert("source-logical-order");
    }
}
fn pos(v: &Value, k: &str) -> Check<i64> {
    v[k].as_i64().ok_or(BAD)
}
fn reversed(a: &Value, b: &Value, x: &Value, y: &Value, direction: Option<&str>) -> Check<bool> {
    if x["key"] == y["key"] {
        return Ok(false);
    }
    let order = pos(x, "logicalOrder")?.cmp(&pos(y, "logicalOrder")?);
    if order.is_eq() {
        return Ok(false);
    }
    if a["kind"] == "page" {
        return Ok(pos(a, "logicalOrder")?.cmp(&pos(b, "logicalOrder")?) == order.reverse());
    }
    let (g, h) = (&a["geometry"], &b["geometry"]);
    if g.is_null() || h.is_null() {
        return Ok(false);
    }
    let (lo, hi) = match direction {
        Some("Vertical") => ("top", "bottom"),
        Some("Horizontal")
            if pos(g, "top")?.max(pos(h, "top")?) < pos(g, "bottom")?.min(pos(h, "bottom")?) =>
        {
            ("left", "right")
        }
        _ => return Ok(false),
    };
    if pos(g, hi)? <= pos(h, lo)? {
        return Ok(order.is_gt());
    }
    Ok(pos(h, hi)? <= pos(g, lo)? && order.is_lt())
}
pub(super) fn run(mut ordinary: Value, mut managed: Value, map: Option<&Value>) -> Check<Value> {
    let op = members(&ordinary, "pages")?.len();
    let mp = members(&managed, "pages")?.len();
    let old = objects(&mut ordinary, true)?;
    let new = objects(&mut managed, false)?;
    let keys = index(&new)?;
    let explicit = if let Some(m) = map {
        mapping(
            m,
            &old,
            &new,
            &keys,
            &ordinary["sha256"],
            &managed["sha256"],
        )?
    } else {
        BTreeMap::new()
    };
    let mut candidates = BTreeMap::new();
    let mut counts = BTreeMap::new();
    for (i, t) in new.iter().enumerate() {
        candidates
            .entry((text(t, "kind")?, text(t, "name")?))
            .or_insert_with(Vec::new)
            .push(i);
    }
    for s in &old {
        *counts
            .entry((text(s, "kind")?, text(s, "name")?))
            .or_insert(0usize) += 1;
    }
    let mut used = BTreeSet::new();
    let mut buckets = BTreeMap::new();
    let mut rows = vec![];
    let mut summary = json!({});
    let mut budget = MAX_REPORT;
    for (i, s) in old.iter().enumerate() {
        let kind = text(s, "kind")?;
        let name = text(s, "name")?;
        let possible = candidates
            .get(&(target_kind(kind), name))
            .into_iter()
            .flatten()
            .copied()
            .filter(|j| kind != "command" || new[*j]["type"] == "Button")
            .collect::<Vec<_>>();
        let entry = explicit.get(&i);
        let (how, targets) = if let Some((_, targets)) = entry {
            ("explicit", targets.as_slice())
        } else if possible.len() == 1 && counts[&(kind, name)] == 1 {
            ("same-name", possible.as_slice())
        } else if possible.is_empty() {
            ("unmatched", &[][..])
        } else {
            ("ambiguous", &[][..])
        };
        let mut row = json!({"sourceKey":s["key"],"sourceName":name,"kind":kind,"sourceParent":s["parent"],"sourcePagePath":s["pagePath"],
     "sourceOrder":s["logicalOrder"],"correspondence":how});
        if let Some((reason, _)) = entry {
            row["reason"] = json!(reason);
        }
        if targets.is_empty() {
            row["candidateKeys"] =
                json!(possible.iter().map(|j| &new[*j]["key"]).collect::<Vec<_>>());
        }
        let mut diff = BTreeSet::new();
        let mut unknown = BTreeSet::new();
        let mut items = vec![];
        for &j in targets {
            used.insert(j);
            let t = &new[j];
            let target = json!({"key":t["key"],"name":t["name"],"type":t["type"],"parent":t["parent"],"pagePath":t["pagePath"],"order":t["logicalOrder"],"caption":t["caption"],"command":t["command"]});
            budget = budget
                .checked_sub(serde_json::to_vec(&target).map_err(|_| BAD)?.len())
                .ok_or(LIMIT)?;
            items.push(target);
            differences(s, t, &mut diff, &mut unknown);
        }
        if let [j] = targets
            && !s["logicalOrder"].is_null()
        {
            let group = (
                kind,
                s["parentKey"].as_str(),
                page_names(s),
                new[*j]["parentKey"].as_str(),
            );
            buckets.entry(group).or_insert_with(Vec::new).push((i, *j));
        }
        row["differences"] = json!(diff);
        row["unknowns"] = json!(unknown);
        budget = budget
            .checked_sub(serde_json::to_vec(&row).map_err(|_| BAD)?.len())
            .ok_or(LIMIT)?;
        row["targets"] = Value::Array(items);
        summary[how] = json!(summary[how].as_u64().unwrap_or(0) + 1);
        rows.push(row);
    }
    let mut comparisons = 0usize;
    let mut changed = BTreeSet::new();
    for ((_, _, _, parent), group) in buckets {
        let dir = parent
            .and_then(|k| keys.get(k))
            .and_then(|i| new[*i]["staticProperties"]["Group"].as_str());
        for (n, &(a, x)) in group.iter().enumerate() {
            for &(b, y) in &group[n + 1..] {
                comparisons += 1;
                need(comparisons <= 12_500_000, LIMIT)?;
                if reversed(&old[a], &old[b], &new[x], &new[y], dir)? {
                    changed.extend([a, b]);
                }
            }
        }
    }
    for i in changed {
        rows[i]["differences"]
            .as_array_mut()
            .ok_or(BAD)?
            .push(json!("relative-order-changed"));
    }
    summary["sourceItems"] = json!(old.len());
    summary["targetItems"] = json!(new.len());
    summary["targetWithoutCorrespondence"] = json!(new.len() - used.len());
    summary["changed"] = json!(
        rows.iter()
            .filter(|r| r["differences"][0].is_string())
            .count()
    );
    summary["withUnknowns"] = json!(rows.iter().filter(|r| r["unknowns"][0].is_string()).count());
    summary["ordinaryControls"] = ordinary["controlCount"].clone();
    summary["ordinaryPages"] = json!(op);
    summary["managedControls"] = managed["controlCount"].clone();
    summary["managedPages"] = json!(mp);
    let mut result = json!({"schema":"form-layout-comparison/1","assessment":"requires-review","ordinarySha256":ordinary["sha256"],"managedSha256":managed["sha256"],
   "summary":summary,"visualVerified":false,"runtimeVerified":false,
   "limitations":["Source-only comparison; same-name is correspondence, not equivalence.",
   "No proof of BSL handlers, dynamic visibility, real rights, full styles, data bindings or ordinary table columns.",
   "Unmatched items may be renamed, combined or generated dynamically; deletion is not established.",
   "Ordinary coordinates and managed XML ordering do not establish the same pixel layout."]});
    result["rows"] = Value::Array(rows);
    Ok(result)
}
