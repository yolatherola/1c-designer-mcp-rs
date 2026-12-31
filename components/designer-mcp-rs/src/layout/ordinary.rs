//! Format15 form payload. Spans count Unicode characters like the old reader.
//! Only known envelopes carry geometry, page mode and table header evidence.
use super::*;
const TABLE: &str = "ea83fe3a-ac3c-4cce-8045-3dddf35b28b1";
const PANEL: &str = "e69bf21d-97b2-4f37-86db-675aea9ec2cb";
const BUTTONS: &str = "b78f2e80-ec68-11d4-9dcf-0050bae2bc79";
struct Parser {
    text: Vec<char>,
    i: usize,
    n: usize,
    spans: Vec<[usize; 2]>,
}
impl Parser {
    fn peek(&self) -> Option<char> {
        self.text.get(self.i).copied()
    }
    fn skip(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.i += 1;
        }
    }
    fn value(&mut self, depth: usize) -> Check<Value> {
        self.n += 1;
        need(depth <= 128 && self.n <= 250_000, LIMIT)?;
        self.skip();
        let start = self.i;
        match self.peek().ok_or(BAD)? {
            '{' => {
                self.i += 1;
                let index = self.spans.len();
                self.spans.push([start, 0]);
                let mut entries = vec![];
                loop {
                    self.skip();
                    if self.peek() == Some('}') {
                        self.i += 1;
                        break;
                    }
                    entries.push(self.value(depth + 1)?);
                    self.skip();
                    match self.peek() {
                        Some(',') => self.i += 1,
                        Some('}') => {}
                        _ => return Err(BAD),
                    }
                }
                self.spans[index][1] = self.i;
                Ok(Value::Array(entries))
            }
            '"' => {
                self.i += 1;
                let mut s = String::new();
                loop {
                    let ch = self.peek().ok_or(BAD)?;
                    self.i += 1;
                    if ch == '"' {
                        if self.peek() != Some('"') {
                            return Ok(Value::String(s));
                        }
                        self.i += 1;
                    }
                    s.push(ch);
                }
            }
            _ => {
                while self.peek().is_some_and(|c| !matches!(c, ',' | '{' | '}')) {
                    self.i += 1;
                }
                let s = self.text[start..self.i].iter().collect::<String>();
                let s = s.trim();
                if !s.is_empty()
                    && s != "-"
                    && s.strip_prefix('-')
                        .unwrap_or(s)
                        .bytes()
                        .all(|c| c.is_ascii_digit())
                {
                    Ok(Value::from(s.parse::<i64>().map_err(|_| BAD)?))
                } else {
                    Ok(Value::from(s))
                }
            }
        }
    }
}
fn parse(text: &str) -> Check<(Value, Vec<[usize; 2]>)> {
    need(
        text.chars().count() <= 4 * 1024 * 1024,
        "FORM_TEXT_TOO_LARGE",
    )?;
    let mut p = Parser {
        text: text.chars().collect(),
        i: 0,
        n: 0,
        spans: vec![],
    };
    let root = p.value(0)?;
    p.skip();
    need(root.is_array() && p.i == p.text.len(), "FORM_TRAILING_TEXT")?;
    Ok((root, p.spans))
}
fn array(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn headers(node: &[Value]) -> Option<Vec<Value>> {
    if node.len() != 6 || node[0] != TABLE {
        return None;
    }
    let env = array(&node[2]);
    if env.len() != 5 || env[0] != 5 {
        return None;
    }
    let wrap = array(&env[2]);
    if wrap.len() != 2 {
        return None;
    }
    let settings = array(&wrap[1]);
    if !matches!(
        (settings.first()?.as_u64()?, settings.len()),
        (12, 25) | (15, 28) | (19, 34)
    ) {
        return None;
    }
    let cols = array(&settings[23]);
    if cols.len() > 1025 || cols.first()?.as_u64()? != cols.len() as u64 - 1 {
        return None;
    }
    let mut titles = vec![];
    for col in &cols[1..] {
        let [kind, inner] = array(col) else {
            return None;
        };
        let inner = array(inner);
        let shape = match kind.as_str()? {
            "48a6ebc3-fcc8-4f8f-b399-459fb32aa46b" => (4, 3),
            "737535a4-21e6-4971-8513-3e3173a9fedd" => (8, 6),
            "c2cf1953-2796-4fe2-b78c-ff84140b124e" => (1, 4),
            _ => return None,
        };
        if (inner.first()?.as_u64()?, inner.len()) != shape {
            return None;
        }
        let props = array(&inner[1]);
        if props.len() != 5 || props[0] != 8 {
            return None;
        }
        let fields = array(&props[1]);
        if !matches!(
            (fields.first()?.as_u64()?, fields.len()),
            (16, 39 | 40) | (18, 44 | 45) | (19, 45 | 46)
        ) {
            return None;
        }
        let h = array(&fields[1]);
        if h.len() < 2 || h[0] != 1 || h[1] != h.len() - 2 {
            return None;
        }
        let mut by_lang = BTreeMap::new();
        for t in &h[2..] {
            let [lang, label] = array(t) else { return None };
            if by_lang.insert(lang.as_str()?, label.as_str()?).is_some() {
                return None;
            }
        }
        titles.push(json!(by_lang.get("ru")));
    }
    Some(titles)
}
fn links(g: &[Value], mut cursor: usize) -> Option<usize> {
    for _ in 0..6 {
        let count = g.get(cursor)?.as_u64()?;
        if count > 10000 {
            return None;
        }
        cursor += 1;
        let end = cursor + count as usize;
        for item in g.get(cursor..end)? {
            let l = array(item);
            if l.len() != 3 || l[0] != 0 || !l.iter().all(Value::is_i64) {
                return None;
            }
        }
        cursor = end;
    }
    Some(cursor)
}
fn geometry(data: &Value) -> Option<Value> {
    let g = array(data);
    if g.len() < 23
        || g[0] != 8
        || !g[1..6].iter().all(Value::is_i64)
        || g[3].as_i64()? < g[1].as_i64()?
        || g[4].as_i64()? < g[2].as_i64()?
        || !matches!(g[5].as_i64()?, 0 | 1)
    {
        return None;
    }
    for slot in &g[6..12] {
        let a = array(slot);
        if a.len() != 3 || a[0] != 0 {
            return None;
        }
        for anchor in &a[1..] {
            let b = array(anchor);
            if b.len() != 4 || b[0] != 2 || !b.iter().all(Value::is_i64) {
                return None;
            }
        }
    }
    let tail = &g[links(g, 12)?..];
    if tail.len() != 5
        || !tail.iter().all(Value::is_i64)
        || tail[0].as_i64()? < 0
        || tail[1].as_i64()? < 0
        || tail[2].as_i64()? <= 0
        || tail[3..].iter().any(|v| v != 0 && v != 1)
    {
        return None;
    }
    Some(
        json!({"left":g[1],"top":g[2],"right":g[3],"bottom":g[4],"staticVisible":g[5]==1,"pageIndex":tail[0],"ordinal":tail[1],"tabOrder":tail[2],"evidence":"geometry-v8-six-counted-lists","runtimeVerified":false}),
    )
}
fn mode(node: &[Value], count: usize) -> Option<&'static str> {
    let env = array(node.get(2)?);
    if count == 0 || env.len() != 3 || env[0] != 1 {
        return None;
    }
    let g = array(&env[1]);
    if g.len() < 12 || g[1] != 26 {
        return None;
    }
    let cursor = links(g, 2)?;
    let pages = array(g.get(cursor + 3)?);
    if pages.len() != count + 2 || pages[0] != 1 || pages[1] != count {
        return None;
    }
    match g[cursor + 2].as_i64()? {
        0 => Some("shared"),
        1 => Some("separate"),
        _ => None,
    }
}
fn legacy(parent: &[Value], i: usize, n: &[Value]) -> bool {
    parent.len() >= 6
        && parent[0] == 5
        && parent[1] == BUTTONS
        && parent[2] == 4
        && parent[3] == 0
        && parent[4]
            .as_u64()
            .is_some_and(|c| c >= 1 && c <= 125000 && parent.len() == 6 + 2 * c as usize)
        && (6..parent.len() - 1).contains(&i)
        && i % 2 == 0
        && n.len() == 13
        && n[5] == 1
        && n[9] == 0
}
fn handlers(module: &str) -> BTreeSet<&str> {
    let mut out = BTreeSet::new();
    for line in module.lines() {
        let Some((keyword, tail)) = line.trim_start().split_once(char::is_whitespace) else {
            continue;
        };
        if matches!(keyword.to_lowercase().as_str(), "процедура" | "функция")
            && let Some((name, _)) = tail.trim_start().split_once('(')
            && !name.is_empty()
            && name.chars().all(|c| c.is_alphanumeric() || c == '_')
        {
            out.insert(name);
        }
    }
    out
}
fn caption(node: &Value) -> Option<&Value> {
    let n = node.as_array()?;
    if n.len() == 2 && n[0] == "ru" {
        return Some(&n[1]);
    }
    n.iter().find_map(caption)
}
fn collect<'a>(
    node: &'a Value,
    labels: &mut Vec<&'a str>,
    seen: &mut BTreeSet<&'a str>,
    names: &BTreeSet<&str>,
    events: &mut BTreeSet<&'a str>,
) {
    let n = array(node);
    if n.len() == 2
        && n[0] == "ru"
        && let Some(s) = n[1].as_str()
        && seen.insert(s)
    {
        labels.push(s);
    }
    for item in n {
        if item.is_array() {
            collect(item, labels, seen, names, events);
        } else if let Some(s) = item.as_str()
            && names.contains(s)
        {
            events.insert(s);
        }
    }
}
fn single<T>(mut values: impl Iterator<Item = T>) -> Option<T> {
    let first = values.next()?;
    values.next().is_none().then_some(first)
}
fn charge(left: &mut usize, row: &Value) -> Check<()> {
    *left = left
        .checked_sub(serde_json::to_vec(row).map_err(|_| BAD)?.len())
        .ok_or(LIMIT)?;
    Ok(())
}
pub(super) fn inspect(data: &[u8]) -> Check<Value> {
    let parts = crate::resource::pair(data).map_err(|_| BAD)?;
    let payload = parts.get("form").ok_or(BAD)?;
    let names = handlers(utf8(parts.get("module").ok_or(BAD)?).map_err(|_| BAD)?);
    let (tree, spans) = parse(utf8(payload).map_err(|_| BAD)?)?;
    let mut controls = vec![];
    let mut page_sets: Vec<Vec<usize>> = vec![];
    let mut pages = vec![];
    let mut commands = vec![];
    let mut definitions = BTreeMap::new();
    let mut menus: BTreeMap<(Vec<usize>, &str), Vec<Vec<usize>>> = BTreeMap::new();
    let mut pending = Vec::new();
    let mut parents = vec![];
    let mut budget = MAX_REPORT;
    let mut stack = vec![(&tree, Vec::new(), None::<usize>, &[][..])];
    let mut spans = spans.into_iter();
    while let Some((v, path, parent, container)) = stack.pop() {
        let node = array(v);
        let span = spans.next().ok_or(BAD)?;
        let mut owner = parent;
        if let Some(identity) = single(
            node.iter()
                .map(array)
                .filter(|x| x.len() >= 3 && x[0] == 14 && x[1].is_string()),
        ) {
            need(controls.len() < 5000, "FORM_CONTROL_LIMIT")?;
            let raw = single(
                node.iter()
                    .map(array)
                    .filter(|x| x.len() >= 6 && x[0] == 8 && x[1..6].iter().all(Value::is_i64)),
            )
            .map(|x| &x[..6]);
            let geo = json!(single(node.iter().filter_map(geometry)));
            let mut labels = vec![];
            let mut events = BTreeSet::new();
            collect(v, &mut labels, &mut BTreeSet::new(), &names, &mut events);
            let mut record = json!({"name":identity[1],"id":node.get(1),"sourcePath":path,"span":span,
       "typeUuid":node[0],"identityRaw":identity,"geometryRaw":raw,"handlers":events,
       "captions":labels,"captionCandidates":labels,"key":format!("control:{}",key(&path)),
       "logicalOrder":geo["ordinal"],"tabOrder":geo["tabOrder"],"geometry":geo,
       "parent":null,"parentKey":null,"page":null,"panelPageMode":null});
            if node[0] == TABLE {
                record["savedColumnTitles"] = json!(headers(node));
            }
            charge(&mut budget, &record)?;
            owner = Some(controls.len());
            parents.push((parent, node));
            page_sets.push(vec![]);
            controls.push(record);
        }
        if !path.is_empty()
            && node.len() >= 6
            && node[0] == 5
            && node[1].is_string()
            && node[4]
                .as_u64()
                .is_some_and(|c| (1..=256).contains(&c) && node.len() == 6 + 2 * c as usize)
            && (5..node.len() - 1).step_by(2).all(|i| {
                node[i].is_string() && array(&node[i + 1]).len() == 16 && node[i + 1][0] == 8
            })
        {
            menus
                .entry((
                    path[..path.len() - 1].to_vec(),
                    node[1].as_str().ok_or(BAD)?,
                ))
                .or_default()
                .push(path.clone());
        }
        if node.len() > 4
            && node[0] == 7
            && node[1].is_string()
            && array(&node[4]).len() > 1
            && node[4][0] == 3
        {
            definitions.insert(node[1].as_str().ok_or(BAD)?, &node[4][1]);
        }
        if let Some(idx) = owner {
            let control = &controls[idx];
            if node.len() >= 8
                && node[0] == 4
                && node[6].is_string()
                && let Some(title) = caption(&node[1])
            {
                let group = &mut page_sets[idx];
                let owner_key = control["key"]
                    .as_str()
                    .ok_or(BAD)?
                    .strip_prefix("control:")
                    .ok_or(BAD)?;
                let page = json!({"name":node[6],"caption":title,"owner":control["name"],"sourcePath":path,
           "key":format!("page:{}",key(&path)),"ownerKey":owner_key,"order":group.len(),
           "evidence":"serialized-page-collection","runtimeVerified":false});
                charge(&mut budget, &page)?;
                group.push(pages.len());
                pages.push(page);
            }
            if node.len() >= 5
                && (node[0] == 7 || node[0] == 8)
                && node[1].is_string()
                && let Some(title) = caption(&node[4])
                && let Some(&j) = path.last()
            {
                let prev = j
                    .checked_sub(1)
                    .and_then(|i| container.get(i))
                    .and_then(Value::as_str);
                if node[0] == 8
                    || control["typeUuid"] == PANEL
                        && legacy(container, j, node)
                        && prev.is_some_and(|s| profile_uuid(s))
                {
                    pending.push((node, path.clone(), idx, prev, title));
                }
            }
        }
        for (i, c) in node.iter().enumerate().rev() {
            if c.is_array() {
                let mut branch = path.clone();
                branch.push(i);
                stack.push((c, branch, owner, node));
            }
        }
    }
    for (node, path, idx, prev, title) in pending {
        let owner = &controls[idx];
        let mut row = json!({"name":node[1],"caption":title,"actionUuid":prev,
        "handler":prev.and_then(|k|definitions.get(k)),"owner":owner["name"],"sourcePath":path});
        if owner["typeUuid"] == PANEL
            && node.len() == 16
            && node[0] == 8
            && node[9] == 1
            && let Some(menu) = node[6].as_str()
        {
            let candidate = menus
                .get(&(path[..path.len().saturating_sub(2)].to_vec(), menu))
                .filter(|paths| paths.len() == 1 && paths[0][..] < path[..path.len() - 1]);
            row["submenu"] = json!(true);
            row["submenuSourcePath"] = json!(candidate.map(|paths| &paths[0]));
        }
        charge(&mut budget, &row)?;
        commands.push(row);
    }
    for (idx, (parent, node)) in parents.into_iter().enumerate() {
        let (done, todo) = controls.split_at_mut(idx);
        let c = &mut todo[0];
        c["panelPageMode"] = json!(mode(node, page_sets[idx].len()));
        let mut path = vec![];
        let mut status = "no-page-owner";
        let mut complete = true;
        if let Some(pi) = parent {
            let p = &done[pi];
            c["parent"] = p["name"].clone();
            c["parentKey"] = p["key"].clone();
            path = array(&p["pagePath"]).to_vec();
            complete = p["pagePathComplete"] == true;
            let own = &page_sets[pi];
            if !own.is_empty() {
                status = "unknown";
                if let Some(i) = c["geometry"]["pageIndex"].as_u64() {
                    if p["panelPageMode"] == "shared" && i == 0 {
                        status = "decoded-source-shared";
                        c["page"] = json!("*shared*");
                        let names = own.iter().map(|n| &pages[*n]["name"]).collect::<Vec<_>>();
                        path.push(json!({"owner":p["name"],"page":"*shared*","pageNames":names,"key":format!("{}:shared",p["key"].as_str().ok_or(BAD)?)}));
                    } else if p["panelPageMode"] == "separate"
                        && let Some(pg) = own.get(i as usize)
                    {
                        status = "decoded-source";
                        c["page"] = pages[*pg]["name"].clone();
                        path.push(
                            json!({"owner":p["name"],"page":c["page"],"key":pages[*pg]["key"]}),
                        );
                    }
                }
            }
        }
        c["pageStatus"] = json!(status);
        c["pagePathComplete"] = json!(complete && status != "unknown");
        c["pagePath"] = Value::Array(path);
        charge(&mut budget, &c["pagePath"])?;
        for &i in &page_sets[idx] {
            charge(&mut budget, &c["pagePath"])?;
            pages[i]["pagePath"] = c["pagePath"].clone();
            pages[i]["pagePathComplete"] = c["pagePathComplete"].clone();
        }
    }
    let mut result = json!({"schema":"ordinary-form-source-inspection/2","sha256":sha256(data),"formPayloadSha256":sha256(payload),
    "controlCount":controls.len(),"decodedGeometryCount":controls.iter().filter(|v|!v["geometry"].is_null()).count(),
    "unknownPageCount":controls.iter().filter(|v|v["pagePathComplete"]==false).count(),"visualVerified":false,
    "limits":"Source structure only. Dynamic visibility, roles, all styles, table columns and native rendering are not verified. Logical order and keyboard Tab order are separate. Caption/handler candidates may include descendants. Unknown geometry versions are not inferred."});
    result["controls"] = Value::Array(controls);
    result["pages"] = Value::Array(pages);
    result["commands"] = Value::Array(commands);
    Ok(result)
}
fn profile_uuid(v: &str) -> bool {
    v == "00000000-0000-0000-0000-000000000000" || crate::profile::uuid(v)
}
