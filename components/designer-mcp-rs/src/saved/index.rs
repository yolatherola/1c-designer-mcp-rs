//! Lexical BSL metadata only. Never resolve a global call or retain a module body.
pub(super) mod context;
pub(crate) mod incoming;
use super::*;
use std::collections::BTreeSet;

pub(super) struct Module {
    methods: Vec<Method>,
    callers: incoming::Callers,
    sites_complete: bool,
}
struct Method {
    name: String,
    kind: String,
    parameters: String,
    exported: bool,
    directives: Vec<String>,
    start: usize,
    end: usize,
    calls: Vec<(String, usize)>,
    sites: Vec<incoming::Site>,
}
fn ident(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}
fn word(s: &str) -> (&str, &str) {
    let n = s.find(|c| !ident(c)).unwrap_or(s.len());
    s.split_at(n)
}
// Keep byte offsets aligned so quoted default values survive in signatures.
fn mask(line: &str, quoted: &mut bool) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            *quoted = !*quoted;
            out.push(' ');
        } else if *quoted {
            out.extend(std::iter::repeat_n(' ', c.len_utf8()));
        } else if c == '/' && chars.peek() == Some(&'/') {
            out.extend(std::iter::repeat_n(' ', line.len() - out.len()));
            break;
        } else {
            out.push(c);
        }
    }
    out
}
fn ignored(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "если"
            | "иначеесли"
            | "пока"
            | "для"
            | "и"
            | "или"
            | "не"
            | "новый"
            | "тогда"
            | "возврат"
            | "выполнить"
            | "исключение"
            | "вызватьисключение"
            | "if"
            | "elsif"
            | "while"
            | "for"
            | "and"
            | "or"
            | "not"
            | "new"
            | "then"
            | "return"
            | "execute"
            | "except"
            | "raise"
    )
}
fn builtin(n: &str) -> bool {
    matches!(
        n.to_lowercase().as_str(),
        "сообщить"
            | "message"
            | "строка"
            | "string"
            | "число"
            | "number"
            | "дата"
            | "date"
            | "тип"
            | "type"
            | "типзнч"
            | "typeof"
            | "текущаядата"
            | "currentdate"
            | "стрдлина"
            | "strlen"
            | "сокрлп"
            | "trimall"
            | "лев"
            | "left"
            | "сред"
            | "mid"
            | "прав"
            | "right"
            | "пустаястрока"
            | "isblankstring"
            | "значениезаполнено"
            | "valueisfilled"
            | "формат"
            | "format"
            | "нстр"
            | "nstr"
            | "макс"
            | "мин"
            | "max"
            | "min"
            | "найти"
            | "find"
            | "стрзаменить"
            | "strreplace"
            | "окр"
            | "round"
            | "цел"
            | "int"
            | "вызватьисключение"
            | "описаниеошибки"
            | "errordescription"
    )
}
fn calls(line: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let (mut qualified, mut local) = (Vec::new(), Vec::new());
    let mut rest = line;
    while !rest.is_empty() {
        rest = rest.trim_start_matches(|c| !ident(c));
        if rest.is_empty() {
            break;
        }
        let chain = rest;
        let (first, tail) = word(rest);
        rest = tail;
        let mut target = first;
        let mut other = false;
        if let Some(after) = tail.strip_prefix('.') {
            let (name, next) = word(after);
            if name.is_empty() {
                continue;
            }
            rest = next;
            if ignored(first) || ignored(name) {
                continue;
            }
            target = &chain[..chain.len() - rest.len()];
            other = true;
        }
        if rest.trim_start().starts_with('(')
            && !ignored(target)
            && (other || !builtin(target))
            && !target.starts_with(|c: char| c.is_numeric())
            && seen.insert(target)
        {
            if other {
                qualified.push(target.to_owned())
            } else {
                local.push(target.to_owned())
            }
        }
    }
    qualified.extend(local);
    qualified
}

pub(super) fn parse(text: &str) -> Check<Module> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines: Vec<_> = text.lines().take(8193).collect();
    need(lines.len() <= 8192, "LINE_BOUND")?;
    let mut quoted = false;
    let code: Vec<_> = lines.iter().map(|s| mask(s, &mut quoted)).collect();
    let mut methods = Vec::new();
    let mut i = 0;
    let mut edges = 0;
    let mut site_budget = 8193;
    while i < lines.len() {
        let start = i;
        let trimmed = code[i].trim_start();
        let (keyword, rest) = word(trimmed);
        i += 1;
        if !matches!(
            keyword.to_lowercase().as_str(),
            "процедура" | "функция" | "procedure" | "function"
        ) || !rest.starts_with(char::is_whitespace)
        {
            continue;
        }
        let (name, suffix) = word(rest.trim_start());
        if name.is_empty() || !suffix.trim_start().starts_with('(') {
            continue;
        }
        need(methods.len() < 1024, "SYMBOL_BOUND")?;
        let open = code[start].find('(').ok_or("PARSER_RANGE")?;
        let mut end = start;
        while end < lines.len() && !code[end].contains(')') {
            end += 1;
        }
        if end == lines.len() {
            return Err("PARSER_REFUSED");
        }
        let close = code[end].find(')').ok_or("PARSER_RANGE")?;
        let parameters = if end == start {
            lines[start]
                .get(open + 1..close)
                .ok_or("PARSER_RANGE")?
                .trim()
                .to_owned()
        } else {
            let mut parts = vec![&lines[start][open + 1..]];
            parts.extend_from_slice(&lines[start + 1..end]);
            parts.push(&lines[end][..close]);
            parts.join(" ").trim().to_owned()
        };
        let exported = matches!(
            word(code[end][close + 1..].trim_start())
                .0
                .to_lowercase()
                .as_str(),
            "экспорт" | "export"
        );
        let mut directives = Vec::new();
        for j in (0..start).rev() {
            let c = code[j].trim();
            if c.is_empty() {
                continue;
            }
            if !c.starts_with('&') {
                break;
            }
            let d = lines[j].trim();
            need(
                directives.len() < 16 && d.chars().count() <= 1024,
                "DIRECTIVE_BOUND",
            )?;
            directives.push(d.to_owned());
        }
        directives.reverse();
        i = end + 1;
        while i < lines.len()
            && !matches!(
                word(code[i].trim_start()).0.to_lowercase().as_str(),
                "конецпроцедуры" | "конецфункции" | "endprocedure" | "endfunction"
            )
        {
            i += 1;
        }
        let last = (i + 1).min(lines.len());
        let mut graph = Vec::new();
        for (j, masked) in code.iter().enumerate().take(last - 1).skip(start + 1) {
            for callee in calls(masked) {
                edges += 1;
                need(edges <= 8192, "CALL_BOUND")?;
                graph.push((callee, j + 1));
            }
        }
        methods.push(Method {
            name: name.to_owned(),
            kind: keyword.to_owned(),
            parameters,
            exported,
            directives,
            start: start + 1,
            end: last,
            calls: graph,
            sites: incoming::collect(&code, end + 1, last - 1, &mut site_budget),
        });
        i += 1;
    }
    if site_budget != 0 {
        incoming::annotate(&code, &mut methods);
    }
    let callers = incoming::Callers::index(&mut methods, site_budget != 0);
    Ok(Module { methods, callers, sites_complete: site_budget != 0 })
}
// Narrow view for a pinned companion module. Do not copy bodies, default
// argument values, directive text or call sites into the XML report.
pub(crate) fn form_methods(text: &str) -> Check<BTreeMap<String, Value>> {
    let bad = "FORM_MODULE_INCOMPLETE";
    need(!text.contains('\0'), bad)?;
    let module = parse(text)?;
    let mut quoted = false;
    let mut starts = Vec::new();
    let mut ends = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let masked = mask(line, &mut quoted);
        let token = masked.trim_start();
        let lower = word(token).0.to_lowercase();
        match lower.as_str() {
            "процедура" | "procedure" | "функция" | "function" => starts.push(n + 1),
            "конецпроцедуры" | "endprocedure" => ends.push((n + 1, true)),
            "конецфункции" | "endfunction" => ends.push((n + 1, false)),
            // A declaration the lexical index may skip is not proof of absence.
            "асинх" | "async" => return Err(bad),
            _ if token.starts_with('#') => {
                let directive = word(token[1..].trim_start()).0.to_lowercase();
                need(matches!(directive.as_str(), "область" | "конецобласти" | "region" | "endregion"), bad)?;
            }
            _ => {}
        }
    }
    need(!quoted && starts.len() == module.methods.len() && starts.len() == ends.len(), bad)?;
    let mut result = BTreeMap::new();
    for (i, m) in module.methods.into_iter().enumerate() {
        let procedure = matches!(m.kind.to_lowercase().as_str(), "процедура" | "procedure");
        need(starts[i] == m.start && ends[i] == (m.end, procedure) && m.start < m.end, bad)?;
        let mut contexts = BTreeSet::new();
        for d in &m.directives {
            let name = d.split("//").next().unwrap_or("").trim().to_lowercase();
            contexts.insert(match name.as_str() {
                "&наклиенте" | "&atclient" => "client",
                "&насервере" | "&atserver" | "&насерверебезконтекста" | "&atservernocontext" => "server",
                "&наклиентенасерверебезконтекста" | "&atclientatservernocontext" => "client_and_server",
                _ => "unknown",
            });
        }
        let context = match contexts.len() {
            0 => "unspecified",
            1 => contexts.first().copied().unwrap_or("unknown"),
            _ => "unknown",
        };
        let status = match (procedure, context) {
            (false, _) => "function_instead_of_procedure",
            (_, "server") => "server_only_procedure",
            _ => "procedure_found",
        };
        let row = json!({"status":status,"execution":context,"startLine":m.start,"endLine":m.end});
        result.entry(m.name.to_lowercase())
            .and_modify(|v| *v = json!({"status":"ambiguous_handler"}))
            .or_insert(row);
    }
    Ok(result)
}

fn symbol(r: &Observation, m: &Method, scope: &Value, t: f64) -> Value {
    json!({"target":r.target(),"source_sha256":r.digest,"revision":r.revision,"scope":scope,
 "cache_epoch":1,"stale":r.stale(t),"name":m.name,"kind":m.kind,"parameters":m.parameters,
 "signature":format!("{} {}({}){}",m.kind,m.name,m.parameters,if m.exported{" Экспорт"}else{""}),
 "exported":m.exported,"directives":m.directives,"start_line":m.start,"end_line":m.end,"line_base":1,
 "parser_coverage":"lexical_symbols_and_direct_calls","semantic_validation":"UNVERIFIED","writer_authorized":false})
}
// Count each candidate before cloning it into the bounded response.
fn charge(available: &mut usize, v: &Value) -> Check<()> {
    let n = serde_json::to_vec(v).map_err(|_| BAD)?.len();
    *available = available.checked_sub(n).ok_or("SAVED_RESPONSE_LIMIT")?;
    Ok(())
}
pub(super) fn query(records: &[Observation], scope: &Value, a: &Value, t: f64) -> Check<Value> {
    let visible = || records.iter().filter(|r| r.parsed.is_some());
    let stale: Vec<_> = visible()
        .filter(|r| r.stale(t))
        .map(|r| r.target())
        .collect();
    let total = visible().count();
    let coverage = json!({"scope":scope,"cache_epoch":1,"coverage":"observed_modules_only",
 "observed_modules":total,"fresh_modules":total-stale.len(),"stale_targets":stale,"body_retained":false,
 "semantic_validation":"UNVERIFIED","global_resolution":"UNVERIFIED","native_provider_integrated":false,"writer_authorized":false});
    let old = a["include_stale"] == true;
    let mut budget = RESPONSE;
    let mut result = if let Some(method) = a["method_name"].as_str() {
        let name = method.to_lowercase();
        match visible().find(|r| a["object_uuid"] == r.id) {
            None => json!({"status":"NOT_OBSERVED"}),
            Some(r) if r.stale(t) && !old => {
                json!({"status":"STALE","source_sha256":r.digest,"revision":r.revision})
            }
            Some(r) => {
                let methods = &r.parsed.as_ref().ok_or(BAD)?.methods;
                let mut by_name: BTreeMap<String, Vec<&Method>> = BTreeMap::new();
                for m in methods {
                    by_name.entry(m.name.to_lowercase()).or_default().push(m);
                }
                let mut entries = vec![];
                for m in by_name.get(&name).into_iter().flatten() {
                    let item = symbol(r, m, scope, t);
                    charge(&mut budget, &item)?;
                    let mut edges = vec![];
                    for (callee, line) in &m.calls {
                        let mut candidates = vec![];
                        if !callee.contains('.') {
                            for candidate in
                                by_name.get(&callee.to_lowercase()).into_iter().flatten()
                            {
                                let v = symbol(r, candidate, scope, t);
                                charge(&mut budget, &v)?;
                                candidates.push(v)
                            }
                        }
                        let resolution = match candidates.len() {
                            0 => "unresolved",
                            1 => "local",
                            _ => "ambiguous_local",
                        };
                        let mut edge = json!({"callee":callee,"line":line,"line_base":1,"resolution":resolution,
 "global_resolution":"UNVERIFIED","writer_authorized":false});
                        charge(&mut budget, &edge)?;
                        edge["candidates"] = Value::Array(candidates);
                        edges.push(edge);
                    }
                    entries.push(json!({"symbol":item,"direct_calls":edges}));
                }
                let status = match entries.len() {
                    0 => "NOT_FOUND",
                    1 => "FOUND",
                    _ => "AMBIGUOUS",
                };
                json!({"status":status,"entries":entries,"stale":r.stale(t),"body_available":false})
            }
        }
    } else {
        let mut matches = vec![];
        let mut n = 0;
        let offset = a["offset"].as_u64().unwrap_or(0);
        let limit = a["limit"].as_u64().unwrap_or(25);
        let q = a["query"].as_str().unwrap_or("").to_lowercase();
        for r in visible().filter(|r| old || !r.stale(t)) {
            for m in &r.parsed.as_ref().ok_or(BAD)?.methods {
                if m.name.to_lowercase().contains(&q) {
                    if n >= offset && n < offset + limit {
                        let item = symbol(r, m, scope, t);
                        charge(&mut budget, &item)?;
                        matches.push(item);
                    }
                    n += 1;
                }
            }
        }
        json!({"matches":matches,"total":n})
    };
    if a.get("method_name").is_some() {
        result["writer_authorized"] = json!(false);
    }
    result["coverage"] = coverage;
    result["source_read_performed"] = json!(false);
    result["freshness_policy"] = json!("bounded_snapshot_ttl");
    Ok(result)
}
