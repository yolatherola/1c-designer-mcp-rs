//! Small, bounded readers for serialized 1C trees and Format15 module resources.
use serde_json::Value;
use std::collections::BTreeMap;
pub type Check<T> = Result<T, &'static str>;
pub fn need(ok: bool, code: &'static str) -> Check<()> {
    if ok { Ok(()) } else { Err(code) }
}
pub fn word(data: &[u8], pos: usize, n: usize) -> Check<usize> {
    let bytes = data
        .get(pos..)
        .and_then(|b| b.get(..n))
        .ok_or("TRUNCATED")?;
    let mut dst = [0; 8];
    dst.get_mut(..n).ok_or("WIDTH")?.copy_from_slice(bytes);
    u64::from_le_bytes(dst).try_into().map_err(|_| "WIDTH")
}
pub fn utf16(data: &[u8]) -> Check<String> {
    need(data.len() % 2 == 0, "UTF16")?;
    String::from_utf16(
        &data
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect::<Vec<_>>(),
    )
    .map_err(|_| "UTF16")
}
pub fn utf8(data: &[u8]) -> Check<&str> {
    std::str::from_utf8(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data)).map_err(|_| "UTF8")
}

#[derive(Debug, PartialEq)]
enum Node<'a> {
    Atom(&'a str),
    Text(String),
    List(Vec<Node<'a>>),
}
use Node::*;
impl Node<'_> {
    fn metadata(&self) -> Check<Value> {
        match self {
            List(nodes) => Ok(Value::Array(
                nodes.iter().map(Node::metadata).collect::<Check<_>>()?,
            )),
            Text(s) => Ok(Value::String(s.clone())),
            Atom(a) => Ok(Value::from(a.parse::<i64>().map_err(|_| "METADATA_TOKEN")?)),
        }
    }
}
fn tree(data: &[u8]) -> Check<Node<'_>> {
    parse_tree(data, false)
}

fn parse_tree(data: &[u8], managed: bool) -> Check<Node<'_>> {
    parse_limited(data, managed, 8192)
}

fn parse_limited(data: &[u8], managed: bool, mut budget: u32) -> Check<Node<'_>> {
    fn parse<'a>(s: &mut &'a str, depth: u32, left: &mut u32, managed: bool) -> Check<Node<'a>> {
        need(depth < 32 && *left > 0, "TREE_BOUNDS")?;
        *left -= 1;
        *s = s.trim_start();
        if let Some(t) = s.strip_prefix('{') {
            *s = t.trim_start();
            let mut list = Vec::new();
            while !s.starts_with('}') {
                list.push(parse(s, depth + 1, left, managed)?);
                *s = s.trim_start();
                if s.starts_with('}') {
                    break;
                }
                *s = s.strip_prefix(',').ok_or("TREE_SEPARATOR")?.trim_start();
                need(!s.starts_with('}'), "TREE_TRAILING_COMMA")?;
            }
            *s = &s[1..];
            Ok(List(list))
        } else if let Some(t) = s.strip_prefix('"') {
            *s = t;
            let mut value = String::new();
            loop {
                let (text, rest) = s.split_once('"').ok_or("TREE_QUOTE")?;
                value.push_str(text);
                *s = rest;
                if let Some(next) = rest.strip_prefix('"') {
                    value.push('"');
                    *s = next
                } else if managed && rest.starts_with('\\') {
                    // Inside a quoted field 1C may encode a supplementary character
                    // as two quote-backslash UTF-16 units. Never repair half a pair.
                    let unit = |s: &str| {
                        need(
                            s.len() == 4 && s.bytes().all(|c| c.is_ascii_hexdigit()),
                            "FORM_HEX",
                        )?;
                        u16::from_str_radix(s, 16).map_err(|_| "FORM_HEX")
                    };
                    need(rest.get(5..7) == Some("\"\\"), "FORM_PAIR")?;
                    let hi = unit(rest.get(1..5).ok_or("FORM_HIGH")?)?;
                    let lo = unit(rest.get(7..11).ok_or("FORM_LOW")?)?;
                    need(
                        (0xd800..=0xdbff).contains(&hi) && (0xdc00..=0xdfff).contains(&lo),
                        "FORM_SURROGATE",
                    )?;
                    value.push_str(&String::from_utf16(&[hi, lo]).map_err(|_| "FORM_UTF16")?);
                    *s = &rest[11..];
                } else {
                    return Ok(Text(value));
                }
            }
        } else {
            let end = s.find([',', '{', '}', '"']).ok_or("TREE_END")?;
            need(end > 0, "TREE_ATOM")?;
            let a = s[..end].trim();
            *s = &s[end..];
            Ok(Atom(a))
        }
    }
    let mut s = utf8(data)?;
    let result = parse(&mut s, 0, &mut budget, managed)?;
    need(
        s.trim().is_empty() && matches!(result, List(_)),
        "TREE_TRAILING",
    )?;
    Ok(result)
}
pub fn metadata(data: &[u8]) -> Check<Value> {
    tree(data)?.metadata()
}

// Exact shapes observed on the supported synthetic 8.3.18 fixture. Do not
// search for a matching UUID in arbitrary fields or accept another layout.
pub(crate) fn identity(raw: &[u8], kind: &str, id: &str, name: &str) -> Check<()> {
    let path: &[(usize, usize)] = match kind {
        "CommonModule" => return need(module_name(raw, id)? == name, "MODULE_NAME"),
        "WebService" => &[(4, 1), (8, 2)],
        "Document" => &[(8, 1), (53, 9), (2, 1)],
        "DataProcessor" => &[(8, 1), (12, 3), (2, 1)],
        "Report" => &[(8, 1), (18, 3), (2, 1)],
        "Document.Form" => &[(3, 1), (2, 1), (5, 1)],
        "Report.Form" | "DataProcessor.Form" => &[(3, 1), (2, 1), (3, 1), (5, 1)],
        "CommonForm" => &[(3, 1), (5, 1), (5, 1)],
        _ => return Err("MODULE_KIND"),
    };
    let root = tree(raw)?;
    let mut node = &root;
    for &(len, i) in path {
        let List(list) = node else {
            return Err("MODULE_LIST");
        };
        need(list.len() == len, "MODULE_SHAPE")?;
        node = &list[i];
    }
    let List(meta) = node else {
        return Err("MODULE_META");
    };
    need(
        meta.len() == 9 && meta[0] == Atom("3") && matches!(&meta[2], Text(n) if n == name),
        "MODULE_NAME",
    )?;
    let List(identity) = &meta[1] else {
        return Err("MODULE_IDENTITY");
    };
    need(
        identity.as_slice() == [Atom("1"), Atom("0"), Atom(id)],
        "MODULE_ID",
    )
}

pub(crate) fn managed_module(raw: &[u8]) -> Check<Vec<u8>> {
    if let List(nodes) = parse_tree(raw, true)?
        && let [
            Atom("4"),
            List(layout),
            Text(text),
            List(options),
            List(_),
            List(_),
            List(_),
            List(_),
            Atom("0"),
            Atom("0"),
        ] = nodes.as_slice()
        && layout.first() == Some(&Atom("49"))
        && options.first() == Some(&Atom("4"))
    {
        return Ok(text.as_bytes().to_vec());
    }
    Err("MANAGED_LAYOUT")
}
pub fn module_name(data: &[u8], id: &str) -> Check<String> {
    if let List(root) = tree(data)?
        && let [Atom("1"), List(desc), Atom("0")] = root.as_slice()
        && desc.len() == 10
        && desc[0] == Atom("12")
        && let List(meta) = &desc[1]
        && meta.len() == 9
        && meta[0] == Atom("3")
        && let List(identity) = &meta[1]
        && identity.as_slice() == [Atom("1"), Atom("0"), Atom(id)]
        && let Text(name) = &meta[2]
    {
        need(
            (1..=128).contains(&name.chars().count())
                && name
                    .chars()
                    .enumerate()
                    .all(|(i, c)| c == '_' || c.is_alphabetic() || (i > 0 && c.is_ascii_digit())),
            "COMMON_MODULE_IDENTITY",
        )?;
        return Ok(name.clone());
    }
    Err("COMMON_MODULE_DESCRIPTOR")
}

pub(crate) mod extension;
pub(crate) mod performance;

const END: usize = 0x7fffffff;
pub(crate) fn pair(data: &[u8]) -> Check<BTreeMap<String, Vec<u8>>> {
    container(data, 2)
}

fn container(data: &[u8], count: usize) -> Check<BTreeMap<String, Vec<u8>>> {
    need(
        word(data, 0, 4)? == END
            && word(data, 4, 4)? == 512
            && matches!((count, word(data, 8, 4)?), (2, 1 | 2) | (4, 4))
            && word(data, 12, 4)? == 0,
        "RESOURCE_HEADER",
    )?;
    let mut pos = 16;
    let mut blocks = BTreeMap::new();
    while pos < data.len() {
        let h = data.get(pos..pos + 31).ok_or("RESOURCE_PAGE")?;
        need(
            blocks.len() < 8192
                && &h[..2] == b"\r\n"
                && h[10] == 32
                && h[19] == 32
                && &h[28..] == b" \r\n",
            "RESOURCE_PAGE",
        )?;
        let number = |i: usize| -> Check<usize> {
            let v = &h[i..i + 8];
            need(v.iter().all(u8::is_ascii_hexdigit), "RESOURCE_HEX")?;
            usize::from_str_radix(utf8(v)?, 16).map_err(|_| "RESOURCE_HEX")
        };
        let (size, cap, next) = (number(2)?, number(11)?, number(20)?);
        need(
            cap > 0 && cap <= data.len() - pos - 31 && size <= data.len(),
            "RESOURCE_PAGE_BOUND",
        )?;
        blocks.insert(pos, (size, &data[pos + 31..pos + 31 + cap], next));
        pos += 31 + cap;
    }
    let mut stream = |mut addr: usize| -> Check<Vec<u8>> {
        let mut out = Vec::new();
        let mut total = None;
        while addr != END {
            let (size, block, next) = blocks.remove(&addr).ok_or("RESOURCE_CHAIN")?;
            need(total.is_none_or(|t| out.len() < t), "RESOURCE_CONTINUATION")?;
            let count = (*total.get_or_insert(size) - out.len()).min(block.len());
            out.extend_from_slice(&block[..count]);
            addr = next;
        }
        need(total == Some(out.len()), "RESOURCE_TRUNCATED")?;
        Ok(out)
    };
    let toc = stream(16)?;
    need(toc.len() == count * 12, "RESOURCE_TOC")?;
    let mut parts = BTreeMap::new();
    for entry in toc.chunks_exact(12) {
        need(word(entry, 8, 4)? == END, "RESOURCE_SENTINEL")?;
        let raw = stream(word(entry, 0, 4)?)?;
        need(
            (24..=128).contains(&raw.len()) && raw.ends_with(&[0; 4]),
            "RESOURCE_NAME",
        )?;
        let key = utf16(&raw[20..raw.len() - 4])?
            .trim_end_matches('\0')
            .to_owned();
        need(
            parts.insert(key, stream(word(entry, 4, 4)?)?).is_none(),
            "RESOURCE_DUPLICATE",
        )?;
    }
    need(blocks.is_empty(), "RESOURCE_UNOWNED")?;
    Ok(parts)
}

pub fn ordinary_module(data: &[u8]) -> Check<Vec<u8>> {
    let mut parts = pair(data)?;
    need(parts.contains_key("form"), "RESOURCE_FORM")?;
    parts.remove("module").ok_or("RESOURCE_MODULE")
}

pub fn module(data: &[u8]) -> Check<Vec<u8>> {
    let mut parts = pair(data)?;
    let info = parts.get("info").ok_or("RESOURCE_INFO")?;
    need(info.len() <= 1024, "RESOURCE_INFO")?;
    tree(info)?;
    parts.remove("text").ok_or("RESOURCE_TEXT")
}
