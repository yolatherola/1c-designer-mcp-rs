//! Exact stdio frames of the pinned editor helper. Never log source bytes.
mod direct;
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
pub(in crate::owner) use direct::Direct;

const ENCODED: usize = SIZE / 3 * 4;
const REQUEST: &[u8] = br#"{"action":"exchange","packet":""#;
const RESPONSE: &[u8] = br#"{"packet":""#;
const RESPONSE_LEN: usize = RESPONSE.len() + ENCODED + 3;
const _: () = assert!(SIZE % 3 == 0);

fn envelope(raw: &[u8]) -> Check<Vec<u8>> {
    need(raw.len() == SIZE, "HOST_SIZE")?;
    let mut line = Vec::with_capacity(REQUEST.len() + ENCODED + 3);
    line.extend_from_slice(REQUEST);
    line.resize(REQUEST.len() + ENCODED, 0);
    let n = STANDARD
        .encode_slice(raw, &mut line[REQUEST.len()..])
        .map_err(|_| "HOST_ENCODE")?;
    need(n == ENCODED, "HOST_ENCODE")?;
    line.extend_from_slice(b"\"}\n");
    Ok(line)
}

fn packet(line: &[u8]) -> Check<Vec<u8>> {
    let encoded = line
        .strip_prefix(RESPONSE)
        .and_then(|b| {
            b.strip_suffix(b"\"}\r\n")
                .or_else(|| b.strip_suffix(b"\"}\n"))
        })
        .filter(|b| b.len() == ENCODED && !b.contains(&b'='))
        .ok_or("HOST_FORMAT")?;
    let mut raw = vec![0; SIZE];
    let n = STANDARD
        .decode_slice(encoded, &mut raw)
        .map_err(|_| "HOST_BASE64")?;
    need(n == SIZE, "HOST_SIZE")?;
    Ok(raw)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    id: u64,
    sequence: u32,
    request: String,
    response: String,
    size: usize,
}

#[cfg(test)]
fn run(
    input: &mut impl BufRead,
    output: &mut impl Write,
    job: &Value,
    expected: Expected,
) -> Check<Reply> {
    run_guarded(input, output, job, expected, None, None)
}
pub(in crate::owner) fn run_guarded(
    input: &mut impl BufRead,
    output: &mut impl Write,
    job: &Value,
    mut expected: Expected,
    mut gate: Option<&mut crate::session::dispatch::Gate>,
    mut direct: Option<&mut Direct>,
) -> Check<Reply> {
    let id = job["id"].as_u64().ok_or("HOST_ID")?;
    let name = string(job, "name")?;
    let a = &job["arguments"];
    let binary = expected.packet.take().ok_or("HOST_MISSING")?;
    let seq = expected.sequence;
    need(
        matches!(
            (name, expected.operation()),
            (READ, 1) | (EDIT, 2) | (DETACH, 3) | (OPEN, 4) | (crate::editor::COMPILE, 5)
        ) && a["sequence"] == seq
            && a["uid"] == expected.uid
            && a["frame"] == sha256(&binary)
            && hex(string(a, "pending")?, 64)
            && a.get("replacement").is_none(),
        "HOST_COMMAND",
    )?;
    let request = envelope(&binary)?;
    drop(binary);
    let sent = sha256(&request);
    let raw = if let Some(link) = direct.as_mut() {
        let mut sealed = job.clone();
        sealed["permit"] = json!(gate.as_mut().ok_or("DIRECT_GATE")?.approve(job, &request)?);
        sealed["request"] = json!(sent);
        send(output, &sealed)?;
        link.exchange(input, &sealed, &sent, request)?
    } else {
        if let Some(g) = gate.as_mut() {
            let mut sealed = job.clone();
            sealed["permit"] = json!(g.approve(job, &request)?);
            send(output, &sealed)?;
        } else {
            send(output, job)?;
        }
        output
            .write_all(&request)
            .and_then(|_| output.flush())
            .map_err(|_| "HOST_SEND")?;
        drop(request);
        let header: Receipt =
            serde_json::from_slice(&line(input, 512)?).map_err(|_| "HOST_HEADER")?;
        need(
            header.id == id
                && header.sequence == seq
                && header.request == sent
                && (RESPONSE_LEN..=RESPONSE_LEN + 1).contains(&header.size)
                && hex(&header.response, 64),
            "HOST_BINDING",
        )?;
        let raw = line(input, header.size as u64)?;
        need(
            raw.len() == header.size && sha256(&raw) == header.response,
            "HOST_RESPONSE",
        )?;
        raw
    };
    let response = sha256(&raw);
    let mut decoded = expected.decode(&packet(&raw)?)?;
    drop(raw);
    let text = decoded.as_object_mut().ok_or("WIRE_FAILED")?.remove("text");
    let source = match (expected.operation(), text) {
        (1, Some(Value::String(s))) => Some(s),
        (2, Some(Value::String(_))) | (3..=5, None) => None,
        _ => return Err("WIRE_CAPTURE"),
    };
    let proof = json!({"id":id,"sequence":seq,"request":sent,"response":response,
        "frame":a["frame"],"pending":a["pending"]});
    if let Some(link) = direct {
        link.completed(
            &proof,
            name == DETACH,
            gate.as_deref().ok_or("DIRECT_GATE")?,
        )?;
    }
    send(
        output,
        &json!({"id":id,"response":response,"decoded":decoded}),
    )?;
    let ack: Final = serde_json::from_slice(&line(input, 2048)?).map_err(|_| "HOST_ACK")?;
    need(ack.id == id, "HOST_ACK")?;
    driver::check_ack(name, a, &ack.result)?;
    if let Some(g) = gate {
        g.accept(job, &decoded)?;
    }
    Ok((
        json!({"body":ack.result,"checked":decoded,"host":proof}),
        source,
    ))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{TEXT, fixture};
    use super::*;
    use std::io::Cursor;

    fn case(edit: bool) -> (Expected, Value, Value, Vec<u8>, Value) {
        let (mut e, reply) = fixture(edit);
        let packet = e.encode(if edit { "Я🟢" } else { "" }).unwrap();
        let request = sha256(&envelope(&packet).unwrap());
        let job = json!({"id":51,"name":if edit {EDIT} else {READ},"arguments":{"frame":sha256(&packet),
            "sequence":42,"pending":sha256(b"intent"),"uid":e.uid,"operation":"test"}});
        e.packet = Some(packet);
        let mut line = RESPONSE.to_vec();
        line.extend_from_slice(STANDARD.encode(reply).as_bytes());
        line.extend_from_slice(b"\"}\r\n");
        let header = json!({"id":51,"sequence":42,"request":request,"response":sha256(&line),"size":line.len()});
        let ack = json!({"id":51,"result":if edit {json!({"sequence":42,"operation":"test"})} else {json!({"sequence":42})}});
        (e, job, header, line, ack)
    }

    fn input(header: &Value, line: &[u8], ack: &Value) -> Cursor<Vec<u8>> {
        let mut v = format!("{header}\n").into_bytes();
        v.extend_from_slice(line);
        if !ack.is_null() {
            writeln!(v, "{ack}").unwrap();
        }
        Cursor::new(v)
    }

    #[test]
    fn host_frames_are_exact_and_only_read_returns_text() {
        for write in [false, true] {
            let (e, job, h, raw, ack) = case(write);
            let mut out = Vec::new();
            let (v, s) = run(&mut input(&h, &raw, &ack), &mut out, &job, e).unwrap();
            assert_eq!(s.as_deref(), (!write).then_some(TEXT));
            assert_eq!(v["host"]["response"], h["response"]);
            assert_eq!(v["host"]["request"], h["request"]);
            assert_eq!(v["body"], ack["result"]);
            assert!(v["checked"].get("text").is_none());
            let lines = out.split(|&v| v == b'\n').collect::<Vec<_>>();
            assert_eq!(lines.len(), 4);
            let body: Value = serde_json::from_slice(lines[1]).unwrap();
            assert_eq!(body["action"], "exchange");
            assert_eq!(
                sha256(&STANDARD.decode(body["packet"].as_str().unwrap()).unwrap()),
                job["arguments"]["frame"]
            );
            let confirm: Value = serde_json::from_slice(lines[2]).unwrap();
            assert_eq!(
                confirm,
                json!({"id":51,"response":h["response"],"decoded":v["checked"]})
            );
        }
    }

    #[test]
    fn truncated_or_invalid_host_reply_stops_before_confirmation() {
        for mode in 0..4 {
            let (e, job, mut h, mut raw, _) = case(true);
            match mode {
                0 => raw.truncate(raw.len() - 2),
                1 => {
                    raw[RESPONSE.len()] = b'!';
                    h["response"] = json!(sha256(&raw));
                }
                2 => {
                    raw[RESPONSE.len() + 4] = b'X';
                    h["response"] = json!(sha256(&raw));
                }
                _ => raw.clear(),
            }
            let mut out = Vec::new();
            assert!(run(&mut input(&h, &raw, &Value::Null), &mut out, &job, e).is_err());
            assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 2);
        }
    }

    #[test]
    fn strict_size_alphabet_and_no_extra_keys() {
        let (_, _, _, mut raw, _) = case(false);
        assert!(packet(&raw).is_ok());
        raw.remove(raw.len() - 2);
        assert!(packet(&raw).is_ok());
        for pos in [0, RESPONSE.len(), raw.len() - 4, raw.len() - 1] {
            for b in [b'=', b' ', b'!', 0, 255] {
                let save = raw[pos];
                raw[pos] = b;
                assert!(packet(&raw).is_err());
                raw[pos] = save;
            }
        }
        raw.splice(
            raw.len() - 2..raw.len() - 2,
            b",\"extra\":0".iter().copied(),
        );
        assert!(packet(&raw).is_err());
        assert!(envelope(b"").is_err());
    }

    #[test]
    fn refusal_before_emit_and_incomplete_exchange_never_confirms() {
        let (e, mut job, _, _, _) = case(true);
        job["arguments"]["frame"] = json!(sha256(b"substitution"));
        let mut out = Vec::new();
        assert_eq!(
            run(
                &mut input(&Value::Null, &[], &Value::Null),
                &mut out,
                &job,
                e
            ),
            Err("HOST_COMMAND")
        );
        assert!(out.is_empty());
        for (k, v) in [
            ("id", json!(0)),
            ("sequence", json!(41)),
            ("size", json!(SIZE)),
            ("size", json!(u64::MAX)),
            ("request", json!(sha256(b"x"))),
            ("response", json!(sha256(b"x"))),
            ("extra", json!(1)),
        ] {
            let (e, job, mut h, raw, ack) = case(true);
            h[k] = v;
            out.clear();
            assert!(run(&mut input(&h, &raw, &ack), &mut out, &job, e).is_err());
            assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 2);
        }
        for ack in [
            Value::Null,
            json!({"id":51,"result":{}}),
            json!({"id":52,"result":{"sequence":42,"operation":"test"}}),
        ] {
            let (e, job, h, raw, _) = case(true);
            assert!(run(&mut input(&h, &raw, &ack), &mut Vec::new(), &job, e).is_err());
        }
    }
}
