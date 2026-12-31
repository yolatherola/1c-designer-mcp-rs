//! Decode the v2 editor response on the private service pipes. Source text
//! never enters a receipt, log or error. The caller owns all expectations.
use super::*;
pub(super) mod host;
use crate::{
    editor::{ATTACH, DETACH, EDIT, READ},
    journal::Intent,
};

const UNITS: usize = 524288;
const END: usize = 300 + 2 * UNITS;
const SIZE: usize = END + 224;
// Private service command. Never advertised to an MCP client.
pub(super) const OPEN: &str = "open_common";
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Lifecycle {
    Open = 4,
    Detach = 3,
}

use crate::session::compiler::Revision;
pub(super) struct Expected {
    packet: Option<Vec<u8>>,
    lifecycle: Option<Lifecycle>,
    compile: Option<Revision>,
    nonce: String,
    sequence: u32,
    uid: String,
    target: Value,
    digest: String,
    edit: Option<(Intent, usize)>,
}

pub(super) struct Command {
    path: PathBuf,
    pending: String,
}

impl Command {
    pub(super) fn finish(self, name: &str, control: &Value, response: &Value) -> Check<()> {
        driver::check_ack(name, control, &response["body"])?;
        // Only the six fields from decode(), never the body or a free-form relay result.
        let fields = response["checked"].as_object().ok_or("COMMAND_ACK")?;
        need(
            fields.len() == 6
                && fields
                    .get("code")
                    .is_some_and(|v| v == 0 || (name == OPEN && v == 101))
                && fields
                    .get("sourceWrites")
                    .is_some_and(|v| v == u32::from(name == EDIT)),
            "COMMAND_ACK",
        )?;
        let digest = driver::finalize(&self.path, &self.pending, |row| {
            for key in [
                "code",
                "sourceSha256",
                "beforeFlags",
                "afterFlags",
                "sourceWrites",
                "captureVersion",
            ] {
                row[key] = fields.get(key).ok_or("COMMAND_ACK")?.clone();
            }
            Ok(())
        })?;
        pinned(&self.path, &digest, 65536)?;
        Ok(())
    }
}

fn put_text(raw: &mut [u8], offset: usize, text: &str) {
    for (word, unit) in raw[offset..].chunks_exact_mut(2).zip(text.encode_utf16()) {
        word.copy_from_slice(&unit.to_le_bytes());
    }
}

fn string<'a>(v: &'a Value, k: &str) -> Check<&'a str> {
    v[k].as_str().ok_or("WIRE_FIELD")
}

impl Expected {
    pub(super) fn lifecycle(nonce: &str, seq: u64, uid: &str, op: Lifecycle) -> Check<Self> {
        need(
            hex(nonce, 32)
                && uuid(uid)
                && (1..=i32::MAX as u64).contains(&seq)
                && (op != Lifecycle::Open || seq <= 10),
            "WIRE_CONTROL",
        )?;
        // The v2 control envelope has fixed, inert adapter fields. The editor
        // accepts no property, range or replacement from the caller here.
        Ok(Self {
            packet: None,
            nonce: nonce.to_owned(),
            sequence: seq as u32,
            uid: uid.to_owned(),
            target: json!({"adapter_id":1,"class_uuid":"8657032e-7740-4e1d-a3ba-5dd6e8afb78f",
          "property_uuid":"d5963243-262e-4398-b4d7-fb16d06484f6","parent_uuid":"00000000-0000-0000-0000-000000000000"}),
            edit: None,
            lifecycle: Some(op),
            compile: None,
            digest: sha256(b""),
        })
    }
    fn operation(&self) -> u32 {
        if self.compile.is_some() {
            return 5;
        }
        self.lifecycle
            .map(|op| op as u32)
            .unwrap_or(if self.edit.is_some() { 2 } else { 1 })
    }
    pub(super) fn for_call(
        nonce: &str,
        seq: u64,
        name: &str,
        args: &Value,
        cfg: &Settings,
        claim: Option<(Intent, usize)>,
    ) -> Check<Option<Self>> {
        let (uid, digest) = match (name, claim.as_ref()) {
            (READ | crate::editor::COMPILE, None) => (
                string(args, "object_uuid")?,
                string(args, "expected_sha256")?,
            ),
            (EDIT, Some((i, units))) => {
                let replacement = string(args, "replacement")?;
                need(
                    i.sequence == seq
                        && args["request_key"] == i.key
                        && args["expected_sha256"] == i.expected
                        && args["start_utf16"] == i.start
                        && args["end_utf16"] == i.stop
                        && replacement.encode_utf16().count() == *units
                        && sha256(replacement.as_bytes()) == i.replacement,
                    "WIRE_INTENT",
                )?;
                (i.uid.as_str(), i.candidate.as_str())
            }
            (ATTACH | DETACH, None) => return Ok(None),
            _ => return Err("WIRE_CALL"),
        };
        need(
            hex(nonce, 32) && hex(digest, 64) && uuid(uid) && (1..=i32::MAX as u64).contains(&seq),
            "WIRE_CONTEXT",
        )?;
        Ok(Some(Self {
            packet: None,
            lifecycle: None,
            compile: if name == crate::editor::COMPILE {
                let rev = match args["version"].as_u64() {
                    Some(1) => Revision::Initial,
                    Some(2) => Revision::Edited,
                    _ => return Err("WIRE_COMPILE"),
                };
                let t = cfg.targets.get(uid).ok_or("WIRE_SCOPE")?;
                need(
                    t.kind == "CommonModule"
                        && rev.allowed_sequence(seq)
                        && digest == rev.digest(t)?,
                    "WIRE_COMPILE",
                )?;
                Some(rev)
            } else {
                None
            },
            nonce: nonce.into(),
            sequence: seq as u32,
            uid: uid.into(),
            target: cfg.targets.get(uid).ok_or("WIRE_SCOPE")?.wire.clone(),
            digest: digest.into(),
            edit: claim,
        }))
    }

    // This private encoder accepts only a validated target and a pre-authorized
    // journal intent. There is no MCP method for forwarding arbitrary frames.
    fn encode(&self, replacement: &str) -> Check<Vec<u8>> {
        let adapter = self.target["adapter_id"]
            .as_u64()
            .filter(|n| (1..=255).contains(n))
            .ok_or("WIRE_TARGET")?;
        let class = string(&self.target, "class_uuid")?;
        let prop = string(&self.target, "property_uuid")?;
        let parent = string(&self.target, "parent_uuid")?;
        need(
            hex(&self.nonce, 32)
                && uuid(&self.uid)
                && uuid(class)
                && uuid(prop)
                && (uuid(parent) || parent == "00000000-0000-0000-0000-000000000000")
                && (1..=i32::MAX as u32).contains(&self.sequence),
            "WIRE_CONTEXT",
        )?;
        let (op, first, last, count, version) = match &self.edit {
            None if self.compile.is_some() => {
                need(
                    adapter == 2 && replacement == self.digest && hex(replacement, 64),
                    "WIRE_COMPILE",
                )?;
                (
                    5,
                    0,
                    0,
                    64,
                    self.compile.ok_or("WIRE_COMPILE")?.phase() as u32 + 1,
                )
            }
            Some((i, units)) => {
                need(
                    i.uid == self.uid
                        && i.sequence == self.sequence as u64
                        && i.start <= i.stop
                        && i.stop <= UNITS
                        && *units <= UNITS
                        && replacement.encode_utf16().count() == *units
                        && !replacement.contains('\0')
                        && hex(&i.expected, 64)
                        && i.candidate == self.digest
                        && sha256(replacement.as_bytes()) == i.replacement,
                    "WIRE_INTENT",
                )?;
                (2, i.start as u32, i.stop as u32, *units as u32, i.version)
            }
            None => {
                need(replacement.is_empty(), "WIRE_READ")?;
                (self.operation(), 0, 0, 0, 0)
            }
        };
        let mut bytes = vec![0; SIZE];
        let header = [
            SIZE as u32,
            0x31454441,
            2,
            op,
            self.sequence,
            1,
            first,
            last,
            count,
            0,
            0,
            0,
            0,
            0,
            version,
            15000,
        ];
        for (dst, n) in bytes[..64].chunks_exact_mut(4).zip(header) {
            dst.copy_from_slice(&n.to_le_bytes());
        }
        bytes[64..96].copy_from_slice(self.nonce.as_bytes());
        put_text(&mut bytes, 96, &self.uid);
        if self.compile.is_some() {
            put_text(&mut bytes, 300, replacement);
        }
        if let Some((intent, _)) = &self.edit {
            put_text(&mut bytes, 170, &intent.expected);
            put_text(&mut bytes, 300, replacement);
        }
        bytes[END..END + 4].copy_from_slice(&(adapter as u32).to_le_bytes());
        for (at, value) in [(4, class), (76, prop), (148, parent)] {
            put_text(&mut bytes, END + at, value);
        }
        Ok(bytes)
    }

    pub(super) fn begin(&mut self, stage: &Path, control: &mut Value) -> Check<Command> {
        need(
            self.packet.is_none()
                && control["sequence"] == self.sequence
                && control["uid"] == self.uid,
            "COMMAND_CONTEXT",
        )?;
        let replacement = control
            .as_object_mut()
            .ok_or("COMMAND_CONTROL")?
            .remove("replacement");
        let (text, op, expected, start, stop) = match (&self.edit, &replacement) {
            (Some((i, _)), Some(Value::String(s))) => {
                (s.as_str(), 2, Some(i.expected.as_str()), i.start, i.stop)
            }
            (None, None) if self.compile.is_some() => {
                (self.digest.as_str(), 5, Some(self.digest.as_str()), 0, 0)
            }
            (None, None) => ("", self.operation(), None, 0, 0),
            _ => return Err("COMMAND_CONTROL"),
        };
        let frame = self.encode(text)?;
        let hash = sha256(text.as_bytes());
        let target = if self.lifecycle.is_some() {
            json!({})
        } else {
            self.target.clone()
        };
        let row = json!({"sequence":self.sequence,"operation":op,"objectUuid":self.uid,
            "expectedSha256":expected,"target":target,"startUtf16":start,"endUtf16":stop,
            "replacementSha256":hash,"sourceBodyPersisted":false,"state":"dispatched"});
        let path = stage.join(format!("command-{:06}.json", self.sequence));
        let pending = crate::session::persist(&path, row)?;
        control["frame"] = json!(sha256(&frame));
        control["pending"] = json!(pending);
        if op == 2 {
            control["replacementSha256"] = json!(hash);
        }
        self.packet = Some(frame);
        Ok(Command { path, pending })
    }

    fn decode(&self, raw: &[u8]) -> Check<Value> {
        need(raw.len() == SIZE, "WIRE_LENGTH")?;
        let word = |i: usize| {
            u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().expect("fixed v2 header"))
        };
        let wide = |at: usize, text: &str, len: usize| {
            text.len() == len
                && text.is_ascii()
                && raw[at..at + len * 2]
                    .iter()
                    .copied()
                    .eq(text.encode_utf16().flat_map(u16::to_le_bytes))
        };
        let op = self.operation();
        need(
            word(0) == SIZE as u32
                && word(1) == 0x31454441
                && word(2) == 2
                && word(3) == op
                && word(4) == self.sequence
                && word(5) == 1
                && raw[64..96] == *self.nonce.as_bytes()
                && wide(96, &self.uid, 36)
                && raw[168..170] == [0; 2]
                && raw[298..300] == [0; 2],
            "WIRE_BINDING",
        )?;
        let adapter = word(END / 4);
        need(
            (1..=255).contains(&adapter)
                && self.target["adapter_id"] == adapter
                && wide(END + 4, string(&self.target, "class_uuid")?, 36)
                && wide(END + 76, string(&self.target, "property_uuid")?, 36)
                && wide(END + 148, string(&self.target, "parent_uuid")?, 36)
                && raw[END + 220..] == [0; 4],
            "WIRE_TARGET",
        )?;
        let (before, after, writes, version) = (word(11), word(12), word(13), word(14));
        if let Some(action) = self.lifecycle {
            need(
                (word(9) == 0 || (action == Lifecycle::Open && word(9) == 101))
                    && raw[24..36] == [0; 12]
                    && raw[40..60] == [0; 20]
                    && word(15) == 15000
                    && raw[170..END].iter().all(|v| *v == 0),
                "WIRE_CONTROL_REPLY",
            )?;
            return Ok(
                json!({"code":word(9),"sourceSha256":self.digest,"beforeFlags":0,
                 "afterFlags":0,"sourceWrites":0,"captureVersion":0}),
            );
        }
        need(
            word(9) == 0
                && word(10) <= UNITS as u32
                && matches!(before, 32 | 36)
                && matches!(after, 32 | 36),
            "WIRE_RESULT",
        )?;
        if let Some(rev) = self.compile {
            need(
                adapter == 2
                    && word(6) == 0
                    && word(7) == 0
                    && word(8) == 64
                    && word(10) == 0
                    && rev.flags(before, after)
                    && writes == 0
                    && version == rev.phase() as u32 + 1
                    && word(15) == 15000
                    && raw[170..298] == [0; 128]
                    && wide(300, &self.digest, 64)
                    && raw[428..END].iter().all(|v| *v == 0),
                "WIRE_COMPILE",
            )?;
            return Ok(
                json!({"code":0,"sourceSha256":self.digest,"beforeFlags":before,"afterFlags":after,"sourceWrites":0,"captureVersion":version}),
            );
        }
        if let Some((intent, units)) = &self.edit {
            need(
                writes == 1
                    && version == intent.version
                    && before == intent.flags
                    && word(6) as usize == intent.start
                    && word(7) as usize == intent.stop
                    && word(8) as usize == *units
                    && wide(170, &intent.expected, 64),
                "WIRE_EDIT",
            )?;
        } else {
            need(
                writes == 0
                    && before == after
                    && raw[24..36] == [0; 12]
                    && raw[170..298] == [0; 128],
                "WIRE_READ",
            )?;
        }
        let words = raw[300..300 + word(10) as usize * 2]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        let text = String::from_utf16(&words).map_err(|_| "WIRE_UNICODE")?;
        need(
            !text.contains('\0') && sha256(text.as_bytes()) == self.digest,
            "WIRE_SOURCE",
        )?;
        Ok(
            json!({"code":0,"sourceSha256":self.digest,"text":text,"beforeFlags":before,
            "afterFlags":after,"sourceWrites":writes,"captureVersion":version}),
        )
    }
}

/// The size comes from the protocol, never from the peer. Keep this on the
/// private pipe worker so the caller's existing deadline covers both reads.
pub(crate) fn read_edit_frame(input: &mut impl Read, pin: &str) -> Check<Vec<u8>> {
    let mut raw = vec![0; SIZE];
    input.read_exact(&mut raw).map_err(|_| "WIRE_EOF")?;
    need(sha256(&raw) == pin, "WIRE_PIN")?;
    Ok(raw)
}

/// Validate the same binary result as a supervised call, using only the
/// sealed session and reserved edit for expectations. Never return the body.
pub(crate) fn verify_edit_frame(
    raw: &[u8],
    nonce: &str,
    target: &Value,
    intent: &Intent,
    units: usize,
) -> Check<()> {
    let expected = Expected {
        packet: None,
        lifecycle: None,
        compile: None,
        nonce: nonce.to_owned(),
        sequence: u32::try_from(intent.sequence).map_err(|_| "WIRE_SEQUENCE")?,
        uid: intent.uid.clone(),
        target: target.clone(),
        digest: intent.candidate.clone(),
        edit: Some((intent.clone(), units)),
    };
    let result = expected.decode(raw)?;
    need(
        result["afterFlags"] == 36 && raw[60..64] == 15000u32.to_le_bytes(),
        "WIRE_EDIT_RESULT",
    )
}

fn send(out: &mut impl Write, value: &Value) -> Check<()> {
    writeln!(out, "{value}")
        .and_then(|_| out.flush())
        .map_err(|_| "WIRE_SEND")
}

fn line(input: &mut impl BufRead, limit: u64) -> Check<Vec<u8>> {
    let mut line = Vec::new();
    input
        .take(limit)
        .read_until(b'\n', &mut line)
        .map_err(|_| "WIRE_READ")?;
    need(line.ends_with(b"\n"), "WIRE_EOF")?;
    Ok(line)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    id: u64,
    size: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Final {
    id: u64,
    result: Value,
}

pub(super) fn run(
    input: &mut impl BufRead,
    output: &mut impl Write,
    request: &Value,
    expected: Option<Expected>,
) -> Check<Reply> {
    let id = request["id"].as_u64().ok_or("WIRE_ID")?;
    send(output, request)?;
    let mut source = None;
    let checked = if let Some(mut expected) = expected {
        if let Some(packet) = expected.packet.take() {
            output
                .write_all(&packet)
                .and_then(|_| output.flush())
                .map_err(|_| "WIRE_SEND")?;
        }
        let header: Header =
            serde_json::from_slice(&line(input, 128)?).map_err(|_| "WIRE_HEADER")?;
        need(header.id == id && header.size == SIZE, "WIRE_HEADER")?;
        let mut raw = vec![0; SIZE];
        input.read_exact(&mut raw).map_err(|_| "WIRE_TRUNCATED")?;
        let mut decoded = match expected.decode(&raw) {
            Ok(value) => value,
            Err(error) => {
                // Wake the relay without authorizing a replacement response.
                let _ = send(output, &json!({"id":id,"error":"WIRE_REVIEW_REQUIRED"}));
                return Err(error);
            }
        };
        drop(raw);
        let text = decoded.as_object_mut().ok_or("WIRE_FAILED")?.remove("text");
        send(output, &json!({"id":id,"decoded":decoded}))?;
        if expected.operation() == 1 {
            let Some(Value::String(raw)) = text else {
                return Err("WIRE_CAPTURE");
            };
            source = Some(raw);
        }
        Some(decoded)
    } else {
        None
    };
    let response: Final =
        serde_json::from_slice(&line(input, MAX)?).map_err(|_| "WIRE_RESPONSE")?;
    need(
        response.id == id && response.result.is_object(),
        "WIRE_RESPONSE",
    )?;
    Ok((json!({"body":response.result,"checked":checked}), source))
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "00000000-0000-0000-0000-000000000001";
    pub(super) const TEXT: &str = "А🟢\r\nБ";
    fn fill(raw: &mut [u8], at: usize, text: &str) {
        for (i, b) in text.encode_utf16().flat_map(u16::to_le_bytes).enumerate() {
            raw[at + i] = b;
        }
    }
    pub(super) fn fixture(write: bool) -> (Expected, Vec<u8>) {
        let mut raw = vec![0; SIZE];
        let source = sha256(b"old");
        let digest = sha256(TEXT.as_bytes());
        let w = u32::from(write);
        for (i, n) in [
            SIZE as u32,
            0x31454441,
            2,
            1 + w,
            42,
            1,
            w,
            w * 2,
            w * 3,
            0,
            TEXT.encode_utf16().count() as u32,
            32,
            32 + w * 4,
            w,
            5,
            15000,
        ]
        .into_iter()
        .enumerate()
        {
            raw[4 * i..4 * i + 4].copy_from_slice(&n.to_le_bytes());
        }
        let nonce = "a".repeat(32);
        raw[64..96].copy_from_slice(nonce.as_bytes());
        fill(&mut raw, 96, ID);
        fill(&mut raw, 300, TEXT);
        raw[END] = 3;
        for n in [4, 76, 148] {
            fill(&mut raw, END + n, ID);
        }
        let edit = write.then(|| {
            fill(&mut raw, 170, &source);
            (
                Intent {
                    key: "f".repeat(32),
                    fingerprint: String::new(),
                    sequence: 42,
                    version: 5,
                    flags: 32,
                    expected: source,
                    candidate: digest.clone(),
                    uid: ID.into(),
                    start: 1,
                    stop: 2,
                    replacement: sha256("Я🟢".as_bytes()),
                },
                3,
            )
        });
        (
            Expected {
                packet: None,
                lifecycle: None,
                compile: None,
                nonce,
                sequence: 42,
                uid: ID.into(),
                digest,
                edit,
                target: json!({"adapter_id":3,"class_uuid":ID,"property_uuid":ID,"parent_uuid":ID}),
            },
            raw,
        )
    }
    #[test]
    fn compiler_reply_is_non_mutating_and_bound_to_initial_revision() {
        let (mut e, _) = fixture(false);
        e.compile = Some(Revision::Initial);
        assert!(e.encode(&e.digest).is_err());
        e.target["adapter_id"] = json!(2);
        assert!(e.encode(&"0".repeat(64)).is_err());
        let mut bytes = e.encode(&e.digest).unwrap();
        bytes[44] = 32;
        bytes[48] = 32;
        let reply = e.decode(&bytes).unwrap();
        assert_eq!(reply["sourceSha256"], e.digest);
        assert!(reply.get("text").is_none());
        for at in [
            12, 16, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60, 64, 96, 170, 300, 428, END,
        ] {
            bytes[at] ^= 1;
            assert!(e.decode(&bytes).is_err());
            bytes[at] ^= 1;
        }
    }
    #[test]
    fn compiler_edited_buffer_accepts_only_the_bound_revision_and_transition() {
        let (mut e, _) = fixture(false);
        e.target["adapter_id"] = json!(2);
        e.compile = Some(Revision::Edited);
        let mut bytes = e.encode(&e.digest).unwrap();
        assert_eq!(bytes[56], 2);
        bytes[44] = 36;
        for flag in [32, 36] {
            bytes[48] = flag;
            let reply = e.decode(&bytes).unwrap();
            assert_eq!(reply["captureVersion"], 2);
            assert_eq!(reply["afterFlags"], flag);
        }
        for (index, v) in [(44, 32), (48, 0), (52, 1), (56, 1), (56, 3)] {
            let mut bad = bytes.clone();
            bad[index] = v;
            assert!(e.decode(&bad).is_err());
        }
    }
    #[test]
    fn lifecycle_allows_not_ready_only_on_an_empty_open_response() {
        let nonce = "1".repeat(32);
        for action in [Lifecycle::Open, Lifecycle::Detach] {
            let e = Expected::lifecycle(&nonce, 1, ID, action).unwrap();
            let mut raw = e.encode("").unwrap();
            assert_eq!(raw[12], action as u8);
            assert_eq!(raw[16], 1);
            assert_eq!(
                e.decode(&raw).unwrap(),
                json!({"code":0,"sourceSha256":sha256(b""),
                "beforeFlags":0,"afterFlags":0,"sourceWrites":0,"captureVersion":0})
            );
            for at in [
                0,
                4,
                8,
                12,
                16,
                20,
                24,
                28,
                32,
                36,
                40,
                44,
                48,
                52,
                56,
                60,
                64,
                96,
                168,
                170,
                298,
                300,
                END - 1,
                END,
                END + 4,
                END + 76,
                END + 148,
                SIZE - 1,
            ] {
                raw[at] ^= 1;
                assert!(e.decode(&raw).is_err(), "accepted {at}");
                raw[at] ^= 1;
            }
            raw[36] = 101;
            assert_eq!(e.decode(&raw).is_ok(), action == Lifecycle::Open);
            raw[52] = 1;
            assert_eq!(e.decode(&raw), Err("WIRE_CONTROL_REPLY"));
        }
        for seq in [0, 11, u64::MAX] {
            assert!(Expected::lifecycle(&nonce, seq, ID, Lifecycle::Open).is_err());
        }
        assert!(Expected::lifecycle(&nonce, 10, ID, Lifecycle::Open).is_ok());
        assert!(Expected::lifecycle(&nonce, 109, ID, Lifecycle::Detach).is_ok());
    }

    #[test]
    fn lifecycle_does_not_finalize_a_missing_or_foreign_confirmation() {
        for (action, name) in [(Lifecycle::Open, OPEN), (Lifecycle::Detach, DETACH)] {
            for case in ["missing", "wrong", "valid"] {
                let id = windows::core::GUID::new().unwrap().to_u128();
                let dir = std::env::temp_dir().join(format!("designer-test-{id:032x}"));
                std::fs::create_dir(&dir).unwrap();
                let new = || Expected::lifecycle(&"3".repeat(32), 1, ID, action).unwrap();
                let mut e = new();
                let control = || json!({"uid":ID,"sequence":1});
                let mut args = control();
                let cmd = e.begin(&dir, &mut args).unwrap();
                let path = cmd.path.clone();
                let mut bytes = format!("{{\"id\":12,\"size\":{SIZE}}}\n").into_bytes();
                bytes.extend(e.packet.as_ref().unwrap());
                if case != "missing" {
                    let mut ack = json!({"sequence":if case=="valid"{1}else{2}});
                    if name == DETACH {
                        ack["disconnected"] = json!(true);
                    }
                    writeln!(&mut bytes, "{}", json!({"id":12,"result":ack})).unwrap();
                }
                let request = json!({"id":12,"name":name,"arguments":args});
                let result = run(&mut bytes.as_slice(), &mut vec![], &request, Some(e));
                if case == "missing" {
                    assert_eq!(result, Err("WIRE_EOF"));
                } else {
                    let (reply, text) = result.unwrap();
                    assert!(text.is_none());
                    let done = cmd.finish(name, &args, &reply);
                    assert_eq!(
                        done,
                        if case == "valid" {
                            Ok(())
                        } else {
                            Err("DRIVER_ACK")
                        }
                    );
                }
                let row = parse(&std::fs::read(&path).unwrap()).unwrap();
                assert_eq!(
                    row["state"],
                    if case == "valid" {
                        "completed"
                    } else {
                        "dispatched"
                    }
                );
                assert_eq!(row["target"], json!({}));
                assert_eq!(row["operation"], action as u32);
                assert!(matches!(
                    new().begin(&dir, &mut control()),
                    Err("SESSION_USED")
                ));
                std::fs::remove_file(path).unwrap();
                std::fs::remove_dir(dir).unwrap();
            }
        }
    }

    #[test]
    fn outbound_frame_matches_v2_for_read_and_surrogate_pair_edit() {
        for edit in [false, true] {
            let (spec, mut expected) = fixture(edit);
            expected[40..56].fill(0);
            if !edit {
                expected[56..60].fill(0);
            }
            expected[300..END].fill(0);
            let replacement = if edit { "Я🟢" } else { "" };
            fill(&mut expected, 300, replacement);
            assert_eq!(
                spec.encode(replacement).unwrap().as_slice() == expected,
                true
            );
        }
    }

    #[test]
    fn outbound_refuses_invalid_grant_target_and_units() {
        let (mut spec, _) = fixture(true);
        for wrong in ["", "ы🟢", "Я🟢\0"] {
            assert_eq!(spec.encode(wrong), Err("WIRE_INTENT"));
        }
        spec.edit.as_mut().unwrap().0.stop = UNITS + 1;
        assert_eq!(spec.encode("Я🟢"), Err("WIRE_INTENT"));
        let (mut read, _) = fixture(false);
        assert_eq!(read.encode("x"), Err("WIRE_READ"));
        read.target["adapter_id"] = json!(256);
        assert_eq!(read.encode(""), Err("WIRE_TARGET"));
        read.target["adapter_id"] = json!(1);
        read.target["parent_uuid"] = json!("bad");
        assert_eq!(read.encode(""), Err("WIRE_CONTEXT"));
    }

    #[test]
    fn outbound_ack_fence_and_receipt_integrity() {
        for case in ["missing", "wrong", "drift", "extra", "ok"] {
            let id = windows::core::GUID::new().unwrap().to_u128();
            let dir = std::env::temp_dir().join(format!("designer-test-{id:032x}"));
            std::fs::create_dir(&dir).unwrap();
            let (mut expected, frame) = fixture(true);
            let control =
                || json!({"uid":ID,"sequence":42,"operation":"issued","replacement":"Я🟢"});
            let mut a = control();
            let cmd = expected.begin(&dir, &mut a).unwrap();
            let path = cmd.path.clone();
            assert!(a.get("replacement").is_none());
            let pending = std::fs::read(&path).unwrap();
            assert!(!String::from_utf8_lossy(&pending).contains("Я🟢"));
            assert_eq!(parse(&pending).unwrap()["state"], "dispatched");
            let mut ack = expected.decode(&frame).unwrap();
            ack.as_object_mut().unwrap().remove("text");
            let mut response = json!({"checked":ack,"body":{"sequence":42,"operation":"issued"}});
            match case {
                "missing" => {
                    let mut out = Vec::new();
                    let request = json!({"id":8,"name":EDIT,"arguments":a});
                    assert_eq!(
                        run(&mut &b""[..], &mut out, &request, Some(expected)),
                        Err("WIRE_EOF")
                    );
                    assert_eq!(sha256(&out[out.len() - SIZE..]), a["frame"]);
                }
                "wrong" => {
                    response["body"]["operation"] = json!("foreign");
                    assert_eq!(cmd.finish(EDIT, &a, &response), Err("DRIVER_ACK"));
                }
                "drift" => {
                    std::fs::write(&path, b"foreign").unwrap();
                    assert_eq!(cmd.finish(EDIT, &a, &response), Err("DRIVER_DRIFT"));
                    assert_eq!(std::fs::read(&path).unwrap(), b"foreign");
                }
                "extra" => {
                    response["checked"]["text"] = json!("untrusted");
                    assert_eq!(cmd.finish(EDIT, &a, &response), Err("COMMAND_ACK"));
                }
                _ => {
                    cmd.finish(EDIT, &a, &response).unwrap();
                    let value = parse(&std::fs::read(&path).unwrap()).unwrap();
                    assert_eq!(value["state"], "completed");
                    assert_eq!(value["sourceWrites"], 1);
                    assert_eq!(value["sourceBodyPersisted"], false);
                    assert!(value.get("text").is_none());
                }
            }
            if !matches!(case, "ok" | "drift") {
                assert_eq!(std::fs::read(&path).unwrap(), pending);
            }
            assert!(matches!(
                fixture(true).0.begin(&dir, &mut control()),
                Err("SESSION_USED")
            ));
            std::fs::remove_file(path).unwrap();
            std::fs::remove_dir(dir).unwrap();
        }
    }

    #[test]
    fn existing_edit_binds_the_entire_frame_to_the_reserved_intent() {
        let (expected, raw) = fixture(true);
        let (mut edit, units) = expected.edit.unwrap();
        let check = |frame: &[u8], i: &Intent| {
            verify_edit_frame(frame, &expected.nonce, &expected.target, i, units)
        };
        let pin = sha256(&raw);
        let mut stream = raw.as_slice();
        check(&read_edit_frame(&mut stream, &pin).unwrap(), &edit).unwrap();
        assert!(stream.is_empty());
        assert!(read_edit_frame(&mut &raw[..SIZE - 1], &pin).is_err());
        assert!(read_edit_frame(&mut raw.as_slice(), &"0".repeat(64)).is_err());
        // Even a peer that computes a new frame hash must not change any
        // binding, flags, result, text, revision, or target.
        for offset in [0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60,
                       64, 96, 170, 300, END, END + 4, END + 76, END + 148, SIZE - 1] {
            let mut bad = raw.clone();
            bad[offset] ^= if offset == 48 { 4 } else { 1 };
            assert!(check(&bad, &edit).is_err(), "offset {offset}");
        }
        edit.sequence += 1 << 32;
        assert!(check(&raw, &edit).is_err());
    }

    #[test]
    fn exact_read_and_edit_packet() {
        for write in [false, true] {
            let (expected, mut raw) = fixture(write);
            let value = expected.decode(&raw).unwrap();
            assert_eq!(value["text"], TEXT);
            assert_eq!(value["sourceWrites"], u32::from(write));
            assert_eq!(expected.decode(&raw[..SIZE - 1]), Err("WIRE_LENGTH"));
            for n in [
                0,
                4,
                8,
                12,
                16,
                20,
                24,
                28,
                32,
                36,
                40,
                44,
                48,
                52,
                64,
                96,
                168,
                170,
                298,
                300,
                END,
                END + 4,
                END + 76,
                END + 148,
                END + 220,
            ] {
                raw[n] ^= 1;
                assert!(expected.decode(&raw).is_err(), "accepted {n}");
                raw[n] ^= 1;
            }
            raw[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
            assert_eq!(expected.decode(&raw), Err("WIRE_RESULT"));
        }
    }
    #[test]
    fn invalid_version_and_unpaired_surrogate_stop() {
        let (e, mut raw) = fixture(true);
        raw[56] ^= 1;
        assert_eq!(e.decode(&raw), Err("WIRE_EDIT"));
        raw[56] ^= 1;
        raw[300..302].copy_from_slice(&0xdc00u16.to_le_bytes());
        assert_eq!(e.decode(&raw), Err("WIRE_UNICODE"));
    }
    #[test]
    fn strict_framing_keeps_text_private() {
        let (e, raw) = fixture(true);
        let request = json!({"id":17});
        let mut bytes = format!("{{\"id\":17,\"size\":{SIZE}}}\n").into_bytes();
        bytes.extend_from_slice(&raw);
        bytes.extend_from_slice(b"{\"id\":17,\"result\":{\"status\":\"applied\"}}\n");
        let mut out = vec![];
        let (answer, source) = run(&mut bytes.as_slice(), &mut out, &request, Some(e)).unwrap();
        assert!(source.is_none());
        assert_eq!(answer["body"]["status"], "applied");
        assert!(answer["checked"].get("text").is_none());
        assert_eq!(answer["checked"].as_object().unwrap().len(), 6);
        let msg = parse(out.split(|b| *b == 10).nth(1).unwrap()).unwrap();
        assert_eq!(msg["decoded"], answer["checked"]);
        assert!(msg["decoded"].get("text").is_none());
    }
    #[test]
    fn read_keeps_original_separators_only_in_private_source() {
        let (e, raw) = fixture(false);
        let mut bytes = format!("{{\"id\":9,\"size\":{SIZE}}}\n").into_bytes();
        bytes.extend_from_slice(&raw);
        bytes.extend_from_slice(b"{\"id\":9,\"result\":{\"status\":\"captured\"}}\n");
        let (answer, source) = run(
            &mut bytes.as_slice(),
            &mut vec![],
            &json!({"id":9}),
            Some(e),
        )
        .unwrap();
        assert_eq!(source.as_deref(), Some(TEXT));
        assert!(answer["checked"].get("text").is_none());
        assert_eq!(answer["body"], json!({"status":"captured"}));
    }
    #[test]
    fn wrong_id_size_duplicate_key_and_truncation_are_fatal() {
        for header in [
            format!("{{\"id\":2,\"size\":{SIZE}}}"),
            format!("{{\"id\":1,\"id\":1,\"size\":{SIZE}}}"),
            "{\"id\":1,\"size\":9}".to_owned(),
            format!("{{\"id\":1,\"size\":{SIZE}}}"),
        ] {
            let mut out = vec![];
            let buf = format!("{header}\nshort");
            let result = run(
                &mut buf.as_bytes(),
                &mut out,
                &json!({"id":1}),
                Some(fixture(false).0),
            );
            assert!(matches!(result, Err("WIRE_HEADER" | "WIRE_TRUNCATED")));
            assert_eq!(out, b"{\"id\":1}\n");
        }
    }
    #[test]
    fn failed_validation_has_no_text_or_success_fallback() {
        let (e, mut raw) = fixture(true);
        raw[64] ^= 1;
        let mut bytes = format!("{{\"id\":1,\"size\":{SIZE}}}\n").into_bytes();
        bytes.extend_from_slice(&raw);
        bytes.extend_from_slice(b"{\"id\":1,\"result\":{\"status\":\"applied\"}}\n");
        let mut out = vec![];
        assert_eq!(
            run(&mut bytes.as_slice(), &mut out, &json!({"id":1}), Some(e)),
            Err("WIRE_BINDING")
        );
        assert_eq!(
            parse(out.split(|b| *b == 10).nth(1).unwrap()).unwrap(),
            json!({"id":1,"error":"WIRE_REVIEW_REQUIRED"})
        );
    }
}
