//! Source-free transport receipts. Keep only the two counters and four
//! digests between calls. The JSON representation is part of the journal.
use super::{Check, Value, field, hex, need};
use serde::{Serialize, Serializer};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(in crate::session) struct Digest([u8; 32]);

impl Digest {
    pub(in crate::session) fn parse(text: &str) -> Check<Self> {
        // Check the entire string first: no truncation, Unicode or case folding.
        need(hex(text, 64), "HOST_DUPLICATE")?;
        let mut bytes = [0; 32];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)
                .map_err(|_| "HOST_DIGEST")?;
        }
        Ok(Self(bytes))
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let alphabet = b"0123456789abcdef";
        let mut out = [0; 64];
        for (pair, byte) in out.chunks_exact_mut(2).zip(self.0) {
            pair[0] = alphabet[usize::from(byte >> 4)];
            pair[1] = alphabet[usize::from(byte & 15)];
        }
        serializer.serialize_str(std::str::from_utf8(&out).map_err(serde::ser::Error::custom)?)
    }
}

// This order is intentional. transport_record hashes the serialized array,
// whose original entries were sorted serde_json maps.
#[derive(Serialize)]
pub(crate) struct FrameProof {
    pub(in crate::session) frame: Digest,
    pub(in crate::session) id: u64,
    pub(in crate::session) pending: Digest,
    pub(in crate::session) request: Digest,
    pub(in crate::session) response: Digest,
    pub(in crate::session) sequence: u64,
}

impl FrameProof {
    pub(crate) fn parse(row: &Value) -> Check<Self> {
        need(row.as_object().is_some_and(|o| o.len() == 6), "HOST_ORDER")?;
        Ok(Self {
            id: row["id"].as_u64().ok_or("HOST_ORDER")?,
            sequence: row["sequence"].as_u64().ok_or("HOST_ORDER")?,
            frame: Digest::parse(field(row, "frame")?)?,
            pending: Digest::parse(field(row, "pending")?)?,
            request: Digest::parse(field(row, "request")?)?,
            response: Digest::parse(field(row, "response")?)?,
        })
    }

    pub(in crate::session) fn list(rows: &Value) -> Check<Vec<Self>> {
        let rows = rows.as_array().ok_or("HOST_FRAMES")?;
        need(rows.len() <= 117, "HOST_COUNT")?;
        rows.iter().map(Self::parse).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(n: u64) -> Value {
        json!({"sequence":n,"id":n+2,"request":"0123456789abcdef".repeat(4),
            "response":"ff".repeat(32),"pending":"00".repeat(32),
            "frame":format!("{n:064x}")})
    }

    #[test]
    fn frame_proofs_preserve_every_byte_of_the_transport_digest_input() {
        let raw: Vec<_> = (1..=117).map(row).collect();
        let proofs = FrameProof::list(&json!(raw)).unwrap();
        assert_eq!(size_of::<FrameProof>(), 144);
        assert!(!std::mem::needs_drop::<FrameProof>());
        for range in [0..1, 0..55, 55..95, 95..109, 0..117] {
            let bytes = serde_json::to_vec(&raw[range.clone()]).unwrap();
            assert_eq!(serde_json::to_vec(&proofs[range]).unwrap(), bytes);
        }
        assert_eq!(json!(proofs), json!(raw));
        assert!(FrameProof::list(&json!(vec![row(1);118])).is_err());
    }

    #[test]
    fn frame_proofs_reject_unknown_fields_and_lossy_conversions() {
        let mut extra = row(1);
        extra["text"] = json!("not part of the receipt");
        assert!(FrameProof::parse(&extra).is_err());
        for key in ["id", "sequence", "pending", "request", "response", "frame"] {
            let mut missing = row(1);
            missing.as_object_mut().unwrap().remove(key);
            assert!(FrameProof::parse(&missing).is_err());
            for wrong in [Value::Null, json!(-1), json!(1.5), json!(true), json!("1")] {
                let mut damaged = row(1);
                damaged[key] = wrong;
                assert!(FrameProof::parse(&damaged).is_err());
            }
        }
        for key in ["pending", "request", "response", "frame"] {
            for bad in ["0".repeat(63), "0".repeat(65), "Ж".repeat(32), "A".repeat(64),
                        "g".repeat(64)] {
                let mut damaged = row(1);
                damaged[key] = json!(bad);
                assert!(FrameProof::parse(&damaged).is_err());
            }
        }
    }

    #[test]
    fn frame_proofs_round_trip_all_byte_values_and_keep_counters_exact() {
        for byte in 0..=255u8 {
            let mut original = row(1);
            original["pending"] = json!(format!("{byte:02x}").repeat(32));
            original["id"] = json!(u64::MAX);
            assert_eq!(json!(FrameProof::parse(&original).unwrap()), original);
        }
    }
}
