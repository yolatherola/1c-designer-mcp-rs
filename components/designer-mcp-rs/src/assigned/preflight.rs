//! Verify a pre-launch plan in the trusted owner. No filesystem or process access.
use super::{Error, Pins, Result, hex, require, sha256};
use serde_json::{Value, json};
use std::path::Path;

/// Independent authority for one prepared fixture. Do not populate this from
/// the plan being checked. All digests are lowercase SHA-256. The targets
/// digest covers the complete canonical UUID-to-permissions JSON object.
pub struct Expected<'a> {
    pub pins: Pins<'a>,
    pub root: &'a Path,
    pub platform: &'a Path,
    pub database: [u64; 2],
    pub owner: &'a str,
    pub library: &'a str,
    pub command: &'a str,
    pub targets: &'a str,
}

/// Result for Session::bind_prepared. This is neither a grant nor a write
/// receipt. A successful check alone cannot establish that a run is unused.
pub struct Preflight {
    approval: String,
    targets: Value,
    pub(super) root: std::path::PathBuf,
    pub(super) server: String,
    pub(super) installation: String,
    pub(super) prepared: String,
}

impl Preflight {
    /// Pass stdout from a successful pinned --plan-assigned-bootstrap child,
    /// before launching the server. Never accept this input from an MCP peer.
    pub fn verify(stdout: &[u8], expected: &Expected<'_>) -> Result<Self> {
        let pins = &expected.pins;
        for pin in [
            pins.executable, pins.installation, pins.prepared, expected.owner,
            expected.library, expected.command, expected.targets,
        ] {
            require(hex(pin, 64), Error::Record)?;
        }
        let root = expected.root.to_str().ok_or(Error::Record)?;
        let platform = expected.platform.to_str().ok_or(Error::Record)?;
        require(expected.root.is_absolute() && expected.platform.is_absolute()
            && !root.contains('\0') && !platform.contains('\0'), Error::Record)?;
        require(stdout.len() <= 65536, Error::Record)?;
        let line = stdout.strip_suffix(b"\n").ok_or(Error::Record)?;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let value: Value = serde_json::from_slice(line).map_err(|_| Error::Record)?;
        let targets = &value["targets"];
        require(targets.as_object().is_some_and(|m| m.len() == 13)
            && sha256(targets.to_string().as_bytes()) == expected.targets, Error::Record)?;

        let profile = json!({"root":root,"seal":pins.installation,"prepared":pins.prepared,
            "owner":expected.owner,"library":expected.library,"targets":targets,"rust_coordinator":true});
        let data = json!({"version":1,"profile":profile,"server":pins.executable,
            "db":expected.database,"platform":platform,"command":expected.command});
        let approval = sha256(data.to_string().as_bytes());
        // Compare bytes, not just parsed fields. Reject duplicate keys,
        // undocumented fields, a second response or a noncanonical number.
        let wanted = json!({"check":{"status":"checked","started":false,"targets":13,
            "saved_files":30,"command_digest":expected.command,"approval":approval},"targets":targets});
        require(line == wanted.to_string().as_bytes(), Error::Record)?;
        Ok(Self {
            approval, targets: targets.clone(), root: expected.root.to_owned(),
            server: pins.executable.to_owned(), installation: pins.installation.to_owned(),
            prepared: pins.prepared.to_owned(),
        })
    }

    pub fn approval(&self) -> &str {
        &self.approval
    }

    pub fn targets(&self) -> &Value {
        &self.targets
    }
}
