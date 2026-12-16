use crate::Error;
use serde::{Deserialize, Serialize};

/// Current manifest format written by [`publish_dir`](crate::publish_dir).
pub const FORMAT_VERSION: u32 = 3;

/// Legacy format without `sequence` / `expires_at` (ota-sign 0.1.x).
pub const LEGACY_FORMAT_VERSION: u32 = 2;

/// One file in the install tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    /// Relative path using `/`, no `..`.
    pub path: String,
    /// Lowercase hex SHA-512 of plaintext.
    pub sha512: String,
    /// Size in bytes.
    pub size: u64,
}

/// Signed update manifest.
///
/// The signature in `manifest.sig` covers the raw bytes of `manifest.json`, so
/// every field here — including [`sequence`](Self::sequence) and
/// [`expires_at`](Self::expires_at) — is authenticated.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    /// Format version: [`FORMAT_VERSION`] (3), or [`LEGACY_FORMAT_VERSION`] (2)
    /// for manifests published by ota-sign 0.1.x.
    pub format: u32,
    /// Application id. Bound into the client state, so a manifest for another
    /// app signed with the same key is refused after the first apply.
    pub app: String,
    /// Version string (informational / for UI).
    pub version: String,
    /// Monotonically increasing release counter, `>= 1` in format 3.
    ///
    /// Clients refuse a manifest whose sequence is lower than the last one
    /// they applied (rollback protection). Absent in format 2 and read as `0`.
    #[serde(default)]
    pub sequence: u64,
    /// Optional expiry as Unix time in seconds. Clients refuse the manifest
    /// once their clock passes it (freeze protection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Files to materialize.
    pub files: Vec<FileEntry>,
}

impl Manifest {
    /// Validate format, sequence and paths.
    ///
    /// Format 2 is accepted here only in its original shape (no `sequence`, no
    /// `expires_at`); whether a client applies it at all is decided by
    /// [`ApplyOptions::allow_legacy_format2`](crate::ApplyOptions::allow_legacy_format2).
    pub fn validate(&self) -> Result<(), Error> {
        match self.format {
            FORMAT_VERSION => {
                if self.sequence == 0 {
                    return Err(Error::Invalid("sequence must be >= 1".into()));
                }
            }
            LEGACY_FORMAT_VERSION => {
                if self.sequence != 0 || self.expires_at.is_some() {
                    return Err(Error::Invalid(
                        "format 2 manifest must not carry sequence/expires_at".into(),
                    ));
                }
            }
            other => {
                return Err(Error::Invalid(format!("unsupported format {other}")));
            }
        }
        if self.app.trim().is_empty() || self.version.trim().is_empty() {
            return Err(Error::Invalid("app/version required".into()));
        }
        for f in &self.files {
            validate_path(&f.path)?;
            let hex_ok = f
                .sha512
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c));
            if f.sha512.len() != 128 || !hex_ok {
                return Err(Error::Invalid(format!("bad sha512 for {}", f.path)));
            }
        }
        Ok(())
    }

    /// JSON bytes that get signed and written as `manifest.json`.
    ///
    /// Verification always works on the raw bytes as published, so the exact
    /// serialization does not need to be canonical.
    pub fn to_sign_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(serde_json::to_vec_pretty(self)?)
    }
}

/// Reject absolute paths, empty / `.` / `..` components, backslashes, drive
/// letters and NUL bytes.
pub(crate) fn validate_path(path: &str) -> Result<(), Error> {
    if path.is_empty() || path.starts_with('/') {
        return Err(Error::Invalid(format!("bad path {path}")));
    }
    for part in path.split('/') {
        let bad =
            part.is_empty() || part == "." || part == ".." || part.contains(['\\', ':', '\0']);
        if bad {
            return Err(Error::Invalid(format!("bad path {path}")));
        }
    }
    Ok(())
}
