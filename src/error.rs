use thiserror::Error;

/// Crate-level error.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// I/O failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// JSON encode/decode.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// Cryptographic / signature failure.
    #[error("crypto: {0}")]
    Crypto(String),
    /// Manifest or path failed validation.
    #[error("invalid manifest: {0}")]
    Invalid(String),
    /// HTTP fetch failed.
    #[error("http: {0}")]
    Http(String),
    /// Blob hash mismatch after download.
    #[error("hash mismatch for {path}: expected {expected}, got {got}")]
    HashMismatch {
        /// Relative path in the install tree.
        path: String,
        /// Expected sha512 hex.
        expected: String,
        /// Actual sha512 hex.
        got: String,
    },
    /// The manifest's sequence is lower than the minimum accepted one
    /// (rollback attack or stale mirror).
    #[error("rollback refused: manifest sequence {got} is lower than {minimum}")]
    Rollback {
        /// Lowest sequence the client accepts.
        minimum: u64,
        /// Sequence carried by the manifest.
        got: u64,
    },
    /// A different manifest with the same sequence as the last applied one.
    #[error("sequence {sequence} was already applied with a different manifest")]
    SequenceReused {
        /// The reused sequence number.
        sequence: u64,
    },
    /// When publishing: the new sequence does not exceed the one already in
    /// the output channel.
    #[error("sequence must increase: channel already has {existing}, got {got}")]
    SequenceNotIncreasing {
        /// Sequence of the manifest already in the channel directory.
        existing: u64,
        /// Requested sequence.
        got: u64,
    },
    /// The manifest expired (freeze attack or a channel that is no longer
    /// re-signed).
    #[error("manifest expired at {expires_at}, now is {now} (Unix seconds)")]
    Expired {
        /// `expires_at` from the manifest.
        expires_at: u64,
        /// Client clock.
        now: u64,
    },
    /// The manifest is for another application.
    #[error("manifest is for app {got:?}, expected {expected:?}")]
    AppMismatch {
        /// App id the client expects.
        expected: String,
        /// App id in the manifest.
        got: String,
    },
    /// A format 2 manifest (no sequence, no expiry) without explicit opt-in.
    #[error(
        "legacy format 2 manifest has no rollback protection; republish with format 3 \
         or opt in with ApplyOptions::allow_legacy_format2"
    )]
    LegacyFormat,
    /// The client state file exists but cannot be understood.
    #[error("corrupt state file {path}: {reason}")]
    CorruptState {
        /// State file path.
        path: String,
        /// What is wrong with it.
        reason: String,
    },
}
