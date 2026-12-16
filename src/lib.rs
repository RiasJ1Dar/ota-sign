//! Incremental OTA updates: an Ed25519-signed manifest plus SHA-512
//! content-addressed blobs.
//!
//! A *channel* is a directory (local, USB stick, or static HTTP) holding
//! `manifest.json`, `manifest.sig` and `blobs/<sha512>.bin`. The publisher
//! builds it with [`publish_dir`]; the client verifies and materializes it with
//! [`apply_from_dir`] or [`apply_from_url`] (feature `http`), downloading only
//! files whose hash differs from what is installed.
//!
//! # Example
//!
//! ```
//! use ota_sign::ed25519_dalek::SigningKey;
//! use ota_sign::{ApplyOptions, Error, PublishOptions, apply_from_dir, publish_dir};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let tmp = tempfile::tempdir()?;
//! let (src, channel, app) = (tmp.path().join("src"), tmp.path().join("ch"), tmp.path().join("app"));
//! std::fs::create_dir_all(&src)?;
//! std::fs::write(src.join("hello.txt"), "v1")?;
//!
//! // Publisher. Real keys come from `generate_keypair` / `load_signing_key`.
//! let key = SigningKey::from_bytes(&[7; 32]);
//! publish_dir(&src, &channel, &PublishOptions::new("demo", "1.0.0", 1), &key)?;
//!
//! // Client. The public key is usually embedded: `parse_public_key(include_str!(..))`.
//! let public = key.verifying_key();
//! let report = apply_from_dir(&channel, &app, &public, &ApplyOptions::new())?;
//! assert_eq!((report.updated, report.sequence), (1, 1));
//!
//! // Applying the same channel again changes nothing.
//! let again = apply_from_dir(&channel, &app, &public, &ApplyOptions::new())?;
//! assert_eq!((again.updated, again.skipped), (0, 1));
//!
//! // A client that already saw sequence 5 refuses sequence 1 (rollback).
//! let strict = ApplyOptions::new().min_sequence(5);
//! let err = apply_from_dir(&channel, &app, &public, &strict).unwrap_err();
//! assert!(matches!(err, Error::Rollback { minimum: 5, got: 1 }));
//! # Ok(())
//! # }
//! ```
//!
//! # Threat model
//!
//! The attacker controls the transport or the mirror (HTTP server, CDN, USB
//! stick) but not the publisher's signing key or the client's install
//! directory.
//!
//! - **Tampering**: `manifest.sig` signs the raw `manifest.json` bytes; each
//!   blob is checked against the SHA-512 in the signed manifest before it is
//!   written. A modified manifest or blob is refused.
//! - **Rollback** (serving an older, validly signed release with known bugs):
//!   format 3 manifests carry a signed, monotonically increasing `sequence`.
//!   After a successful apply the client records it (see [`StateStore`]) and
//!   refuses any lower sequence ([`Error::Rollback`]). A *different* manifest
//!   reusing the last applied sequence is refused too
//!   ([`Error::SequenceReused`]). [`ApplyOptions::min_sequence`] adds a floor
//!   kept by the caller (e.g. compiled into the binary).
//! - **Mix-and-match** (combining files from different releases): one manifest
//!   lists every file with its hash and is signed as a unit, so a client only
//!   ever writes the exact set of contents one signed release describes. The
//!   `app` id is bound into the state, so a manifest for another product signed
//!   with the same key is refused ([`Error::AppMismatch`]).
//! - **Freeze** (withholding updates by replaying the latest manifest
//!   forever): only covered if the publisher sets
//!   [`PublishOptions::expires_at`] and re-signs before it passes; clients then
//!   refuse the stale manifest ([`Error::Expired`]). This relies on the client
//!   clock. Without an expiry, a freeze is **not** detected.
//! - **Not covered**: a compromised signing key (no key rotation or
//!   threshold signatures), a local attacker who can write the install or
//!   state directory, confidentiality (blobs are not encrypted), and deleting
//!   files that a newer release no longer lists.
//!
//! # Interrupted updates
//!
//! Each file is written to `<name>.ota-tmp` and renamed, so no file is ever
//! half-written under its final name. The state is recorded only after every
//! file is in place; re-running the same apply after a crash or network error
//! skips files that already match and finishes the rest. During the
//! interruption the install tree may hold a mix of old and new files; hosts
//! that cannot tolerate that should apply into a fresh directory and switch
//! over.
//!
//! # Compatibility with format 2
//!
//! Manifests written by ota-sign 0.1.x (format 2) have no sequence or expiry.
//! They are refused with [`Error::LegacyFormat`] unless the client opts in via
//! [`ApplyOptions::allow_legacy_format2`]; they are then treated as sequence 0,
//! which means no rollback protection and refusal once any format 3 manifest
//! has been applied. Republish such channels with a sequence instead.
//!
//! # Features
//!
//! - `http` (default): [`apply_from_url`] via `ureq`.
//! - `cli`: the `ota-sign` binary (`cargo install ota-sign --features cli`).

#![deny(missing_docs)]

mod apply;
mod error;
mod keys;
mod manifest;
mod publish;

/// Re-export, so callers use the same `ed25519-dalek` version as this crate.
pub use ed25519_dalek;

#[cfg(feature = "http")]
pub use apply::apply_from_url;
pub use apply::{
    ApplyOptions, ApplyReport, InstallState, STATE_FILE_NAME, StateStore, apply_from_dir,
    read_state,
};
pub use error::Error;
pub use keys::{
    KeypairFiles, generate_keypair, load_public_key, load_signing_key, parse_public_key,
    parse_signing_key,
};
pub use manifest::{FORMAT_VERSION, FileEntry, LEGACY_FORMAT_VERSION, Manifest};
pub use publish::{PublishOptions, publish_dir};
