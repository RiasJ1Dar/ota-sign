use crate::Error;
use crate::manifest::{LEGACY_FORMAT_VERSION, Manifest};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// File name of the client state when [`StateStore::InstallDir`] is used.
///
/// It starts with a dot, so `publish_dir` never ships a file with this name;
/// a manifest that lists it anyway is refused.
pub const STATE_FILE_NAME: &str = ".ota-sign-state.json";

/// Largest `manifest.json` / `manifest.sig` accepted over HTTP.
#[cfg(feature = "http")]
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

/// Summary of an apply run.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct ApplyReport {
    /// Files already matching the manifest.
    pub skipped: usize,
    /// Files downloaded or copied.
    pub updated: usize,
    /// Manifest version string.
    pub version: String,
    /// Manifest sequence (0 for a legacy format 2 manifest).
    pub sequence: u64,
}

/// Where the client remembers the last applied manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum StateStore {
    /// `<install_dir>/.ota-sign-state.json` ([`STATE_FILE_NAME`]). Default.
    #[default]
    InstallDir,
    /// A file of the caller's choice, e.g. in the app's data directory.
    File(PathBuf),
    /// Keep no state. Rollback protection then rests solely on
    /// [`ApplyOptions::min_sequence`]; with the default of 0 there is none.
    Disabled,
}

/// Policy for [`apply_from_dir`] / [`apply_from_url`].
///
/// The default stores state in the install directory, accepts only format 3
/// manifests, uses the system clock for expiry and does not pin the app id
/// before the first apply (the state file pins it afterwards).
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ApplyOptions {
    /// State location.
    pub state: StateStore,
    /// Lowest sequence to accept, in addition to the stored state. Useful when
    /// the caller keeps its own counter or ships a floor with the binary.
    pub min_sequence: u64,
    /// Refuse manifests whose `app` differs.
    pub expected_app: Option<String>,
    /// Accept format 2 manifests (no sequence, no expiry) as sequence 0.
    /// They get no rollback protection and are refused anyway once a format 3
    /// manifest has been applied.
    pub allow_legacy_format2: bool,
    /// Clock override in Unix seconds (tests, or a trusted time source).
    pub now: Option<u64>,
}

impl ApplyOptions {
    /// Same as [`Default::default`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the state location.
    pub fn state(mut self, state: StateStore) -> Self {
        self.state = state;
        self
    }

    /// Set the minimum accepted sequence.
    pub fn min_sequence(mut self, sequence: u64) -> Self {
        self.min_sequence = sequence;
        self
    }

    /// Require this app id.
    pub fn expected_app(mut self, app: impl Into<String>) -> Self {
        self.expected_app = Some(app.into());
        self
    }

    /// Opt in to legacy format 2 manifests.
    pub fn allow_legacy_format2(mut self, allow: bool) -> Self {
        self.allow_legacy_format2 = allow;
        self
    }

    /// Override the clock (Unix seconds).
    pub fn now(mut self, unix_secs: u64) -> Self {
        self.now = Some(unix_secs);
        self
    }
}

/// What the client remembers after a successful apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallState {
    /// App id of the applied manifest.
    pub app: String,
    /// Version string of the applied manifest.
    pub version: String,
    /// Sequence of the applied manifest.
    pub sequence: u64,
    /// Lowercase hex SHA-512 of the applied `manifest.json` bytes.
    pub manifest_sha512: String,
}

/// Read a state file. `Ok(None)` if it does not exist; an error if it exists
/// but is unreadable or malformed (never silently treated as "no state").
pub fn read_state(path: &Path) -> Result<Option<InstallState>, Error> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|e| Error::CorruptState {
            path: path.display().to_string(),
            reason: e.to_string(),
        })
}

/// Apply an update channel from a local directory (`manifest.json`,
/// `manifest.sig`, `blobs/`).
pub fn apply_from_dir(
    channel_dir: &Path,
    install_dir: &Path,
    public_key: &VerifyingKey,
    opts: &ApplyOptions,
) -> Result<ApplyReport, Error> {
    let body = fs::read(channel_dir.join("manifest.json"))?;
    let sig_hex = fs::read_to_string(channel_dir.join("manifest.sig"))?;
    apply_verified(
        &body,
        &sig_hex,
        public_key,
        install_dir,
        opts,
        |hash, _size| {
            Ok(fs::read(
                channel_dir.join("blobs").join(format!("{hash}.bin")),
            )?)
        },
    )
}

/// Apply from an HTTP(S) base URL (`{base}/manifest.json`,
/// `{base}/manifest.sig`, `{base}/blobs/<sha512>.bin`).
///
/// Plain HTTP is acceptable for authenticity (everything is signed or
/// hash-checked) but leaks which version is being fetched.
#[cfg(feature = "http")]
pub fn apply_from_url(
    base_url: &str,
    install_dir: &Path,
    public_key: &VerifyingKey,
    opts: &ApplyOptions,
) -> Result<ApplyReport, Error> {
    let base = base_url.trim_end_matches('/');
    let body = http_get_bytes(&format!("{base}/manifest.json"), MAX_MANIFEST_BYTES)?;
    let sig_hex = String::from_utf8(http_get_bytes(&format!("{base}/manifest.sig"), 1024)?)
        .map_err(|e| Error::Crypto(format!("signature is not UTF-8: {e}")))?;
    apply_verified(
        &body,
        &sig_hex,
        public_key,
        install_dir,
        opts,
        |hash, size| http_get_bytes(&format!("{base}/blobs/{hash}.bin"), size),
    )
}

/// Verify, check policy, materialize, then record state.
fn apply_verified<F>(
    body: &[u8],
    sig_hex: &str,
    public_key: &VerifyingKey,
    install_dir: &Path,
    opts: &ApplyOptions,
    fetch: F,
) -> Result<ApplyReport, Error>
where
    F: FnMut(&str, u64) -> Result<Vec<u8>, Error>,
{
    verify_signature(body, sig_hex.trim(), public_key)?;
    let manifest: Manifest = serde_json::from_slice(body)?;
    manifest.validate()?;

    if manifest.format == LEGACY_FORMAT_VERSION && !opts.allow_legacy_format2 {
        return Err(Error::LegacyFormat);
    }
    if let Some(expected) = &opts.expected_app {
        check_app(expected, &manifest.app)?;
    }
    if let Some(expires_at) = manifest.expires_at {
        let now = match opts.now {
            Some(now) => now,
            None => unix_now()?,
        };
        if now >= expires_at {
            return Err(Error::Expired { expires_at, now });
        }
    }

    let state_path = match &opts.state {
        StateStore::InstallDir => Some(install_dir.join(STATE_FILE_NAME)),
        StateStore::File(p) => Some(p.clone()),
        StateStore::Disabled => None,
    };
    let state = match &state_path {
        Some(p) => read_state(p)?,
        None => None,
    };
    let manifest_sha512 = hex::encode(Sha512::digest(body));

    let mut minimum = opts.min_sequence;
    if let Some(st) = &state {
        check_app(&st.app, &manifest.app)?;
        minimum = minimum.max(st.sequence);
        // Sequence 0 is the legacy format; it carries no ordering at all.
        let reused = st.sequence == manifest.sequence
            && manifest.sequence != 0
            && st.manifest_sha512 != manifest_sha512;
        if reused {
            return Err(Error::SequenceReused {
                sequence: manifest.sequence,
            });
        }
    }
    if manifest.sequence < minimum {
        return Err(Error::Rollback {
            minimum,
            got: manifest.sequence,
        });
    }

    if opts.state == StateStore::InstallDir {
        let clash = manifest
            .files
            .iter()
            .any(|f| f.path.eq_ignore_ascii_case(STATE_FILE_NAME));
        if clash {
            return Err(Error::Invalid(format!(
                "manifest lists the state file {STATE_FILE_NAME}"
            )));
        }
    }

    let report = materialize(&manifest, install_dir, fetch)?;

    if let Some(p) = &state_path {
        let new_state = InstallState {
            app: manifest.app.clone(),
            version: manifest.version.clone(),
            sequence: manifest.sequence,
            manifest_sha512,
        };
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        write_atomic(p, &serde_json::to_vec_pretty(&new_state)?)?;
    }
    Ok(report)
}

fn check_app(expected: &str, got: &str) -> Result<(), Error> {
    if expected == got {
        Ok(())
    } else {
        Err(Error::AppMismatch {
            expected: expected.to_string(),
            got: got.to_string(),
        })
    }
}

fn unix_now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Invalid("system clock is before 1970".into()))
}

fn verify_signature(body: &[u8], sig_hex: &str, pk: &VerifyingKey) -> Result<(), Error> {
    let sig_bytes = hex::decode(sig_hex).map_err(|e| Error::Crypto(e.to_string()))?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|e| Error::Crypto(e.to_string()))?;
    pk.verify_strict(body, &sig)
        .map_err(|e| Error::Crypto(format!("signature: {e}")))
}

fn materialize<F>(
    manifest: &Manifest,
    install_dir: &Path,
    mut fetch: F,
) -> Result<ApplyReport, Error>
where
    F: FnMut(&str, u64) -> Result<Vec<u8>, Error>,
{
    fs::create_dir_all(install_dir)?;
    let mut report = ApplyReport {
        version: manifest.version.clone(),
        sequence: manifest.sequence,
        ..Default::default()
    };

    for f in &manifest.files {
        let dest = safe_join(install_dir, &f.path)?;
        if dest.is_file() {
            let got = hex::encode(Sha512::digest(fs::read(&dest)?));
            if got == f.sha512 {
                report.skipped += 1;
                continue;
            }
        }
        let data = fetch(&f.sha512, f.size)?;
        let got = hex::encode(Sha512::digest(&data));
        if got != f.sha512 {
            return Err(Error::HashMismatch {
                path: f.path.clone(),
                expected: f.sha512.clone(),
                got,
            });
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        write_atomic(&dest, &data)?;
        report.updated += 1;
    }
    Ok(report)
}

/// Write via `<name>.ota-tmp` and rename, so a crash never leaves a
/// half-written file under the final name.
fn write_atomic(dest: &Path, data: &[u8]) -> Result<(), Error> {
    let mut tmp = dest.as_os_str().to_owned();
    tmp.push(".ota-tmp");
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, data)?;
    fs::rename(&tmp, dest)?;
    Ok(())
}

/// Join a manifest path onto the install dir without letting it escape.
///
/// Manifest paths use `/` only; `publish` normalises them. A part that holds
/// `\` or `:` is refused, because on Windows `..\..\x` would climb out as one
/// "part" and `C:` or `C:\x` would replace the base outright.
fn safe_join(base: &Path, rel: &str) -> Result<PathBuf, Error> {
    crate::manifest::validate_path(rel)?;
    let mut out = base.to_path_buf();
    for part in rel.split('/') {
        out.push(part);
    }
    Ok(out)
}

/// GET `url`, refusing bodies larger than `limit` bytes.
#[cfg(feature = "http")]
fn http_get_bytes(url: &str, limit: u64) -> Result<Vec<u8>, Error> {
    use std::io::Read;
    let resp = ureq::get(url)
        .set(
            "User-Agent",
            concat!("ota-sign/", env!("CARGO_PKG_VERSION")),
        )
        .call()
        .map_err(|e| Error::Http(e.to_string()))?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| Error::Http(e.to_string()))?;
    if buf.len() as u64 > limit {
        return Err(Error::Http(format!("{url}: body exceeds {limit} bytes")));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::safe_join;
    use std::path::Path;

    #[test]
    fn plain_relative_paths_stay_inside() {
        let base = Path::new("install");
        assert_eq!(
            safe_join(base, "bin/app.exe").unwrap(),
            base.join("bin").join("app.exe")
        );
    }

    #[test]
    fn climbing_and_empty_parts_are_refused() {
        let base = Path::new("install");
        for rel in ["../x", "a/../x", "/abs", "a//b", "./x", ""] {
            assert!(safe_join(base, rel).is_err(), "{rel:?} must be refused");
        }
    }

    #[test]
    fn windows_separators_and_drives_are_refused() {
        let base = Path::new("install");
        for rel in [
            "..\\..\\x",
            "a\\..\\..\\x",
            "C:\\Windows\\x",
            "C:x",
            "a/b:stream",
        ] {
            assert!(safe_join(base, rel).is_err(), "{rel:?} must be refused");
        }
    }
}
