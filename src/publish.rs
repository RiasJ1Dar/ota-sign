use crate::Error;
use crate::manifest::{FORMAT_VERSION, FileEntry, Manifest};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha512};
use std::fs;
use std::path::{Path, PathBuf};

/// What to stamp into a new manifest.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PublishOptions {
    /// Application id.
    pub app: String,
    /// Human-readable version string.
    pub version: String,
    /// Release counter; must be `>= 1` and greater than the sequence of any
    /// manifest already present in the output channel.
    pub sequence: u64,
    /// Optional expiry, Unix time in seconds.
    pub expires_at: Option<u64>,
}

impl PublishOptions {
    /// Options with no expiry.
    pub fn new(app: impl Into<String>, version: impl Into<String>, sequence: u64) -> Self {
        Self {
            app: app.into(),
            version: version.into(),
            sequence,
            expires_at: None,
        }
    }

    /// Set an expiry (Unix seconds). Clients refuse the manifest after it, so
    /// the channel must be re-signed before then.
    pub fn expires_at(mut self, unix_secs: u64) -> Self {
        self.expires_at = Some(unix_secs);
        self
    }
}

/// Walk `source_dir`, write blobs and a signed format 3 manifest into `out_dir`.
///
/// Files and directories whose names start with `.` are skipped. `out_dir`
/// must not lie inside `source_dir`. If `out_dir` already holds a
/// `manifest.json`, the new [`PublishOptions::sequence`] must be greater than
/// its sequence; otherwise [`Error::SequenceNotIncreasing`] is returned.
pub fn publish_dir(
    source_dir: &Path,
    out_dir: &Path,
    opts: &PublishOptions,
    signing_key: &SigningKey,
) -> Result<Manifest, Error> {
    fs::create_dir_all(out_dir)?;
    let source_abs = source_dir.canonicalize()?;
    if out_dir.canonicalize()?.starts_with(&source_abs) {
        return Err(Error::Invalid(
            "output directory must not be inside the source directory".into(),
        ));
    }

    let existing = out_dir.join("manifest.json");
    if existing.exists() {
        let old: Manifest = serde_json::from_slice(&fs::read(&existing)?)?;
        if opts.sequence <= old.sequence {
            return Err(Error::SequenceNotIncreasing {
                existing: old.sequence,
                got: opts.sequence,
            });
        }
    }

    let blobs = out_dir.join("blobs");
    fs::create_dir_all(&blobs)?;

    let mut files = Vec::new();
    collect_files(source_dir, &mut files)?;

    let mut entries = Vec::new();
    for abs in files {
        let rel = abs
            .strip_prefix(source_dir)
            .map_err(|_| Error::Invalid("path prefix".into()))?;
        let rel_s = rel
            .to_str()
            .ok_or_else(|| Error::Invalid(format!("non-UTF-8 path {}", rel.display())))?
            .replace('\\', "/");
        let data = fs::read(&abs)?;
        let hash = hex::encode(Sha512::digest(&data));
        let blob = blobs.join(format!("{hash}.bin"));
        let blob_ok = blob.is_file() && hex::encode(Sha512::digest(fs::read(&blob)?)) == hash;
        if !blob_ok {
            write_atomic(&blob, &data)?;
        }
        entries.push(FileEntry {
            path: rel_s,
            sha512: hash,
            size: data.len() as u64,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));

    let manifest = Manifest {
        format: FORMAT_VERSION,
        app: opts.app.clone(),
        version: opts.version.clone(),
        sequence: opts.sequence,
        expires_at: opts.expires_at,
        files: entries,
    };
    manifest.validate()?;

    let body = manifest.to_sign_bytes()?;
    let sig = signing_key.sign(&body);
    write_atomic(&out_dir.join("manifest.json"), &body)?;
    write_atomic(
        &out_dir.join("manifest.sig"),
        hex::encode(sig.to_bytes()).as_bytes(),
    )?;
    Ok(manifest)
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<(), Error> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".ota-tmp");
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), Error> {
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let path = ent.path();
        if ent.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        if path.is_dir() {
            collect_files(&path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}
