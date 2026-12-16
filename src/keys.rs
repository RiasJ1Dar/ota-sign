use crate::Error;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Paths written by [`generate_keypair`].
#[derive(Debug, Clone)]
pub struct KeypairFiles {
    /// Hex-encoded 32-byte secret seed.
    pub secret_path: PathBuf,
    /// Hex-encoded 32-byte public key.
    pub public_path: PathBuf,
}

/// Write a new Ed25519 keypair as hex files (`PREFIX.secret`, `PREFIX.public`).
///
/// Refuses to overwrite existing files, so a release key cannot be destroyed
/// by accident. On Unix the secret file is created with mode `0600`.
pub fn generate_keypair(prefix: &Path) -> Result<KeypairFiles, Error> {
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    let secret_path = prefix.with_extension("secret");
    let public_path = prefix.with_extension("public");
    write_new(&secret_path, &hex::encode(signing.to_bytes()), true)?;
    write_new(&public_path, &hex::encode(verifying.to_bytes()), false)?;
    Ok(KeypairFiles {
        secret_path,
        public_path,
    })
}

/// Create `path` (never overwrite). `secret` restricts the mode on Unix; on
/// Windows the file inherits the ACL of its directory.
#[cfg_attr(not(unix), allow(unused_variables))]
fn write_new(path: &Path, text: &str, secret: bool) -> Result<(), Error> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if secret {
            opts.mode(0o600);
        }
    }
    let mut file = opts.open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Parse a signing key from 64 hex characters (32-byte seed).
pub fn parse_signing_key(hex_text: &str) -> Result<SigningKey, Error> {
    Ok(SigningKey::from_bytes(&decode_32(hex_text, "signing key")?))
}

/// Parse a public key from 64 hex characters, e.g. one embedded in the client
/// with `include_str!`.
pub fn parse_public_key(hex_text: &str) -> Result<VerifyingKey, Error> {
    VerifyingKey::from_bytes(&decode_32(hex_text, "public key")?)
        .map_err(|e| Error::Crypto(e.to_string()))
}

/// Load a signing key from a hex file written by [`generate_keypair`].
pub fn load_signing_key(path: &Path) -> Result<SigningKey, Error> {
    parse_signing_key(&fs::read_to_string(path)?)
}

/// Load a public key from a hex file written by [`generate_keypair`].
pub fn load_public_key(path: &Path) -> Result<VerifyingKey, Error> {
    parse_public_key(&fs::read_to_string(path)?)
}

fn decode_32(hex_text: &str, what: &str) -> Result<[u8; 32], Error> {
    let bytes = hex::decode(hex_text.trim()).map_err(|e| Error::Crypto(format!("{what}: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| Error::Crypto(format!("{what} must be 32 bytes")))
}
