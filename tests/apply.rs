//! End-to-end tests: publish into a temp dir, then apply under attack scenarios.

use ota_sign::ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use ota_sign::{
    ApplyOptions, Error, FileEntry, Manifest, PublishOptions, STATE_FILE_NAME, StateStore,
    apply_from_dir, generate_keypair, publish_dir, read_state,
};
use sha2::{Digest, Sha512};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn sha512_hex(data: &[u8]) -> String {
    hex::encode(Sha512::digest(data))
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn public() -> VerifyingKey {
    key().verifying_key()
}

struct Env {
    tmp: TempDir,
}

impl Env {
    fn new() -> Self {
        Self {
            tmp: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    /// Write `files` into a fresh source dir and publish it as channel `name`.
    fn publish(&self, name: &str, files: &[(&str, &str)], opts: PublishOptions) -> PathBuf {
        let src = self.path(&format!("src-{name}"));
        for (rel, text) in files {
            let p = src.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        }
        let out = self.path(name);
        publish_dir(&src, &out, &opts, &key()).unwrap();
        out
    }

    fn install(&self) -> PathBuf {
        self.path("app")
    }

    fn apply(&self, channel: &Path) -> Result<ota_sign::ApplyReport, Error> {
        apply_from_dir(channel, &self.install(), &public(), &ApplyOptions::new())
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.install().join(rel)).unwrap()
    }
}

/// Sign arbitrary manifest JSON and write a channel by hand (for manifests
/// `publish_dir` would never produce).
fn write_raw_channel(dir: &Path, body: &[u8], blobs: &[&[u8]]) {
    fs::create_dir_all(dir.join("blobs")).unwrap();
    fs::write(dir.join("manifest.json"), body).unwrap();
    let sig = key().sign(body);
    fs::write(dir.join("manifest.sig"), hex::encode(sig.to_bytes())).unwrap();
    for b in blobs {
        fs::write(dir.join("blobs").join(format!("{}.bin", sha512_hex(b))), b).unwrap();
    }
}

fn manifest_with(files: Vec<FileEntry>, sequence: u64) -> Manifest {
    Manifest {
        format: 3,
        app: "demo".into(),
        version: "1.0.0".into(),
        sequence,
        expires_at: None,
        files,
    }
}

#[test]
fn round_trip_writes_files_and_state() {
    let env = Env::new();
    let ch = env.publish(
        "ch",
        &[("a.txt", "A"), ("dir/b.txt", "B")],
        PublishOptions::new("demo", "1.0.0", 1),
    );
    let r = env.apply(&ch).unwrap();
    assert_eq!((r.updated, r.skipped, r.sequence), (2, 0, 1));
    assert_eq!(env.read("a.txt"), "A");
    assert_eq!(env.read("dir/b.txt"), "B");
    let st = read_state(&env.install().join(STATE_FILE_NAME))
        .unwrap()
        .unwrap();
    assert_eq!((st.app.as_str(), st.sequence), ("demo", 1));
}

#[test]
fn rollback_is_rejected() {
    let env = Env::new();
    let v1 = env.publish(
        "v1",
        &[("a.txt", "v1")],
        PublishOptions::new("demo", "1", 1),
    );
    let v2 = env.publish(
        "v2",
        &[("a.txt", "v2")],
        PublishOptions::new("demo", "2", 2),
    );
    env.apply(&v1).unwrap();
    env.apply(&v2).unwrap();
    let err = env.apply(&v1).unwrap_err();
    assert!(
        matches!(err, Error::Rollback { minimum: 2, got: 1 }),
        "{err}"
    );
    assert_eq!(env.read("a.txt"), "v2", "rollback must not touch files");
}

#[test]
fn rollback_is_rejected_with_external_state_file() {
    let env = Env::new();
    let state = env.path("appdata/state.json");
    let opts = ApplyOptions::new().state(StateStore::File(state.clone()));
    let v1 = env.publish(
        "v1",
        &[("a.txt", "v1")],
        PublishOptions::new("demo", "1", 1),
    );
    let v2 = env.publish(
        "v2",
        &[("a.txt", "v2")],
        PublishOptions::new("demo", "2", 2),
    );
    apply_from_dir(&v2, &env.install(), &public(), &opts).unwrap();
    assert!(state.is_file());
    assert!(!env.install().join(STATE_FILE_NAME).exists());
    let err = apply_from_dir(&v1, &env.install(), &public(), &opts).unwrap_err();
    assert!(matches!(err, Error::Rollback { .. }), "{err}");
}

#[test]
fn min_sequence_works_without_state() {
    let env = Env::new();
    let v1 = env.publish(
        "v1",
        &[("a.txt", "v1")],
        PublishOptions::new("demo", "1", 1),
    );
    let opts = ApplyOptions::new()
        .state(StateStore::Disabled)
        .min_sequence(3);
    let err = apply_from_dir(&v1, &env.install(), &public(), &opts).unwrap_err();
    assert!(matches!(err, Error::Rollback { minimum: 3, got: 1 }));
    assert!(!env.install().join("a.txt").exists());
}

#[test]
fn different_manifest_with_same_sequence_is_rejected() {
    let env = Env::new();
    let a = env.publish(
        "a",
        &[("a.txt", "one")],
        PublishOptions::new("demo", "1", 5),
    );
    let b = env.publish(
        "b",
        &[("a.txt", "two")],
        PublishOptions::new("demo", "1", 5),
    );
    env.apply(&a).unwrap();
    let err = env.apply(&b).unwrap_err();
    assert!(
        matches!(err, Error::SequenceReused { sequence: 5 }),
        "{err}"
    );
    assert_eq!(env.read("a.txt"), "one");
}

#[test]
fn tampered_blob_is_rejected() {
    let env = Env::new();
    let ch = env.publish(
        "ch",
        &[("a.txt", "good")],
        PublishOptions::new("demo", "1", 1),
    );
    let blob = fs::read_dir(ch.join("blobs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(&blob, "evil").unwrap();
    let err = env.apply(&ch).unwrap_err();
    assert!(matches!(err, Error::HashMismatch { .. }), "{err}");
    assert!(!env.install().join("a.txt").exists());
    assert!(!env.install().join(STATE_FILE_NAME).exists());
}

#[test]
fn tampered_manifest_is_rejected() {
    let env = Env::new();
    let ch = env.publish("ch", &[("a.txt", "x")], PublishOptions::new("demo", "1", 1));
    let body = fs::read_to_string(ch.join("manifest.json")).unwrap();
    let forged = body.replace("\"sequence\": 1", "\"sequence\": 99");
    assert_ne!(body, forged, "test must actually change the manifest");
    fs::write(ch.join("manifest.json"), forged).unwrap();
    let err = env.apply(&ch).unwrap_err();
    assert!(matches!(err, Error::Crypto(_)), "{err}");
    assert!(!env.install().exists());
}

#[test]
fn manifest_signed_by_another_key_is_rejected() {
    let env = Env::new();
    let ch = env.publish("ch", &[("a.txt", "x")], PublishOptions::new("demo", "1", 1));
    let other = SigningKey::from_bytes(&[9; 32]).verifying_key();
    let err = apply_from_dir(&ch, &env.install(), &other, &ApplyOptions::new()).unwrap_err();
    assert!(matches!(err, Error::Crypto(_)), "{err}");
}

#[test]
fn path_traversal_is_rejected() {
    for bad in [
        "../evil.txt",
        "a/../../evil.txt",
        "..\\evil.txt",
        "C:evil.txt",
        "/evil.txt",
    ] {
        let env = Env::new();
        let data = b"evil";
        let m = manifest_with(
            vec![FileEntry {
                path: bad.into(),
                sha512: sha512_hex(data),
                size: data.len() as u64,
            }],
            1,
        );
        let ch = env.path("ch");
        write_raw_channel(&ch, &serde_json::to_vec(&m).unwrap(), &[data]);
        let err = env.apply(&ch).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{bad:?}: {err}");
        assert!(!env.path("evil.txt").exists(), "{bad:?} escaped");
    }
}

#[test]
fn manifest_listing_the_state_file_is_rejected() {
    let env = Env::new();
    let data = b"{}";
    let m = manifest_with(
        vec![FileEntry {
            path: STATE_FILE_NAME.into(),
            sha512: sha512_hex(data),
            size: 2,
        }],
        1,
    );
    let ch = env.path("ch");
    write_raw_channel(&ch, &serde_json::to_vec(&m).unwrap(), &[data]);
    let err = env.apply(&ch).unwrap_err();
    assert!(matches!(err, Error::Invalid(_)), "{err}");
}

#[test]
fn apply_is_idempotent() {
    let env = Env::new();
    let ch = env.publish(
        "ch",
        &[("a.txt", "A"), ("b.txt", "B"), ("same.txt", "A")],
        PublishOptions::new("demo", "1", 1),
    );
    let first = env.apply(&ch).unwrap();
    assert_eq!((first.updated, first.skipped), (3, 0));
    let state_before = fs::read(env.install().join(STATE_FILE_NAME)).unwrap();
    let second = env.apply(&ch).unwrap();
    assert_eq!((second.updated, second.skipped), (0, 3));
    let state_after = fs::read(env.install().join(STATE_FILE_NAME)).unwrap();
    assert_eq!(state_before, state_after);
}

#[test]
fn interrupted_apply_resumes() {
    let env = Env::new();
    let ch = env.publish(
        "ch",
        &[("1.txt", "one"), ("2.txt", "two"), ("3.txt", "three")],
        PublishOptions::new("demo", "1", 1),
    );
    // Simulate a network failure on the second file and a crash leftover.
    let blob = ch.join("blobs").join(format!("{}.bin", sha512_hex(b"two")));
    let saved = fs::read(&blob).unwrap();
    fs::remove_file(&blob).unwrap();
    fs::create_dir_all(env.install()).unwrap();
    fs::write(env.install().join("3.txt.ota-tmp"), "garbage").unwrap();

    let err = env.apply(&ch).unwrap_err();
    assert!(matches!(err, Error::Io(_)), "{err}");
    assert_eq!(
        env.read("1.txt"),
        "one",
        "files before the failure are complete"
    );
    assert!(!env.install().join("2.txt").exists());
    assert!(
        !env.install().join(STATE_FILE_NAME).exists(),
        "state must not be recorded for a partial apply"
    );

    fs::write(&blob, saved).unwrap();
    let r = env.apply(&ch).unwrap();
    assert_eq!((r.updated, r.skipped), (2, 1));
    assert_eq!(env.read("2.txt"), "two");
    assert_eq!(env.read("3.txt"), "three");
    assert!(!env.install().join("3.txt.ota-tmp").exists());
}

#[test]
fn expired_manifest_is_rejected() {
    let env = Env::new();
    let ch = env.publish(
        "ch",
        &[("a.txt", "x")],
        PublishOptions::new("demo", "1", 1).expires_at(1_000),
    );
    let at = |now| {
        apply_from_dir(
            &ch,
            &env.install(),
            &public(),
            &ApplyOptions::new().now(now),
        )
    };
    let err = at(1_000).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Expired {
                expires_at: 1_000,
                now: 1_000
            }
        ),
        "{err}"
    );
    at(999).unwrap();
}

#[test]
fn app_mismatch_is_rejected() {
    let env = Env::new();
    let ours = env.publish(
        "ours",
        &[("a.txt", "x")],
        PublishOptions::new("demo", "1", 1),
    );
    let theirs = env.publish(
        "theirs",
        &[("a.txt", "y")],
        PublishOptions::new("other", "1", 2),
    );

    let pinned = ApplyOptions::new().expected_app("demo");
    let err = apply_from_dir(&theirs, &env.install(), &public(), &pinned).unwrap_err();
    assert!(matches!(err, Error::AppMismatch { .. }), "{err}");

    // Without pinning, the state file binds the app after the first apply.
    env.apply(&ours).unwrap();
    let err = env.apply(&theirs).unwrap_err();
    assert!(matches!(err, Error::AppMismatch { .. }), "{err}");
    assert_eq!(env.read("a.txt"), "x");
}

#[test]
fn legacy_format2_needs_opt_in_and_cannot_follow_format3() {
    let env = Env::new();
    let data = b"legacy";
    let body = format!(
        r#"{{"format":2,"app":"demo","version":"0.9","files":[{{"path":"a.txt","sha512":"{}","size":6}}]}}"#,
        sha512_hex(data)
    );
    let legacy = env.path("legacy");
    write_raw_channel(&legacy, body.as_bytes(), &[data]);

    let err = env.apply(&legacy).unwrap_err();
    assert!(matches!(err, Error::LegacyFormat), "{err}");

    let opt_in = ApplyOptions::new().allow_legacy_format2(true);
    let r = apply_from_dir(&legacy, &env.install(), &public(), &opt_in).unwrap();
    assert_eq!((r.updated, r.sequence), (1, 0));

    let v1 = env.publish(
        "v1",
        &[("a.txt", "new")],
        PublishOptions::new("demo", "1", 1),
    );
    env.apply(&v1).unwrap();
    let err = apply_from_dir(&legacy, &env.install(), &public(), &opt_in).unwrap_err();
    assert!(
        matches!(err, Error::Rollback { minimum: 1, got: 0 }),
        "{err}"
    );
}

#[test]
fn format3_without_sequence_is_invalid() {
    let env = Env::new();
    let m = manifest_with(vec![], 0);
    let ch = env.path("ch");
    write_raw_channel(&ch, &serde_json::to_vec(&m).unwrap(), &[]);
    let err = env.apply(&ch).unwrap_err();
    assert!(matches!(err, Error::Invalid(_)), "{err}");
}

#[test]
fn corrupt_state_is_an_error_not_a_reset() {
    let env = Env::new();
    let ch = env.publish("ch", &[("a.txt", "x")], PublishOptions::new("demo", "1", 1));
    fs::create_dir_all(env.install()).unwrap();
    fs::write(env.install().join(STATE_FILE_NAME), "not json").unwrap();
    let err = env.apply(&ch).unwrap_err();
    assert!(matches!(err, Error::CorruptState { .. }), "{err}");
}

#[test]
fn publish_requires_increasing_sequence() {
    let env = Env::new();
    let src = env.path("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.txt"), "x").unwrap();
    let out = env.path("out");
    publish_dir(&src, &out, &PublishOptions::new("demo", "1", 2), &key()).unwrap();
    for seq in [1, 2] {
        let err =
            publish_dir(&src, &out, &PublishOptions::new("demo", "1", seq), &key()).unwrap_err();
        assert!(
            matches!(err, Error::SequenceNotIncreasing { existing: 2, .. }),
            "{err}"
        );
    }
    publish_dir(&src, &out, &PublishOptions::new("demo", "1", 3), &key()).unwrap();
}

#[test]
fn publish_refuses_output_inside_source() {
    let env = Env::new();
    let src = env.path("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.txt"), "x").unwrap();
    let err = publish_dir(
        &src,
        &src.join("channel"),
        &PublishOptions::new("demo", "1", 1),
        &key(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Invalid(_)), "{err}");
}

#[test]
fn keygen_never_overwrites() {
    let env = Env::new();
    let prefix = env.path("release");
    let first = generate_keypair(&prefix).unwrap();
    let secret = fs::read(&first.secret_path).unwrap();
    assert!(generate_keypair(&prefix).is_err());
    assert_eq!(fs::read(&first.secret_path).unwrap(), secret);
}
