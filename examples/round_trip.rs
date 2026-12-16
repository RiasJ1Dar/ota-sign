//! Publish two releases into a temporary directory, apply them, and show that
//! the older one is refused afterwards.
//!
//! Run with: `cargo run --example round_trip`

use ota_sign::{
    ApplyOptions, Error, PublishOptions, apply_from_dir, generate_keypair, load_public_key,
    load_signing_key, publish_dir,
};
use std::fs;
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let keys = generate_keypair(&root.join("release"))?;
    let secret = load_signing_key(&keys.secret_path)?;
    let public = load_public_key(&keys.public_path)?;

    let src = root.join("dist");
    let install = root.join("app");
    fs::create_dir_all(src.join("data"))?;

    // Release 1, kept as a separate channel to replay it later.
    fs::write(src.join("app.txt"), "app v1")?;
    fs::write(src.join("data/config.txt"), "unchanged")?;
    let old_channel = root.join("channel-v1");
    publish_dir(
        &src,
        &old_channel,
        &PublishOptions::new("demo", "1.0.0", 1),
        &secret,
    )?;

    // Release 2 into the live channel.
    let channel = root.join("channel");
    fs::write(src.join("app.txt"), "app v2")?;
    publish_dir(
        &src,
        &channel,
        &PublishOptions::new("demo", "2.0.0", 2),
        &secret,
    )?;

    let opts = ApplyOptions::new().expected_app("demo");
    let r = apply_from_dir(&old_channel, &install, &public, &opts)?;
    println!("v1: updated {}, skipped {}", r.updated, r.skipped);

    let r = apply_from_dir(&channel, &install, &public, &opts)?;
    println!("v2: updated {}, skipped {}", r.updated, r.skipped);
    show(&install.join("app.txt"))?;

    match apply_from_dir(&old_channel, &install, &public, &opts) {
        Err(Error::Rollback { minimum, got }) => {
            println!("replaying v1 refused: sequence {got} < {minimum}");
        }
        other => return Err(format!("expected a rollback error, got {other:?}").into()),
    }
    show(&install.join("app.txt"))?;
    Ok(())
}

fn show(path: &Path) -> std::io::Result<()> {
    println!("  app.txt = {:?}", fs::read_to_string(path)?);
    Ok(())
}
