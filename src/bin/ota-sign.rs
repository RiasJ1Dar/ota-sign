use clap::{Parser, Subcommand};
use ota_sign::{
    ApplyOptions, ApplyReport, PublishOptions, StateStore, apply_from_dir, generate_keypair,
    load_public_key, load_signing_key, publish_dir,
};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "ota-sign",
    version,
    about = "Publish and apply Ed25519-signed OTA blobs"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// Client-side policy flags shared by `apply` and `apply-url`.
#[derive(clap::Args, Debug)]
struct Policy {
    /// Path to `*.public` hex key.
    #[arg(long)]
    public: PathBuf,
    /// State file (default: `<install>/.ota-sign-state.json`).
    #[arg(long)]
    state: Option<PathBuf>,
    /// Refuse manifests with a lower sequence than this.
    #[arg(long, default_value_t = 0)]
    min_sequence: u64,
    /// Refuse manifests for another app id.
    #[arg(long)]
    app: Option<String>,
    /// Accept unsequenced format 2 manifests (no rollback protection).
    #[arg(long)]
    allow_legacy_format2: bool,
}

impl Policy {
    fn options(&self) -> ApplyOptions {
        let mut opts = ApplyOptions::new()
            .min_sequence(self.min_sequence)
            .allow_legacy_format2(self.allow_legacy_format2);
        if let Some(p) = &self.state {
            opts = opts.state(StateStore::File(p.clone()));
        }
        if let Some(app) = &self.app {
            opts = opts.expected_app(app.clone());
        }
        opts
    }
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Write `PREFIX.secret` + `PREFIX.public` (hex Ed25519); never overwrites.
    Keygen {
        /// Path prefix, e.g. `./keys/release` → `release.secret` / `release.public`.
        #[arg(value_name = "PREFIX")]
        prefix: PathBuf,
    },
    /// Hash a directory into `out/` (manifest + blobs) and sign it.
    Publish {
        /// Directory of files to ship.
        #[arg(long)]
        source: PathBuf,
        /// Output channel directory.
        #[arg(long)]
        out: PathBuf,
        /// App id stored in the manifest.
        #[arg(long)]
        app: String,
        /// Version string stored in the manifest.
        #[arg(long)]
        version: String,
        /// Release counter; must exceed the sequence already in `out`.
        #[arg(long)]
        sequence: u64,
        /// Expiry as Unix seconds; clients refuse the manifest afterwards.
        #[arg(long)]
        expires_at: Option<u64>,
        /// Path to `*.secret` hex key.
        #[arg(long)]
        secret: PathBuf,
    },
    /// Verify + apply a local channel directory into install dir.
    Apply {
        /// Channel dir with manifest.json + blobs/.
        #[arg(long)]
        channel: PathBuf,
        /// Where to write files.
        #[arg(long)]
        install: PathBuf,
        #[command(flatten)]
        policy: Policy,
    },
    /// Same as apply, but fetch from HTTP(S) base URL.
    #[cfg(feature = "http")]
    #[command(name = "apply-url")]
    ApplyUrl {
        /// Base URL (no trailing slash required).
        #[arg(long)]
        base: String,
        /// Where to write files.
        #[arg(long)]
        install: PathBuf,
        #[command(flatten)]
        policy: Policy,
    },
}

fn print_report(r: &ApplyReport) {
    println!(
        "applied {} (sequence {}): updated {}, skipped {}",
        r.version, r.sequence, r.updated, r.skipped
    );
}

fn run(cmd: Cmd) -> Result<(), ota_sign::Error> {
    match cmd {
        Cmd::Keygen { prefix } => {
            let k = generate_keypair(&prefix)?;
            println!("secret: {}", k.secret_path.display());
            println!("public: {}", k.public_path.display());
        }
        Cmd::Publish {
            source,
            out,
            app,
            version,
            sequence,
            expires_at,
            secret,
        } => {
            let key = load_signing_key(&secret)?;
            let mut opts = PublishOptions::new(app, version, sequence);
            if let Some(t) = expires_at {
                opts = opts.expires_at(t);
            }
            let m = publish_dir(&source, &out, &opts, &key)?;
            println!(
                "published {} {} (sequence {}, {} files)",
                m.app,
                m.version,
                m.sequence,
                m.files.len()
            );
        }
        Cmd::Apply {
            channel,
            install,
            policy,
        } => {
            let pk = load_public_key(&policy.public)?;
            print_report(&apply_from_dir(&channel, &install, &pk, &policy.options())?);
        }
        #[cfg(feature = "http")]
        Cmd::ApplyUrl {
            base,
            install,
            policy,
        } => {
            let pk = load_public_key(&policy.public)?;
            print_report(&ota_sign::apply_from_url(
                &base,
                &install,
                &pk,
                &policy.options(),
            )?);
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse().cmd) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
