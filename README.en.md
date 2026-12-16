[Українська](README.md) · **English**

# ota-sign

An open incremental OTA format: an Ed25519-signed manifest plus SHA-512
content-addressed blobs. The repository provides a publisher CLI and a Rust
library for embedding the client side in an application.

The idea comes from `szi-as-ota`: transfer only files that changed. The format
is intentionally transparent. It provides no confidentiality or obfuscation;
the signature authenticates the manifest, SHA-512 verifies each file, and a
signed release counter (`sequence`) stops an older release from being served
to a client again.

**Why not an existing tool.** [TUF](https://theupdateframework.io/) (`tough` in
Rust) covers more threats — key rotation, thresholds, roles — at the cost of
several roles, metadata files and procedures. `self_update` and similar crates
download a whole archive from GitHub Releases. `ota-sign` sits in between: one
key, one manifest, static hosting anywhere (a Git repo, Pages, a USB stick),
downloading only changed files, with rollback and optional freeze protection.
If you need key rotation, use TUF.

## Installation

Library (with the default `http` feature for `apply_from_url`):

```toml
[dependencies]
ota-sign = "0.2"
# without an HTTP client, apply_from_dir only:
# ota-sign = { version = "0.2", default-features = false }
```

CLI (feature `cli`):

```bash
cargo install ota-sign --features cli
# or from a clone:
git clone https://github.com/RiasJ1Dar/ota-sign.git
cd ota-sign
cargo install --path . --features cli
```

| Feature | Default | Provides |
|---|---|---|
| `http` | yes | `apply_from_url` and the `apply-url` command (via `ureq`) |
| `cli` | no | the `ota-sign` binary (via `clap`) |

## Create the first update channel

Generate a keypair once:

```bash
ota-sign keygen ./keys/release
```

This creates `release.secret` and `release.public` and never overwrites
existing files. Keep the secret key only in the publishing environment and
never commit `*.secret`. Ship or embed the public key with the client.

Publish the contents of `dist/`:

```bash
ota-sign publish \
  --source ./dist \
  --out ./channel \
  --app MyApp \
  --version 1.2.0 \
  --sequence 7 \
  --secret ./keys/release.secret
```

`--sequence` is a release number that only goes up; publishing a number not
greater than the one already in `--out` is refused. The optional
`--expires-at <unix-seconds>` limits how long the manifest is valid.

Output:

```text
channel/
├── manifest.json
├── manifest.sig
└── blobs/
    └── <sha512>.bin
```

Files with identical content share one blob. Hidden files and directories whose
names begin with a dot are skipped during publishing. `--out` must not be
inside `--source`.

## Apply an update

From a local channel:

```bash
ota-sign apply \
  --channel ./channel \
  --install ./app \
  --public ./keys/release.public \
  --app MyApp
```

From static HTTP, GitHub Raw, or Pages:

```bash
ota-sign apply-url \
  --base https://raw.githubusercontent.com/You/my-ota/main \
  --install ./app \
  --public ./keys/release.public
```

The client verifies the manifest signature first, then the policy (see below).
For each entry, it skips a local file whose SHA-512 already matches; otherwise
it fetches the blob, checks its hash, and replaces the destination through a
temporary `<name>.ota-tmp` file. Only when every file is in place does it
record the state in `<install>/.ota-sign-state.json` (or `--state FILE`). An
interrupted apply can simply be repeated: finished files are skipped.

Files absent from the manifest are not deleted. This is a delivery and
materialization format, not a full directory synchronizer.

## Rollback protection and threat model

The attacker controls delivery (HTTP server, mirror, USB stick) but has neither
the secret key nor write access to the install directory.

- **Tampering** with the manifest or a blob is refused (signature, SHA-512).
- **Rollback** (an older, validly signed release): the manifest carries a
  signed `sequence`; the client remembers the last applied one and refuses a
  lower one. A different manifest with the same sequence is refused too.
  `--min-sequence` / `ApplyOptions::min_sequence` adds a host-supplied floor.
- **Mix-and-match** (files from different releases) is impossible: every file
  is listed in one signed manifest, and `app` is bound into the state, so a
  manifest for another app signed with the same key is refused.
- **Freeze** (serving the latest manifest forever): only detected if the
  publisher sets `--expires-at` and re-signs in time; relies on the client
  clock. Without an expiry it is not detected.
- **Not covered:** key compromise (no rotation), a local attacker with write
  access to the install or state directory, confidentiality.

### Compatibility with format 2

ota-sign 0.1.x manifests (format 2) have no `sequence`. Clients refuse them
unless `--allow-legacy-format2` / `ApplyOptions::allow_legacy_format2(true)` is
set; they then count as sequence 0 (no rollback protection) and are refused
once a format 3 manifest has been applied. Prefer republishing the channel
with `--sequence 1`.

## Commands

| Command | Purpose |
|---|---|
| `keygen PREFIX` | Write `PREFIX.secret` and `PREFIX.public` as hex |
| `publish --source DIR --out DIR --app ID --version VER --sequence N [--expires-at T] --secret PATH` | Build and sign a channel |
| `apply --channel DIR --install DIR --public PATH [--state F] [--min-sequence N] [--app ID] [--allow-legacy-format2]` | Verify and apply a local channel |
| `apply-url --base URL --install DIR --public PATH [same flags]` | Fetch and apply an HTTP(S) channel |

`apply` and `apply-url` print the version, sequence, and the updated/skipped
file counts.

## Host integration

```rust
use ota_sign::{apply_from_url, parse_public_key, ApplyOptions};
use std::path::Path;

let public = parse_public_key(include_str!("../keys/release.public"))?;
let report = apply_from_url(
    "https://example.com/channel",
    Path::new("./app"),
    &public,
    &ApplyOptions::new().expected_app("MyApp"),
)?;

println!(
    "version {} (#{}), updated {}, skipped {}",
    report.version, report.sequence, report.updated, report.skipped
);
```

The public API also exposes `apply_from_dir`, `publish_dir` +
`PublishOptions`, `generate_keypair`, `read_state`, `Manifest`, `FileEntry`,
and key-loading helpers. A complete publish/apply round trip:
`cargo run --example round_trip`.

## Format and guarantees

See [docs/format.md](docs/format.md) for the full format.

- `manifest.sig` is an Ed25519 signature over the raw `manifest.json` bytes;
- manifest paths are relative and `/`-separated, with no empty, `.`, `..`,
  `\` or `:` components;
- each blob name is the lowercase SHA-512 of its cleartext content;
- the client verifies both the signature and each blob hash before writing;
- blobs are not encrypted;
- the channel format does not perform Windows Authenticode signing.

Used with [desktop-remote-kit](https://github.com/RiasJ1Dar/desktop-remote-kit),
the kit detects a newer GitHub Release and `ota-sign` delivers its files.
[kit-packager](https://github.com/RiasJ1Dar/kit-packager) automates build,
channel publishing, and GitHub Release creation.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

## License

MIT
