# Changelog

## 0.2.0 — unreleased

Breaking: manifest format 3 and a new library API.

- Manifest format 3 adds a signed, strictly increasing `sequence` and an
  optional `expires_at`. Clients refuse lower sequences (rollback), a different
  manifest with an already applied sequence, expired manifests (freeze, if the
  publisher sets an expiry) and manifests for another app id.
- Client state (`.ota-sign-state.json` in the install directory, a custom
  file, or none) is written atomically only after a complete apply.
- Format 2 manifests are refused unless `ApplyOptions::allow_legacy_format2`
  is set.
- `publish_dir` takes `PublishOptions` and a `SigningKey`; it refuses a
  non-increasing sequence and an output directory inside the source.
- `apply_from_dir` / `apply_from_url` take a `VerifyingKey` and
  `ApplyOptions`; `parse_public_key` / `parse_signing_key` parse hex keys, e.g.
  embedded with `include_str!`.
- Signatures are verified with `verify_strict`; HTTP bodies are size-limited.
- Temporary files are `<name>.ota-tmp` (previously the extension was
  replaced, so `a.exe` and `a.dll` shared one temp name).
- `generate_keypair` never overwrites existing key files.
- `clap` is optional behind feature `cli`, `ureq` behind `http` (default).
- Edition 2024, MSRV 1.88 (the locked `ureq` → `url` → `icu` chain needs it).

## 0.1.1

- Content hash SHA-512, manifest format 2.
- Manifest paths cannot leave the install directory.
