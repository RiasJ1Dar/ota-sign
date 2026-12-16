# ota-sign format 3

Layout of a published update channel (GitHub repo, static HTTP, USB stick):

```
manifest.json      # cleartext file list, version, sequence, optional expiry
manifest.sig       # Ed25519 signature (hex) over the raw bytes of manifest.json
blobs/<sha512>.bin # one blob per unique file content (lowercase hex name)
```

## manifest.json

```json
{
  "format": 3,
  "app": "MyApp",
  "version": "1.2.0",
  "sequence": 42,
  "expires_at": 1798761600,
  "files": [
    { "path": "MyApp.exe", "sha512": "...", "size": 12345 }
  ]
}
```

- `sequence` — release counter, `>= 1`, strictly increasing per channel
  (`publish` refuses a sequence that does not exceed the one already in the
  output directory). Covered by the signature like every other field.
- `expires_at` — optional, Unix seconds. Clients refuse the manifest from that
  moment on; the publisher must re-sign (with a new sequence) before then.
- `path` — relative, `/`-separated; no empty, `.` or `..` components, no `\`,
  `:` or NUL.
- `sha512` — lowercase hex of the **plaintext** file.
- Blobs are **not encrypted** (authenticity via signature, integrity via hash).

## Verification (client)

1. Fetch `manifest.json` + `manifest.sig`.
2. Verify Ed25519 (strict) with the app's public key.
3. Validate the manifest. Format 2 is refused unless the client opted in.
4. If an expected app id is configured, it must match.
5. If `expires_at` is set, the client clock must be before it.
6. Load the client state (default `<install>/.ota-sign-state.json`): the app
   must match the stored app; `sequence` must be `>=` the stored sequence and
   the caller's `min_sequence`; an equal sequence must come with the same
   manifest bytes (SHA-512 of `manifest.json`).
7. For each file: if the local SHA-512 matches, skip; else fetch
   `blobs/<sha512>.bin`, check the hash, write `<name>.ota-tmp` and rename.
8. Only after every file is in place, write the new state atomically.

State file:

```json
{ "app": "MyApp", "version": "1.2.0", "sequence": 42, "manifest_sha512": "..." }
```

## Format 2 (ota-sign 0.1.x)

Same as format 3 without `sequence` and `expires_at`. Clients accept it only
with `allow_legacy_format2` / `--allow-legacy-format2`, treat it as sequence 0
(no rollback protection), and refuse it once a format 3 manifest has been
applied. To migrate, republish the channel with `--sequence 1` or higher.
