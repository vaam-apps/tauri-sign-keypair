# Platform support

| Platform                    | Implementation                                                                                | Backing reported                                         | Status                                                                   |
| --------------------------- | --------------------------------------------------------------------------------------------- | -------------------------------------------------------- | ------------------------------------------------------------------------ |
| **Android**                 | `AndroidKeyStore` + `java.security.Signature`, `BiometricPrompt`                              | `strongbox` → `tee` → `software`                         | Implemented, tested on emulator                                          |
| **iOS**                     | `SecKeyCreateSignature`, Secure Enclave, `LAContext`                                          | `secure_enclave` / `keychain`                            | Implemented, tested on simulator                                         |
| **Web** (browser, no Tauri) | WebCrypto, non-extractable `CryptoKey` in IndexedDB                                           | `software`                                               | Implemented, unit-tested                                                 |
| **macOS**                   | Secure Enclave / data-protection keychain — **requires a signed, entitled build** (see below) | `secure_enclave` / `keychain` → falls back to `software` | Implemented; enclave path not yet exercised on real hardware             |
| **Windows**                 | CNG, Microsoft Platform Crypto Provider (TPM)                                                 | `tee` → falls back to `software`                         | Implemented; **type-checked only** — no Windows machine was available    |
| **Linux**                   | Rust `p256` software signer; TPM 2.0 behind the off-by-default `linux-tpm` feature            | `software`, or `tee` with `linux-tpm`                    | Software path tested. **TPM path compiles in CI, never run — see below** |

## macOS needs an entitlement, or it silently degrades

A Secure Enclave key on macOS must live in the **data-protection keychain**,
and writing there requires the app to be code-signed with a
`keychain-access-groups` entitlement carrying your team prefix. Without it every
key creation fails with `errSecMissingEntitlement` (-34018).

So `src-tauri/entitlements.plist`:

```xml
<key>keychain-access-groups</key>
<array><string>$(AppIdentifierPrefix)your.bundle.id</string></array>
```

and in `tauri.conf.json`: `"bundle": { "macOS": { "entitlements": "entitlements.plist" } }`.

The plugin's probe **writes** a throwaway key at startup to find out whether
this build can actually store one. If it cannot — an unsigned `cargo run`, a
development build with no certificate — the backend declines and the software
signer takes over, reporting `software` honestly. You will not get a plugin that
registers successfully and then fails every call.

**Verified so far:** the backend compiles, and the probe-and-fall-back path is
confirmed end to end in an unsigned app bundle. The enclave path itself has
**not** been run, because it needs an Apple Developer signing identity, which
was not available on the machine this was built on. Ad-hoc signing (`codesign -s -`)
cannot carry that entitlement — the app is rejected at launch.

## Windows uses the TPM, and refuses user-presence

The Windows backend opens the **Microsoft Platform Crypto Provider**, which is
TPM-backed, and reports `tee`. Its probe creates and deletes a throwaway key, so
a machine with no TPM, a disabled TPM, or a TPM at capacity falls back to the
portable software signer — not to Microsoft's software KSP, because two software
stores on one OS would put a key under the same key id in two different places
depending on the machine, and `delete_key` would have to guess which.

`protection: 'user_present'` is **refused** on Windows. The nearest equivalent,
`NCRYPT_UI_POLICY`, makes the TPM demand the key's own PIN before each use —
a real per-operation check, but not bound to a biometric enrolment, so the
property the user-present key exists to carry ("a newly enrolled fingerprint
does not inherit this key's authority") does not hold. Windows Hello proper is
`KeyCredentialManager`, a WinRT API with its own enrolment ceremony and its own
key store, which this plugin does not use.

**Verified:** type-checks against the real `windows` crate bindings
(`cargo check --target x86_64-pc-windows-msvc`), clippy clean. **Not verified:**
anything at runtime — there was no Windows machine to run it on.

## Linux TPM is behind a feature flag, and has never been compiled

```toml
tauri-plugin-sign-keypair = { version = "…", features = ["linux-tpm"] }
```

**Read this before enabling it.** CI compiles this module on a Linux runner
with `libtss2-dev` and it passes `clippy -D warnings`, so the API usage is right
and the types line up. But **no TPM has ever executed any of it** — the command
sequence, the object attributes, the blob round-trip and the `r`/`s` padding are
all unexercised. Compiling is not working.

The flag is off by default and must stay that way: enabling `tss-esapi`
unconditionally would break `cargo build` for every Linux consumer without
`libtss2-dev`. With the flag off, nothing in that module is compiled, and the
default build is unaffected on every target.

[`docs/07-linux-tpm.md`](07-linux-tpm.md) has the design and the validation
path: `swtpm` first, then real hardware, asserting the signature verifies
against the reported JWK exactly as every other backend's tests do.

Worth knowing before you invest in it: `/dev/tpmrm0` is typically `root:tss`
0660, so a desktop app falls back to software on most Linux machines regardless
of what this plugin does.

The Secure Enclave supports exactly one curve — NIST P-256 — which is also the
curve JWS ES256 requires, so there is no protocol mismatch to work around.

## The desktop and web paths are deliberately loud

They exist so the app runs everywhere. Their keys are not held by a secure
element, so every key they produce reports `backing: "software"` and
`hardwareBacked: false`. Log that flag; do not assume.

Two things they **refuse** rather than fake:

* `requireHardware: true` fails with `hardware_unavailable`. There is no
  hardware to require.
* `protection: 'user_present'` fails with `hardware_unavailable`. There is no
  secure element to withhold a signature and no platform prompt to raise, so a
  "user-present" key would sign happily with nobody at the keyboard. Issuing one
  would make every downstream check that compares protection against key id — an
  audit log, a risk score, a backend that demands the prompting key for a
  sensitive operation — assert something untrue about how the signature was
  produced.

  The practical consequence is that a browser or a desktop build cannot do
  user-present operations at all. That is the correct outcome: a degraded
  target, not a quietly-equivalent one. (WebAuthn is the right primitive for
  user presence on the web; it is a different protocol with a different
  registration ceremony, and not something this plugin can substitute in behind
  the caller's back.)

## What the WebCrypto fallback does and does not buy

The `CryptoKey` is generated with `extractable: false`, so `exportKey` on it
throws and script on the page cannot read the scalar. That is a real property,
and it is stronger than a pure-JS signer holding a `BigInt`.

It is still not hardware backing: the key is held by the browser, for that
origin, subject to the browser's own storage eviction, and anything with script
execution on the origin can *use* it freely. There is no `webcrypto` backing
value for that reason — the classification callers act on is "can the private
key be read out of the device", and the honest answer for a browser profile is
no better than `software`.

## The desktop store is a file, and says so

The Rust fallback writes one JSON file per key under the app's local data
directory (`0600` on Unix). The scalar is in that file in the clear. That is
inherent to a software key rather than a flaw in this implementation, and it is
why the key reports `software` — but it is a fact worth knowing before shipping
a desktop build that treats the key as a strong credential.

One file per key, not one file holding a map of them: a single file would make
every write a read-modify-write of the whole store, so two instances of the same
app — Tauri's single-instance behaviour is opt-in, so this is a thing users do —
would race, and the loser's device key would silently disappear.
