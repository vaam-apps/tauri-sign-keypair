# Quality requirements

## Verification

### Signature correctness

Each backend's signature is verified **against the public key it reported**,
with a third-party verifier rather than with this project's own code:

- `tests/desktop_signer.rs` verifies the Rust fallback's output with `p256`'s
  verifier. It rebuilds the public key from the base64url JWK coordinates the
  plugin hands out. So a coordinate-encoding bug fails there rather than at a
  customer's device registration.
- `guest-js/web-backend.test.ts` does the same for WebCrypto, importing the
  reported JWK with `crypto.subtle.importKey` and verifying with
  `crypto.subtle.verify`.
- `android/src/androidTest/.../SecureKeyStoreTest.kt` does the same on a real
  AndroidKeyStore, converting the P1363 signature back to DER for
  `java.security`'s verifier.

All three also assert the signature is exactly 64 bytes. A DER signature would
be 70–72 bytes. It would fail verification roughly 1 time in 256 rather than
every time, which is the kind of bug that ships.

### What an emulator can and cannot prove

An Android emulator ships a **software keymaster**, so `capabilities()` there
reports `backing: "software"` and `hardwareBacked: false`. That is the plugin
being honest, not a bug — and it is worth knowing before reading an emulator run
as evidence of hardware backing. What an emulator *does* prove is everything
except residency:

- the key is created in AndroidKeyStore rather than in process memory;
- `getEncoded()` is null;
- the DER→P1363 conversion is right;
- `BiometricPrompt` is raised with the authenticators the key was created with;
- the signature verifies against the reported JWK.

Hardware residency is asserted only by the instrumented suite, and only on a
physical device — on an emulator that assertion is *skipped*, not passed.

### Non-extractability

Claims are checked, not assumed:

- The Android instrumented suite asserts `PrivateKey.getEncoded() == null` and
  `getFormat() == null`, true on every Android device, including an emulator.
  **Where the device has a real secure element**, it also asserts that
  `KeyInfo.securityLevel` is `TRUSTED_ENVIRONMENT`, `STRONGBOX` or
  `UNKNOWN_SECURE`. On an emulator that
  assertion is *skipped*, not passed — an emulator ships a software keymaster and
  cannot prove hardware residency.
- The WebCrypto suite asserts the stored `CryptoKey` has `extractable === false`
  and that `exportKey` on it rejects.
- `KeyBacking::from_wire` maps an unrecognised native backing tag to `software`,
  never optimistically to hardware, and `tests/wire_contract.rs` asserts that
  for five different unrecognised strings.

### DER → IEEE P1363, in two languages

Every platform ECDSA API on mobile emits ASN.1 DER; JWS ES256 requires IEEE
P1363 (`r‖s`, 32 bytes each). The conversion exists twice, in Kotlin and Swift,
and **each has its own isolated unit tests**. The *same* known-answer vectors
drive both, which cross-validates the two implementations against one another.
(Rust and WebCrypto need no conversion: `p256` and `SubtleCrypto` both emit
P1363 directly.)

The vectors are genuine P-256 signatures produced by `openssl dgst -sha256
-sign`, selected to hit the shapes that occur only ~1 time in 256. Each expected
value was computed independently, re-encoded to DER, and confirmed with
`openssl dgst -sha256 -verify` against the real public key. So the expectations
are anchored to a third-party implementation rather than to our own output.
Known answers, not round-trips: a round-trip can be self-consistently wrong (an
encoder and decoder sharing a padding bug cancel out).

Covered in each language:

- a short `r`, a short `s`, both components short;
- a high-bit component carrying DER's `0x00` sign byte;
- the `r=1, s=2` extreme, a zero component, long-form lengths;
- an always-64-bytes property check;
- several malformed inputs that must fail cleanly rather than read out of
  bounds: empty, truncated, wrong tag, overrunning length, zero-length INTEGER,
  trailing bytes.

### The wire contract

Strings cross the IPC because that is all JSON can carry. But each language maps
wire↔enum in exactly one place and compares on enums everywhere else. The places
are `src/models.rs` and `src/error.rs`, `Wire.kt`, `Wire.swift` and
`guest-js/models.ts`.

An unrecognised wire value is handled deliberately, not incidentally:

| Unknown value  | Result                                  | Why                                                                                                 |
| -------------- | --------------------------------------- | --------------------------------------------------------------------------------------------------- |
| backing tag    | `software`                              | Fail-safe. Under-reporting strength is harmless; over-reporting is a false security claim.          |
| protection tag | hard failure                            | **No safe default.** Guessing either way produces a key with the wrong policy baked in permanently. |
| error code     | `unknown`, raw string kept on `rawCode` | Diagnosable rather than flattened into a generic failure.                                           |

The same vectors are asserted in `tests/wire_contract.rs`, `WireContractTest.kt`
and `WireContractTests.swift`, which is what stops the three mappings drifting
apart.

### Running the tests

```bash
# Rust: wire contract, plus the desktop fallback end to end through a mock app.
cargo test
cargo clippy --all-targets -- -D warnings

# TypeScript: the facade, base64url, and the WebCrypto backend.
npm install && npm test && npm run typecheck

# Swift codec + wire tests — pure SwiftPM, no simulator, no Tauri, ~1 second.
# The sources are symlinks to the files the plugin ships, so this exercises the
# real code rather than a copy that could drift.
cd darwin_tests && swift test

# Kotlin JVM unit tests (DER -> P1363, BigInteger -> coordinate, wire contract).
#
# Run from the EXAMPLE's generated Android project, not from `android/` — that
# directory is a Gradle subproject with no wrapper and no settings of its own.
# `tauri android init` writes a `tauri.settings.gradle` that includes it as
# `:tauri-plugin-sign-keypair` alongside Tauri's own `:tauri-android`, which is
# what supplies its `app.tauri.*` dependencies.
cd examples/tauri-app && npm install && npx tauri android init
cd src-tauri/gen/android && ./gradlew :tauri-plugin-sign-keypair:testDebugUnitTest

# Kotlin instrumented tests (real AndroidKeyStore). Needs a booted device.
./gradlew :tauri-plugin-sign-keypair:connectedDebugAndroidTest
```
