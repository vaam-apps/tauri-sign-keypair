# tauri-plugin-sign-keypair

Hardware-backed ECDSA P-256 (ES256) signing for device-bound authentication in
Tauri v2 apps.

The private key is generated **inside** AndroidKeyStore or the Apple Secure
Enclave and never leaves it. Signing happens in the secure element; the raw
private scalar never enters the WebView, the Rust process, or app memory.

**New to device keys, secure elements or JWS?** Start with
**[`docs/`](docs/README.md)** — a six-part explainer written for someone who has
not worked with any of this before, with diagrams.

---

## Installing

Pin the tag. This plugin is not on crates.io or npm, deliberately: four
languages ship from one tag, and publishing only the Rust and JS halves would
let the native sides drift out of step with them.

```bash
cargo add tauri-plugin-sign-keypair --git https://github.com/vaam-apps/tauri-sign-keypair --tag v0.2.0
npm install github:vaam-apps/tauri-sign-keypair#v0.2.0
```

Without `--tag` / `#v0.2.0` you track `main`, which is not a release and may
contain half-finished work. Keep the two in step — a Rust crate and a JS package
from different commits will disagree about the wire vocabulary, and the failure
shows up as an unrecognised protection tag at the first `generateDeviceKeys()`
call rather than at build time.

Register the plugin in `src-tauri/src/lib.rs`:

```rust
tauri::Builder::default()
    .plugin(tauri_plugin_sign_keypair::init())
    // ...
```

Grant the frontend access in `src-tauri/capabilities/default.json`:

```json
{
  "permissions": ["sign-keypair:default"]
}
```

`sign-keypair:default` allows every command. None of them can leak key material
— they return public halves, a backing tag and signatures — but `delete_key`
does have a real blast radius: it strands a device whose backend registration
points at the deleted key. An app that never needs to unenrol from the frontend
should list the individual `allow-*` permissions it wants instead.

### Android

The plugin needs the host activity to be a `FragmentActivity` for
`BiometricPrompt`. Tauri's generated activity extends `AppCompatActivity`, which
is one, so nothing is required of you — but a project that has replaced its
activity must keep that. A user-present `sign()` on a non-`FragmentActivity`
fails with `keystore_failure` rather than prompting.

No manifest permissions are needed. AndroidKeyStore needs none, and
`androidx.biometric` has not needed `USE_BIOMETRIC` since it moved to the
unified prompt.

### iOS

Nothing to configure. The plugin does not use `NSFaceIDUsageDescription`-gated
APIs directly — the Security framework raises the prompt during
`SecKeyCreateSignature` — but an app that shows Face ID should carry that
`Info.plist` key anyway, as Apple requires.

---

## Usage

```ts
import { SignKeypair, DEFAULT_USER_PRESENT_KEY_ID } from 'tauri-plugin-sign-keypair-api'

const signer = new SignKeypair()

// Once, at enrolment. Both keys or neither — if the user-present key cannot be
// created, the ambient one is rolled back rather than leaving the device
// half-enrolled.
const keys = await signer.generateDeviceKeys()
await registerDeviceWithBackend({
  ambient: keys.ambient.publicKey,          // {crv, kty, x, y}
  userPresent: keys.userPresent.publicKey,
})

if (!keys.hardwareBacked) {
  console.warn('a device key is software-backed')
}

// On every authenticated request — the ambient key, which never prompts.
const jws = await signer.signCompactJws({
  timestamp_ms: Date.now(),
  device_id: deviceId,
  method: 'POST',
  path: '/v1/payments/transfer',
})

// For a sensitive operation — device management, a security-relevant change, a
// high-value transfer. This one raises a biometric / passcode prompt every
// time, so pass your own localized reason string.
const sensitive = await signer.signCompactJws(
  { amount: 500_00, to: recipient },
  { keyId: DEFAULT_USER_PRESENT_KEY_ID, reason: 'Confirm this transfer' },
)
```

`SignKeypairError.code` distinguishes the three ways a user-present signature
fails, and they need different handling: `user_authentication_cancelled` is a
person changing their mind (do nothing), `user_authentication_required` is a
device with no screen lock (send them to Settings), and `key_invalidated` means
a biometric was re-enrolled (generate a fresh user-present key and register its
thumbprint). **None of the three is a reason to log the user out or to re-run
the enrolment ceremony.**

The API is shaped around one specific job — build a JSON payload, wrap it in a
fixed `{"alg":"ES256","typ":"JWT"}` header, sign, emit compact JWS — rather than
a general-purpose crypto surface. If you need a raw signature over your own
signing input instead, use `signRaw`.

### From Rust

```rust
use tauri_plugin_sign_keypair::{jws, KeyProtection, SignKeypairExt, DEFAULT_KEY_ID};

let signer = app.sign_keypair();
let key = signer.generate_key(DEFAULT_KEY_ID, false, false, KeyProtection::Ambient)?;

let payload = r#"{"nonce":"abc"}"#;
let signing_input = jws::signing_input(payload);
let signature = signer.sign(DEFAULT_KEY_ID, signing_input.as_bytes(), None)?;
let compact = jws::compact(&signing_input, &signature);
```

`jws::signing_input` takes the payload as an already-serialized string rather
than a `serde_json::Value`, and the plugin exposes no `sign_compact_jws` IPC
command. Both are the same decision: re-encoding a map reorders its keys, and a
payload whose key order differs between what the caller sees and what was signed
fails verification on the server with nothing useful in the logs.

### The default biometric prompt copy is a placeholder — override it

The Android prompt's default title (`"Authentication required"`) and cancel
button (`"Cancel"`) are used **only** when a `sign()` call for a user-present
key omits `reason`. Every call site should pass its own localized `reason`,
which both the Android `BiometricPrompt` and the iOS `LAContext.localizedReason`
show in its place. Treat seeing the default string in production as a bug: a
call that forgot to localize its prompt.

### Signatures are not stable

The Rust fallback uses RFC 6979 deterministic `k`; AndroidKeyStore, the Secure
Enclave and WebCrypto use a random `k`. All are valid ES256. Signing the same
payload twice will usually give two different signatures — never treat a
signature as a cache key or an idempotency token.

---

## The example app

`examples/tauri-app/` is a minimal Tauri v2 app wired to this plugin — enrol,
sign, verify, delete, with the output of every call printed.

```bash
npm install && npm run build      # the example consumes the built JS package
cd examples/tauri-app && npm install && npm run tauri dev
```

Its **verify** button re-verifies the JWS in the WebView with
`crypto.subtle.verify` against the JWK the plugin reported, which is the same
discipline the test suites follow: check the signature against the key the
caller was handed, not against anything the signer produced internally.

Running `npm run dev` alone and opening `http://localhost:5173` in an ordinary
browser loads the identical page against the WebCrypto backend instead, since
`isTauri()` is false there. It is the quickest way to see that both backends
refuse the same two things.

---

