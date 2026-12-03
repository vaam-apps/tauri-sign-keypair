# Introduction and goals

## Why this exists

A device-bound authentication scheme needs to sign requests with a key that is
provably tied to one device. The common approach — generate an EC key pair in
JavaScript (or in Rust) and put it in storage — has two weaknesses this plugin
exists to remove.

### 1. The key stops being extractable

An in-process signer has to pull the raw private scalar into memory on every
signature, because that is the only place it can compute with it. For a
device-bound credential that is the wrong posture: anything that can read the
process — a debugger, a heap dump, a memory-disclosure bug, a compromised
dependency running in the WebView — sees the credential.

With this plugin there is nothing to read. The keystore hands back an opaque
handle whose `getEncoded()` is `null` on Android, and the signature is computed
by the secure element on both mobile platforms.

This is proven, not asserted — see [Verification](./10-quality-requirements.md).

### 2. Signing is off the UI thread and out of JavaScript

A request-signing key is asked to sign on every authenticated call, including
from background timers and polling loops. Doing that arithmetic in the WebView
costs the same thread that paints the UI. Moving signing into the platform's own
keystore lets the secure element — or, on a real TEE/StrongBox device, dedicated
silicon — do that work instead.

No benchmark is claimed here: the number depends heavily on the device, the
build, and whether the platform is running on real hardware or an emulator with
a software keymaster. Moving the arithmetic out of JavaScript is the right
direction on any device where it matters.

### Existing devices

A hardware key **cannot be imported** — it must be generated inside the element,
which means a new public key, which means re-enrolment. This plugin therefore
does not and cannot silently upgrade an already-enrolled device. See
[`MIGRATION.md`](../../MIGRATION.md).

## Origin

Ported from
[`vaam-apps/flutter-sign-keypair`](https://github.com/vaam-apps/flutter-sign-keypair),
which is itself a fork of
[`webank_secure_signer`](https://github.com/ADORSYS-GIS/webank-mobile/tree/master/packages/webank_secure_signer),
licensed MIT. The Kotlin and Swift keystore code is a direct port; the Rust,
TypeScript and WebCrypto sides are new. Fixes do not flow automatically between
these projects.
