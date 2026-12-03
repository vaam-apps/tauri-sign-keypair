# Solution strategy

## Design notes

### Why bytes cross the IPC as base64url

The Tauri IPC carries JSON. A `Uint8Array` serializes as an array of numbers,
which roughly triples a signing input for no gain, so `sign` takes and returns
unpadded base64url. `guest-js/base64url.ts` is the only place that encoding is
implemented on the frontend. Its chunked encoder exists because
`String.fromCharCode(...bytes)` overflows the call stack on a payload the caller
chose the size of.

### Why every command is `async` on the Rust side

`sign` for a user-present key blocks until BiometricPrompt resolves, and
BiometricPrompt needs the Android main thread to draw itself. A synchronous
Tauri command runs on that thread, so it would deadlock on the prompt it is
waiting for.

### Why the codec has no Tauri import

`EcdsaSignatureCodec` (Swift) and `EcdsaSignatureCodec` (Kotlin) are free of any
Tauri, Security-framework or Android import. That is precisely so they can be
tested without a simulator, a device or a running app. Getting DER→P1363 wrong
is silent *and* intermittent. The signature is valid ECDSA, and the failure
surfaces as an unexplained rejection, roughly 1 time in 256. So these are the
two files that most need a fast, unconditional test.
