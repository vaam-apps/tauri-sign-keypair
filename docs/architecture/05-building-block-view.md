# Building block view

## Where things live in the repo

```text
src/                    Rust plugin core
 ├── lib.rs             registration, the SignKeypairExt trait
 ├── commands.rs        the five IPC commands
 ├── models.rs          the wire vocabulary (KeyBacking, KeyProtection, …)
 ├── error.rs           SignerErrorCode + the {code, message} wire error
 ├── asn1.rs            DER ➜ P1363  (Rust copy)
 ├── b64.rs             base64url without padding (RFC 7515)
 ├── jws.rs             compact JWS assembly for Rust callers (not an IPC command)
 ├── mobile.rs          adapter to the Kotlin / Swift plugins
 └── desktop/
     ├── mod.rs         Backend trait + one-time probe/dispatch
     ├── macos.rs       Secure Enclave via Security.framework FFI
     ├── windows.rs     CNG, preferring the TPM (Platform Crypto Provider)
     ├── linux.rs       TPM 2.0 over tss-esapi; off-by-default `linux-tpm`
     │                  feature; compiles, never run against a TPM
     └── software.rs    p256, one file per key

android/…/              Kotlin: SecureKeyStore, BiometricPrompt, Wire, codec
ios/Sources/SignKeypair/ Swift: Plugin, Wire, codec
guest-js/               TypeScript API + WebCrypto fallback
darwin_tests/           standalone SwiftPM tests (symlinks to the real sources)
examples/tauri-app/     runnable demo for all targets
```
