# Context and scope

The plugin runs inside one Tauri v2 app. It talks to the platform's key store,
and the app sends what it signs to the app's own backend.

```mermaid
flowchart LR
  dev["App developer<br/>[Person]<br/>Enrols the device, signs requests"]
  app["Tauri v2 app<br/>[Software system]<br/>WebView and Rust, with the plugin"]
  ks["Platform key store<br/>[External system]<br/>AndroidKeyStore, Secure Enclave, CNG, WebCrypto"]
  be["The app's backend<br/>[External system]<br/>Holds the public keys, verifies signatures"]
  dev -->|Calls generateDeviceKeys and signCompactJws| app
  app -->|Creates keys, asks for signatures| ks
  app -->|Sends public keys at enrolment, then signed requests| be
```

## What crosses each boundary

| Boundary                            | What crosses it                                                                     | Source                                                                                |
| ----------------------------------- | ----------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| WebView to Rust, over the Tauri IPC | Five commands; bytes as unpadded base64url, because the IPC carries JSON            | [Solution strategy](./04-solution-strategy.md), [How it works](../02-how-it-works.md) |
| Rust to the key store               | A signing request; a signature and the public half come back, never the private key | [Platform support](../platform-support.md)                                            |
| App to its backend                  | The public key as a JWK at enrolment, then a compact JWS on each request            | [Getting started](../getting-started.md)                                              |

## Out of scope

Attestation: the backend cannot verify `hardwareBacked`. See
[what `hardwareBacked` does not tell you](../keys.md#what-hardwarebacked-does-not-tell-you).
