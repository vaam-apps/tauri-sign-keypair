# tauri-plugin-sign-keypair

Hardware-backed ECDSA P-256 (ES256) signing for device-bound authentication in
Tauri v2 apps. The private key is generated **inside** AndroidKeyStore or the
Apple Secure Enclave and never leaves it. Signing happens in the secure element;
the raw private scalar never enters the WebView, the Rust process, or app
memory. It is for apps whose backend must know that a request came from one
device.

## Install

Pin the tag. This plugin is not on crates.io or npm, deliberately: four
languages ship from one tag, and publishing only the Rust and JS halves would
let the native sides drift out of step with them.

```bash
cargo add tauri-plugin-sign-keypair --git https://github.com/vaam-apps/tauri-sign-keypair --tag v0.2.0
npm install github:vaam-apps/tauri-sign-keypair#v0.2.0
```

Register `tauri_plugin_sign_keypair::init()` on the Tauri builder, and grant
`sign-keypair:default` in a capability. The
[getting started guide](docs/getting-started.md) has each step and the platform
setup.

## Use it

```ts
import { SignKeypair } from 'tauri-plugin-sign-keypair-api'

const signer = new SignKeypair()

// Once, at enrolment: an ambient key and a user-present key, or neither.
const keys = await signer.generateDeviceKeys()

// On every authenticated request: the ambient key, which never prompts.
const jws = await signer.signCompactJws({ timestamp_ms: Date.now(), path: '/v1/me' })
```

## How it works

- [Architecture](docs/architecture/README.md): the arc42 of the plugin.
- [The explainer](docs/README.md): device keys, secure elements and JWS, for
  someone new to them, with diagrams.
- [Platform support](docs/platform-support.md) and
  [keys and backing](docs/keys.md): what each target gives you, and why there
  are two keys.
- [Migrating existing devices](MIGRATION.md): a hardware key cannot be imported.

The same pages are published as a site at
[vaam-apps.github.io/tauri-sign-keypair](https://vaam-apps.github.io/tauri-sign-keypair/).

## Contributing · Security · License

[Example app](examples/tauri-app/README.md) ·
[How the tests run](docs/05-verification.md) · [License](LICENSE) (MIT)
