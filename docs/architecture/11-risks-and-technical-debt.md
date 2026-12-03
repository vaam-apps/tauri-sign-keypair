# Risks and technical debt

| Risk | Impact | What holds it today | Source |
| --- | --- | --- | --- |
| No attestation: `hardwareBacked` is the device's own report | A modified app can claim hardware backing over a key in a file | Treat `hardwareBacked` as a signal for logging and risk scoring, not as a gate | [Keys and backing](../keys.md#what-hardwarebacked-does-not-tell-you) |
| The Windows backend is type-checked only | A bug shows first on a user's machine | No Windows machine was available | [Platform support](../platform-support.md) |
| The Linux TPM path compiles in CI and has never run | The same | Off by default, behind the `linux-tpm` feature | [Linux TPM](../07-linux-tpm.md) |
| The macOS Secure Enclave path is not exercised on real hardware | The same | Without the entitlement, the plugin falls back to `software` and says so | [Platform support](../platform-support.md) |
| An emulator cannot prove hardware backing | An emulator run is read as evidence of hardware backing | The residency assertion is skipped on an emulator, not passed | [Quality requirements](./10-quality-requirements.md) |
