# AGENTS.md

tauri-plugin-sign-keypair: hardware-backed ES256 signing for Tauri v2. One tag
ships four languages: the Rust core (`src/`), Kotlin (`android/`), Swift
(`ios/`) and the TypeScript package (`guest-js/`). `CLAUDE.md` is a link to
this file.

## Commands

```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
npm install && npm run typecheck && npm test && npm run build
(cd darwin_tests && swift test)              # Swift codec and wire tests
node ci/docs-check.mjs                       # page length and this file's budget
cd docs && pnpm install && pnpm build        # the docs site; a dead link fails it
```

The Kotlin tests run from the example's generated Android project:
[quality requirements](docs/architecture/10-quality-requirements.md) has the commands.

## Rules

- No Markdown page over 2,400 words. The README keeps install, use and links,
  500 words at most.
- The architecture is the arc42 in `docs/architecture/`. Update the section a
  change alters in the same pull request.
- A change to the wire vocabulary changes `src/models.rs`, `src/error.rs`, `Wire.kt`,
  `Wire.swift` and `guest-js/models.ts` together; the wire-contract tests pin all three.
- Conventional Commits; CI checks the pull request title.
