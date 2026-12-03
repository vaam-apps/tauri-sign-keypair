# Keys and backing

## The two-key model, and why the split exists

`generateDeviceKeys()` creates two keys, not one:

- **`ambient`** — no user-presence binding. Never prompts. Meant to be signed
  with on every request, including from a background interceptor or a polling
  timer, where there is no opportunity to show a prompt at all.
- **`user_present`** — bound to a live biometric or the device credential.
  Prompts on every use. Meant for the operations that justify interrupting the
  user: a high-value transfer, a security-sensitive change, anything where you
  want cryptographic proof a human was present, not just that the app was
  running.

The reason for two keys instead of one is not that biometrics are hard to wire
up — it is that a single key cannot correctly serve both populations of request.
Requiring user presence on every signature means prompting on every background
poll, in a context where no UI is available to show a prompt. Not requiring it
at all means a compromised or automated process in the app can sign a sensitive
operation exactly as easily as a routine one. A backend that wants to require
the stronger key for a sensitive endpoint needs that key to actually mean
something — which is what the split buys: in-process code can still *use* the
ambient key (a secure element signs whatever it is asked to), but it cannot
produce a signature from the user-present key without a human authenticating.

`generateDeviceKeys()` creates both as one unit and rolls the ambient key back
if the user-present one cannot be created — so a device is never left holding a
key your backend has never seen. A *pre-existing* ambient key is never rolled
back this way, since deleting a device's already-registered identity because a
later upgrade failed would turn a failed enrolment into a lockout.

The flag that makes a re-enrolled biometric not silently inherit the old key's
authority — `setInvalidatedByBiometricEnrollment` on Android,
`.biometryCurrentSet` on iOS — is carried by the **user-present key alone**.
Losing that flag would mean anyone who can add a new fingerprint to the device
gains the authority that key represents. Carrying it only on that key also means
a fresh biometric enrolment invalidates only the prompting key, not the whole
device: the ambient key is untouched, so the device can still authenticate
itself while the user-present key is regenerated and re-registered.

Both platforms also accept the device credential (passcode / screen lock)
alongside biometrics for the user-present key, because a meaningful share of
real hardware has no working biometric sensor. That does not weaken the
biometric-invalidation property: both platforms require the *existing*
credential before they will accept a newly enrolled biometric, so an attacker
who can add a fingerprint already holds what the device-credential branch would
have asked for anyway.

## Key backing, and why unknown maps down to software

`KeyBacking` is ordered by decreasing assurance: `strongbox`, `secure_enclave`
and `tee` (all non-extractable, hardware-isolated), then `keychain`
(OS-protected but not secure-element-held, so in principle exportable), then
`software` (the scalar is reachable from process memory).

Every place a backing tag crosses the IPC and is parsed back into an enum, an
unrecognised tag becomes `software` rather than throwing or guessing something
stronger. That direction is deliberate and load-bearing: **under-reporting
strength is safe, over-reporting is a false security claim.** If a newer native
build reports a backing level the Rust or TypeScript side has never heard of,
falling back to `software` means a caller that checks `hardwareBacked` gets a
conservative answer instead of a wrong one.

`KeyProtection` has the opposite rule on purpose: an unrecognised protection tag
has **no safe default** and fails to parse. Guessing `ambient` for a caller that
asked for the prompting key would hand back a key that signs silently; guessing
`user_present` would make a background signer start prompting on every poll.
Neither wrong guess is safe, so there is no default — a mismatched version
pairing fails loudly at the call instead of producing a key with the wrong
policy baked in.

### What `hardwareBacked` does *not* tell you

It is the **device's own report**. Nothing in this plugin lets your backend
verify it: a modified app can claim `hardwareBacked: true` over a key in a text
file, and the server has no way to tell. Closing that needs *attestation* — a
certificate the silicon vendor signed — and this plugin does not implement any.

That is the largest open gap in the design, and it is not uniform across
platforms: Android offers real key attestation, iOS only attests a *different*
key that you then have to bind to this one, and macOS offers nothing at all.
[`docs/08-attestation.md`](08-attestation.md) sets out what each platform
can and cannot prove, and what the API would have to look like.

Until then, treat `hardwareBacked` as a useful signal for logging and risk
scoring — not as something to gate a high-value operation on by itself.
