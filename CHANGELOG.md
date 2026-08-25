# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/), and this
project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- **Minimum Go raised from 1.21 to 1.24** (`go` directive in go.mod, CI
  matrix floor, README/AGENTS). No API or behaviour change; required to
  pin the coverage-gate tool via a go.mod `tool` directive.

## [0.1.0] - 2026-06-03

Initial release: a stdlib-only WebAuthn / FIDO2 verifier scoped to
single-relying-party, single-user web apps.

### Added

- `RelyingParty{ID, Origin}` with `VerifyRegistration` and
  `VerifyAssertion` covering the two security-critical halves of a
  passkey ceremony.
- `NewChallenge` — 32 bytes of CSPRNG output.
- `Credential{ID, PublicKey, SignCount}` in storable form (public key as
  a 65-byte uncompressed SEC1 point).
- Minimal bounded CBOR decoder, COSE_Key → P-256 key parsing, and
  authenticatorData / attestationObject / clientDataJSON validation.
- `ErrVerification` sentinel for security-check failures.

### Scope (intentional limits)

- ES256 (ECDSA P-256) only; attestation format `none` only; single RP.
- Enforces ceremony type, origin, RP-ID hash, User-Present and
  User-Verified flags, challenge match, and sign-counter monotonicity.

[Unreleased]: https://github.com/kfet/pinopass/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/kfet/pinopass/releases/tag/v0.1.0
