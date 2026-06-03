# AGENTS.md

Guidance for AI agents working on `pinopass`.

## Scope

`pinopass` is a **small, focused** stdlib-only WebAuthn / FIDO2 verifier
for single-relying-party web apps. It does exactly two security-critical
things and nothing else:

- Challenge generation — `NewChallenge` (`challenge.go`)
- Response verification — `RelyingParty.VerifyRegistration` /
  `RelyingParty.VerifyAssertion` (`pinopass.go`)

Internals, each in its own file:

- Minimal CBOR decoder (`cbor.go`) — definite-length ints/strings/
  arrays/maps only; rejects everything else.
- COSE_Key → SEC1 public key (`cose.go`) — ES256/P-256 only.
- authenticatorData + attestationObject parsing (`authdata.go`).
- clientDataJSON checks (`clientdata.go`).

The package comment in `pinopass.go` is the source of truth for the
public API surface; keep it in sync.

## Hard design boundaries — do NOT widen without asking

- **ES256 only** (ECDSA P-256, COSE alg `-7`). No RS256, no EdDSA.
- **Attestation `none` only.** No attestation-statement or cert-chain
  verification.
- **One relying party**, RP ID + origin supplied by the caller.
- The caller owns option-JSON assembly, the browser JS shim, credential
  storage, and HTTP wiring. Do not add them here.

## Constraints

- **Stdlib only.** No third-party deps. Ever. If you reach for one, stop
  and ask first. (The whole point of this library is to avoid the
  WebAuthn dependency tree.)
- **Go 1.21+.** `crypto/ecdh` is used for on-curve validation.
- **No global state.** `randReader` is a package var solely so tests can
  inject a failing entropy source; production never reassigns it.
- The CBOR reader must never panic on hostile input — every read is
  bounds-checked and every unsupported construct is a hard error.

## Workflow

- `make all` runs gofmt + vet + staticcheck + race tests with a **100%
  coverage gate** (via covgate, `_must.go` excluded). Must pass before
  any commit. Do not weaken the gate.
- Tests synthesise real WebAuthn fixtures with a test-only CBOR encoder
  (`fixtures_test.go`) and sign real assertions — no mocking of crypto.
- Add a `## [Unreleased]` entry in `CHANGELOG.md` for any user-visible
  change; update `README.md` and the `pinopass.go` package doc when the
  public API changes.

## Public API

Anything exported is API. Treat it as semver-stable from v0.1.0 onward.
Signature changes need a major bump.
