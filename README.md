# pinopass

[![Go Reference](https://pkg.go.dev/badge/github.com/kfet/pinopass.svg)](https://pkg.go.dev/github.com/kfet/pinopass)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A deliberately narrow, **stdlib-only** WebAuthn / FIDO2 verifier for
single-relying-party web apps. It owns the two security-critical halves
of a passkey ceremony — challenge generation and response verification —
and nothing else.

## Why so narrow

Full WebAuthn libraries drag in CBOR, JWT, UUID and x/crypto. For a
self-hosted, single-user service that's a lot of dependency surface for
a feature one person uses. pinopass cuts the problem down until the
crypto fits in the standard library:

- **ES256 only** (ECDSA P-256, COSE alg `-7`). Every mainstream platform
  and roaming authenticator supports it — Touch ID, Windows Hello,
  Android, YubiKey. Verification is `ecdsa.VerifyASN1` + `crypto/sha256`.
- **Attestation `none` only.** No attestation-statement parsing, no
  certificate-chain validation. Right for non-enterprise deployments
  that don't need to vet authenticator provenance.
- **One relying party**, identified by an RP ID and an expected origin
  you supply (they can't be safely inferred).

The only "exotic" code is a ~150-line bounded CBOR reader for the two
small integer-keyed maps WebAuthn uses (the attestation-object wrapper
and the COSE key). It parses; it never trusts.

> ⚠️ WebAuthn requires a **secure context**: `https://` or `localhost`.
> Passkeys cannot be registered or used over plain `http://` on a LAN
> address.

## Install

```sh
go get github.com/kfet/pinopass
```

Requires Go 1.24+.

## Usage

```go
rp := pinopass.RelyingParty{
    ID:     "rss.example.com",
    Origin: "https://rss.example.com",
}

// --- Registration ---
ch, _ := pinopass.NewChallenge()  // stash ch in the session
// ... browser runs navigator.credentials.create({publicKey: {challenge: ch, ...}})
cred, err := rp.VerifyRegistration(ch, clientDataJSON, attestationObject)
if err != nil { /* reject */ }
// persist cred.ID, cred.PublicKey (65-byte SEC1 point), cred.SignCount

// --- Login ---
ch, _ = pinopass.NewChallenge()   // stash ch in the session
// ... browser runs navigator.credentials.get({publicKey: {challenge: ch, ...}})
newCount, err := rp.VerifyAssertion(ch, cred, clientDataJSON, authenticatorData, signature)
if err != nil { /* reject */ }
// persist newCount back onto the stored credential (clone detection)
```

Every `Verify*` call enforces the ceremony type, origin, RP-ID hash,
User-Present and User-Verified flags, the challenge, and (for assertion)
signature-counter monotonicity.

## What's *not* here

By design, the caller owns:

- Building the `navigator.credentials` option JSON and the browser JS shim.
- Storing credentials and challenges.
- HTTP endpoints and session wiring.

## Scope of trust

pinopass verifies WebAuthn responses. It does not implement attestation
verification, RS256/EdDSA, multiple RPs, or username discovery. If you
need those, use a full library such as `github.com/go-webauthn/webauthn`.

## License

MIT — see [LICENSE](./LICENSE).
