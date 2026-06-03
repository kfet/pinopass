// Package pinopass is a deliberately narrow, stdlib-only WebAuthn / FIDO2
// verifier for single-relying-party, single-user web applications.
//
// Scope, by design:
//
//   - Algorithm: ES256 only (ECDSA over NIST P-256, COSE alg -7). Every
//     mainstream platform and roaming authenticator supports it
//     (Touch ID, Windows Hello, Android, YubiKey), so restricting to it
//     keeps the verifier to crypto/ecdsa + crypto/sha256 with no
//     third-party dependencies.
//   - Attestation: "none" only. pinopass does not verify attestation
//     statements or certificate chains — appropriate for self-hosted,
//     non-enterprise deployments where authenticator provenance is not
//     a requirement.
//   - One relying party, identified by an RP ID and an expected origin,
//     both supplied by the caller (they cannot be safely inferred).
//
// The library owns the two security-critical halves of a WebAuthn
// ceremony — challenge generation and response verification — and
// nothing else. Building the navigator.credentials option JSON, storing
// credentials, and wiring HTTP endpoints belong to the caller.
//
// Typical flow:
//
//	rp := pinopass.RelyingParty{ID: "rss.example.com", Origin: "https://rss.example.com"}
//
//	// Registration
//	ch, _ := pinopass.NewChallenge()      // stash ch in the session
//	cred, err := rp.VerifyRegistration(ch, clientDataJSON, attestationObject)
//	// persist cred.ID, cred.PublicKey, cred.SignCount
//
//	// Login
//	ch, _ := pinopass.NewChallenge()      // stash ch in the session
//	newCount, err := rp.VerifyAssertion(ch, cred, clientDataJSON, authenticatorData, signature)
//	// on success, persist newCount back onto the stored credential
//
// Public API:
//
//   - RelyingParty            — {ID, Origin}; carries VerifyRegistration / VerifyAssertion
//   - Credential              — {ID, PublicKey (SEC1 uncompressed point), SignCount}
//   - NewChallenge            — 32 bytes from crypto/rand
//   - RelyingParty.VerifyRegistration
//   - RelyingParty.VerifyAssertion
//
// Every Verify* method enforces User-Present and User-Verified flags,
// the RP-ID hash, the ceremony type, the origin, and the challenge.
package pinopass

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
)

// RelyingParty identifies the web application a credential is scoped to.
//
//   - ID is the WebAuthn RP ID — a registrable domain suffix of the
//     origin (e.g. "rss.example.com" or "example.com"). Its SHA-256 must
//     match the rpIdHash in every authenticator response.
//   - Origin is the exact origin the browser reports in clientDataJSON
//     (scheme + host + optional port, e.g. "https://rss.example.com").
type RelyingParty struct {
	ID     string
	Origin string
}

// Credential is a registered public-key credential in storable form.
// PublicKey holds the ES256 key as an uncompressed SEC1 point
// (0x04 || X || Y, 65 bytes), which round-trips cleanly through base64
// for on-disk persistence. SignCount is the last signature counter seen
// from the authenticator; persist the value returned by VerifyAssertion
// after each successful login.
type Credential struct {
	ID        []byte
	PublicKey []byte
	SignCount uint32
}

// ErrVerification is the sentinel returned when a response is well-formed
// but fails a security check (flags, RP-ID hash, sign-counter regression,
// or signature). Parse/format failures wrap the more specific sentinels
// (errCBOR, errAuthData, errAttestation, errClientData, errUnsupportedKey).
var ErrVerification = errors.New("pinopass: verification failed")

// VerifyRegistration validates a navigator.credentials.create() response
// ("webauthn.create" ceremony) against the challenge that was issued for
// it, and returns the credential to persist.
//
// challenge is the exact byte slice returned by NewChallenge for this
// ceremony. clientDataJSON and attestationObject are the corresponding
// fields of the AuthenticatorAttestationResponse.
func (rp RelyingParty) VerifyRegistration(challenge, clientDataJSON, attestationObject []byte) (Credential, error) {
	if err := verifyClientData(clientDataJSON, "webauthn.create", rp, challenge); err != nil {
		return Credential{}, err
	}

	rawAuthData, err := parseAttestationObject(attestationObject)
	if err != nil {
		return Credential{}, err
	}
	ad, err := parseAuthData(rawAuthData)
	if err != nil {
		return Credential{}, err
	}
	if ad.publicKeySEC1 == nil {
		return Credential{}, fmt.Errorf("%w: registration response carried no attested credential data", ErrVerification)
	}
	if err := rp.checkCommon(ad); err != nil {
		return Credential{}, err
	}

	id := make([]byte, len(ad.credentialID))
	copy(id, ad.credentialID)
	pub := make([]byte, len(ad.publicKeySEC1))
	copy(pub, ad.publicKeySEC1)
	return Credential{ID: id, PublicKey: pub, SignCount: ad.signCount}, nil
}

// VerifyAssertion validates a navigator.credentials.get() response
// ("webauthn.get" ceremony) for a previously registered credential and
// returns the authenticator's new signature counter, which the caller
// must persist back onto the stored credential.
//
// challenge is the exact byte slice returned by NewChallenge for this
// login. clientDataJSON, authenticatorData, and signature are the
// corresponding fields of the AuthenticatorAssertionResponse.
//
// The caller must select cred by matching the assertion's credential ID
// (response.rawId) against stored credentials before calling this; the
// signature is only ever checked against the cred passed in.
func (rp RelyingParty) VerifyAssertion(challenge []byte, cred Credential, clientDataJSON, authenticatorData, signature []byte) (uint32, error) {
	if err := verifyClientData(clientDataJSON, "webauthn.get", rp, challenge); err != nil {
		return 0, err
	}

	ad, err := parseAuthData(authenticatorData)
	if err != nil {
		return 0, err
	}
	if err := rp.checkCommon(ad); err != nil {
		return 0, err
	}

	// Signature-counter clone detection. A counter of 0 on both sides
	// means the authenticator does not implement a counter; only enforce
	// strict monotonicity once a non-zero counter has been observed.
	if ad.signCount != 0 || cred.SignCount != 0 {
		if ad.signCount <= cred.SignCount {
			return 0, fmt.Errorf("%w: sign counter did not increase (%d <= %d), possible cloned authenticator", ErrVerification, ad.signCount, cred.SignCount)
		}
	}

	pub, err := parsePublicKey(cred.PublicKey)
	if err != nil {
		return 0, err
	}

	// Signed data is authenticatorData || SHA-256(clientDataJSON);
	// ECDSA then signs the SHA-256 of that concatenation.
	cdHash := sha256.Sum256(clientDataJSON)
	signed := make([]byte, 0, len(authenticatorData)+len(cdHash))
	signed = append(signed, authenticatorData...)
	signed = append(signed, cdHash[:]...)
	digest := sha256.Sum256(signed)

	if !ecdsa.VerifyASN1(pub, digest[:], signature) {
		return 0, fmt.Errorf("%w: bad assertion signature", ErrVerification)
	}
	return ad.signCount, nil
}

// checkCommon enforces the checks shared by both ceremonies: RP-ID hash,
// User-Present, and User-Verified.
func (rp RelyingParty) checkCommon(ad *authData) error {
	wantHash := sha256.Sum256([]byte(rp.ID))
	if !bytes.Equal(ad.rpIDHash, wantHash[:]) {
		return fmt.Errorf("%w: RP ID hash mismatch", ErrVerification)
	}
	if !ad.up() {
		return fmt.Errorf("%w: user-present flag not set", ErrVerification)
	}
	if !ad.uv() {
		return fmt.Errorf("%w: user-verified flag not set", ErrVerification)
	}
	return nil
}

// parsePublicKey decodes a stored uncompressed SEC1 P-256 point into an
// ECDSA public key, re-validating that it lies on the curve.
func parsePublicKey(sec1 []byte) (*ecdsa.PublicKey, error) {
	if _, err := ecdh.P256().NewPublicKey(sec1); err != nil {
		return nil, fmt.Errorf("%w: invalid stored public key: %v", ErrVerification, err)
	}
	// NewPublicKey guarantees sec1 is 0x04 || X(32) || Y(32).
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(sec1[1:33]),
		Y:     new(big.Int).SetBytes(sec1[33:65]),
	}, nil
}
