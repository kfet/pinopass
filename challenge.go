package pinopass

import (
	"crypto/rand"
	"fmt"
	"io"
)

// ChallengeLength is the size, in bytes, of a generated challenge. 32
// bytes (256 bits) comfortably exceeds the WebAuthn-recommended minimum
// of 16.
const ChallengeLength = 32

// randReader is the entropy source for NewChallenge. It is a package
// variable solely so tests can substitute a failing reader; production
// code never reassigns it.
var randReader io.Reader = rand.Reader

// NewChallenge returns ChallengeLength cryptographically-random bytes for
// use as a WebAuthn challenge. Issue one per ceremony, stash it in the
// session, and pass the same bytes to VerifyRegistration / VerifyAssertion.
func NewChallenge() ([]byte, error) {
	b := make([]byte, ChallengeLength)
	if _, err := io.ReadFull(randReader, b); err != nil {
		return nil, fmt.Errorf("pinopass: read random: %w", err)
	}
	return b, nil
}
