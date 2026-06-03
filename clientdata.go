package pinopass

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// errClientData is the sentinel for a malformed or mismatched
// clientDataJSON.
var errClientData = errors.New("pinopass: invalid client data")

// clientData mirrors the fields of clientDataJSON that pinopass checks.
// Unknown fields are ignored.
type clientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

// verifyClientData parses and validates clientDataJSON against the
// expected ceremony type, relying-party origin, and challenge. The
// challenge in clientDataJSON is base64url-encoded without padding
// (WebAuthn §5.8.1).
func verifyClientData(raw []byte, expectedType string, rp RelyingParty, challenge []byte) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("%w: %v", errClientData, err)
	}
	if cd.Type != expectedType {
		return fmt.Errorf("%w: type %q, want %q", errClientData, cd.Type, expectedType)
	}
	if cd.Origin != rp.Origin {
		return fmt.Errorf("%w: origin %q, want %q", errClientData, cd.Origin, rp.Origin)
	}
	got, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil {
		return fmt.Errorf("%w: challenge not base64url: %v", errClientData, err)
	}
	if !bytes.Equal(got, challenge) {
		return fmt.Errorf("%w: challenge mismatch", errClientData)
	}
	return nil
}
