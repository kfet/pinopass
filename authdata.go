package pinopass

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Authenticator-data flag bits (WebAuthn §6.1).
const (
	flagUP byte = 0x01 // User Present
	flagUV byte = 0x04 // User Verified
	flagAT byte = 0x40 // Attested credential data included
	flagED byte = 0x80 // Extension data included
)

// authDataMinLen is rpIdHash(32) + flags(1) + signCount(4).
const authDataMinLen = 37

// errAuthData is the sentinel for malformed authenticator data.
var errAuthData = errors.New("pinopass: malformed authenticator data")

// errAttestation is the sentinel for a malformed/unsupported attestation
// object.
var errAttestation = errors.New("pinopass: malformed attestation object")

// authData is the parsed form of the authenticatorData byte string. The
// credential fields are populated only when the AT flag is set (i.e. on
// registration).
type authData struct {
	rpIDHash      []byte
	flags         byte
	signCount     uint32
	credentialID  []byte
	publicKeySEC1 []byte // uncompressed SEC1 point, set only when AT is set
}

// up reports whether the User-Present flag is set.
func (a *authData) up() bool { return a.flags&flagUP != 0 }

// uv reports whether the User-Verified flag is set.
func (a *authData) uv() bool { return a.flags&flagUV != 0 }

// parseAuthData parses raw authenticator data. When the AT flag is set it
// also decodes the attested credential data (credential ID + COSE public
// key); otherwise those fields are left nil.
func parseAuthData(data []byte) (*authData, error) {
	if len(data) < authDataMinLen {
		return nil, fmt.Errorf("%w: %d bytes, need >= %d", errAuthData, len(data), authDataMinLen)
	}
	a := &authData{
		rpIDHash:  data[0:32],
		flags:     data[32],
		signCount: binary.BigEndian.Uint32(data[33:37]),
	}
	if a.flags&flagAT == 0 {
		return a, nil
	}

	// Attested credential data: aaguid(16) + credIdLen(2) + credId + COSE key.
	pos := authDataMinLen
	if len(data) < pos+18 {
		return nil, fmt.Errorf("%w: truncated attested credential data header", errAuthData)
	}
	credIDLen := int(binary.BigEndian.Uint16(data[pos+16 : pos+18]))
	pos += 18
	if credIDLen == 0 {
		return nil, fmt.Errorf("%w: zero-length credential ID", errAuthData)
	}
	if len(data) < pos+credIDLen {
		return nil, fmt.Errorf("%w: truncated credential ID", errAuthData)
	}
	a.credentialID = data[pos : pos+credIDLen]
	pos += credIDLen

	pub, _, err := parseCOSEKey(data[pos:])
	if err != nil {
		return nil, err
	}
	a.publicKeySEC1 = pub
	return a, nil
}

// parseAttestationObject decodes a CBOR attestation object, enforcing the
// "none" format, and returns the embedded raw authenticator data.
func parseAttestationObject(data []byte) ([]byte, error) {
	m, err := decodeMap(data)
	if err != nil {
		return nil, err
	}

	fmtVal, ok := m["fmt"]
	if !ok {
		return nil, fmt.Errorf("%w: missing fmt", errAttestation)
	}
	fmtStr, ok := fmtVal.(string)
	if !ok {
		return nil, fmt.Errorf("%w: fmt is not a string", errAttestation)
	}
	if fmtStr != "none" {
		return nil, fmt.Errorf("%w: unsupported attestation format %q (only \"none\")", errAttestation, fmtStr)
	}

	adVal, ok := m["authData"]
	if !ok {
		return nil, fmt.Errorf("%w: missing authData", errAttestation)
	}
	ad, ok := adVal.([]byte)
	if !ok {
		return nil, fmt.Errorf("%w: authData is not a byte string", errAttestation)
	}
	return ad, nil
}
