package pinopass

import (
	"crypto/ecdh"
	"errors"
	"fmt"
)

// COSE_Key label/value constants (RFC 8152 / RFC 9053) for the only
// algorithm pinopass supports: ES256 over NIST P-256.
const (
	coseKeyKty   = 1  // key type label
	coseKeyAlg   = 3  // algorithm label
	coseKeyCrvEC = -1 // EC2 curve label
	coseKeyXEC   = -2 // EC2 x-coordinate label
	coseKeyYEC   = -3 // EC2 y-coordinate label

	coseKtyEC2   = 2  // EC2 key type
	coseAlgES256 = -7 // ECDSA w/ SHA-256
	coseCrvP256  = 1  // NIST P-256
)

// errUnsupportedKey is returned for any credential public key that is not
// an ES256 / P-256 EC2 key, or whose point is not on the curve.
var errUnsupportedKey = errors.New("pinopass: unsupported credential public key (only ES256/P-256 is accepted)")

// parseCOSEKey decodes a COSE_Key CBOR map at the start of data, enforces
// ES256/P-256, validates the point lies on the curve, and returns the key
// as an uncompressed SEC1 point (0x04 || X || Y, 65 bytes) together with
// the number of CBOR bytes the key occupied.
func parseCOSEKey(data []byte) (sec1 []byte, consumed int, err error) {
	m, n, err := decodeMapPrefix(data)
	if err != nil {
		return nil, 0, err
	}

	kty, err := coseInt(m, coseKeyKty)
	if err != nil {
		return nil, 0, err
	}
	alg, err := coseInt(m, coseKeyAlg)
	if err != nil {
		return nil, 0, err
	}
	crv, err := coseInt(m, coseKeyCrvEC)
	if err != nil {
		return nil, 0, err
	}
	if kty != coseKtyEC2 || alg != coseAlgES256 || crv != coseCrvP256 {
		return nil, 0, fmt.Errorf("%w: kty=%d alg=%d crv=%d", errUnsupportedKey, kty, alg, crv)
	}

	x, err := coseCoord(m, coseKeyXEC)
	if err != nil {
		return nil, 0, err
	}
	y, err := coseCoord(m, coseKeyYEC)
	if err != nil {
		return nil, 0, err
	}

	// Uncompressed SEC1 encoding: 0x04 || X || Y. Validate it lies on
	// P-256 via the ecdh API (no deprecated elliptic.IsOnCurve).
	out := make([]byte, 0, 1+len(x)+len(y))
	out = append(out, 0x04)
	out = append(out, x...)
	out = append(out, y...)
	if _, err := ecdh.P256().NewPublicKey(out); err != nil {
		return nil, 0, fmt.Errorf("%w: point not on P-256: %v", errUnsupportedKey, err)
	}
	return out, n, nil
}

// coseInt fetches an integer-labelled value that must itself be an int.
func coseInt(m map[interface{}]interface{}, label int64) (int64, error) {
	v, ok := m[label]
	if !ok {
		return 0, fmt.Errorf("%w: missing COSE label %d", errUnsupportedKey, label)
	}
	n, ok := v.(int64)
	if !ok {
		return 0, fmt.Errorf("%w: COSE label %d is not an integer", errUnsupportedKey, label)
	}
	return n, nil
}

// coseCoord fetches a byte-string coordinate and enforces the 32-byte
// P-256 field-element width.
func coseCoord(m map[interface{}]interface{}, label int64) ([]byte, error) {
	v, ok := m[label]
	if !ok {
		return nil, fmt.Errorf("%w: missing COSE label %d", errUnsupportedKey, label)
	}
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("%w: COSE label %d is not a byte string", errUnsupportedKey, label)
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("%w: coordinate %d is %d bytes, want 32", errUnsupportedKey, label, len(b))
	}
	return b, nil
}
