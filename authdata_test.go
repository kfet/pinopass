package pinopass

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
)

// rawAD builds rpIdHash+flags+signCount and appends extra bytes verbatim.
func rawAD(flags byte, extra []byte) []byte {
	h := sha256.Sum256([]byte(testRPID))
	out := append([]byte{}, h[:]...)
	out = append(out, flags)
	out = append(out, 0, 0, 0, 0) // signCount
	return append(out, extra...)
}

func TestParseAuthDataErrors(t *testing.T) {
	t.Run("too short", func(t *testing.T) {
		if _, err := parseAuthData([]byte{0x00}); !errors.Is(err, errAuthData) {
			t.Fatalf("want errAuthData, got %v", err)
		}
	})
	t.Run("at set but truncated header", func(t *testing.T) {
		if _, err := parseAuthData(rawAD(flagAT, nil)); !errors.Is(err, errAuthData) {
			t.Fatalf("want errAuthData, got %v", err)
		}
	})
	t.Run("zero-length cred id", func(t *testing.T) {
		extra := append(make([]byte, 16), 0, 0) // aaguid + credIdLen=0
		if _, err := parseAuthData(rawAD(flagAT, extra)); !errors.Is(err, errAuthData) {
			t.Fatalf("want errAuthData, got %v", err)
		}
	})
	t.Run("truncated cred id", func(t *testing.T) {
		extra := make([]byte, 18)
		binary.BigEndian.PutUint16(extra[16:], 10) // claims 10, has none
		if _, err := parseAuthData(rawAD(flagAT, extra)); !errors.Is(err, errAuthData) {
			t.Fatalf("want errAuthData, got %v", err)
		}
	})
	t.Run("bad cose key", func(t *testing.T) {
		extra := make([]byte, 18)
		binary.BigEndian.PutUint16(extra[16:], 2)
		extra = append(extra, 0xaa, 0xbb) // credID
		extra = append(extra, 0x18)       // truncated CBOR
		if _, err := parseAuthData(rawAD(flagAT, extra)); !errors.Is(err, errCBOR) {
			t.Fatalf("want errCBOR, got %v", err)
		}
	})
}

func TestParseAttestationObjectErrors(t *testing.T) {
	validAD := encBytes([]byte("x"))
	t.Run("bad cbor", func(t *testing.T) {
		if _, err := parseAttestationObject([]byte{0xff}); !errors.Is(err, errCBOR) {
			t.Fatalf("want errCBOR, got %v", err)
		}
	})
	t.Run("missing fmt", func(t *testing.T) {
		m := encMap([][2][]byte{{encText("authData"), validAD}})
		if _, err := parseAttestationObject(m); !errors.Is(err, errAttestation) {
			t.Fatalf("want errAttestation, got %v", err)
		}
	})
	t.Run("fmt not string", func(t *testing.T) {
		m := encMap([][2][]byte{{encText("fmt"), encUint(1)}})
		if _, err := parseAttestationObject(m); !errors.Is(err, errAttestation) {
			t.Fatalf("want errAttestation, got %v", err)
		}
	})
	t.Run("unsupported fmt", func(t *testing.T) {
		m := encMap([][2][]byte{{encText("fmt"), encText("packed")}})
		if _, err := parseAttestationObject(m); !errors.Is(err, errAttestation) {
			t.Fatalf("want errAttestation, got %v", err)
		}
	})
	t.Run("missing authData", func(t *testing.T) {
		m := encMap([][2][]byte{{encText("fmt"), encText("none")}})
		if _, err := parseAttestationObject(m); !errors.Is(err, errAttestation) {
			t.Fatalf("want errAttestation, got %v", err)
		}
	})
	t.Run("authData not bytes", func(t *testing.T) {
		m := encMap([][2][]byte{
			{encText("fmt"), encText("none")},
			{encText("authData"), encUint(5)},
		})
		if _, err := parseAttestationObject(m); !errors.Is(err, errAttestation) {
			t.Fatalf("want errAttestation, got %v", err)
		}
	})
}
