package pinopass

import (
	"errors"
	"testing"
)

func TestVerifyClientData(t *testing.T) {
	rp := testRP()
	ch := []byte("challenge-bytes-here")

	t.Run("valid", func(t *testing.T) {
		cd := clientDataJSON(t, "webauthn.get", testOrigin, ch)
		if err := verifyClientData(cd, "webauthn.get", rp, ch); err != nil {
			t.Fatalf("valid: %v", err)
		}
	})
	t.Run("not json", func(t *testing.T) {
		if err := verifyClientData([]byte("{"), "webauthn.get", rp, ch); !errors.Is(err, errClientData) {
			t.Fatalf("want errClientData, got %v", err)
		}
	})
	t.Run("wrong type", func(t *testing.T) {
		cd := clientDataJSON(t, "webauthn.create", testOrigin, ch)
		if err := verifyClientData(cd, "webauthn.get", rp, ch); !errors.Is(err, errClientData) {
			t.Fatalf("want errClientData, got %v", err)
		}
	})
	t.Run("wrong origin", func(t *testing.T) {
		cd := clientDataJSON(t, "webauthn.get", "https://evil.example.com", ch)
		if err := verifyClientData(cd, "webauthn.get", rp, ch); !errors.Is(err, errClientData) {
			t.Fatalf("want errClientData, got %v", err)
		}
	})
	t.Run("challenge not base64url", func(t *testing.T) {
		raw := []byte(`{"type":"webauthn.get","origin":"` + testOrigin + `","challenge":"!!!not base64!!!"}`)
		if err := verifyClientData(raw, "webauthn.get", rp, ch); !errors.Is(err, errClientData) {
			t.Fatalf("want errClientData, got %v", err)
		}
	})
	t.Run("challenge mismatch", func(t *testing.T) {
		cd := clientDataJSON(t, "webauthn.get", testOrigin, []byte("different"))
		if err := verifyClientData(cd, "webauthn.get", rp, ch); !errors.Is(err, errClientData) {
			t.Fatalf("want errClientData, got %v", err)
		}
	})
}
