package pinopass

import (
	"bytes"
	"crypto/ecdsa"
	"errors"
	"testing"
)

// register runs a full registration ceremony and returns the credential.
func register(t *testing.T, priv *ecdsa.PrivateKey, credID []byte, signCount uint32) (RelyingParty, []byte, Credential) {
	t.Helper()
	rp := testRP()
	ch, err := NewChallenge()
	if err != nil {
		t.Fatalf("NewChallenge: %v", err)
	}
	cose := coseKeyES256(&priv.PublicKey)
	ad := buildAuthData(testRPID, flagsUPUV, signCount, credID, cose)
	att := attestationNone(ad)
	cd := clientDataJSON(t, "webauthn.create", testOrigin, ch)
	cred, err := rp.VerifyRegistration(ch, cd, att)
	if err != nil {
		t.Fatalf("VerifyRegistration: %v", err)
	}
	return rp, ch, cred
}

func TestRegisterThenLogin(t *testing.T) {
	priv := newKey(t)
	credID := []byte("credential-id-123")
	rp, _, cred := register(t, priv, credID, 5)

	if !bytes.Equal(cred.ID, credID) {
		t.Fatalf("credID mismatch: %x", cred.ID)
	}
	if cred.SignCount != 5 {
		t.Fatalf("signCount = %d, want 5", cred.SignCount)
	}
	// Public key must be a valid SEC1 point.
	if len(cred.PublicKey) != 65 || cred.PublicKey[0] != 0x04 {
		t.Fatalf("bad SEC1 public key: %x", cred.PublicKey)
	}

	// Login with an increased sign counter.
	ch, _ := NewChallenge()
	ad := buildAuthData(testRPID, flagsUPUV, 6, nil, nil)
	cd := clientDataJSON(t, "webauthn.get", testOrigin, ch)
	sig := signAssertion(t, priv, ad, cd)
	got, err := rp.VerifyAssertion(ch, cred, cd, ad, sig)
	if err != nil {
		t.Fatalf("VerifyAssertion: %v", err)
	}
	if got != 6 {
		t.Fatalf("new signCount = %d, want 6", got)
	}
}

func TestLoginZeroCounterAccepted(t *testing.T) {
	priv := newKey(t)
	rp, _, cred := register(t, priv, []byte("id"), 0)
	ch, _ := NewChallenge()
	ad := buildAuthData(testRPID, flagsUPUV, 0, nil, nil)
	cd := clientDataJSON(t, "webauthn.get", testOrigin, ch)
	sig := signAssertion(t, priv, ad, cd)
	if _, err := rp.VerifyAssertion(ch, cred, cd, ad, sig); err != nil {
		t.Fatalf("zero-counter login should pass: %v", err)
	}
}

func TestVerifyRegistrationErrors(t *testing.T) {
	priv := newKey(t)
	rp := testRP()
	ch := bytes.Repeat([]byte{1}, 32)
	cose := coseKeyES256(&priv.PublicKey)

	t.Run("bad client data", func(t *testing.T) {
		ad := buildAuthData(testRPID, flagsUPUV, 0, []byte("id"), cose)
		cd := clientDataJSON(t, "webauthn.get", testOrigin, ch) // wrong type
		if _, err := rp.VerifyRegistration(ch, cd, attestationNone(ad)); !errors.Is(err, errClientData) {
			t.Fatalf("want errClientData, got %v", err)
		}
	})
	t.Run("bad attestation object", func(t *testing.T) {
		cd := clientDataJSON(t, "webauthn.create", testOrigin, ch)
		if _, err := rp.VerifyRegistration(ch, cd, []byte{0xff}); !errors.Is(err, errCBOR) {
			t.Fatalf("want errCBOR, got %v", err)
		}
	})
	t.Run("bad auth data", func(t *testing.T) {
		cd := clientDataJSON(t, "webauthn.create", testOrigin, ch)
		att := attestationNone([]byte{0x00}) // too short
		if _, err := rp.VerifyRegistration(ch, cd, att); !errors.Is(err, errAuthData) {
			t.Fatalf("want errAuthData, got %v", err)
		}
	})
	t.Run("no attested credential data", func(t *testing.T) {
		cd := clientDataJSON(t, "webauthn.create", testOrigin, ch)
		ad := buildAuthData(testRPID, flagsUPUV, 0, nil, nil) // AT flag clear
		if _, err := rp.VerifyRegistration(ch, cd, attestationNone(ad)); !errors.Is(err, ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
	t.Run("flags fail common check", func(t *testing.T) {
		cd := clientDataJSON(t, "webauthn.create", testOrigin, ch)
		ad := buildAuthData(testRPID, flagAT|flagUP, 0, []byte("id"), cose) // no UV
		if _, err := rp.VerifyRegistration(ch, cd, attestationNone(ad)); !errors.Is(err, ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
}

func TestVerifyAssertionErrors(t *testing.T) {
	priv := newKey(t)
	rp, _, cred := register(t, priv, []byte("id"), 5)
	ch := bytes.Repeat([]byte{2}, 32)

	t.Run("bad client data", func(t *testing.T) {
		ad := buildAuthData(testRPID, flagsUPUV, 6, nil, nil)
		cd := clientDataJSON(t, "webauthn.create", testOrigin, ch) // wrong type
		sig := signAssertion(t, priv, ad, cd)
		if _, err := rp.VerifyAssertion(ch, cred, cd, ad, sig); !errors.Is(err, errClientData) {
			t.Fatalf("want errClientData, got %v", err)
		}
	})
	t.Run("bad auth data", func(t *testing.T) {
		cd := clientDataJSON(t, "webauthn.get", testOrigin, ch)
		if _, err := rp.VerifyAssertion(ch, cred, cd, []byte{0x00}, nil); !errors.Is(err, errAuthData) {
			t.Fatalf("want errAuthData, got %v", err)
		}
	})
	t.Run("rp id hash mismatch", func(t *testing.T) {
		ad := buildAuthData("other.example.com", flagsUPUV, 6, nil, nil)
		cd := clientDataJSON(t, "webauthn.get", testOrigin, ch)
		sig := signAssertion(t, priv, ad, cd)
		if _, err := rp.VerifyAssertion(ch, cred, cd, ad, sig); !errors.Is(err, ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
	t.Run("user present not set", func(t *testing.T) {
		ad := buildAuthData(testRPID, flagUV, 6, nil, nil)
		cd := clientDataJSON(t, "webauthn.get", testOrigin, ch)
		sig := signAssertion(t, priv, ad, cd)
		if _, err := rp.VerifyAssertion(ch, cred, cd, ad, sig); !errors.Is(err, ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
	t.Run("counter regression", func(t *testing.T) {
		ad := buildAuthData(testRPID, flagsUPUV, 5, nil, nil) // == stored, not >
		cd := clientDataJSON(t, "webauthn.get", testOrigin, ch)
		sig := signAssertion(t, priv, ad, cd)
		if _, err := rp.VerifyAssertion(ch, cred, cd, ad, sig); !errors.Is(err, ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
	t.Run("bad stored public key", func(t *testing.T) {
		bad := cred
		bad.PublicKey = []byte{0x04, 0x00} // invalid SEC1
		ad := buildAuthData(testRPID, flagsUPUV, 6, nil, nil)
		cd := clientDataJSON(t, "webauthn.get", testOrigin, ch)
		sig := signAssertion(t, priv, ad, cd)
		if _, err := rp.VerifyAssertion(ch, bad, cd, ad, sig); !errors.Is(err, ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
	t.Run("bad signature", func(t *testing.T) {
		ad := buildAuthData(testRPID, flagsUPUV, 6, nil, nil)
		cd := clientDataJSON(t, "webauthn.get", testOrigin, ch)
		other := newKey(t)
		sig := signAssertion(t, other, ad, cd) // signed by wrong key
		if _, err := rp.VerifyAssertion(ch, cred, cd, ad, sig); !errors.Is(err, ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
}

func TestParsePublicKeyValid(t *testing.T) {
	priv := newKey(t)
	sec1 := append([]byte{0x04}, append(priv.X.FillBytes(make([]byte, 32)), priv.Y.FillBytes(make([]byte, 32))...)...)
	pub, err := parsePublicKey(sec1)
	if err != nil {
		t.Fatalf("parsePublicKey: %v", err)
	}
	if pub.X.Cmp(priv.X) != 0 || pub.Y.Cmp(priv.Y) != 0 {
		t.Fatal("round-trip mismatch")
	}
}

// --- NewChallenge ---------------------------------------------------------

func TestNewChallenge(t *testing.T) {
	a, err := NewChallenge()
	if err != nil {
		t.Fatalf("NewChallenge: %v", err)
	}
	if len(a) != ChallengeLength {
		t.Fatalf("len = %d, want %d", len(a), ChallengeLength)
	}
	b, _ := NewChallenge()
	if bytes.Equal(a, b) {
		t.Fatal("two challenges identical")
	}
}

func TestNewChallengeRandFailure(t *testing.T) {
	orig := randReader
	randReader = failingReader{}
	defer func() { randReader = orig }()
	if _, err := NewChallenge(); err == nil {
		t.Fatal("expected error from failing reader")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("boom") }
