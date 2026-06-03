package pinopass

import (
	"errors"
	"testing"
)

func TestParseCOSEKeyValid(t *testing.T) {
	priv := newKey(t)
	sec1, n, err := parseCOSEKey(coseKeyES256(&priv.PublicKey))
	if err != nil {
		t.Fatalf("parseCOSEKey: %v", err)
	}
	if len(sec1) != 65 || sec1[0] != 0x04 {
		t.Fatalf("bad sec1: %x", sec1)
	}
	if n <= 0 {
		t.Fatalf("consumed = %d", n)
	}
}

func TestParseCOSEKeyErrors(t *testing.T) {
	priv := newKey(t)
	x := priv.PublicKey.X.FillBytes(make([]byte, 32))
	y := priv.PublicKey.Y.FillBytes(make([]byte, 32))

	t.Run("bad cbor", func(t *testing.T) {
		if _, _, err := parseCOSEKey([]byte{0x18}); !errors.Is(err, errCBOR) {
			t.Fatalf("want errCBOR, got %v", err)
		}
	})
	t.Run("missing kty", func(t *testing.T) {
		m := encMap([][2][]byte{{encInt(coseKeyAlg), encInt(coseAlgES256)}})
		if _, _, err := parseCOSEKey(m); !errors.Is(err, errUnsupportedKey) {
			t.Fatalf("want errUnsupportedKey, got %v", err)
		}
	})
	t.Run("kty not int", func(t *testing.T) {
		m := encMap([][2][]byte{
			{encInt(coseKeyKty), encText("nope")},
			{encInt(coseKeyAlg), encInt(coseAlgES256)},
			{encInt(coseKeyCrvEC), encInt(coseCrvP256)},
		})
		if _, _, err := parseCOSEKey(m); !errors.Is(err, errUnsupportedKey) {
			t.Fatalf("want errUnsupportedKey, got %v", err)
		}
	})
	t.Run("missing alg", func(t *testing.T) {
		m := encMap([][2][]byte{{encInt(coseKeyKty), encInt(coseKtyEC2)}})
		if _, _, err := parseCOSEKey(m); !errors.Is(err, errUnsupportedKey) {
			t.Fatalf("want errUnsupportedKey, got %v", err)
		}
	})
	t.Run("missing crv", func(t *testing.T) {
		m := encMap([][2][]byte{
			{encInt(coseKeyKty), encInt(coseKtyEC2)},
			{encInt(coseKeyAlg), encInt(coseAlgES256)},
		})
		if _, _, err := parseCOSEKey(m); !errors.Is(err, errUnsupportedKey) {
			t.Fatalf("want errUnsupportedKey, got %v", err)
		}
	})
	t.Run("wrong alg", func(t *testing.T) {
		m := encMap([][2][]byte{
			{encInt(coseKeyKty), encInt(coseKtyEC2)},
			{encInt(coseKeyAlg), encInt(-257)}, // RS256
			{encInt(coseKeyCrvEC), encInt(coseCrvP256)},
		})
		if _, _, err := parseCOSEKey(m); !errors.Is(err, errUnsupportedKey) {
			t.Fatalf("want errUnsupportedKey, got %v", err)
		}
	})
	t.Run("missing x", func(t *testing.T) {
		m := encMap([][2][]byte{
			{encInt(coseKeyKty), encInt(coseKtyEC2)},
			{encInt(coseKeyAlg), encInt(coseAlgES256)},
			{encInt(coseKeyCrvEC), encInt(coseCrvP256)},
			{encInt(coseKeyYEC), encBytes(y)},
		})
		if _, _, err := parseCOSEKey(m); !errors.Is(err, errUnsupportedKey) {
			t.Fatalf("want errUnsupportedKey, got %v", err)
		}
	})
	t.Run("x not bytes", func(t *testing.T) {
		m := encMap([][2][]byte{
			{encInt(coseKeyKty), encInt(coseKtyEC2)},
			{encInt(coseKeyAlg), encInt(coseAlgES256)},
			{encInt(coseKeyCrvEC), encInt(coseCrvP256)},
			{encInt(coseKeyXEC), encInt(1)},
			{encInt(coseKeyYEC), encBytes(y)},
		})
		if _, _, err := parseCOSEKey(m); !errors.Is(err, errUnsupportedKey) {
			t.Fatalf("want errUnsupportedKey, got %v", err)
		}
	})
	t.Run("x wrong length", func(t *testing.T) {
		m := encMap([][2][]byte{
			{encInt(coseKeyKty), encInt(coseKtyEC2)},
			{encInt(coseKeyAlg), encInt(coseAlgES256)},
			{encInt(coseKeyCrvEC), encInt(coseCrvP256)},
			{encInt(coseKeyXEC), encBytes([]byte{1, 2, 3})},
			{encInt(coseKeyYEC), encBytes(y)},
		})
		if _, _, err := parseCOSEKey(m); !errors.Is(err, errUnsupportedKey) {
			t.Fatalf("want errUnsupportedKey, got %v", err)
		}
	})
	t.Run("missing y", func(t *testing.T) {
		m := encMap([][2][]byte{
			{encInt(coseKeyKty), encInt(coseKtyEC2)},
			{encInt(coseKeyAlg), encInt(coseAlgES256)},
			{encInt(coseKeyCrvEC), encInt(coseCrvP256)},
			{encInt(coseKeyXEC), encBytes(x)},
		})
		if _, _, err := parseCOSEKey(m); !errors.Is(err, errUnsupportedKey) {
			t.Fatalf("want errUnsupportedKey, got %v", err)
		}
	})
	t.Run("point not on curve", func(t *testing.T) {
		bogus := make([]byte, 32)
		bogus[31] = 0x01
		m := encMap([][2][]byte{
			{encInt(coseKeyKty), encInt(coseKtyEC2)},
			{encInt(coseKeyAlg), encInt(coseAlgES256)},
			{encInt(coseKeyCrvEC), encInt(coseCrvP256)},
			{encInt(coseKeyXEC), encBytes(bogus)},
			{encInt(coseKeyYEC), encBytes(bogus)},
		})
		if _, _, err := parseCOSEKey(m); !errors.Is(err, errUnsupportedKey) {
			t.Fatalf("want errUnsupportedKey, got %v", err)
		}
	})
}
