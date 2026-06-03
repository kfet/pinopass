package pinopass

import (
	"errors"
	"testing"
)

func TestCBORDecodeValueScalars(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want interface{}
	}{
		{"uint small", encUint(10), int64(10)},
		{"uint 1byte", encUint(200), int64(200)},
		{"uint 2byte", encUint(40000), int64(40000)},
		{"uint 4byte", encUint(1 << 20), int64(1 << 20)},
		{"uint 8byte", encUint(1 << 40), int64(1 << 40)},
		{"neg small", encInt(-5), int64(-5)},
		{"text", encText("hi"), "hi"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := &cborReader{data: c.in}
			v, err := r.decodeValue()
			if err != nil {
				t.Fatalf("decodeValue: %v", err)
			}
			if v != c.want {
				t.Fatalf("got %v (%T), want %v (%T)", v, v, c.want, c.want)
			}
		})
	}
}

func TestCBORDecodeBytesAndContainers(t *testing.T) {
	r := &cborReader{data: encBytes([]byte{1, 2, 3})}
	v, err := r.decodeValue()
	if err != nil {
		t.Fatalf("bytes: %v", err)
	}
	if b, ok := v.([]byte); !ok || len(b) != 3 {
		t.Fatalf("bytes decode: %v", v)
	}

	arr := append(encHead(4, 2), append(encUint(1), encUint(2)...)...)
	r = &cborReader{data: arr}
	v, err = r.decodeValue()
	if err != nil {
		t.Fatalf("array: %v", err)
	}
	if a, ok := v.([]interface{}); !ok || len(a) != 2 {
		t.Fatalf("array decode: %v", v)
	}

	m := encMap([][2][]byte{{encUint(1), encText("x")}})
	r = &cborReader{data: m}
	v, err = r.decodeValue()
	if err != nil {
		t.Fatalf("map: %v", err)
	}
	if mm, ok := v.(map[interface{}]interface{}); !ok || mm[int64(1)] != "x" {
		t.Fatalf("map decode: %v", v)
	}
}

func TestCBORErrors(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
	}{
		{"empty", []byte{}},
		{"head 24 truncated", []byte{0x18}},
		{"head 25 truncated", []byte{0x19, 0x00}},
		{"head 26 truncated", []byte{0x1a, 0x00}},
		{"head 27 truncated", []byte{0x1b, 0x00}},
		{"reserved info 28", []byte{0x1c}},
		{"uint overflow", append([]byte{0x1b}, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}...)},
		{"negint overflow", append([]byte{0x3b}, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}...)},
		{"bytes short", []byte{0x42, 0x01}},                    // claims 2 bytes, has 1
		{"text short", []byte{0x62, 0x61}},                     // claims 2 bytes, has 1
		{"array elem err", []byte{0x81, 0x18}},                 // 1 elem, truncated head
		{"map key err", []byte{0xa1, 0x18}},                    // 1 pair, key truncated
		{"map val err", []byte{0xa1, 0x01, 0x18}},              // key ok, val truncated
		{"map bytestring key", []byte{0xa1, 0x41, 0x00, 0x00}}, // unhashable []byte key
		{"map array key", []byte{0xa1, 0x80, 0x00}},            // unhashable array key
		{"unsupported major 6", []byte{0xc0}},                  // tag
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := &cborReader{data: c.in}
			if _, err := r.decodeValue(); !errors.Is(err, errCBOR) {
				t.Fatalf("want errCBOR, got %v", err)
			}
		})
	}
}

func TestDecodeMap(t *testing.T) {
	good := encMap([][2][]byte{{encUint(1), encUint(2)}})
	if _, err := decodeMap(good); err != nil {
		t.Fatalf("decodeMap good: %v", err)
	}
	// trailing bytes
	if _, err := decodeMap(append(good, 0x00)); !errors.Is(err, errCBOR) {
		t.Fatalf("trailing: want errCBOR, got %v", err)
	}
	// not a map
	if _, err := decodeMap(encUint(7)); !errors.Is(err, errCBOR) {
		t.Fatalf("not-map: want errCBOR, got %v", err)
	}
	// inner decode error
	if _, err := decodeMap([]byte{0x18}); !errors.Is(err, errCBOR) {
		t.Fatalf("inner err: want errCBOR, got %v", err)
	}
	// prefix not a map
	if _, _, err := decodeMapPrefix(encUint(7)); !errors.Is(err, errCBOR) {
		t.Fatalf("prefix not-map: want errCBOR, got %v", err)
	}
}
