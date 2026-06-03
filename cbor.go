package pinopass

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Minimal CBOR decoder — only the subset WebAuthn needs:
//   - unsigned ints (major 0), negative ints (major 1)
//   - byte strings (major 2), text strings (major 3)
//   - arrays (major 4), maps (major 5)
// all with *definite* lengths. Indefinite-length items, tags, floats,
// and simple values are rejected. This is enough to decode an
// attestationObject (fmt "none") and a COSE_Key, and nothing more.
//
// The decoder never trusts its input: every read is bounds-checked and
// every unsupported construct is a hard error rather than a panic.

// errCBOR is the sentinel wrapped by all decode failures.
var errCBOR = errors.New("pinopass: malformed CBOR")

// cborReader is a forward-only cursor over a CBOR byte slice.
type cborReader struct {
	data []byte
	pos  int
}

// readByte consumes and returns one byte.
func (r *cborReader) readByte() (byte, error) {
	if r.pos >= len(r.data) {
		return 0, fmt.Errorf("%w: unexpected end of input", errCBOR)
	}
	b := r.data[r.pos]
	r.pos++
	return b, nil
}

// readN consumes and returns n bytes as a sub-slice (no copy).
func (r *cborReader) readN(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.data) {
		return nil, fmt.Errorf("%w: short read of %d bytes", errCBOR, n)
	}
	b := r.data[r.pos : r.pos+n]
	r.pos += n
	return b, nil
}

// readHead decodes the initial byte of an item, returning its major type
// (top 3 bits) and the decoded argument (the additional-info value, with
// any following length bytes consumed).
func (r *cborReader) readHead() (major byte, arg uint64, err error) {
	ib, err := r.readByte()
	if err != nil {
		return 0, 0, err
	}
	major = ib >> 5
	info := ib & 0x1f
	switch {
	case info < 24:
		return major, uint64(info), nil
	case info == 24:
		b, err := r.readByte()
		if err != nil {
			return 0, 0, err
		}
		return major, uint64(b), nil
	case info == 25:
		b, err := r.readN(2)
		if err != nil {
			return 0, 0, err
		}
		return major, uint64(binary.BigEndian.Uint16(b)), nil
	case info == 26:
		b, err := r.readN(4)
		if err != nil {
			return 0, 0, err
		}
		return major, uint64(binary.BigEndian.Uint32(b)), nil
	case info == 27:
		b, err := r.readN(8)
		if err != nil {
			return 0, 0, err
		}
		return major, binary.BigEndian.Uint64(b), nil
	default:
		// 28..31: reserved or indefinite-length — unsupported.
		return 0, 0, fmt.Errorf("%w: unsupported additional info %d", errCBOR, info)
	}
}

// decodeValue decodes one complete CBOR item into a Go value:
//
//	major 0 -> int64   (unsigned, fits because we cap at math.MaxInt64)
//	major 1 -> int64   (negative)
//	major 2 -> []byte
//	major 3 -> string
//	major 4 -> []interface{}
//	major 5 -> map[interface{}]interface{}
func (r *cborReader) decodeValue() (interface{}, error) {
	major, arg, err := r.readHead()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0: // unsigned int
		if arg > 1<<63-1 {
			return nil, fmt.Errorf("%w: uint overflows int64", errCBOR)
		}
		return int64(arg), nil
	case 1: // negative int: -1 - arg
		if arg > 1<<63-1 {
			return nil, fmt.Errorf("%w: negint overflows int64", errCBOR)
		}
		return -1 - int64(arg), nil
	case 2: // byte string
		b, err := r.readN(int(arg))
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(b))
		copy(out, b)
		return out, nil
	case 3: // text string
		b, err := r.readN(int(arg))
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case 4: // array
		out := make([]interface{}, 0, arg)
		for i := uint64(0); i < arg; i++ {
			v, err := r.decodeValue()
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5: // map
		out := make(map[interface{}]interface{}, arg)
		for i := uint64(0); i < arg; i++ {
			k, err := r.decodeValue()
			if err != nil {
				return nil, err
			}
			// Only scalar keys are hashable and the only kinds WebAuthn
			// uses (COSE_Key: ints; attestation object: strings). Reject
			// anything else rather than panic on an unhashable map key.
			switch k.(type) {
			case int64, string:
			default:
				return nil, fmt.Errorf("%w: unsupported map key type %T", errCBOR, k)
			}
			v, err := r.decodeValue()
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	default:
		// major 6 (tag) and 7 (simple/float) are unsupported.
		return nil, fmt.Errorf("%w: unsupported major type %d", errCBOR, major)
	}
}

// decodeMap decodes a single top-level CBOR map and returns it. It is an
// error for trailing bytes to remain after the map.
func decodeMap(data []byte) (map[interface{}]interface{}, error) {
	m, n, err := decodeMapPrefix(data)
	if err != nil {
		return nil, err
	}
	if n != len(data) {
		return nil, fmt.Errorf("%w: %d trailing bytes after map", errCBOR, len(data)-n)
	}
	return m, nil
}

// decodeMapPrefix decodes a single CBOR map at the start of data and
// returns it along with the number of bytes consumed. Trailing bytes are
// permitted (they belong to the caller).
func decodeMapPrefix(data []byte) (map[interface{}]interface{}, int, error) {
	r := &cborReader{data: data}
	v, err := r.decodeValue()
	if err != nil {
		return nil, 0, err
	}
	m, ok := v.(map[interface{}]interface{})
	if !ok {
		return nil, 0, fmt.Errorf("%w: top-level item is not a map", errCBOR)
	}
	return m, r.pos, nil
}
