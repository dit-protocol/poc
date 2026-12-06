// Package wire implements the canonical binary encoding used by every DIT
// object. The encoding follows the TLS presentation-language conventions
// (RFC 8446, Section 3): fixed-width big-endian integers and opaque vectors
// with an explicit big-endian length prefix. Every object has exactly one
// encoding, so hashes and signatures are computed over these bytes directly.
package wire

import (
	"encoding/binary"
	"errors"
)

// ErrTruncated is returned when a reader runs out of input.
var ErrTruncated = errors.New("wire: truncated input")

// ErrTrailing is returned when unparsed bytes remain after decoding.
var ErrTrailing = errors.New("wire: trailing bytes")

// Builder appends canonical encodings to a byte slice.
type Builder struct{ B []byte }

func (b *Builder) U8(v uint8)   { b.B = append(b.B, v) }
func (b *Builder) U16(v uint16) { b.B = binary.BigEndian.AppendUint16(b.B, v) }
func (b *Builder) U32(v uint32) { b.B = binary.BigEndian.AppendUint32(b.B, v) }
func (b *Builder) U64(v uint64) { b.B = binary.BigEndian.AppendUint64(b.B, v) }

// Raw appends fixed-length bytes without a length prefix.
func (b *Builder) Raw(p []byte) { b.B = append(b.B, p...) }

// V8 appends a vector with a one-byte length prefix (at most 255 bytes).
func (b *Builder) V8(p []byte) {
	if len(p) > 0xff {
		panic("wire: V8 overflow")
	}
	b.U8(uint8(len(p)))
	b.Raw(p)
}

// V16 appends a vector with a two-byte length prefix.
func (b *Builder) V16(p []byte) {
	if len(p) > 0xffff {
		panic("wire: V16 overflow")
	}
	b.U16(uint16(len(p)))
	b.Raw(p)
}

// V24 appends a vector with a three-byte length prefix.
func (b *Builder) V24(p []byte) {
	if len(p) > 0xffffff {
		panic("wire: V24 overflow")
	}
	b.B = append(b.B, byte(len(p)>>16), byte(len(p)>>8), byte(len(p)))
	b.Raw(p)
}

// Reader consumes a canonical encoding. The first error is sticky.
type Reader struct {
	B   []byte
	Err error
}

func (r *Reader) take(n int) []byte {
	if r.Err != nil {
		return nil
	}
	if n < 0 || len(r.B) < n {
		r.Err = ErrTruncated
		return nil
	}
	p := r.B[:n]
	r.B = r.B[n:]
	return p
}

func (r *Reader) U8() uint8 {
	p := r.take(1)
	if p == nil {
		return 0
	}
	return p[0]
}

func (r *Reader) U16() uint16 {
	p := r.take(2)
	if p == nil {
		return 0
	}
	return binary.BigEndian.Uint16(p)
}

func (r *Reader) U32() uint32 {
	p := r.take(4)
	if p == nil {
		return 0
	}
	return binary.BigEndian.Uint32(p)
}

func (r *Reader) U64() uint64 {
	p := r.take(8)
	if p == nil {
		return 0
	}
	return binary.BigEndian.Uint64(p)
}

// Raw returns the next n bytes (aliasing the input).
func (r *Reader) Raw(n int) []byte { return r.take(n) }

func (r *Reader) V8() []byte  { return r.take(int(r.U8())) }
func (r *Reader) V16() []byte { return r.take(int(r.U16())) }
func (r *Reader) V24() []byte {
	p := r.take(3)
	if p == nil {
		return nil
	}
	return r.take(int(p[0])<<16 | int(p[1])<<8 | int(p[2]))
}

// Done reports the sticky error, or ErrTrailing if input remains.
func (r *Reader) Done() error {
	if r.Err != nil {
		return r.Err
	}
	if len(r.B) != 0 {
		return ErrTrailing
	}
	return nil
}
