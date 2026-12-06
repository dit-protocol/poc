package ledger

import (
	"errors"

	"github.com/dit-protocol/poc/smt"
	"github.com/dit-protocol/poc/wire"
)

// Encode returns the canonical encoding of a bundle, as sent to witnesses.
func (b *Bundle) Encode() []byte {
	var w wire.Builder
	w.Raw(b.Prev.Encode())
	w.U32(uint32(len(b.Items)))
	for _, it := range b.Items {
		w.V24(it.Op)
		w.V16(it.PreState)
		w.V16(it.PreIK)
		it.Proof.Encode(&w)
	}
	w.Raw(b.Next.Encode())
	return w.B
}

// DecodeBundle parses a bundle.
func DecodeBundle(p []byte) (*Bundle, error) {
	r := &wire.Reader{B: p}
	b := &Bundle{Prev: DecodeCheckpoint(r)}
	n := int(r.U32())
	if n > 1<<20 {
		return nil, errors.New("ledger: bundle too large")
	}
	for i := 0; i < n && r.Err == nil; i++ {
		it := Item{Op: r.V24(), PreState: r.V16(), PreIK: r.V16()}
		pr, err := smt.DecodeProof(r)
		if err != nil {
			return nil, err
		}
		it.Proof = pr
		b.Items = append(b.Items, it)
	}
	b.Next = DecodeCheckpoint(r)
	if err := r.Done(); err != nil {
		return nil, err
	}
	return b, nil
}
