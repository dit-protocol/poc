// Package ledger implements the DIT log operator. The operator sequences
// operations into the Merkle log, maintains the map of identity states, and
// at each checkpoint produces a bundle that lets a witness re-execute every
// state transition while holding only the previous checkpoint.
//
// The operator is not trusted for safety: a checkpoint is accepted by clients
// only with a quorum of witness cosignatures, and witnesses cosign only what
// they have re-executed.
package ledger

import (
	"errors"

	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/smt"
	"github.com/dit-protocol/poc/tlog"
	"github.com/dit-protocol/poc/wire"
)

// Checkpoint commits to the whole log and the whole map at one instant.
type Checkpoint struct {
	Origin  string // log identity
	Number  uint64 // checkpoint counter, starting at 1
	Size    uint64 // number of log entries
	LogRoot sig.Hash
	MapRoot sig.Hash
	Time    uint64 // Unix seconds
}

// Encode returns the canonical encoding (the bytes that are signed).
func (c *Checkpoint) Encode() []byte {
	var b wire.Builder
	b.V8([]byte(c.Origin))
	b.U64(c.Number)
	b.U64(c.Size)
	b.Raw(c.LogRoot[:])
	b.Raw(c.MapRoot[:])
	b.U64(c.Time)
	return b.B
}

// DecodeCheckpoint parses a checkpoint from r.
func DecodeCheckpoint(r *wire.Reader) Checkpoint {
	c := Checkpoint{Origin: string(r.V8()), Number: r.U64(), Size: r.U64()}
	copy(c.LogRoot[:], r.Raw(sig.HashSize))
	copy(c.MapRoot[:], r.Raw(sig.HashSize))
	c.Time = r.U64()
	return c
}

// Cosignature is one witness's signature over a checkpoint.
type Cosignature struct {
	Witness sig.Hash // fingerprint of the witness key
	Sig     []byte
}

// Anchor is a checkpoint together with witness cosignatures. Clients accept
// an anchor when it carries a quorum of cosignatures from witnesses they trust.
type Anchor struct {
	CP     Checkpoint
	Cosigs []Cosignature
}

// Encode returns the canonical encoding of the anchor.
func (a *Anchor) Encode() []byte {
	var b wire.Builder
	b.Raw(a.CP.Encode())
	b.U8(uint8(len(a.Cosigs)))
	for _, c := range a.Cosigs {
		b.Raw(c.Witness[:8]) // key identifier: first 8 bytes of the fingerprint
		b.V16(c.Sig)
	}
	return b.B
}

// AnchorWire is a decoded anchor whose cosignatures carry only key identifiers.
type AnchorWire struct {
	CP     Checkpoint
	Cosigs []struct {
		KeyID [8]byte
		Sig   []byte
	}
}

// DecodeAnchor parses an anchor.
func DecodeAnchor(p []byte) (*AnchorWire, error) {
	r := &wire.Reader{B: p}
	a := &AnchorWire{CP: DecodeCheckpoint(r)}
	n := int(r.U8())
	for i := 0; i < n && r.Err == nil; i++ {
		var c struct {
			KeyID [8]byte
			Sig   []byte
		}
		copy(c.KeyID[:], r.Raw(8))
		c.Sig = r.V16()
		a.Cosigs = append(a.Cosigs, c)
	}
	if err := r.Done(); err != nil {
		return nil, err
	}
	return a, nil
}

// Item is one operation with everything a witness needs to re-execute it.
type Item struct {
	Op       []byte     // the log entry
	PreState []byte     // encoded state before the operation (empty if none)
	PreIK    []byte     // current identity public key (empty if none)
	Proof    *smt.Proof // map proof for the domain against the running map root
}

// Bundle is the witness input for one checkpoint.
type Bundle struct {
	Prev  Checkpoint // the checkpoint this one extends (Number 0 for the first)
	Items []Item
	Next  Checkpoint
}

// Size returns the encoded size of the bundle in bytes.
func (b *Bundle) Size() int {
	var w wire.Builder
	w.Raw(b.Prev.Encode())
	for _, it := range b.Items {
		w.V24(it.Op)
		w.V16(it.PreState)
		w.V16(it.PreIK)
		it.Proof.Encode(&w)
	}
	w.Raw(b.Next.Encode())
	return len(w.B)
}

type record struct {
	state []byte // encoded state
	ik    []byte // identity public key
}

// Ledger is the log operator's state.
type Ledger struct {
	Origin   string
	Verifier *ident.Verifier

	log     tlog.Log
	entries [][]byte
	tree    smt.Tree
	recs    map[string]*record
	last    Checkpoint
	pending []*ident.Op
}

// New creates an empty ledger.
func New(origin string, v *ident.Verifier) *Ledger {
	return &Ledger{Origin: origin, Verifier: v, recs: map[string]*record{}}
}

// Submit queues an operation for the next checkpoint.
func (l *Ledger) Submit(op *ident.Op) { l.pending = append(l.pending, op) }

// Last returns the most recent checkpoint.
func (l *Ledger) Last() Checkpoint { return l.last }

// Entries returns the number of log entries.
func (l *Ledger) Entries() uint64 { return l.log.Size() }

// Entry returns a log entry.
func (l *Ledger) Entry(i uint64) []byte { return l.entries[i] }

// Log exposes the Merkle log (for inclusion and consistency proofs).
func (l *Ledger) Log() *tlog.Log { return &l.log }

// Seal applies the queued operations at time now and returns the bundle for
// the new checkpoint. Operations that fail validation are dropped and
// reported; a correct operator never logs an invalid operation, because no
// honest witness would cosign the resulting checkpoint.
func (l *Ledger) Seal(now uint64) (*Bundle, []error) {
	b := &Bundle{Prev: l.last}
	var errs []error
	for _, op := range l.pending {
		key := smt.KeyFor(op.Domain)
		rec := l.recs[op.Domain]
		var cur *ident.State
		var curIK, pre []byte
		if rec != nil {
			var err error
			if cur, err = ident.DecodeState(rec.state); err != nil {
				panic(err)
			}
			curIK, pre = rec.ik, rec.state
		}
		idx := l.log.Size()
		ns, err := l.Verifier.Apply(cur, curIK, op, now, idx)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		proof, _ := l.tree.Prove(key)
		entry := op.Encode()
		b.Items = append(b.Items, Item{Op: entry, PreState: pre, PreIK: curIK, Proof: proof})
		enc := ns.Encode()
		l.tree.Set(key, ident.LeafValue(enc))
		l.log.Append(entry)
		l.entries = append(l.entries, entry)
		nr := &record{state: enc, ik: curIK}
		if len(op.NewIK) != 0 {
			nr.ik = op.NewIK
		}
		l.recs[op.Domain] = nr
	}
	l.pending = nil
	l.last = Checkpoint{Origin: l.Origin, Number: l.last.Number + 1, Size: l.log.Size(),
		LogRoot: l.log.Root(l.log.Size()), MapRoot: l.tree.Root(), Time: now}
	b.Next = l.last
	return b, errs
}

// Lookup is what a server obtains from the log for stapling: its encoded
// state, its identity key, and the map proof against the latest checkpoint.
type Lookup struct {
	State []byte
	IK    []byte
	Proof *smt.Proof
}

// Lookup returns the stapling material for a domain.
func (l *Ledger) Lookup(domain string) (*Lookup, error) {
	rec := l.recs[domain]
	if rec == nil {
		return nil, errors.New("ledger: unknown domain")
	}
	p, v := l.tree.Prove(smt.KeyFor(domain))
	if v == nil || *v != ident.LeafValue(rec.state) {
		panic("ledger: map out of sync")
	}
	return &Lookup{State: rec.state, IK: rec.ik, Proof: p}, nil
}

// LoadSynthetic inserts n placeholder leaves directly into the map, without
// log entries. It exists only so that experiments can measure proof sizes and
// verification costs at a realistic map population; it is never used by the
// protocol.
func (l *Ledger) LoadSynthetic(n int, seed uint64) {
	var k smt.Key
	x := seed | 1
	for i := 0; i < n; i++ {
		for j := 0; j < smt.KeySize; j += 8 {
			x ^= x << 13
			x ^= x >> 7
			x ^= x << 17
			for b := 0; b < 8; b++ {
				k[j+b] = byte(x >> (8 * uint(b)))
			}
		}
		l.tree.Set(k, sig.Hash(sig.Sum("synthetic", k[:])))
	}
}

// MapSize returns the number of leaves in the map.
func (l *Ledger) MapSize() int { return l.tree.Len() }
