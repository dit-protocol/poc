// Package witness implements a DIT witness. A witness keeps three values per
// log (the last checkpoint it cosigned, the log frontier, and the map root)
// and cosigns a new checkpoint only after re-executing every operation in the
// bundle: it checks each operation's authorisation with the shared state
// machine, recomputes the map root from the supplied proofs, recomputes the
// log root from the entries, and checks the timestamp against its own clock.
package witness

import (
	"errors"
	"fmt"
	"os"

	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/ledger"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/smt"
	"github.com/dit-protocol/poc/tlog"
	"github.com/dit-protocol/poc/wire"
)

// Witness is a verifying cosigner.
type Witness struct {
	Key      *sig.PrivateKey
	Verifier *ident.Verifier
	Clock    func() uint64
	Skew     uint64 // tolerated clock difference (seconds)

	last     ledger.Checkpoint
	frontier tlog.Frontier
	mapRoot  sig.Hash
}

// New creates a witness with empty state.
func New(v *ident.Verifier, clock func() uint64, skew uint64) *Witness {
	return &Witness{Key: sig.Generate(), Verifier: v, Clock: clock, Skew: skew, mapRoot: smt.Empty}
}

// NewFrom creates a witness that starts from an existing checkpoint instead
// of the empty log, as a witness joining a running log does. The checkpoint
// and frontier must come from a source the witness operator trusts (for
// example, a checkpoint already cosigned by a quorum of existing witnesses).
func NewFrom(v *ident.Verifier, clock func() uint64, skew uint64, cp ledger.Checkpoint, fr tlog.Frontier) (*Witness, error) {
	if fr.Size != cp.Size || fr.Root() != cp.LogRoot {
		return nil, errors.New("witness: frontier does not match the checkpoint")
	}
	w := New(v, clock, skew)
	w.last, w.frontier, w.mapRoot = cp, fr, cp.MapRoot
	return w, nil
}

// Last returns the last checkpoint this witness cosigned.
func (w *Witness) Last() ledger.Checkpoint { return w.last }

// Cosign verifies a bundle and, if it is a valid and timely extension of the
// witness's current view, advances the view and returns a cosignature.
func (w *Witness) Cosign(b *ledger.Bundle) (*ledger.Cosignature, error) {
	return w.step(b, true)
}

// CatchUp verifies a bundle and advances the view without cosigning. A
// witness that was offline uses it to re-execute the checkpoints it missed:
// their timestamps are in the past, so it must not vouch for their freshness,
// but it needs their state in order to verify what comes next.
func (w *Witness) CatchUp(b *ledger.Bundle) error {
	_, err := w.step(b, false)
	return err
}

func (w *Witness) step(b *ledger.Bundle, sign bool) (*ledger.Cosignature, error) {
	if b.Prev != w.last {
		return nil, errors.New("witness: bundle does not extend the last cosigned checkpoint")
	}
	n := b.Next
	if n.Origin != b.Prev.Origin && b.Prev.Number != 0 {
		return nil, errors.New("witness: origin changed")
	}
	if n.Number != w.last.Number+1 {
		return nil, errors.New("witness: checkpoint number is not consecutive")
	}
	now := w.Clock()
	if sign && n.Time+w.Skew < now {
		return nil, errors.New("witness: checkpoint time is outside the tolerated skew")
	}
	if n.Time > now+w.Skew {
		return nil, errors.New("witness: checkpoint time is in the future")
	}
	if n.Time <= w.last.Time && w.last.Number != 0 {
		return nil, errors.New("witness: checkpoint time does not increase")
	}

	fr := w.frontier.Clone()
	root := w.mapRoot
	for i := range b.Items {
		it := &b.Items[i]
		op, err := ident.DecodeOp(it.Op)
		if err != nil {
			return nil, fmt.Errorf("witness: entry %d: %w", i, err)
		}
		var cur *ident.State
		var old *sig.Hash
		if len(it.PreState) != 0 {
			if cur, err = ident.DecodeState(it.PreState); err != nil {
				return nil, fmt.Errorf("witness: entry %d: %w", i, err)
			}
			if cur.Domain != op.Domain {
				return nil, fmt.Errorf("witness: entry %d: state is for another domain", i)
			}
			v := ident.LeafValue(it.PreState)
			old = &v
		}
		ns, err := w.Verifier.Apply(cur, it.PreIK, op, n.Time, fr.Size)
		if err != nil {
			return nil, fmt.Errorf("witness: entry %d: %w", i, err)
		}
		// Update checks the proof against the running root, so the supplied
		// pre-state is the one actually bound to the domain.
		root, err = smt.Update(root, smt.KeyFor(op.Domain), old, it.Proof, ident.LeafValue(ns.Encode()))
		if err != nil {
			return nil, fmt.Errorf("witness: entry %d: %w", i, err)
		}
		fr.Append(tlog.LeafHash(it.Op))
	}
	if fr.Size != n.Size || fr.Root() != n.LogRoot {
		return nil, errors.New("witness: log root mismatch")
	}
	if root != n.MapRoot {
		return nil, errors.New("witness: map root mismatch")
	}
	w.last, w.frontier, w.mapRoot = n, fr, root
	if !sign {
		return nil, nil
	}
	return &ledger.Cosignature{Witness: w.Key.Pub.Fingerprint(), Sig: w.Key.Sign(sig.CtxCosign, n.Encode())}, nil
}

// MarshalState encodes the witness's entire state: last checkpoint, log
// frontier and map root. It is all a witness needs to resume after a restart.
func (w *Witness) MarshalState() []byte {
	var b wire.Builder
	b.Raw(w.last.Encode())
	b.U64(w.frontier.Size)
	b.U16(uint16(len(w.frontier.Nodes)))
	for _, h := range w.frontier.Nodes {
		b.Raw(h[:])
	}
	b.Raw(w.mapRoot[:])
	return b.B
}

// UnmarshalState restores a state written by MarshalState.
func (w *Witness) UnmarshalState(p []byte) error {
	r := &wire.Reader{B: p}
	cp := ledger.DecodeCheckpoint(r)
	fr := tlog.Frontier{Size: r.U64()}
	n := int(r.U16())
	for i := 0; i < n && r.Err == nil; i++ {
		var h sig.Hash
		copy(h[:], r.Raw(sig.HashSize))
		fr.Nodes = append(fr.Nodes, h)
	}
	var root sig.Hash
	copy(root[:], r.Raw(sig.HashSize))
	if err := r.Done(); err != nil {
		return err
	}
	if fr.Size != cp.Size || (cp.Number != 0 && fr.Root() != cp.LogRoot) || (cp.Number != 0 && root != cp.MapRoot) {
		return errors.New("witness: stored state is inconsistent")
	}
	w.last, w.frontier, w.mapRoot = cp, fr, root
	return nil
}

// SaveState writes the state to path atomically (write, sync, rename).
func (w *Witness) SaveState(path string) error {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := f.Write(w.MarshalState()); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	return os.Rename(tmp, path)
}
