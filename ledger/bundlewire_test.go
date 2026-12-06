package ledger_test

import (
	"bytes"
	"testing"

	"github.com/dit-protocol/poc/ledger"
	"github.com/dit-protocol/poc/sim"
	"github.com/dit-protocol/poc/witness"
)

func TestBundleRoundTripAndWitnessRestart(t *testing.T) {
	w := sim.New(3, 2)
	w.Enroll("a.example", 0)
	w.Enroll("b.example", 0)
	b, errs := w.Ledger.Seal(w.Now)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	enc := b.Encode()
	d, err := ledger.DecodeBundle(enc)
	if err != nil || !bytes.Equal(d.Encode(), enc) {
		t.Fatalf("round trip: %v", err)
	}
	if b.Size() != len(enc)-4 {
		t.Fatalf("Size() %d differs from encoding %d", b.Size(), len(enc))
	}
	// A witness processes the decoded bundle, saves its state, and a fresh
	// witness restored from that state accepts the next bundle.
	wt := w.Witnesses[0]
	if _, err := wt.Cosign(d); err != nil {
		t.Fatal(err)
	}
	state := wt.MarshalState()
	fresh := witness.New(w.Verifier, w.Clock, sim.Skew)
	if err := fresh.UnmarshalState(state); err != nil {
		t.Fatal(err)
	}
	w.Advance(sim.Interval)
	w.Enroll("c.example", 0)
	b2, _ := w.Ledger.Seal(w.Now)
	if _, err := fresh.Cosign(b2); err != nil {
		t.Fatalf("restored witness refused the next bundle: %v", err)
	}
	// Corrupted state is refused.
	state[len(state)-1] ^= 1
	if err := witness.New(w.Verifier, w.Clock, sim.Skew).UnmarshalState(state); err == nil {
		t.Fatal("accepted inconsistent state")
	}
}
