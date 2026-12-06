package ident

import (
	"bytes"
	"testing"

	"github.com/dit-protocol/poc/sig"
)

// Every object has exactly one encoding: decoding and re-encoding must give
// back the same bytes, and truncated or extended inputs must be rejected.
func TestCanonicalEncoding(t *testing.T) {
	st := &State{Domain: "example.org", Seq: 7, NotAfter: 99, Since: 5, RC: 2, LastOp: 41, Flags: FlagLoggedDelegation}
	st.IK = sig.Sum("a")
	st.RA = sig.Sum("b")
	st.Deleg[1] = Delegation{EAK: sig.Sum("c"), NotBefore: 1, NotAfter: 2}
	enc := st.Encode()
	got, err := DecodeState(enc)
	if err != nil || !bytes.Equal(got.Encode(), enc) {
		t.Fatalf("state round trip: %v", err)
	}
	if _, err := DecodeState(enc[:len(enc)-1]); err == nil {
		t.Fatal("accepted truncated state")
	}
	if _, err := DecodeState(append(enc, 0)); err == nil {
		t.Fatal("accepted trailing bytes")
	}

	pol := &Policy{Threshold: 2, Trustees: []sig.Hash{sig.Sum("t1"), sig.Sum("t2"), sig.Sum("t3")}}
	op := &Op{Type: OpRecover, Domain: "example.org", Seq: 3, NewIK: []byte{1, 2, 3}, NewPolicy: pol,
		OldPolicy: pol, NotAfter: 5, Flags: 1, DNSProof: []byte{9, 9}, SigIK: []byte{4}, SigNewIK: []byte{5},
		Trustees: []TrusteeSig{{Index: 1, PubKey: []byte{6}, Sig: []byte{7}}}}
	e := op.Encode()
	o2, err := DecodeOp(e)
	if err != nil || !bytes.Equal(o2.Encode(), e) || !bytes.Equal(o2.Body(), op.Body()) {
		t.Fatalf("op round trip: %v", err)
	}
	if _, err := DecodeOp(e[:len(e)-1]); err == nil {
		t.Fatal("accepted truncated op")
	}
	// The signed body commits to every field that affects the transition.
	o2.Domain = "example.net"
	if bytes.Equal(o2.Body(), op.Body()) {
		t.Fatal("body does not bind the domain")
	}
	o3, _ := DecodeOp(e)
	o3.DNSProof = []byte{9, 8}
	if bytes.Equal(o3.Body(), op.Body()) {
		t.Fatal("body does not bind the DNS proof")
	}
}
