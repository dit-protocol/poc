package smt

import (
	"crypto/rand"
	"fmt"
	mrand "math/rand"
	"testing"

	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/wire"
)

func val(i int) Hash { return sig.Sum("test", []byte(fmt.Sprint(i))) }

// TestUpdateMatchesTree drives the stateless Update function and the
// in-memory tree side by side: the root a verifier derives from a proof must
// always equal the root the tree computes.
func TestUpdateMatchesTree(t *testing.T) {
	r := mrand.New(mrand.NewSource(1))
	var tr Tree
	root := Empty
	keys := []Key{}
	for i := 0; i < 3000; i++ {
		var k Key
		if len(keys) > 0 && r.Intn(4) == 0 {
			k = keys[r.Intn(len(keys))] // overwrite
		} else {
			r.Read(k[:])
			if r.Intn(3) == 0 && len(keys) > 0 {
				// force long shared prefixes to exercise the split path
				copy(k[:], keys[r.Intn(len(keys))][:1+r.Intn(20)])
			}
			keys = append(keys, k)
		}
		p, old := tr.Prove(k)
		if !Verify(root, k, old, p) {
			t.Fatalf("step %d: proof does not verify", i)
		}
		// round-trip encoding
		var b wire.Builder
		p.Encode(&b)
		rd := &wire.Reader{B: b.B}
		p2, err := DecodeProof(rd)
		if err != nil || rd.Done() != nil {
			t.Fatalf("step %d: decode: %v", i, err)
		}
		nr, err := Update(root, k, old, p2, val(i))
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		tr.Set(k, val(i))
		if tr.Root() != nr {
			t.Fatalf("step %d: stateless root differs from tree root", i)
		}
		root = nr
	}
	// Every key verifies, and a wrong value or absence claim does not.
	for i, k := range keys {
		p, v := tr.Prove(k)
		if v == nil || !Verify(root, k, v, p) {
			t.Fatalf("key %d missing", i)
		}
		w := val(-1)
		if Verify(root, k, &w, p) {
			t.Fatal("accepted wrong value")
		}
		if Verify(root, k, nil, p) {
			t.Fatal("accepted absence of a present key")
		}
	}
	// Absent keys.
	for i := 0; i < 500; i++ {
		var k Key
		rand.Read(k[:])
		p, v := tr.Prove(k)
		if v != nil {
			continue
		}
		if !Verify(root, k, nil, p) {
			t.Fatal("absence proof failed")
		}
		w := val(i)
		if Verify(root, k, &w, p) {
			t.Fatal("accepted presence of an absent key")
		}
	}
}

// TestCanonical checks that the root depends only on the key/value set, not
// on insertion order.
func TestCanonical(t *testing.T) {
	r := mrand.New(mrand.NewSource(7))
	keys := make([]Key, 500)
	for i := range keys {
		r.Read(keys[i][:])
		if i > 0 && i%5 == 0 {
			copy(keys[i][:], keys[i-1][:3])
		}
	}
	var a, b Tree
	for i, k := range keys {
		a.Set(k, val(i))
	}
	for _, i := range r.Perm(len(keys)) {
		b.Set(keys[i], val(i))
	}
	if a.Root() != b.Root() {
		t.Fatal("root depends on insertion order")
	}
}
