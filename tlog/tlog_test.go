package tlog

import (
	"fmt"
	"testing"
)

// naive computes MTH directly from the RFC 6962 recursive definition.
func naive(leaves []Hash) Hash {
	n := len(leaves)
	if n == 0 {
		return EmptyRoot()
	}
	if n == 1 {
		return leaves[0]
	}
	k := 1
	for k*2 < n {
		k *= 2
	}
	return NodeHash(naive(leaves[:k]), naive(leaves[k:]))
}

func TestLogAgainstDefinition(t *testing.T) {
	var l Log
	var f Frontier
	var leaves []Hash
	for i := 0; i < 130; i++ {
		e := []byte(fmt.Sprintf("entry-%d", i))
		l.Append(e)
		f.Append(LeafHash(e))
		leaves = append(leaves, LeafHash(e))
		want := naive(leaves)
		if got := l.Root(uint64(i + 1)); got != want {
			t.Fatalf("root mismatch at size %d", i+1)
		}
		if got := f.Root(); got != want {
			t.Fatalf("frontier root mismatch at size %d", i+1)
		}
		if lf := l.Frontier(); lf.Root() != want || lf.Size != f.Size || len(lf.Nodes) != len(f.Nodes) {
			t.Fatalf("log frontier mismatch at size %d", i+1)
		}
	}
	n := l.Size()
	for size := uint64(1); size <= n; size++ {
		root := l.Root(size)
		for idx := uint64(0); idx < size; idx++ {
			p, err := l.InclusionProof(idx, size)
			if err != nil {
				t.Fatal(err)
			}
			if !VerifyInclusion(leaves[idx], idx, size, p, root) {
				t.Fatalf("inclusion failed idx=%d size=%d", idx, size)
			}
			if size > 1 && VerifyInclusion(leaves[idx], (idx+1)%size, size, p, root) {
				t.Fatalf("inclusion accepted wrong index idx=%d size=%d", idx, size)
			}
		}
		for m := uint64(1); m <= size; m++ {
			p, err := l.ConsistencyProof(m, size)
			if err != nil {
				t.Fatal(err)
			}
			if !VerifyConsistency(m, size, l.Root(m), root, p) {
				t.Fatalf("consistency failed m=%d n=%d", m, size)
			}
			if m < size && VerifyConsistency(m, size, l.Root(m), l.Root(size-1), p) && l.Root(size-1) != root {
				t.Fatalf("consistency accepted wrong root m=%d n=%d", m, size)
			}
		}
	}
}
