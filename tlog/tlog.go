// Package tlog implements the append-only Merkle log of DIT operations.
// The tree is the RFC 6962 / RFC 9162 Merkle tree instantiated with SHA-384:
// leaf hash = H(0x00 || entry), node hash = H(0x01 || left || right).
package tlog

import (
	"crypto/sha512"
	"errors"
	"math/bits"

	"github.com/dit-protocol/poc/sig"
)

// Hash is a SHA-384 digest.
type Hash = sig.Hash

// LeafHash returns the RFC 6962 leaf hash of an entry.
func LeafHash(entry []byte) Hash {
	h := sha512.New384()
	h.Write([]byte{0})
	h.Write(entry)
	var out Hash
	h.Sum(out[:0])
	return out
}

// NodeHash returns the RFC 6962 interior node hash.
func NodeHash(l, r Hash) Hash {
	h := sha512.New384()
	h.Write([]byte{1})
	h.Write(l[:])
	h.Write(r[:])
	var out Hash
	h.Sum(out[:0])
	return out
}

// EmptyRoot is the root of the empty log, H("").
func EmptyRoot() Hash {
	var out Hash
	s := sha512.Sum384(nil)
	copy(out[:], s[:])
	return out
}

// Frontier is the compact range of a log: the roots of the maximal complete
// subtrees, left to right. It is the only log state a witness needs to keep
// (O(log n) hashes) in order to verify that a new tree head extends the old
// one by a given list of entries.
type Frontier struct {
	Size  uint64
	Nodes []Hash
}

// Append adds one leaf hash to the frontier.
func (f *Frontier) Append(leaf Hash) {
	f.Nodes = append(f.Nodes, leaf)
	f.Size++
	// Merge while the two rightmost subtrees have equal size, i.e. once per
	// trailing zero bit of the new size.
	for n := f.Size; n&1 == 0; n >>= 1 {
		k := len(f.Nodes)
		f.Nodes[k-2] = NodeHash(f.Nodes[k-2], f.Nodes[k-1])
		f.Nodes = f.Nodes[:k-1]
	}
}

// Root returns the RFC 6962 Merkle tree hash for the frontier.
func (f *Frontier) Root() Hash {
	if f.Size == 0 {
		return EmptyRoot()
	}
	r := f.Nodes[len(f.Nodes)-1]
	for i := len(f.Nodes) - 2; i >= 0; i-- {
		r = NodeHash(f.Nodes[i], r)
	}
	return r
}

// Clone returns an independent copy.
func (f *Frontier) Clone() Frontier {
	return Frontier{Size: f.Size, Nodes: append([]Hash(nil), f.Nodes...)}
}

// Log is an in-memory append-only Merkle log.
type Log struct {
	leaves []Hash
	// levels[k][i] is the root of the complete subtree covering leaves
	// [i*2^k, (i+1)*2^k). levels[0] aliases leaves.
	levels [][]Hash
}

// Size returns the number of entries.
func (l *Log) Size() uint64 { return uint64(len(l.leaves)) }

// Append adds an entry and returns its index.
func (l *Log) Append(entry []byte) uint64 { return l.AppendLeafHash(LeafHash(entry)) }

// AppendLeafHash adds a precomputed leaf hash and returns its index.
func (l *Log) AppendLeafHash(h Hash) uint64 {
	idx := uint64(len(l.leaves))
	l.leaves = append(l.leaves, h)
	if len(l.levels) == 0 {
		l.levels = append(l.levels, nil)
	}
	l.levels[0] = l.leaves
	for k := 0; ; k++ {
		n := len(l.levels[k])
		if n%2 != 0 {
			break
		}
		if len(l.levels) == k+1 {
			l.levels = append(l.levels, nil)
		}
		l.levels[k+1] = append(l.levels[k+1], NodeHash(l.levels[k][n-2], l.levels[k][n-1]))
	}
	return idx
}

// Frontier returns the compact range of the whole log.
func (l *Log) Frontier() Frontier {
	var f Frontier
	n := l.Size()
	for k := len(l.levels) - 1; k >= 0; k-- {
		if n&(1<<uint(k)) != 0 {
			f.Nodes = append(f.Nodes, l.levels[k][(n>>uint(k+1))<<1])
		}
	}
	f.Size = n
	return f
}

// subtree returns MTH(D[lo:hi]).
func (l *Log) subtree(lo, hi uint64) Hash {
	n := hi - lo
	if n == 1 {
		return l.leaves[lo]
	}
	if n&(n-1) == 0 && lo%n == 0 {
		k := bits.TrailingZeros64(n)
		return l.levels[k][lo/n]
	}
	k := uint64(1) << (bits.Len64(n-1) - 1)
	return NodeHash(l.subtree(lo, lo+k), l.subtree(lo+k, hi))
}

// Root returns the tree head for the first size entries.
func (l *Log) Root(size uint64) Hash {
	if size == 0 {
		return EmptyRoot()
	}
	return l.subtree(0, size)
}

// InclusionProof returns the audit path for leaf index in the tree of the
// given size (RFC 9162, Section 2.1.3).
func (l *Log) InclusionProof(index, size uint64) ([]Hash, error) {
	if index >= size || size > l.Size() {
		return nil, errors.New("tlog: index out of range")
	}
	var path []Hash
	lo, hi := uint64(0), size
	var rec func(m, lo, hi uint64)
	rec = func(m, lo, hi uint64) {
		n := hi - lo
		if n == 1 {
			return
		}
		k := uint64(1) << (bits.Len64(n-1) - 1)
		if m < k {
			rec(m, lo, lo+k)
			path = append(path, l.subtree(lo+k, hi))
		} else {
			rec(m-k, lo+k, hi)
			path = append(path, l.subtree(lo, lo+k))
		}
	}
	rec(index, lo, hi)
	return path, nil
}

// VerifyInclusion checks an audit path (RFC 9162, Section 2.1.3.2).
func VerifyInclusion(leaf Hash, index, size uint64, path []Hash, root Hash) bool {
	if index >= size {
		return false
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range path {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == root
}

// ConsistencyProof returns the proof that the tree of size m is a prefix of
// the tree of size n (RFC 9162, Section 2.1.4).
func (l *Log) ConsistencyProof(m, n uint64) ([]Hash, error) {
	if m == 0 || m > n || n > l.Size() {
		return nil, errors.New("tlog: bad consistency range")
	}
	var path []Hash
	var rec func(m, lo, hi uint64, complete bool)
	rec = func(m, lo, hi uint64, complete bool) {
		n := hi - lo
		if m == n {
			if !complete {
				path = append(path, l.subtree(lo, hi))
			}
			return
		}
		k := uint64(1) << (bits.Len64(n-1) - 1)
		if m <= k {
			rec(m, lo, lo+k, complete)
			path = append(path, l.subtree(lo+k, hi))
		} else {
			rec(m-k, lo+k, hi, false)
			path = append(path, l.subtree(lo, lo+k))
		}
	}
	rec(m, 0, n, true)
	return path, nil
}

// VerifyConsistency checks a consistency proof (RFC 9162, Section 2.1.4.2).
func VerifyConsistency(m, n uint64, rootM, rootN Hash, proof []Hash) bool {
	if m == 0 || m > n {
		return false
	}
	if m == n {
		return len(proof) == 0 && rootM == rootN
	}
	if m&(m-1) == 0 {
		proof = append([]Hash{rootM}, proof...)
	}
	if len(proof) == 0 {
		return false
	}
	fn, sn := m-1, n-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = NodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && fr == rootM && sr == rootN
}
