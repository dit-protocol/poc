// Package smt implements the authenticated map from domain names to identity
// states: a binary sparse Merkle tree over a 256-bit key space in which every
// subtree that holds exactly one leaf is represented by that leaf's hash
// (the "compact" form used by Jellyfish-style trees).
//
//	empty subtree           : H(0x02)
//	subtree with one leaf   : H(0x00 || key || value)
//	subtree with >= 2 leaves: H(0x01 || left || right)
//
// The representation is canonical: the root is a deterministic function of
// the key/value set. A proof for a key is the list of sibling hashes on the
// path from the root to the terminal position, which holds the key's leaf
// (membership), nothing, or a different leaf (the two non-membership cases).
// Given a proof, a verifier can also compute the root that results from
// writing a new value for the key; this is what lets a witness check a state
// transition while storing only the previous root.
package smt

import (
	"crypto/sha512"
	"errors"

	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/wire"
)

// Hash is a SHA-384 digest.
type Hash = sig.Hash

// KeySize is the length of a map key in bytes; the tree depth is 8*KeySize.
const KeySize = 32

// Key is a position in the tree.
type Key [KeySize]byte

// KeyFor derives the map key of a domain name.
func KeyFor(domain string) Key {
	h := sig.Sum("DIT map key", []byte(domain))
	var k Key
	copy(k[:], h[:KeySize])
	return k
}

// Empty is the hash of an empty subtree. It is a hash of a tag that no leaf
// or interior node uses, so that confusing an empty subtree with any other
// node requires a hash collision (rather than a preimage of a constant).
var Empty = Hash(sha512.Sum384([]byte{2}))

func leafHash(k Key, v Hash) Hash {
	h := sha512.New384()
	h.Write([]byte{0})
	h.Write(k[:])
	h.Write(v[:])
	var out Hash
	h.Sum(out[:0])
	return out
}

func nodeHash(l, r Hash) Hash {
	h := sha512.New384()
	h.Write([]byte{1})
	h.Write(l[:])
	h.Write(r[:])
	var out Hash
	h.Sum(out[:0])
	return out
}

func bit(k Key, i int) byte { return (k[i>>3] >> (7 - uint(i&7))) & 1 }

func commonPrefix(a, b Key) int {
	for i := 0; i < KeySize; i++ {
		if x := a[i] ^ b[i]; x != 0 {
			n := 0
			for x&0x80 == 0 {
				x <<= 1
				n++
			}
			return i*8 + n
		}
	}
	return KeySize * 8
}

// Terminal kinds of a proof.
const (
	KindEmpty  = 0 // the terminal position is empty: key absent
	KindMatch  = 1 // the terminal position holds the key's own leaf
	KindOther  = 2 // the terminal position holds a different key: key absent
	maxDepth   = KeySize * 8
	maxProofSz = maxDepth
)

// Proof is a membership or non-membership proof for one key.
type Proof struct {
	Kind uint8
	// Siblings[i] is the sibling of the path node at depth i+1, i.e. the
	// list runs from just below the root down to the terminal position.
	Siblings []Hash
	// OtherKey and OtherValue describe the occupying leaf when Kind==KindOther.
	OtherKey   Key
	OtherValue Hash
}

// Encode serialises the proof. Empty siblings are elided using a bitmap.
func (p *Proof) Encode(b *wire.Builder) {
	b.U8(p.Kind)
	b.U16(uint16(len(p.Siblings)))
	bm := make([]byte, (len(p.Siblings)+7)/8)
	for i, s := range p.Siblings {
		if s != Empty {
			bm[i>>3] |= 1 << uint(i&7)
		}
	}
	b.Raw(bm)
	for _, s := range p.Siblings {
		if s != Empty {
			b.Raw(s[:])
		}
	}
	if p.Kind == KindOther {
		b.Raw(p.OtherKey[:])
		b.Raw(p.OtherValue[:])
	}
}

// DecodeProof parses a proof.
func DecodeProof(r *wire.Reader) (*Proof, error) {
	p := &Proof{Kind: r.U8()}
	n := int(r.U16())
	if n > maxProofSz || p.Kind > KindOther {
		return nil, errors.New("smt: malformed proof")
	}
	bm := r.Raw((n + 7) / 8)
	if r.Err != nil {
		return nil, r.Err
	}
	p.Siblings = make([]Hash, n)
	for i := 0; i < n; i++ {
		if bm[i>>3]&(1<<uint(i&7)) != 0 {
			copy(p.Siblings[i][:], r.Raw(sig.HashSize))
		} else {
			p.Siblings[i] = Empty
		}
	}
	if p.Kind == KindOther {
		copy(p.OtherKey[:], r.Raw(KeySize))
		copy(p.OtherValue[:], r.Raw(sig.HashSize))
	}
	if r.Err != nil {
		return nil, r.Err
	}
	return p, nil
}

// fold hashes a terminal node up to the root along the path of key k.
func fold(k Key, node Hash, sibs []Hash) Hash {
	for i := len(sibs) - 1; i >= 0; i-- {
		if bit(k, i) == 0 {
			node = nodeHash(node, sibs[i])
		} else {
			node = nodeHash(sibs[i], node)
		}
	}
	return node
}

// check validates the shape of a proof for key k and returns the hash of the
// terminal node it claims, together with the key's current value (if any).
func (p *Proof) check(k Key, value *Hash) (terminal Hash, err error) {
	d := len(p.Siblings)
	if d > maxDepth {
		return Empty, errors.New("smt: proof too long")
	}
	switch p.Kind {
	case KindMatch:
		if value == nil {
			return Empty, errors.New("smt: membership proof needs a value")
		}
		return leafHash(k, *value), nil
	case KindEmpty:
		// An empty terminal below the root must have a non-empty sibling,
		// otherwise the tree would not be in canonical compact form.
		if d > 0 && p.Siblings[d-1] == Empty {
			return Empty, errors.New("smt: non-canonical empty terminal")
		}
		return Empty, nil
	case KindOther:
		if p.OtherKey == k {
			return Empty, errors.New("smt: other-leaf proof for the same key")
		}
		if commonPrefix(k, p.OtherKey) < d {
			return Empty, errors.New("smt: other leaf is not on the key's path")
		}
		// A lone leaf is stored at the shallowest position where it is alone,
		// so (below the root) its sibling subtree cannot be empty.
		if d > 0 && p.Siblings[d-1] == Empty {
			return Empty, errors.New("smt: non-canonical leaf position")
		}
		return leafHash(p.OtherKey, p.OtherValue), nil
	}
	return Empty, errors.New("smt: bad proof kind")
}

// Verify checks a proof against root. If value is non-nil it verifies that
// key maps to *value; if value is nil it verifies that key is absent.
func Verify(root Hash, k Key, value *Hash, p *Proof) bool {
	if (value != nil) != (p.Kind == KindMatch) {
		return false
	}
	t, err := p.check(k, value)
	if err != nil {
		return false
	}
	return fold(k, t, p.Siblings) == root
}

// Update verifies proof p for key k against oldRoot (old == nil meaning the
// key is absent) and returns the root of the tree in which k maps to newValue
// and everything else is unchanged.
func Update(oldRoot Hash, k Key, old *Hash, p *Proof, newValue Hash) (Hash, error) {
	if !Verify(oldRoot, k, old, p) {
		return Empty, errors.New("smt: proof does not verify against the previous root")
	}
	nl := leafHash(k, newValue)
	switch p.Kind {
	case KindMatch, KindEmpty:
		return fold(k, nl, p.Siblings), nil
	default: // KindOther: push both leaves down to where their keys diverge.
		d := len(p.Siblings)
		c := commonPrefix(k, p.OtherKey)
		ol := leafHash(p.OtherKey, p.OtherValue)
		var node Hash
		if bit(k, c) == 0 {
			node = nodeHash(nl, ol)
		} else {
			node = nodeHash(ol, nl)
		}
		for i := c - 1; i >= d; i-- {
			if bit(k, i) == 0 {
				node = nodeHash(node, Empty)
			} else {
				node = nodeHash(Empty, node)
			}
		}
		return fold(k, node, p.Siblings), nil
	}
}

// node is a tree node. A node with leaf==true is a collapsed single-leaf
// subtree; otherwise it has two children, at least one of which is non-nil.
type node struct {
	hash        Hash
	left, right *node
	leaf        bool
	key         Key
	value       Hash
}

// Tree is an in-memory compact sparse Merkle tree.
type Tree struct {
	root *node
	n    int
}

// Len returns the number of keys.
func (t *Tree) Len() int { return t.n }

// Root returns the current root hash.
func (t *Tree) Root() Hash {
	if t.root == nil {
		return Empty
	}
	return t.root.hash
}

func hashOf(n *node) Hash {
	if n == nil {
		return Empty
	}
	return n.hash
}

// Get returns the value stored for k.
func (t *Tree) Get(k Key) (Hash, bool) {
	n := t.root
	for d := 0; n != nil; d++ {
		if n.leaf {
			if n.key == k {
				return n.value, true
			}
			return Empty, false
		}
		if bit(k, d) == 0 {
			n = n.left
		} else {
			n = n.right
		}
	}
	return Empty, false
}

// Set writes k -> v.
func (t *Tree) Set(k Key, v Hash) {
	var added bool
	t.root, added = set(t.root, 0, k, v)
	if added {
		t.n++
	}
}

func set(n *node, d int, k Key, v Hash) (*node, bool) {
	if n == nil {
		return &node{leaf: true, key: k, value: v, hash: leafHash(k, v)}, true
	}
	if n.leaf {
		if n.key == k {
			n.value = v
			n.hash = leafHash(k, v)
			return n, false
		}
		// Split: descend until the two keys diverge.
		c := commonPrefix(k, n.key)
		nl := &node{leaf: true, key: k, value: v, hash: leafHash(k, v)}
		var cur *node
		if bit(k, c) == 0 {
			cur = &node{left: nl, right: n}
		} else {
			cur = &node{left: n, right: nl}
		}
		cur.hash = nodeHash(hashOf(cur.left), hashOf(cur.right))
		for i := c - 1; i >= d; i-- {
			p := &node{}
			if bit(k, i) == 0 {
				p.left = cur
			} else {
				p.right = cur
			}
			p.hash = nodeHash(hashOf(p.left), hashOf(p.right))
			cur = p
		}
		return cur, true
	}
	var added bool
	if bit(k, d) == 0 {
		n.left, added = set(n.left, d+1, k, v)
	} else {
		n.right, added = set(n.right, d+1, k, v)
	}
	n.hash = nodeHash(hashOf(n.left), hashOf(n.right))
	return n, added
}

// Prove returns a proof for k and, if present, its value.
func (t *Tree) Prove(k Key) (*Proof, *Hash) {
	p := &Proof{}
	n := t.root
	for d := 0; ; d++ {
		if n == nil {
			p.Kind = KindEmpty
			return p, nil
		}
		if n.leaf {
			if n.key == k {
				p.Kind = KindMatch
				v := n.value
				return p, &v
			}
			p.Kind = KindOther
			p.OtherKey = n.key
			p.OtherValue = n.value
			return p, nil
		}
		if bit(k, d) == 0 {
			p.Siblings = append(p.Siblings, hashOf(n.right))
			n = n.left
		} else {
			p.Siblings = append(p.Siblings, hashOf(n.left))
			n = n.right
		}
	}
}
