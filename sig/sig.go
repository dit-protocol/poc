// Package sig wraps the cryptographic primitives used by DIT: ML-DSA-65
// (FIPS 204) for every signature and SHA-384 (FIPS 180-4) for every hash.
//
// Domain separation uses the FIPS 204 context string: each signing role has
// its own context, so a signature produced in one role is never valid in
// another, independent of the message encoding.
package sig

import (
	"crypto/rand"
	"crypto/sha512"
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	// PublicKeySize is the ML-DSA-65 public-key size in bytes.
	PublicKeySize = mldsa65.PublicKeySize
	// SignatureSize is the ML-DSA-65 signature size in bytes.
	SignatureSize = mldsa65.SignatureSize
	// HashSize is the SHA-384 output size in bytes.
	HashSize = sha512.Size384
)

// Hash is a SHA-384 digest.
type Hash [HashSize]byte

// Signing contexts (FIPS 204 ctx parameter), one per signing role.
const (
	CtxEpochCred  = "DIT/v3/epoch-credential"
	CtxHandshake  = "DIT/v3/handshake"
	CtxOpIK       = "DIT/v3/op/identity-key"
	CtxOpNewIK    = "DIT/v3/op/new-identity-key"
	CtxOpTrustee  = "DIT/v3/op/trustee"
	CtxCheckpoint = "DIT/v3/checkpoint/log"
	CtxCosign     = "DIT/v3/checkpoint/witness"
)

// Sum hashes a domain-separation tag followed by the concatenated parts.
// The tag is length-prefixed so that distinct tags never collide.
func Sum(tag string, parts ...[]byte) Hash {
	h := sha512.New384()
	h.Write([]byte{byte(len(tag))})
	h.Write([]byte(tag))
	for _, p := range parts {
		h.Write(p)
	}
	var out Hash
	h.Sum(out[:0])
	return out
}

// PublicKey is an ML-DSA-65 verification key.
type PublicKey struct {
	pk  *mldsa65.PublicKey
	raw []byte
}

// PrivateKey is an ML-DSA-65 signing key.
type PrivateKey struct {
	sk  *mldsa65.PrivateKey
	Pub *PublicKey
}

// Generate creates a fresh ML-DSA-65 key pair.
func Generate() *PrivateKey {
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return &PrivateKey{sk: sk, Pub: &PublicKey{pk: pk, raw: pk.Bytes()}}
}

// FromSeed derives an ML-DSA-65 key pair from a 32-byte seed (FIPS 204
// ML-DSA.KeyGen_internal), so that the key can be exported in the RFC 9881
// seed format and used by other implementations.
func FromSeed(seed *[mldsa65.SeedSize]byte) *PrivateKey {
	pk, sk := mldsa65.NewKeyFromSeed(seed)
	return &PrivateKey{sk: sk, Pub: &PublicKey{pk: pk, raw: pk.Bytes()}}
}

// ParsePublicKey decodes a FIPS 204 ML-DSA-65 public key.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, errors.New("sig: bad public key length")
	}
	pk := new(mldsa65.PublicKey)
	if err := pk.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return &PublicKey{pk: pk, raw: append([]byte(nil), b...)}, nil
}

// Bytes returns the FIPS 204 encoding of the public key.
func (p *PublicKey) Bytes() []byte { return p.raw }

// Fingerprint returns the SHA-384 hash of the public key encoding.
func (p *PublicKey) Fingerprint() Hash { return Sum("DIT key fingerprint", p.raw) }

// Sign produces a hedged (randomized) ML-DSA-65 signature under context ctx.
func (k *PrivateKey) Sign(ctx string, msg []byte) []byte {
	out := make([]byte, SignatureSize)
	if err := mldsa65.SignTo(k.sk, msg, []byte(ctx), true, out); err != nil {
		panic(err)
	}
	return out
}

// Verify checks an ML-DSA-65 signature under context ctx.
func (p *PublicKey) Verify(ctx string, msg, sigBytes []byte) bool {
	if len(sigBytes) != SignatureSize {
		return false
	}
	return mldsa65.Verify(p.pk, msg, []byte(ctx), sigBytes)
}
