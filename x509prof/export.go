package x509prof

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/dit-protocol/poc/sig"
)

// Exportable is a key whose private part can be written in PKCS #8, so that
// other TLS stacks (OpenSSL) can use certificates built here.
type Exportable interface {
	Key
	PKCS8() []byte
}

type privateKeyInfo struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// seedPrivateKey encodes the RFC 9881 ML-DSA private key in its seed form:
// the CHOICE alternative seed [0] IMPLICIT OCTET STRING (SIZE (32)).
func seedPrivateKey(seed []byte) []byte {
	return append([]byte{0x80, byte(len(seed))}, seed...)
}

// MLDSA65SeedKey is an ML-DSA-65 key that remembers its 32-byte seed.
type MLDSA65SeedKey struct {
	MLDSA65Key
	Seed [mldsa65.SeedSize]byte
}

// NewMLDSA65Seeded generates an ML-DSA-65 key from a fresh random seed.
func NewMLDSA65Seeded() *MLDSA65SeedKey {
	k := &MLDSA65SeedKey{}
	rand.Read(k.Seed[:])
	k.Priv = sig.FromSeed(&k.Seed)
	return k
}

// PKCS8 returns the DER PrivateKeyInfo in the RFC 9881 seed form.
func (k *MLDSA65SeedKey) PKCS8() []byte {
	return must(asn1.Marshal(privateKeyInfo{0, pkix.AlgorithmIdentifier{Algorithm: oidMLDSA65}, seedPrivateKey(k.Seed[:])}))
}

// MLDSA44SeedKey is an ML-DSA-44 key that remembers its seed.
type MLDSA44SeedKey struct {
	MLDSA44Key
	Seed [mldsa44.SeedSize]byte
}

// NewMLDSA44Seeded generates an ML-DSA-44 key from a fresh random seed.
func NewMLDSA44Seeded() *MLDSA44SeedKey {
	k := &MLDSA44SeedKey{}
	rand.Read(k.Seed[:])
	k.pk, k.sk = mldsa44.NewKeyFromSeed(&k.Seed)
	return k
}

// PKCS8 returns the DER PrivateKeyInfo in the RFC 9881 seed form.
func (k *MLDSA44SeedKey) PKCS8() []byte {
	return must(asn1.Marshal(privateKeyInfo{0, pkix.AlgorithmIdentifier{Algorithm: oidMLDSA44}, seedPrivateKey(k.Seed[:])}))
}

// PKCS8 returns the DER PrivateKeyInfo of an ECDSA key.
func (k *ECDSAKey) PKCS8() []byte { return must(x509.MarshalPKCS8PrivateKey(k.Priv)) }

// WritePEM writes DER blocks of one type to a file.
func WritePEM(path, typ string, ders ...[]byte) error {
	var out []byte
	for _, d := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: d})...)
	}
	return os.WriteFile(path, out, 0o600)
}
