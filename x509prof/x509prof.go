// Package x509prof builds byte-exact X.509 certificates and computes the
// sizes of the TLS 1.3 handshake messages that carry them. It serves two
// purposes in the evaluation:
//
//   - the certificate profile of DIT, in which the epoch credential is an
//     ordinary X.509 certificate issued by the domain's identity key and the
//     handshake is completed by an ML-DSA-65 CertificateVerify; and
//   - the comparison baselines: a conventional two-certificate WebPKI chain
//     with embedded signed certificate timestamps, instantiated with ECDSA
//     P-256 (measured live with crypto/tls) and with ML-DSA (sizes only,
//     because crypto/tls has no ML-DSA signature scheme).
//
// The same builder produces both; the ECDSA output is parsed and
// chain-verified by crypto/x509 in the tests, which validates the builder.
package x509prof

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/dit-protocol/poc/sig"
)

// Key abstracts a certificate signing key.
type Key interface {
	SPKI() []byte                     // DER SubjectPublicKeyInfo
	SigAlg() pkix.AlgorithmIdentifier // signature AlgorithmIdentifier
	Sign(msg []byte) []byte
	SigSize() int // (maximum) signature size in bytes
	// SCTSig returns a signature as it appears inside an SCT.
}

var (
	oidECDSASHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidMLDSA44     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
)

type spki struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// ECDSAKey is an ECDSA P-256 key.
type ECDSAKey struct{ Priv *ecdsa.PrivateKey }

// NewECDSA generates an ECDSA P-256 key.
func NewECDSA() *ECDSAKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return &ECDSAKey{k}
}

func (k *ECDSAKey) SPKI() []byte {
	b, err := x509.MarshalPKIXPublicKey(&k.Priv.PublicKey)
	if err != nil {
		panic(err)
	}
	return b
}
func (k *ECDSAKey) SigAlg() pkix.AlgorithmIdentifier {
	return pkix.AlgorithmIdentifier{Algorithm: oidECDSASHA256}
}
func (k *ECDSAKey) Sign(msg []byte) []byte {
	h := sha256.Sum256(msg)
	s, err := ecdsa.SignASN1(rand.Reader, k.Priv, h[:])
	if err != nil {
		panic(err)
	}
	return s
}
func (k *ECDSAKey) SigSize() int { return 72 }

// MLDSA65Key is an ML-DSA-65 key (RFC 9881 encoding).
type MLDSA65Key struct{ Priv *sig.PrivateKey }

// NewMLDSA65 generates an ML-DSA-65 key.
func NewMLDSA65() *MLDSA65Key { return &MLDSA65Key{sig.Generate()} }

func (k *MLDSA65Key) SPKI() []byte {
	b, err := asn1.Marshal(spki{pkix.AlgorithmIdentifier{Algorithm: oidMLDSA65},
		asn1.BitString{Bytes: k.Priv.Pub.Bytes(), BitLength: 8 * sig.PublicKeySize}})
	if err != nil {
		panic(err)
	}
	return b
}
func (k *MLDSA65Key) SigAlg() pkix.AlgorithmIdentifier {
	return pkix.AlgorithmIdentifier{Algorithm: oidMLDSA65}
}

// Sign uses the empty context string, as RFC 9881 requires for certificates.
func (k *MLDSA65Key) Sign(msg []byte) []byte { return k.Priv.Sign("", msg) }
func (k *MLDSA65Key) SigSize() int           { return sig.SignatureSize }

// MLDSA44Key is an ML-DSA-44 key, used only for the size comparison.
type MLDSA44Key struct {
	pk *mldsa44.PublicKey
	sk *mldsa44.PrivateKey
}

// NewMLDSA44 generates an ML-DSA-44 key.
func NewMLDSA44() *MLDSA44Key {
	pk, sk, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return &MLDSA44Key{pk, sk}
}

func (k *MLDSA44Key) SPKI() []byte {
	b, err := asn1.Marshal(spki{pkix.AlgorithmIdentifier{Algorithm: oidMLDSA44},
		asn1.BitString{Bytes: k.pk.Bytes(), BitLength: 8 * mldsa44.PublicKeySize}})
	if err != nil {
		panic(err)
	}
	return b
}
func (k *MLDSA44Key) SigAlg() pkix.AlgorithmIdentifier {
	return pkix.AlgorithmIdentifier{Algorithm: oidMLDSA44}
}
func (k *MLDSA44Key) Sign(msg []byte) []byte {
	out := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(k.sk, msg, nil, true, out); err != nil {
		panic(err)
	}
	return out
}
func (k *MLDSA44Key) SigSize() int { return mldsa44.SignatureSize }

type validity struct{ NotBefore, NotAfter time.Time }

type tbsCertificate struct {
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       *big.Int
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Issuer             asn1.RawValue
	Validity           validity
	Subject            asn1.RawValue
	PublicKey          asn1.RawValue
	Extensions         []pkix.Extension `asn1:"omitempty,optional,explicit,tag:3"`
}

type certificate struct {
	TBS                asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func name(n pkix.Name) asn1.RawValue {
	return asn1.RawValue{FullBytes: must(asn1.Marshal(n.ToRDNSequence()))}
}

// Extension OIDs.
var (
	oidSKI      = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidKU       = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidSAN      = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidBC       = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidCRLDP    = asn1.ObjectIdentifier{2, 5, 29, 31}
	oidPolicies = asn1.ObjectIdentifier{2, 5, 29, 32}
	oidAKI      = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidEKU      = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidAIA      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	oidSCT      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	oidServer   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidCAIssuer = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 2}
	oidDV       = asn1.ObjectIdentifier{2, 23, 140, 1, 2, 1}
)

func ext(id asn1.ObjectIdentifier, critical bool, v interface{}) pkix.Extension {
	return pkix.Extension{Id: id, Critical: critical, Value: must(asn1.Marshal(v))}
}

func keyID(spkiDER []byte) []byte { h := sha256.Sum256(spkiDER); return h[:20] }

type basicConstraints struct {
	IsCA       bool `asn1:"optional"`
	MaxPathLen int  `asn1:"optional,default:-1"`
}
type authKeyID struct {
	ID []byte `asn1:"optional,tag:0"`
}
type accessDescription struct {
	Method   asn1.ObjectIdentifier
	Location asn1.RawValue
}
type policyInformation struct{ Policy asn1.ObjectIdentifier }
type distributionPoint struct {
	Name asn1.RawValue `asn1:"optional,tag:0"`
}

func uri(u string) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(u)}
}

func sanExt(domain string) pkix.Extension {
	return ext(oidSAN, false, []asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(domain)}})
}

func crldp(u string) pkix.Extension {
	gn := must(asn1.Marshal(uri(u)))
	full := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: gn}
	fb := must(asn1.Marshal(full))
	return ext(oidCRLDP, false, []distributionPoint{{Name: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: fb}}})
}

// sctList builds an RFC 6962 SignedCertificateTimestampList extension with n
// timestamps whose signatures are produced by log keys of the same algorithm
// as issuer (the log signs a placeholder input; only the encoding and the
// sizes matter here).
func sctList(n int, logKey Key, hashAlg, sigAlg byte) pkix.Extension {
	var list []byte
	for i := 0; i < n; i++ {
		var s []byte
		s = append(s, 0) // version v1
		id := sha256.Sum256(append(logKey.SPKI(), byte(i)))
		s = append(s, id[:]...)                  // log id
		s = append(s, 0, 0, 1, 0x9a, 0, 0, 0, 0) // timestamp
		s = append(s, 0, 0)                      // extensions
		sg := logKey.Sign([]byte("sct placeholder input"))
		s = append(s, hashAlg, sigAlg, byte(len(sg)>>8), byte(len(sg)))
		s = append(s, sg...)
		list = append(list, byte(len(s)>>8), byte(len(s)))
		list = append(list, s...)
	}
	list = append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
	return pkix.Extension{Id: oidSCT, Value: must(asn1.Marshal(list))}
}

func build(tbs tbsCertificate, issuer Key) []byte {
	tbs.Version = 2
	tbs.SignatureAlgorithm = issuer.SigAlg()
	raw := must(asn1.Marshal(tbs))
	s := issuer.Sign(raw)
	return must(asn1.Marshal(certificate{asn1.RawValue{FullBytes: raw}, issuer.SigAlg(),
		asn1.BitString{Bytes: s, BitLength: 8 * len(s)}}))
}

func serial() *big.Int {
	b := make([]byte, 16)
	rand.Read(b)
	b[0] &= 0x7f
	b[0] |= 0x40
	return new(big.Int).SetBytes(b)
}

// Chain is a WebPKI-style chain: a root (not sent in the handshake), one
// intermediate and one leaf certificate.
type Chain struct {
	Root, Intermediate, Leaf []byte // DER
	LeafKey                  Key
}

var (
	rootName = pkix.Name{Country: []string{"US"}, Organization: []string{"Example Trust Services"}, CommonName: "Example Root R1"}
	caName   = pkix.Name{Country: []string{"US"}, Organization: []string{"Example Trust Services"}, CommonName: "Example TLS CA E1"}
)

// NewChain builds root -> intermediate -> leaf for domain. newKey generates
// keys of the chosen algorithm; scts is the number of embedded SCTs in the
// leaf; hashAlg/sigAlg are the SCT algorithm bytes.
func NewChain(domain string, newKey func() Key, scts int, hashAlg, sigAlg byte) *Chain {
	rootK, caK, leafK, logK := newKey(), newKey(), newKey(), newKey()
	nb := time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)
	root := build(tbsCertificate{SerialNumber: serial(), Issuer: name(rootName), Subject: name(rootName),
		Validity: validity{nb, nb.AddDate(20, 0, 0)}, PublicKey: asn1.RawValue{FullBytes: rootK.SPKI()},
		Extensions: []pkix.Extension{
			ext(oidKU, true, asn1.BitString{Bytes: []byte{0x06}, BitLength: 7}),
			ext(oidBC, true, basicConstraints{IsCA: true, MaxPathLen: -1}),
			ext(oidSKI, false, keyID(rootK.SPKI())),
		}}, rootK)
	ca := build(tbsCertificate{SerialNumber: serial(), Issuer: name(rootName), Subject: name(caName),
		Validity: validity{nb, nb.AddDate(3, 0, 0)}, PublicKey: asn1.RawValue{FullBytes: caK.SPKI()},
		Extensions: []pkix.Extension{
			ext(oidKU, true, asn1.BitString{Bytes: []byte{0x86}, BitLength: 7}),
			ext(oidEKU, false, []asn1.ObjectIdentifier{oidServer}),
			ext(oidBC, true, basicConstraints{IsCA: true, MaxPathLen: 0}),
			ext(oidSKI, false, keyID(caK.SPKI())),
			ext(oidAKI, false, authKeyID{ID: keyID(rootK.SPKI())}),
			ext(oidAIA, false, []accessDescription{{oidCAIssuer, uri("http://r1.pki.example/")}}),
			ext(oidPolicies, false, []policyInformation{{oidDV}}),
			crldp("http://r1.c.pki.example/"),
		}}, rootK)
	exts := []pkix.Extension{
		ext(oidKU, true, asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}),
		ext(oidEKU, false, []asn1.ObjectIdentifier{oidServer}),
		ext(oidBC, true, basicConstraints{MaxPathLen: -1}),
		ext(oidSKI, false, keyID(leafK.SPKI())),
		ext(oidAKI, false, authKeyID{ID: keyID(caK.SPKI())}),
		ext(oidAIA, false, []accessDescription{{oidCAIssuer, uri("http://e1.i.pki.example/")}}),
		sanExt(domain),
		ext(oidPolicies, false, []policyInformation{{oidDV}}),
		crldp("http://e1.c.pki.example/42.crl"),
	}
	if scts > 0 {
		exts = append(exts, sctList(scts, logK, hashAlg, sigAlg))
	}
	leaf := build(tbsCertificate{SerialNumber: serial(), Issuer: name(caName), Subject: name(pkix.Name{CommonName: domain}),
		Validity: validity{nb, nb.AddDate(0, 0, 47)}, PublicKey: asn1.RawValue{FullBytes: leafK.SPKI()},
		Extensions: exts}, caK)
	return &Chain{Root: root, Intermediate: ca, Leaf: leaf, LeafKey: leafK}
}

// EpochCertificate builds the DIT certificate-profile epoch credential: an
// X.509 certificate for the epoch key, issued directly by the domain's
// identity key and valid for 48 hours.
func EpochCertificate(domain string, ik, eak Key, notBefore time.Time, extra ...pkix.Extension) []byte {
	n := name(pkix.Name{CommonName: domain})
	exts := []pkix.Extension{
		ext(oidKU, true, asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}),
		ext(oidBC, true, basicConstraints{MaxPathLen: -1}),
		sanExt(domain),
	}
	return build(tbsCertificate{SerialNumber: serial(), Issuer: n, Subject: n,
		Validity: validity{notBefore, notBefore.Add(48 * time.Hour)}, PublicKey: asn1.RawValue{FullBytes: eak.SPKI()},
		Extensions: append(exts, extra...)}, ik)
}

// TLS 1.3 message sizes (RFC 8446, Section 4.4), including the 4-byte
// handshake header.

// CertificateMsg returns the size of a Certificate message carrying entries
// of the given DER (or raw public key) lengths; ext[i] is the total length of
// the extensions of entry i (0 if none).
func CertificateMsg(entries []int, ext []int) int {
	n := 4 + 1 + 3
	for i, e := range entries {
		n += 3 + e + 2
		if i < len(ext) {
			n += ext[i]
		}
	}
	return n
}

// StatusExt returns the length of a status_request CertificateEntry extension
// carrying a response of the given length.
func StatusExt(response int) int { return 2 + 2 + 1 + 3 + response }

// CertificateVerifyMsg returns the size of a CertificateVerify message.
func CertificateVerifyMsg(sigLen int) int { return 4 + 2 + 2 + sigLen }

// RecordOverhead returns the TLS 1.3 record-layer bytes added to an encrypted
// handshake message of the given length when it is written in records of at
// most 2^14 bytes (5-byte header, 1-byte inner content type, 16-byte tag).
func RecordOverhead(msgLen int) int {
	const max = 16384
	return 22 * ((msgLen + max - 1) / max)
}
