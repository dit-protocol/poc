package x509prof

import (
	"crypto/x509"
	"testing"
	"time"
)

// The builder is validated by having crypto/x509 parse and chain-verify its
// ECDSA output; the ML-DSA output differs only in the key and signature
// fields, which crypto/x509 cannot check.
func TestECDSAChainVerifies(t *testing.T) {
	c := NewChain("www.example.com", func() Key { return NewECDSA() }, 2, 4, 3)
	root, err := x509.ParseCertificate(c.Root)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(c.Intermediate)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(c.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inter.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "www.example.com", Roots: roots, Intermediates: inter,
		CurrentTime: time.Now()}); err != nil {
		t.Fatal(err)
	}
	t.Logf("ECDSA leaf %d B, intermediate %d B", len(c.Leaf), len(c.Intermediate))
	p := NewChain("www.example.com", func() Key { return NewMLDSA65() }, 2, 8, 0x12)
	t.Logf("ML-DSA-65 leaf %d B, intermediate %d B", len(p.Leaf), len(p.Intermediate))
	ik, eak := NewMLDSA65(), NewMLDSA65()
	ec := EpochCertificate("www.example.com", ik, eak, time.Now())
	t.Logf("DIT epoch certificate %d B", len(ec))
}
