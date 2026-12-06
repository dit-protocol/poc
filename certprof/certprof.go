// Package certprof implements the certificate profile of DIT: the epoch
// credential is an X.509 certificate for the epoch key issued by the domain's
// identity key, the server signs the TLS 1.3 handshake with the epoch key
// (CertificateVerify), and the staple travels in the certificate-status field
// of the certificate entry. The TLS stack verifies CertificateVerify against
// the certificate's key; Verify performs the remaining checks of Algorithm 2.
package certprof

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"time"

	"github.com/dit-protocol/poc/client"
	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/smt"
	"github.com/dit-protocol/poc/wire"
	"github.com/dit-protocol/poc/x509prof"
)

// Staple is the DIT material sent with the epoch certificate.
type Staple struct {
	AnchorNo uint64
	Anchor   []byte // optional; normally the client already holds it
	State    []byte
	IK       []byte // identity public key (offline delegation)
	Proof    []byte // encoded map proof
}

// Encode returns the staple's canonical encoding.
func (s *Staple) Encode() []byte {
	var b wire.Builder
	b.U64(s.AnchorNo)
	b.V24(s.Anchor)
	b.V16(s.State)
	b.V16(s.IK)
	b.V16(s.Proof)
	return b.B
}

// DecodeStaple parses a staple.
func DecodeStaple(p []byte) (*Staple, error) {
	r := &wire.Reader{B: p}
	s := &Staple{AnchorNo: r.U64(), Anchor: r.V24(), State: r.V16(), IK: r.V16(), Proof: r.V16()}
	return s, r.Done()
}

var oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

type spki struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// IssueEpochCertificate issues the epoch certificate for eak, signed by ik.
func IssueEpochCertificate(ik *sig.PrivateKey, domain string, eak x509prof.Key, notBefore time.Time) []byte {
	return x509prof.EpochCertificate(domain, &x509prof.MLDSA65Key{Priv: ik}, eak, notBefore)
}

// OIDStapleExtension identifies the measurement-only carriage of the staple
// as a non-critical certificate extension. It lies under the private
// enterprise number that IANA reserves for documentation (RFC 5612).
var OIDStapleExtension = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}

// IssueEpochCertificateWithStaple issues an epoch certificate that also
// carries the staple, as a non-critical extension. The specification carries
// the staple in the certificate-status field of the TLS certificate entry;
// this variant exists only because the OpenSSL build used for measurements
// did not deliver custom status payloads in TLS 1.3. It adds the bytes of
// one extension header to the handshake and changes nothing else that the
// client verifies.
func IssueEpochCertificateWithStaple(ik *sig.PrivateKey, domain string, eak x509prof.Key, notBefore time.Time, staple []byte) []byte {
	v, _ := asn1.Marshal(staple)
	return x509prof.EpochCertificate(domain, &x509prof.MLDSA65Key{Priv: ik}, eak, notBefore,
		pkix.Extension{Id: OIDStapleExtension, Value: v})
}

// Verify checks a certificate-profile server for domain: the anchor and map
// proof (state of domain), the identity key, and the epoch certificate issued
// by it. The caller's TLS stack has already verified CertificateVerify with
// the certificate's key. With logged delegation the epoch key must instead be
// listed in the state.
func Verify(t *client.Trust, store *client.Store, domain string, certDER, staple []byte) error {
	if len(staple) == 0 {
		// Measurement variant: the staple is inside the epoch certificate.
		if c, err := x509.ParseCertificate(certDER); err == nil {
			for _, e := range c.Extensions {
				if e.Id.Equal(OIDStapleExtension) {
					asn1.Unmarshal(e.Value, &staple)
				}
			}
		}
	}
	s, err := DecodeStaple(staple)
	if err != nil {
		return err
	}
	if len(s.Anchor) != 0 {
		if _, err := store.Add(s.Anchor); err != nil {
			return err
		}
	}
	if s.AnchorNo+t.MaxLag < store.Newest() {
		return errors.New("certprof: staple lags behind the anchors this client holds")
	}
	cp, ok := store.Get(s.AnchorNo)
	if !ok {
		return errors.New("certprof: unknown anchor")
	}
	pr := &wire.Reader{B: s.Proof}
	proof, err := smt.DecodeProof(pr)
	if err != nil || pr.Done() != nil {
		return errors.New("certprof: malformed map proof")
	}
	st, err := t.VerifyState(cp, domain, s.State, proof)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return err
	}
	var key spki
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &key); err != nil || !key.Algorithm.Algorithm.Equal(oidMLDSA65) {
		return errors.New("certprof: epoch key is not ML-DSA-65")
	}
	eak, err := sig.ParsePublicKey(key.PublicKey.Bytes)
	if err != nil {
		return err
	}
	if st.Flags&ident.FlagLoggedDelegation != 0 {
		_, err := t.VerifyEpochKey(st, nil, nil, eak.Bytes())
		return err
	}
	ik, err := sig.ParsePublicKey(s.IK)
	if err != nil {
		return err
	}
	if ik.Fingerprint() != st.IK {
		return errors.New("certprof: identity key does not match the state")
	}
	if !ik.Verify("", cert.RawTBSCertificate, cert.Signature) {
		return errors.New("certprof: epoch certificate not signed by the identity key")
	}
	now := time.Unix(int64(t.Clock()), 0)
	skew := time.Duration(t.Skew) * time.Second
	if cert.NotAfter.Sub(cert.NotBefore) > time.Duration(t.MaxCred)*time.Second {
		return errors.New("certprof: epoch certificate lifetime too long")
	}
	if now.Add(skew).Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return errors.New("certprof: epoch certificate not valid now")
	}
	if err := cert.VerifyHostname(domain); err != nil {
		return err
	}
	return nil
}
