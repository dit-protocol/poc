package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/dit-protocol/poc/certprof"
	"github.com/dit-protocol/poc/node"
	"github.com/dit-protocol/poc/wire"
	"github.com/dit-protocol/poc/x509prof"
)

// exportOpenSSL writes what the OpenSSL measurements need, for the same
// deployment the Go server uses: certificate chains for the conventional
// baselines (ECDSA, ML-DSA-44, ML-DSA-65), and for the DIT certificate profile
// an epoch certificate issued by od.example's identity key, its key, the
// staple, the client trust configuration and the anchor the client holds.
func exportOpenSSL(s *setup, dir string) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		panic(err)
	}
	w := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			panic(err)
		}
	}
	for _, c := range []struct {
		alg     string
		key     func() x509prof.Key
		hs, sgn byte
	}{
		{"ecdsa", func() x509prof.Key { return x509prof.NewECDSA() }, 4, 3},
		{"mldsa44", func() x509prof.Key { return x509prof.NewMLDSA44Seeded() }, 8, 0x11},
		{"mldsa65", func() x509prof.Key { return x509prof.NewMLDSA65Seeded() }, 8, 0x12},
	} {
		ch := x509prof.NewChain("www."+sniHybrid, c.key, 2, c.hs, c.sgn)
		must(x509prof.WritePEM(filepath.Join(dir, c.alg+"-root.pem"), "CERTIFICATE", ch.Root))
		must(x509prof.WritePEM(filepath.Join(dir, c.alg+"-chain.pem"), "CERTIFICATE", ch.Leaf, ch.Intermediate))
		must(x509prof.WritePEM(filepath.Join(dir, c.alg+"-key.pem"), "PRIVATE KEY", ch.LeafKey.(x509prof.Exportable).PKCS8()))
	}
	// DIT certificate profile, offline delegation, for od.example.
	eak := x509prof.NewMLDSA65Seeded()
	lk, err := s.W.Ledger.Lookup(sniOD)
	must(err)
	var pb wire.Builder
	lk.Proof.Encode(&pb)
	n := s.W.Ledger.Last().Number
	staple := (&certprof.Staple{AnchorNo: n, State: lk.State, IK: lk.IK, Proof: pb.B}).Encode()
	w("ditc-staple.bin", staple)
	nb := time.Unix(int64(s.W.Now), 0).Add(-time.Hour)
	plain := certprof.IssueEpochCertificate(s.OD.IK, sniOD, eak, nb)
	cert := certprof.IssueEpochCertificateWithStaple(s.OD.IK, sniOD, eak, nb, staple)
	// Bytes the measurement carries beyond the specified encoding: the
	// extension inside the certificate, minus the certificate-status
	// extension it replaces.
	w("ditc-carriage.json", []byte(fmt.Sprintf(`{"staple": %d, "cert_plain": %d, "cert_with_staple": %d, "status_ext": %d}`,
		len(staple), len(plain), len(cert), x509prof.StatusExt(len(staple)))))
	must(x509prof.WritePEM(filepath.Join(dir, "ditc-chain.pem"), "CERTIFICATE", cert))
	must(x509prof.WritePEM(filepath.Join(dir, "ditc-key.pem"), "PRIVATE KEY", eak.PKCS8()))
	w("anchor.bin", s.W.Anchors[n])
	must(node.WriteTrust(filepath.Join(dir, "trust.json"), s.W.Trust(), s.W.Now))
	fmt.Fprintln(os.Stderr, "exported OpenSSL material to", dir)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
