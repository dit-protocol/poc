// Command ditcerts writes certificate chains and keys, in PEM, for measuring
// TLS 1.3 with ML-DSA certificates on OpenSSL. It writes, into DIR:
//
//	<alg>-root.pem, <alg>-chain.pem (leaf, intermediate), <alg>-key.pem
//
// for alg in ecdsa, mldsa44, mldsa65, using the same builder (x509prof) as the
// size computations, so measured and computed handshakes carry identical
// certificates.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dit-protocol/poc/x509prof"
)

func main() {
	dir := flag.String("out", "certs", "output directory")
	name := flag.String("name", "www.hybrid.test", "DNS name in the leaf certificate")
	flag.Parse()
	os.MkdirAll(*dir, 0o755)
	for _, c := range []struct {
		alg     string
		key     func() x509prof.Key
		hs, sgn byte
	}{
		{"ecdsa", func() x509prof.Key { return x509prof.NewECDSA() }, 4, 3},
		{"mldsa44", func() x509prof.Key { return x509prof.NewMLDSA44Seeded() }, 8, 0x11},
		{"mldsa65", func() x509prof.Key { return x509prof.NewMLDSA65Seeded() }, 8, 0x12},
	} {
		ch := x509prof.NewChain(*name, c.key, 2, c.hs, c.sgn)
		must(x509prof.WritePEM(filepath.Join(*dir, c.alg+"-root.pem"), "CERTIFICATE", ch.Root))
		must(x509prof.WritePEM(filepath.Join(*dir, c.alg+"-chain.pem"), "CERTIFICATE", ch.Leaf, ch.Intermediate))
		must(x509prof.WritePEM(filepath.Join(*dir, c.alg+"-key.pem"), "PRIVATE KEY", ch.LeafKey.(x509prof.Exportable).PKCS8()))
		fmt.Printf("%s: leaf %d B, intermediate %d B\n", c.alg, len(ch.Leaf), len(ch.Intermediate))
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
