// Command ditwitness runs one DIT witness as a network service.
//
//	ditwitness -keygen -key w1.key                 create a key (w1.key, w1.key.pub)
//	ditwitness -listen :8080 -key w1.key -anchor root.ds -state w1.state [-bootstrap URL]
package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/node"
	"github.com/dit-protocol/poc/witness"
)

func main() {
	keygen := flag.Bool("keygen", false, "create a key and exit")
	keyPath := flag.String("key", "witness.key", "key file")
	listen := flag.String("listen", ":8080", "listen address")
	anchor := flag.String("anchor", "root.ds", "DNSSEC trust anchor (DS record)")
	state := flag.String("state", "", "state file (enables crash recovery)")
	boot := flag.String("bootstrap", "", "log URL to bootstrap from when there is no state")
	skew := flag.Uint64("skew", 300, "tolerated clock difference (s)")
	flag.Parse()
	if *keygen {
		check(node.NewKeyFile(*keyPath))
		return
	}
	k, err := node.LoadKey(*keyPath)
	check(err)
	ds, err := node.LoadAnchor(*anchor)
	check(err)
	v := &ident.Verifier{Params: ident.DefaultParams, Anchor: ds}
	clock := func() uint64 { return uint64(time.Now().Unix()) }
	w := witness.New(v, clock, *skew)
	w.Key = k
	srv := &node.WitnessServer{W: w, StatePath: *state}
	restored, err := srv.LoadOrInit()
	check(err)
	if !restored && *boot != "" {
		var body []byte
		for i := 0; i < 100; i++ {
			resp, err := http.Get(*boot + "/v1/bootstrap")
			if err == nil {
				body, _ = io.ReadAll(resp.Body)
				resp.Body.Close()
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		cp, fr, err := node.DecodeBootstrap(body)
		check(err)
		nw, err := witness.NewFrom(v, clock, *skew, cp, fr)
		check(err)
		nw.Key = k
		srv.W = nw
		fmt.Fprintf(os.Stderr, "ditwitness: bootstrapped at checkpoint %d\n", cp.Number)
	}
	fmt.Fprintf(os.Stderr, "ditwitness: listening on %s (restored=%v, last=%d)\n", *listen, restored, srv.W.Last().Number)
	check(http.ListenAndServe(*listen, srv))
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ditwitness:", err)
		os.Exit(1)
	}
}
