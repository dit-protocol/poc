// Command ditlog runs the DIT log operator as a network service.
//
//	ditlog -listen :8080 -anchor root.ds -witnesses witnesses.txt -quorum 5 \
//	       -interval 3s -metrics rounds.jsonl [-populate 1048576] [-forkat N]
//
// witnesses.txt has one line per witness: NAME URL PUBKEY-FILE.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/ledger"
	"github.com/dit-protocol/poc/node"
)

func main() {
	listen := flag.String("listen", ":8080", "listen address")
	anchor := flag.String("anchor", "root.ds", "DNSSEC trust anchor (DS record)")
	wfile := flag.String("witnesses", "witnesses.txt", "witness list")
	quorum := flag.Int("quorum", 5, "cosignatures per anchor")
	interval := flag.Duration("interval", 3*time.Second, "checkpoint interval")
	timeout := flag.Duration("timeout", 30*time.Second, "per-witness request timeout")
	metrics := flag.String("metrics", "rounds.jsonl", "per-checkpoint metrics (JSON lines)")
	populate := flag.Int("populate", 0, "synthetic identities to preload into the map")
	forkAt := flag.Uint64("forkat", 0, "equivocate at this checkpoint (experiment)")
	rounds := flag.Int("rounds", 0, "stop after this many checkpoints (0: run forever)")
	flag.Parse()
	ds, err := node.LoadAnchor(*anchor)
	check(err)
	v := &ident.Verifier{Params: ident.DefaultParams, Anchor: ds}
	l := ledger.New("log.dit.example", v)
	if *populate > 0 {
		l.LoadSynthetic(*populate, 0x9e3779b97f4a7c15)
	}
	mf, err := os.Create(*metrics)
	check(err)
	defer mf.Close()
	srv := &node.LogServer{L: l, Quorum: *quorum, Interval: *interval, Timeout: *timeout, Metrics: mf,
		ForkAt: *forkAt, Clock: func() uint64 { return uint64(time.Now().Unix()) }}
	f, err := os.Open(*wfile)
	check(err)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) != 3 {
			continue
		}
		pub, err := node.LoadPub(fs[2])
		check(err)
		srv.Witnesses = append(srv.Witnesses, node.WitnessRef{Name: fs[0], URL: fs[1], Pub: pub})
	}
	f.Close()
	srv.SealInitial()
	go func() { check(http.ListenAndServe(*listen, srv)) }()
	fmt.Fprintf(os.Stderr, "ditlog: %d witnesses, quorum %d, interval %v, map %d\n", len(srv.Witnesses), *quorum, *interval, l.MapSize())
	// Give witnesses time to start and bootstrap.
	time.Sleep(2 * time.Second)
	for i := 0; *rounds == 0 || i < *rounds; i++ {
		start := time.Now()
		m := srv.Round()
		fmt.Fprintf(os.Stderr, "ditlog: checkpoint %d ops %d cosigs %d quorum %.0f ms\n", m.Number, m.Ops, m.Cosigs, m.QuorumMs)
		if d := *interval - time.Since(start); d > 0 {
			time.Sleep(d)
		}
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ditlog:", err)
		os.Exit(1)
	}
}
