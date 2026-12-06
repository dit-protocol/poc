// Command ditload drives a DIT log operator with operations from many domain
// owners. It holds a signed DNS hierarchy (writing its trust anchor for the
// log and witnesses), enrols domains, then submits a mix of renewals,
// rotations and delegations. It submits exactly -per operations for distinct
// domains per checkpoint, waiting for each checkpoint to be sealed.
//
//	ditload -anchor-out root.ds                      write the trust anchor and exit
//	ditload -world world.seed -log URL -per 100 -rounds 20
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"time"

	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/owner"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/sim"
	"github.com/dit-protocol/poc/wire"
)

type status struct {
	Sealed   uint64 `json:"sealed"`
	Anchored uint64 `json:"anchored"`
}

func getStatus(url string) (status, error) {
	var st status
	resp, err := http.Get(url + "/v1/status")
	if err != nil {
		return st, err
	}
	defer resp.Body.Close()
	err = json.NewDecoder(resp.Body).Decode(&st)
	return st, err
}

func main() {
	anchorOut := flag.String("anchor-out", "root.ds", "where to write the DNSSEC trust anchor")
	logURL := flag.String("log", "", "log operator URL (empty: only write the anchor and wait)")
	per := flag.Int("per", 100, "operations per checkpoint")
	rounds := flag.Int("rounds", 20, "checkpoints to drive")
	loggedFrac := flag.Float64("logged", 0.5, "fraction of domains using logged delegation")
	ready := flag.String("ready", "", "touch this file once the anchor is written")
	flag.Parse()

	w := sim.New(0, 0)
	w.Now = uint64(time.Now().Unix())
	check(os.WriteFile(*anchorOut, []byte(w.Root.Anchor().String()+"\n"), 0o644))
	if *ready != "" {
		os.WriteFile(*ready, nil, 0o644)
	}
	if *logURL == "" {
		select {}
	}
	for i := 0; ; i++ {
		if _, err := getStatus(*logURL); err == nil {
			break
		}
		if i > 300 {
			check(fmt.Errorf("log not reachable"))
		}
		time.Sleep(200 * time.Millisecond)
	}
	rnd := rand.New(rand.NewSource(1))
	var ids []*owner.Identity
	var batch wire.Builder
	submit := func(op *ident.Op) { batch.V24(op.Encode()) }
	flush := func() {
		resp, err := http.Post(*logURL+"/v1/ops", "application/octet-stream", bytes.NewReader(batch.B))
		check(err)
		resp.Body.Close()
		batch.B = batch.B[:0]
	}
	// A DNSSEC chain proof stays valid for a week; an owner re-publishes its
	// commitment (and the proof changes) only when its identity key changes.
	proofs := map[string][]byte{}
	proof := func(id *owner.Identity) []byte {
		c := id.Commitment()
		if p, ok := proofs[id.Domain+c]; ok {
			return p
		}
		p := w.DNSProof(id.Domain, c)
		proofs[id.Domain+c] = p
		return p
	}
	st, _ := getStatus(*logURL)
	for r := 0; r < *rounds; r++ {
		w.Now = uint64(time.Now().Unix())
		n := 0
		// Enrol until there are -per domains, then operate on existing ones.
		for len(ids) < *per && n < *per {
			d := fmt.Sprintf("d%06d.example", len(ids))
			flags := uint8(0)
			if rnd.Float64() < *loggedFrac {
				flags = ident.FlagLoggedDelegation
			}
			id := owner.New(d, 3, 5, flags)
			submit(id.Genesis(w.Now+ident.DefaultParams.MaxLease, proof(id)))
			ids = append(ids, id)
			n++
		}
		for _, k := range rnd.Perm(len(ids)) {
			if n >= *per {
				break
			}
			id := ids[k]
			x := rnd.Float64()
			switch {
			case x < 0.6:
				submit(id.Renew(w.Now+ident.DefaultParams.MaxLease, proof(id)))
			case x < 0.7 || id.Flags&ident.FlagLoggedDelegation == 0:
				submit(id.Rotate())
			default:
				submit(id.Delegate(sig.Generate().Pub, w.Now, w.Now+7*86400))
			}
			n++
		}
		flush()
		// Wait until the log has sealed the checkpoint containing them.
		target := st.Sealed + 1
		for {
			time.Sleep(50 * time.Millisecond)
			s2, err := getStatus(*logURL)
			if err == nil && s2.Sealed >= target {
				st = s2
				break
			}
		}
		fmt.Fprintf(os.Stderr, "ditload: round %d submitted %d ops, sealed %d anchored %d\n", r, n, st.Sealed, st.Anchored)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ditload:", err)
		os.Exit(1)
	}
}
