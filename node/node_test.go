package node

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/ledger"
	"github.com/dit-protocol/poc/owner"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/sim"
	"github.com/dit-protocol/poc/witness"
)

// switchable lets a test take a witness off the network and bring it back,
// possibly as a new process (a new WitnessServer) at the same address.
type switchable struct {
	down atomic.Bool
	h    atomic.Pointer[WitnessServer]
}

func (s *switchable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.down.Load() {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	s.h.Load().ServeHTTP(w, r)
}

type testNet struct {
	world *sim.World
	log   *LogServer
	ws    []*switchable
	keys  []*sig.PrivateKey
	v     *ident.Verifier
	ids   []*owner.Identity
	dir   string
}

// The test clock advances one hour per checkpoint, as with the hourly
// cadence of the specification.
var now atomic.Uint64

func clock() uint64 { return now.Load() }

func init() { now.Store(uint64(time.Now().Unix())) }

// newTestNet starts a log operator and seven witnesses over HTTP, quorum five.
func newTestNet(t *testing.T) *testNet {
	t.Helper()
	w := sim.New(0, 0)
	w.Now = clock()
	v := &ident.Verifier{Params: ident.DefaultParams, Anchor: w.Root.Anchor()}
	n := &testNet{world: w, v: v, dir: t.TempDir()}
	n.log = &LogServer{L: ledger.New("log.dit.example", v), Quorum: 5, Timeout: 10 * time.Second, Clock: clock}
	n.log.SealInitial()
	boot := httptest.NewRecorder()
	n.log.ServeHTTP(boot, httptest.NewRequest("GET", "/v1/bootstrap", nil))
	cp, fr, err := DecodeBootstrap(boot.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		k := sig.Generate()
		wt, err := witness.NewFrom(v, clock, 300, cp, fr)
		if err != nil {
			t.Fatal(err)
		}
		wt.Key = k
		sw := &switchable{}
		sw.h.Store(&WitnessServer{W: wt, StatePath: filepath.Join(n.dir, fmt.Sprintf("w%d.state", i))})
		srv := httptest.NewServer(sw)
		t.Cleanup(srv.Close)
		n.ws = append(n.ws, sw)
		n.keys = append(n.keys, k)
		n.log.Witnesses = append(n.log.Witnesses, WitnessRef{Name: fmt.Sprintf("w%d", i), URL: srv.URL, Pub: k.Pub})
	}
	return n
}

// submit queues k operations: enrolments first, then renewals and rotations.
func (n *testNet) submit(k int) {
	w := n.world
	w.Now = clock()
	for i := 0; i < k; i++ {
		if len(n.ids) < k {
			id := owner.New(fmt.Sprintf("d%03d.example", len(n.ids)), 3, 5, 0)
			n.log.Submit(id.Genesis(w.Now+ident.DefaultParams.MaxLease, w.DNSProof(id.Domain, id.Commitment())))
			n.ids = append(n.ids, id)
			continue
		}
		id := n.ids[i%len(n.ids)]
		if i%2 == 0 {
			n.log.Submit(id.Renew(w.Now+ident.DefaultParams.MaxLease, w.DNSProof(id.Domain, id.Commitment())))
		} else {
			n.log.Submit(id.Rotate())
		}
	}
}

func (n *testNet) round(t *testing.T, ops int) RoundMetric {
	t.Helper()
	n.submit(ops)
	now.Add(3600)
	m := n.log.Round()
	if m.Rejected != 0 {
		t.Fatalf("checkpoint %d: %d operations rejected", m.Number, m.Rejected)
	}
	return m
}

func anchored(m RoundMetric) bool { return m.QuorumMs >= 0 && m.Cosigs >= 5 }

func TestNetworkAnchors(t *testing.T) {
	n := newTestNet(t)
	for r := 0; r < 3; r++ {
		m := n.round(t, 6)
		if !anchored(m) || m.Cosigs != 7 {
			t.Fatalf("checkpoint %d: cosigs %d quorum %.1f ms", m.Number, m.Cosigs, m.QuorumMs)
		}
	}
}

func TestNetworkOutageAndCatchUp(t *testing.T) {
	n := newTestNet(t)
	n.round(t, 4)
	// Two witnesses down: the quorum of five is still reachable.
	n.ws[5].down.Store(true)
	n.ws[6].down.Store(true)
	if m := n.round(t, 4); !anchored(m) || m.Cosigs != 5 {
		t.Fatalf("two down: cosigs %d", m.Cosigs)
	}
	// Three down: nothing can be anchored.
	n.ws[4].down.Store(true)
	for r := 0; r < 2; r++ {
		if m := n.round(t, 4); anchored(m) {
			t.Fatalf("three down: checkpoint %d anchored with %d cosignatures", m.Number, m.Cosigs)
		}
	}
	// One returns: the log replays what it missed, it re-executes without
	// cosigning, and the next checkpoint is anchored again.
	n.ws[4].down.Store(false)
	m := n.round(t, 4)
	if !anchored(m) {
		t.Fatalf("after return: cosigs %d", m.Cosigs)
	}
	if got := m.Witness[4].Catchups; got != 2 {
		t.Fatalf("returning witness caught up %d checkpoints, want 2", got)
	}
}

func TestNetworkCrashRestore(t *testing.T) {
	n := newTestNet(t)
	n.round(t, 4)
	n.round(t, 4)
	// Witness 2 crashes; a new process restores its saved state.
	n.ws[2].down.Store(true)
	n.round(t, 4)
	n.round(t, 4)
	old := n.ws[2].h.Load()
	wt := witness.New(n.v, clock, 300)
	wt.Key = n.keys[2]
	restarted := &WitnessServer{W: wt, StatePath: old.StatePath}
	if ok, err := restarted.LoadOrInit(); err != nil || !ok {
		t.Fatalf("restore: %v %v", ok, err)
	}
	if restarted.W.Last().Number != old.W.Last().Number {
		t.Fatalf("restored at %d, crashed at %d", restarted.W.Last().Number, old.W.Last().Number)
	}
	n.ws[2].h.Store(restarted)
	n.ws[2].down.Store(false)
	m := n.round(t, 4)
	if m.Cosigs != 7 || m.Witness[2].Catchups != 2 {
		t.Fatalf("after restart: cosigs %d, catch-ups %d", m.Cosigs, m.Witness[2].Catchups)
	}
}

func TestNetworkEquivocation(t *testing.T) {
	n := newTestNet(t)
	n.round(t, 4)
	n.log.ForkAt = n.log.L.Last().Number + 1
	m := n.round(t, 4)
	if m.Fork == nil {
		t.Fatal("no fork recorded")
	}
	if m.Fork.CosigsA >= 5 || m.Fork.CosigsB >= 5 || anchored(m) {
		t.Fatalf("equivocation anchored: %d / %d cosignatures", m.Fork.CosigsA, m.Fork.CosigsB)
	}
	// Each witness has cosigned one version; none will cosign a successor of
	// the other, so the log cannot be anchored again.
	if m2 := n.round(t, 4); anchored(m2) {
		t.Fatalf("checkpoint after fork anchored with %d cosignatures", m2.Cosigs)
	}
}
