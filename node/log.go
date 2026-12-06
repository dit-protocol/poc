package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/ledger"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/smt"
	"github.com/dit-protocol/poc/tlog"
	"github.com/dit-protocol/poc/wire"
)

// WitnessRef is a witness the log operator sends bundles to.
type WitnessRef struct {
	Name string
	URL  string
	Pub  *sig.PublicKey
}

// LogServer is the log operator as a service:
//
//	POST /v1/op               queue an operation (log entry encoding)
//	GET  /v1/anchor/latest    newest anchor (encoded)
//	GET  /v1/anchor?n=N       anchor N
//	GET  /v1/lookup?d=NAME    stapling material: state, identity key, map proof
//	GET  /v1/bootstrap        checkpoint and log frontier, for a joining witness
//
// It seals a checkpoint every Interval, sends the bundle to every witness,
// catches up witnesses that are behind, and publishes the anchor once Quorum
// cosignatures have arrived. One JSON line per checkpoint is written to Metrics.
type LogServer struct {
	L         *ledger.Ledger
	Witnesses []WitnessRef
	Quorum    int
	Interval  time.Duration
	Timeout   time.Duration
	Metrics   io.Writer
	ForkAt    uint64 // if non-zero: equivocate at this checkpoint (experiment only)
	Clock     func() uint64

	mu      sync.Mutex
	history map[uint64]*ledger.Bundle
	anchors map[uint64][]byte
	latest  uint64
	client  *http.Client
	Stopped bool
}

// RoundMetric records one checkpoint.
type RoundMetric struct {
	Number      uint64          `json:"n"`
	Ops         int             `json:"ops"`
	Rejected    int             `json:"rejected"`
	BundleBytes int             `json:"bundle_bytes"`
	SealMs      float64         `json:"seal_ms"`
	QuorumMs    float64         `json:"quorum_ms"` // -1: no quorum
	AllMs       float64         `json:"all_ms"`
	Cosigs      int             `json:"cosigs"`
	Witness     []WitnessMetric `json:"witnesses"`
	Fork        *ForkMetric     `json:"fork,omitempty"`
	Unix        float64         `json:"t"`
}

// WitnessMetric records one witness's answer in a round.
type WitnessMetric struct {
	Name     string  `json:"name"`
	Ms       float64 `json:"ms"`
	Status   string  `json:"status"`
	Catchups int     `json:"catchups"`
}

// ForkMetric records an equivocation attempt.
type ForkMetric struct {
	CosigsA int `json:"cosigs_a"`
	CosigsB int `json:"cosigs_b"`
}

func (s *LogServer) init() {
	if s.history == nil {
		s.history = map[uint64]*ledger.Bundle{}
		s.anchors = map[uint64][]byte{}
		s.client = &http.Client{Timeout: s.Timeout}
	}
}

// Submit queues an operation.
func (s *LogServer) Submit(op *ident.Op) {
	s.mu.Lock()
	s.L.Submit(op)
	s.mu.Unlock()
}

func (s *LogServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.init()
	switch r.URL.Path {
	case "/v1/op":
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		op, err := ident.DecodeOp(body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		s.Submit(op)
		w.WriteHeader(202)
	case "/v1/ops":
		// A batch of operations, each as a 3-byte length-prefixed log entry.
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		rd := &wire.Reader{B: body}
		var ops []*ident.Op
		for len(rd.B) > 0 && rd.Err == nil {
			op, err := ident.DecodeOp(rd.V24())
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			ops = append(ops, op)
		}
		if rd.Err != nil {
			http.Error(w, rd.Err.Error(), 400)
			return
		}
		s.mu.Lock()
		for _, op := range ops {
			s.L.Submit(op)
		}
		s.mu.Unlock()
		w.WriteHeader(202)
	case "/v1/anchor/latest", "/v1/anchor":
		s.mu.Lock()
		n := s.latest
		if q := r.URL.Query().Get("n"); q != "" {
			n, _ = strconv.ParseUint(q, 10, 64)
		}
		a := s.anchors[n]
		s.mu.Unlock()
		if a == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-DIT-Anchor", strconv.FormatUint(n, 10))
		w.Write(a)
	case "/v1/lookup":
		s.mu.Lock()
		lk, err := s.L.Lookup(r.URL.Query().Get("d"))
		n := s.L.Last().Number
		s.mu.Unlock()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		var b wire.Builder
		b.U64(n)
		b.V16(lk.State)
		b.V16(lk.IK)
		lk.Proof.Encode(&b)
		w.Write(b.B)
	case "/v1/status":
		s.mu.Lock()
		st := map[string]uint64{"sealed": s.L.Last().Number, "anchored": s.latest, "entries": s.L.Entries()}
		s.mu.Unlock()
		json.NewEncoder(w).Encode(st)
	case "/v1/bootstrap":
		s.mu.Lock()
		cp := s.L.Last()
		fr := s.L.Log().Frontier()
		s.mu.Unlock()
		var b wire.Builder
		b.Raw(cp.Encode())
		b.U64(fr.Size)
		b.U16(uint16(len(fr.Nodes)))
		for _, h := range fr.Nodes {
			b.Raw(h[:])
		}
		w.Write(b.B)
	default:
		http.NotFound(w, r)
	}
}

// DecodeBootstrap parses a /v1/bootstrap response.
func DecodeBootstrap(p []byte) (ledger.Checkpoint, tlog.Frontier, error) {
	r := &wire.Reader{B: p}
	cp := ledger.DecodeCheckpoint(r)
	fr := tlog.Frontier{Size: r.U64()}
	n := int(r.U16())
	for i := 0; i < n && r.Err == nil; i++ {
		var h sig.Hash
		copy(h[:], r.Raw(sig.HashSize))
		fr.Nodes = append(fr.Nodes, h)
	}
	return cp, fr, r.Done()
}

// DecodeLookup parses a /v1/lookup response.
func DecodeLookup(p []byte) (uint64, *ledger.Lookup, error) {
	r := &wire.Reader{B: p}
	n := r.U64()
	lk := &ledger.Lookup{State: r.V16(), IK: r.V16()}
	pr, err := smt.DecodeProof(r)
	if err != nil {
		return 0, nil, err
	}
	lk.Proof = pr
	return n, lk, r.Done()
}

// SealInitial seals the current state (e.g. after loading a synthetic map)
// as an anchor cosigned by nobody; witnesses join from it via /v1/bootstrap.
func (s *LogServer) SealInitial() {
	s.init()
	s.mu.Lock()
	b, _ := s.L.Seal(s.Clock())
	s.history[b.Next.Number] = b
	s.mu.Unlock()
}

type answer struct {
	idx      int
	cs       *ledger.Cosignature
	err      error
	at       time.Duration
	catchups int
	fork     int // 0: honest bundle, 1: A, 2: B
}

func (s *LogServer) post(wr WitnessRef, b []byte, mode string) (int, []byte, error) {
	resp, err := s.client.Post(wr.URL+"/v1/bundle?mode="+mode, "application/octet-stream", bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

// deliver sends a bundle to one witness, catching it up first if needed.
func (s *LogServer) deliver(i int, b *ledger.Bundle, enc []byte, t0 time.Time, out chan<- answer, fork int) {
	wr := s.Witnesses[i]
	catchups := 0
	for attempt := 0; attempt < 3; attempt++ {
		code, body, err := s.post(wr, enc, "cosign")
		if err != nil {
			out <- answer{idx: i, err: err, at: time.Since(t0), catchups: catchups, fork: fork}
			return
		}
		switch code {
		case 200:
			cs, err := DecodeCosig(body)
			if err == nil && !wr.Pub.Verify(sig.CtxCosign, b.Next.Encode(), cs.Sig) {
				err = fmt.Errorf("bad cosignature")
			}
			out <- answer{idx: i, cs: cs, err: err, at: time.Since(t0), catchups: catchups, fork: fork}
			return
		case 409:
			last, ok := parseLast(body)
			if !ok || last >= b.Prev.Number {
				out <- answer{idx: i, err: fmt.Errorf("witness ahead or diverged (%s)", body), at: time.Since(t0), fork: fork}
				return
			}
			for n := last + 1; n <= b.Prev.Number; n++ {
				s.mu.Lock()
				hb := s.history[n]
				s.mu.Unlock()
				if hb == nil {
					out <- answer{idx: i, err: fmt.Errorf("no history for checkpoint %d", n), at: time.Since(t0), fork: fork}
					return
				}
				code, body, err := s.post(wr, hb.Encode(), "catchup")
				if err != nil || code != 204 {
					out <- answer{idx: i, err: fmt.Errorf("catch-up %d: %d %s %v", n, code, body, err), at: time.Since(t0), fork: fork}
					return
				}
				catchups++
			}
		default:
			out <- answer{idx: i, err: fmt.Errorf("%d %s", code, body), at: time.Since(t0), catchups: catchups, fork: fork}
			return
		}
	}
	out <- answer{idx: i, err: fmt.Errorf("gave up"), at: time.Since(t0), catchups: catchups, fork: fork}
}

// Round seals one checkpoint and runs the cosigning round.
func (s *LogServer) Round() RoundMetric {
	s.init()
	t0 := time.Now()
	s.mu.Lock()
	b, errs := s.L.Seal(s.Clock())
	s.history[b.Next.Number] = b
	s.mu.Unlock()
	enc := b.Encode()
	m := RoundMetric{Number: b.Next.Number, Ops: len(b.Items), Rejected: len(errs), BundleBytes: len(enc),
		SealMs: ms(time.Since(t0)), QuorumMs: -1, Unix: float64(t0.UnixNano()) / 1e9}
	out := make(chan answer, len(s.Witnesses))
	t1 := time.Now()
	fork := s.ForkAt != 0 && b.Next.Number == s.ForkAt
	var encB []byte
	var bB *ledger.Bundle
	if fork {
		// Equivocation: a second, different successor of the same checkpoint
		// (same operations, timestamp one second later). Half the witnesses
		// get one, half the other, in a single round.
		c := *b
		c.Next.Time++
		bB, encB = &c, c.Encode()
	}
	for i := range s.Witnesses {
		if fork && i >= len(s.Witnesses)/2 {
			go s.deliver(i, bB, encB, t1, out, 2)
		} else if fork {
			go s.deliver(i, b, enc, t1, out, 1)
		} else {
			go s.deliver(i, b, enc, t1, out, 0)
		}
	}
	anchor := &ledger.Anchor{CP: b.Next}
	m.Witness = make([]WitnessMetric, len(s.Witnesses))
	var fm ForkMetric
	for k := 0; k < len(s.Witnesses); k++ {
		a := <-out
		wm := WitnessMetric{Name: s.Witnesses[a.idx].Name, Ms: ms(a.at), Status: "ok", Catchups: a.catchups}
		if a.err != nil {
			wm.Status = a.err.Error()
		} else {
			switch a.fork {
			case 1:
				fm.CosigsA++
			case 2:
				fm.CosigsB++
			}
			if a.fork != 2 {
				m.Cosigs++
				if len(anchor.Cosigs) < s.Quorum {
					anchor.Cosigs = append(anchor.Cosigs, *a.cs)
					if len(anchor.Cosigs) == s.Quorum {
						m.QuorumMs = ms(a.at)
						s.mu.Lock()
						s.anchors[b.Next.Number] = anchor.Encode()
						s.latest = b.Next.Number
						s.mu.Unlock()
					}
				}
			}
		}
		m.Witness[a.idx] = wm
		m.AllMs = ms(a.at)
	}
	if fork {
		m.Fork = &fm
		if fm.CosigsA < s.Quorum && fm.CosigsB < s.Quorum {
			m.QuorumMs = -1
		}
	}
	sort.Slice(m.Witness, func(i, j int) bool { return m.Witness[i].Name < m.Witness[j].Name })
	if s.Metrics != nil {
		json.NewEncoder(s.Metrics).Encode(m)
	}
	return m
}

// Run seals checkpoints at the configured interval until Stopped.
func (s *LogServer) Run() {
	s.init()
	for !s.Stopped {
		start := time.Now()
		s.Round()
		if d := s.Interval - time.Since(start); d > 0 {
			time.Sleep(d)
		}
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1e3 }

// Silence unused-import warnings in builds without metrics files.
var _ = os.Stdout
