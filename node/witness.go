// Package node runs the log operator and the witnesses as network services,
// so that the experiments can place them on separate (emulated) hosts.
// Requests and responses carry the canonical binary encodings of the
// protocol objects over HTTP/1.1.
package node

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/dit-protocol/poc/ledger"
	"github.com/dit-protocol/poc/wire"
	"github.com/dit-protocol/poc/witness"
)

// WitnessServer exposes a witness:
//
//	POST /v1/bundle?mode=cosign|catchup   bundle in, cosignature out
//	GET  /v1/last                         number of the last processed checkpoint
//	GET  /v1/stats                        counters and process CPU time (JSON)
//
// A bundle that does not extend the witness's last checkpoint is answered
// with 409 and the body "last=N", so the log operator can catch it up.
type WitnessServer struct {
	W         *witness.Witness
	StatePath string // if set, state is saved after every processed bundle

	mu    sync.Mutex
	stats WitnessStats
}

// WitnessStats are the counters reported by /v1/stats.
type WitnessStats struct {
	Bundles    int     `json:"bundles"`
	Catchups   int     `json:"catchups"`
	Ops        int     `json:"ops"`
	Refused    int     `json:"refused"`
	BytesIn    int64   `json:"bytes_in"`
	VerifyMs   float64 `json:"verify_ms"`
	PersistMs  float64 `json:"persist_ms"`
	CPUSeconds float64 `json:"cpu_seconds"`
}

func cpuSeconds() float64 {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return float64(ru.Utime.Sec+ru.Stime.Sec) + float64(ru.Utime.Usec+ru.Stime.Usec)/1e6
}

// EncodeCosig and DecodeCosig carry a cosignature over the wire.
func EncodeCosig(c *ledger.Cosignature) []byte {
	var b wire.Builder
	b.Raw(c.Witness[:])
	b.V16(c.Sig)
	return b.B
}

func DecodeCosig(p []byte) (*ledger.Cosignature, error) {
	r := &wire.Reader{B: p}
	c := &ledger.Cosignature{}
	copy(c.Witness[:], r.Raw(len(c.Witness)))
	c.Sig = r.V16()
	return c, r.Done()
}

func (s *WitnessServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/last":
		s.mu.Lock()
		n := s.W.Last().Number
		s.mu.Unlock()
		fmt.Fprint(w, n)
	case "/v1/stats":
		s.mu.Lock()
		st := s.stats
		s.mu.Unlock()
		st.CPUSeconds = cpuSeconds()
		json.NewEncoder(w).Encode(st)
	case "/v1/bundle":
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		b, err := ledger.DecodeBundle(body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		catchup := r.URL.Query().Get("mode") == "catchup"
		s.mu.Lock()
		defer s.mu.Unlock()
		s.stats.BytesIn += int64(len(body))
		if last := s.W.Last().Number; b.Prev.Number != last {
			w.WriteHeader(409)
			fmt.Fprintf(w, "last=%d", last)
			return
		}
		t0 := time.Now()
		var cs *ledger.Cosignature
		if catchup {
			err = s.W.CatchUp(b)
		} else {
			cs, err = s.W.Cosign(b)
		}
		s.stats.VerifyMs += float64(time.Since(t0).Microseconds()) / 1e3
		if err != nil {
			s.stats.Refused++
			http.Error(w, err.Error(), 422)
			return
		}
		if catchup {
			s.stats.Catchups++
		} else {
			s.stats.Bundles++
		}
		s.stats.Ops += len(b.Items)
		if s.StatePath != "" {
			t1 := time.Now()
			if err := s.W.SaveState(s.StatePath); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			s.stats.PersistMs += float64(time.Since(t1).Microseconds()) / 1e3
		}
		if catchup {
			w.WriteHeader(204)
			return
		}
		w.Write(EncodeCosig(cs))
	default:
		http.NotFound(w, r)
	}
}

// LoadOrInit restores the witness state from path if it exists.
func (s *WitnessServer) LoadOrInit() (bool, error) {
	if s.StatePath == "" {
		return false, nil
	}
	b, err := os.ReadFile(s.StatePath)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, s.W.UnmarshalState(b)
}

// parseLast reads the "last=N" body of a 409 response.
func parseLast(b []byte) (uint64, bool) {
	s := string(b)
	if len(s) < 6 || s[:5] != "last=" {
		return 0, false
	}
	n, err := strconv.ParseUint(s[5:], 10, 64)
	return n, err == nil
}
