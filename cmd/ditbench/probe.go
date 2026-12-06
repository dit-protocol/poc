package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"net"
	"os"
	"sync"
	"time"

	"github.com/dit-protocol/poc/dittls"
)

// probeSample is one connection: time from the start of the TCP connection
// until the client has authenticated the server (milliseconds), or an error.
type probeSample struct {
	Ms  float64 `json:"ms"`
	Err string  `json:"err,omitempty"`
}

// runProbe measures time to an authenticated connection, including TCP
// connection establishment, for one configuration. It is used on the emulated
// network, where loss can hit any packet including the SYN.
func runProbe(args []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	trust := fs.String("trust", "", "trust file written by serve")
	addr := fs.String("addr", "", "full-handshake address")
	resAddr := fs.String("res", "", "resumption address")
	config := fs.String("config", "tls_hybrid_full", "configuration")
	n := fs.Int("n", 200, "connections")
	conc := fs.Int("conc", 4, "concurrent connections")
	timeout := fs.Duration("timeout", 30*time.Second, "per-connection timeout")
	out := fs.String("out", "", "JSON output")
	fs.Parse(args)
	tf := readTrust(*trust)
	var mu sync.Mutex
	var samples []probeSample
	var wg sync.WaitGroup
	per := *n / *conc
	for w := 0; w < *conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a := *addr
			resumed := *config == "tls_hybrid_resumed" || *config == "dit_od_resumed"
			if resumed {
				a = *resAddr
			}
			t := newTester(a, tf)
			// Each connection gets a deadline, so a lost connection is
			// recorded as a failure instead of stalling the run.
			dial := func(f func() (*countConn, *tls.Conn, error)) (time.Duration, error) {
				t0 := time.Now()
				done := make(chan error, 1)
				var tc *tls.Conn
				go func() {
					var err error
					_, tc, err = f()
					done <- err
				}()
				select {
				case err := <-done:
					d := time.Since(t0)
					if err != nil {
						return d, err
					}
					if resumed {
						tc.SetDeadline(time.Now().Add(*timeout))
						ping(tc) // collect the next ticket (not timed)
					}
					tc.Close()
					return d, nil
				case <-time.After(*timeout):
					return *timeout, errTimeout
				}
			}
			var run func() (time.Duration, error)
			switch *config {
			case "tls_classic_full":
				run = func() (time.Duration, error) {
					return dial(func() (*countConn, *tls.Conn, error) { return t.baseline(sniClassic, false) })
				}
			case "tls_hybrid_full":
				run = func() (time.Duration, error) {
					return dial(func() (*countConn, *tls.Conn, error) { return t.baseline(sniHybrid, false) })
				}
			case "dit_od_newdomain", "dit_ld_newdomain":
				sni := sniOD
				if *config == "dit_ld_newdomain" {
					sni = sniLD
				}
				dial(func() (*countConn, *tls.Conn, error) { return t.ditConn(sni) }) // obtain the anchor
				run = func() (time.Duration, error) {
					t.dit.Forget(sni)
					return dial(func() (*countConn, *tls.Conn, error) { return t.ditConn(sni) })
				}
			case "dit_od_repeat":
				dial(func() (*countConn, *tls.Conn, error) { return t.ditConn(sniOD) })
				run = func() (time.Duration, error) {
					return dial(func() (*countConn, *tls.Conn, error) { return t.ditConn(sniOD) })
				}
			case "tls_hybrid_resumed":
				t.sess = tls.NewLRUClientSessionCache(4)
				dial(func() (*countConn, *tls.Conn, error) { return t.baseline(sniHybrid, true) })
				run = func() (time.Duration, error) {
					return dial(func() (*countConn, *tls.Conn, error) { return t.baseline(sniHybrid, true) })
				}
			case "dit_od_resumed":
				t.dit.Session = tls.NewLRUClientSessionCache(4)
				dial(func() (*countConn, *tls.Conn, error) { return t.ditConn(sniOD) })
				run = func() (time.Duration, error) {
					return dial(func() (*countConn, *tls.Conn, error) { return t.ditConn(sniOD) })
				}
			default:
				panic("unknown config " + *config)
			}
			for i := 0; i < per; i++ {
				d, err := run()
				s := probeSample{Ms: float64(d.Microseconds()) / 1e3}
				if err != nil {
					s.Err = err.Error()
				}
				mu.Lock()
				samples = append(samples, s)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	b, _ := json.Marshal(map[string]interface{}{"config": *config, "samples": samples})
	if *out == "" {
		os.Stdout.Write(b)
		return
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		panic(err)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string { return "timeout" }

var errTimeout error = timeoutErr{}

var _ = net.Dial
var _ = dittls.ALPN
