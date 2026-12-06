// Command ditbench runs every experiment reported in the paper and writes
// the results as JSON, as LaTeX macros and as plot data. All numbers in the
// paper's tables are produced by this program.
//
//	ditbench all   [-quick] [-out DIR]   run everything
//	ditbench tex   [DIR]                 rebuild macros and plot data from DIR/results.json
//	ditbench serve ...                   (internal) benchmark server process
//	ditbench load  ...                   (internal) load-generator process
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dit-protocol/poc/dittls"
	"github.com/dit-protocol/poc/sim"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ditbench all|serve|load [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "all":
		runAll(os.Args[2:])
	case "serve":
		runServe(os.Args[2:])
	case "load":
		runLoad(os.Args[2:])
	case "probe":
		runProbe(os.Args[2:])
	case "tex":
		// Regenerate the LaTeX macros and plot data from an existing
		// results.json without re-running any experiment.
		dir := "results"
		if len(os.Args) > 2 {
			dir = os.Args[2]
		}
		b, err := os.ReadFile(filepath.Join(dir, "results.json"))
		if err != nil {
			panic(err)
		}
		var r results
		if err := json.Unmarshal(b, &r); err != nil {
			panic(err)
		}
		writeTeX(&r, dir)
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
}

func cpuSeconds() float64 {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6 + float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
}

// ---- server process ----------------------------------------------------

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	mapSize := fs.Int("map", 1<<20, "identities in the map")
	trust := fs.String("trust", "", "path to write the trust file")
	fullAddr := fs.String("full", "127.0.0.1:0", "listen address, full handshakes")
	resAddr := fs.String("res", "127.0.0.1:0", "listen address, session resumption")
	export := fs.String("export", "", "also write OpenSSL measurement material into this directory")
	daemon := fs.Bool("daemon", false, "keep serving when stdin closes")
	fs.Parse(args)
	s := newSetup(*mapSize)
	writeTrust(*trust, s.trustFile())
	if *export != "" {
		exportOpenSSL(s, *export)
	}
	full := s.listen(*fullAddr, false)
	res := s.listen(*resAddr, true)
	runtime.GC()
	fmt.Printf("READY %s %s\n", full.Addr(), res.Addr())
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if sc.Text() == "stat" {
			fmt.Printf("STAT %d %.6f\n", served.Load(), cpuSeconds())
		}
	}
	if *daemon {
		select {}
	}
}

// ---- load generator ----------------------------------------------------

type loadResult struct {
	Handshakes int     `json:"handshakes"`
	Seconds    float64 `json:"seconds"`
	ClientCPU  float64 `json:"client_cpu_seconds"`
	Errors     int     `json:"errors"`
}

// oneConn returns a function performing one complete connection of the
// given configuration for a worker-local tester.
func oneConn(t *tester, config string) func() error {
	closeAfter := func(tc *tls.Conn, err error) error {
		if err != nil {
			return err
		}
		return tc.Close()
	}
	switch config {
	case "tls_classic_full":
		return func() error { _, tc, err := t.baseline(sniClassic, false); return closeAfter(tc, err) }
	case "tls_hybrid_full":
		return func() error { _, tc, err := t.baseline(sniHybrid, false); return closeAfter(tc, err) }
	case "dit_od_newdomain", "dit_ld_newdomain":
		sni := sniOD
		if config == "dit_ld_newdomain" {
			sni = sniLD
		}
		// Prime the anchor once; every measured connection then treats the
		// domain as new (full identity verification, anchor already held).
		if _, tc, err := t.ditConn(sni); err == nil {
			tc.Close()
		}
		return func() error {
			t.dit.Forget(sni)
			_, tc, err := t.ditConn(sni)
			return closeAfter(tc, err)
		}
	case "dit_od_repeat":
		if _, tc, err := t.ditConn(sniOD); err == nil {
			tc.Close()
		}
		return func() error { _, tc, err := t.ditConn(sniOD); return closeAfter(tc, err) }
	case "tls_hybrid_resumed":
		t.sess = tls.NewLRUClientSessionCache(4)
		return func() error {
			_, tc, err := t.baseline(sniHybrid, true)
			if err != nil {
				return err
			}
			// Read the fresh ticket; Go clients use each ticket once.
			if err := ping(tc); err != nil {
				return err
			}
			return tc.Close()
		}
	case "dit_od_resumed":
		t.dit.Session = tls.NewLRUClientSessionCache(4)
		return func() error {
			_, tc, err := t.ditConn(sniOD)
			if err != nil {
				return err
			}
			if err := ping(tc); err != nil {
				return err
			}
			return tc.Close()
		}
	}
	panic("unknown config " + config)
}

func runLoad(args []string) {
	fs := flag.NewFlagSet("load", flag.ExitOnError)
	trust := fs.String("trust", "", "trust file")
	addr := fs.String("addr", "", "server address")
	config := fs.String("config", "", "configuration")
	workers := fs.Int("workers", 12, "concurrent connections")
	secs := fs.Float64("seconds", 8, "measurement duration")
	warm := fs.Float64("warmup", 2, "warm-up duration")
	fs.Parse(args)
	tf := readTrust(*trust)
	var count, errs atomic.Int64
	var measuring atomic.Bool
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := newTester(*addr, tf)
			f := oneConn(t, *config)
			for {
				select {
				case <-stop:
					return
				default:
				}
				err := f()
				if measuring.Load() {
					if err != nil {
						errs.Add(1)
					} else {
						count.Add(1)
					}
				}
			}
		}()
	}
	time.Sleep(time.Duration(*warm * float64(time.Second)))
	c0, t0 := cpuSeconds(), time.Now()
	measuring.Store(true)
	time.Sleep(time.Duration(*secs * float64(time.Second)))
	measuring.Store(false)
	el, c1 := time.Since(t0).Seconds(), cpuSeconds()
	close(stop)
	wg.Wait()
	json.NewEncoder(os.Stdout).Encode(loadResult{int(count.Load()), el, c1 - c0, int(errs.Load())})
}

type throughput struct {
	Config        string  `json:"config"`
	PerSecond     float64 `json:"handshakes_per_second"`
	ServerCPUms   float64 `json:"server_cpu_ms_per_handshake"`
	ClientCPUms   float64 `json:"client_cpu_ms_per_handshake"`
	ServerUtil    float64 `json:"server_cpu_utilisation"`
	Handshakes    int     `json:"handshakes"`
	Errors        int     `json:"errors"`
	ServerCores   string  `json:"server_cores"`
	ClientCores   string  `json:"client_cores"`
	ClientWorkers int     `json:"client_workers"`
}

// expThroughput runs the server in its own process pinned to one core with
// GOMAXPROCS=1, and the load generator in another process on the remaining
// cores, so that the server's CPU time is measured in isolation.
func expThroughput(mapSize int, secs float64, tmp string) []throughput {
	self, _ := os.Executable()
	trustPath := filepath.Join(tmp, "trust.json")
	ncpu := runtime.NumCPU()
	clientCores := fmt.Sprintf("1-%d", ncpu-1)
	srv := exec.Command("taskset", "-c", "0", self, "serve", "-map", fmt.Sprint(mapSize), "-trust", trustPath)
	srv.Env = append(os.Environ(), "GOMAXPROCS=1")
	srv.Stderr = os.Stderr
	in, _ := srv.StdinPipe()
	outp, _ := srv.StdoutPipe()
	if err := srv.Start(); err != nil {
		panic(err)
	}
	defer func() { in.Close(); srv.Process.Kill(); srv.Wait() }()
	rd := bufio.NewReader(outp)
	line, err := rd.ReadString('\n')
	if err != nil {
		panic(err)
	}
	f := strings.Fields(line)
	fullAddr, resAddr := f[1], f[2]
	stat := func() (int, float64) {
		io.WriteString(in, "stat\n")
		l, err := rd.ReadString('\n')
		if err != nil {
			panic(err)
		}
		var n int
		var c float64
		fmt.Sscanf(l, "STAT %d %f", &n, &c)
		return n, c
	}
	workers := 4 * (ncpu - 1)
	var out []throughput
	for _, cfg := range []string{"tls_classic_full", "tls_hybrid_full", "dit_od_newdomain", "dit_ld_newdomain",
		"dit_od_repeat", "tls_hybrid_resumed", "dit_od_resumed"} {
		addr := fullAddr
		if strings.HasSuffix(cfg, "resumed") {
			addr = resAddr
		}
		// The load generator reports only connections completed inside its
		// measurement window; the server statistics are sampled around the
		// same window by running warm-up as a separate, discarded run.
		warm := exec.Command("taskset", "-c", clientCores, self, "load", "-trust", trustPath, "-addr", addr,
			"-config", cfg, "-workers", fmt.Sprint(workers), "-seconds", "1", "-warmup", "1")
		warm.Run()
		n0, c0 := stat()
		t0 := time.Now()
		ld := exec.Command("taskset", "-c", clientCores, self, "load", "-trust", trustPath, "-addr", addr,
			"-config", cfg, "-workers", fmt.Sprint(workers), "-seconds", fmt.Sprint(secs), "-warmup", "0")
		ld.Stderr = os.Stderr
		raw, err := ld.Output()
		if err != nil {
			panic(err)
		}
		el := time.Since(t0).Seconds()
		time.Sleep(200 * time.Millisecond)
		n1, c1 := stat()
		var lr loadResult
		json.Unmarshal(raw, &lr)
		n := n1 - n0
		t := throughput{Config: cfg, PerSecond: float64(lr.Handshakes) / lr.Seconds,
			ServerCPUms: 1e3 * (c1 - c0) / float64(n), ClientCPUms: 1e3 * lr.ClientCPU / float64(lr.Handshakes),
			ServerUtil: (c1 - c0) / el, Handshakes: lr.Handshakes, Errors: lr.Errors,
			ServerCores: "0", ClientCores: clientCores, ClientWorkers: workers}
		out = append(out, t)
		fmt.Printf("  %-22s %8.0f hs/s  server %.3f ms CPU/hs (util %.2f)  client %.3f ms CPU/hs  errors %d\n",
			cfg, t.PerSecond, t.ServerCPUms, t.ServerUtil, t.ClientCPUms, t.Errors)
	}
	return out
}

// ---- latency under emulated round-trip time -----------------------------

// relay forwards a TCP connection, delaying each direction by half the
// round-trip time. It runs in user space; it reproduces the number of round
// trips of a protocol exactly but not congestion-window effects.
func relay(target string, oneWay time.Duration) net.Listener {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	pump := func(dst, src net.Conn) {
		type chunk struct {
			due time.Time
			b   []byte
		}
		ch := make(chan chunk, 1024)
		go func() {
			for c := range ch {
				time.Sleep(time.Until(c.due))
				if _, err := dst.Write(c.b); err != nil {
					break
				}
			}
			dst.Close()
			for range ch {
			}
		}()
		buf := make([]byte, 65536)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				ch <- chunk{time.Now().Add(oneWay), append([]byte(nil), buf[:n]...)}
			}
			if err != nil {
				break
			}
		}
		close(ch)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				up, err := net.Dial("tcp", target)
				if err != nil {
					c.Close()
					return
				}
				go pump(up, c)
				pump(c, up)
			}()
		}
	}()
	return ln
}

type latency struct {
	Config string  `json:"config"`
	RTTms  int     `json:"rtt_ms"`
	N      int     `json:"n"`
	P50    float64 `json:"p50_ms"`
	P95    float64 `json:"p95_ms"`
	P99    float64 `json:"p99_ms"`
	Mean   float64 `json:"mean_ms"`
}

// expLatency measures the time from the start of the TLS handshake until the
// client has authenticated the server and may send its first request byte.
func expLatency(s *setup, rtts []int, n, conc int) []latency {
	full := s.listen("127.0.0.1:0", false)
	res := s.listen("127.0.0.1:0", true)
	defer full.Close()
	defer res.Close()
	tf := s.trustFile()
	var out []latency
	// The benchmark process also holds the log operator's map (millions of
	// heap objects). Collector pauses caused by that heap would appear as
	// latency outliers that no real client or server would see, so the
	// collector is paused for the duration of the latency runs.
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	for _, rtt := range rtts {
		rf := relay(full.Addr().String(), time.Duration(rtt)*time.Millisecond/2)
		rr := relay(res.Addr().String(), time.Duration(rtt)*time.Millisecond/2)
		for _, cfg := range []string{"tls_hybrid_full", "dit_od_first", "dit_od_newdomain", "dit_od_repeat",
			"tls_hybrid_resumed", "dit_od_resumed"} {
			addr := rf.Addr().String()
			if strings.HasSuffix(cfg, "resumed") {
				addr = rr.Addr().String()
			}
			samples := make([]float64, 0, n)
			var mu sync.Mutex
			var wg sync.WaitGroup
			per := n / conc
			for w := 0; w < conc; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					t := newTester(addr, tf)
					var run func() (time.Duration, error)
					timed := func(f func() (*countConn, *tls.Conn, error)) (time.Duration, error) {
						raw, err := net.Dial("tcp", addr)
						if err != nil {
							return 0, err
						}
						raw.Close()
						t0 := time.Now()
						_, tc, err := f()
						d := time.Since(t0)
						if err != nil {
							return 0, err
						}
						if strings.HasSuffix(cfg, "resumed") {
							ping(tc) // collect the next ticket (not timed)
						}
						tc.Close()
						return d, nil
					}
					switch cfg {
					case "tls_hybrid_full":
						run = func() (time.Duration, error) {
							return timed(func() (*countConn, *tls.Conn, error) { return t.baseline(sniHybrid, false) })
						}
					case "dit_od_first":
						run = func() (time.Duration, error) {
							t.dit = dittls.NewClient(t.trust)
							return timed(func() (*countConn, *tls.Conn, error) { return t.ditConn(sniOD) })
						}
					case "dit_od_newdomain":
						timed(func() (*countConn, *tls.Conn, error) { return t.ditConn(sniOD) })
						run = func() (time.Duration, error) {
							t.dit.Forget(sniOD)
							return timed(func() (*countConn, *tls.Conn, error) { return t.ditConn(sniOD) })
						}
					case "dit_od_repeat":
						timed(func() (*countConn, *tls.Conn, error) { return t.ditConn(sniOD) })
						run = func() (time.Duration, error) {
							return timed(func() (*countConn, *tls.Conn, error) { return t.ditConn(sniOD) })
						}
					case "tls_hybrid_resumed":
						t.sess = tls.NewLRUClientSessionCache(4)
						timed(func() (*countConn, *tls.Conn, error) { return t.baseline(sniHybrid, true) })
						run = func() (time.Duration, error) {
							return timed(func() (*countConn, *tls.Conn, error) { return t.baseline(sniHybrid, true) })
						}
					case "dit_od_resumed":
						t.dit.Session = tls.NewLRUClientSessionCache(4)
						raw, _ := net.Dial("tcp", addr)
						cc := &countConn{Conn: raw}
						if tc, err := t.dit.Dial(cc, sniOD); err == nil {
							ping(tc)
							tc.Close()
						}
						run = func() (time.Duration, error) {
							return timed(func() (*countConn, *tls.Conn, error) { return t.ditConn(sniOD) })
						}
					}
					for i := 0; i < per; i++ {
						d, err := run()
						if err != nil {
							panic(fmt.Sprintf("%s rtt=%d: %v", cfg, rtt, err))
						}
						mu.Lock()
						samples = append(samples, float64(d.Microseconds())/1e3)
						mu.Unlock()
					}
				}()
			}
			wg.Wait()
			var sum float64
			for _, x := range samples {
				sum += x
			}
			l := latency{Config: cfg, RTTms: rtt, N: len(samples), P50: percentile(samples, 50),
				P95: percentile(samples, 95), P99: percentile(samples, 99), Mean: sum / float64(len(samples))}
			out = append(out, l)
			fmt.Printf("  rtt %3d ms  %-20s p50 %7.1f  p95 %7.1f  p99 %7.1f ms  (n=%d)\n", rtt, cfg, l.P50, l.P95, l.P99, l.N)
		}
		rf.Close()
		rr.Close()
	}
	return out
}

// ---- orchestration -------------------------------------------------------

type environment struct {
	CPU     string `json:"cpu"`
	Cores   int    `json:"cores"`
	Kernel  string `json:"kernel"`
	OS      string `json:"os"`
	Go      string `json:"go"`
	CIRCL   string `json:"circl"`
	MiekDNS string `json:"miekg_dns"`
	Date    string `json:"date"`
	MapSize int    `json:"map_size"`
	Quick   bool   `json:"quick"`
}

type results struct {
	Env        environment  `json:"environment"`
	Micro      []micro      `json:"micro"`
	Proofs     []proofStat  `json:"map_proofs"`
	Witness    []opCost     `json:"witness"`
	Sizes      *sizes       `json:"sizes"`
	Verify     verifyCost   `json:"client_verify"`
	Bytes      []hsBytes    `json:"handshake_bytes"`
	Encoding   encCost      `json:"encoding"`
	Throughput []throughput `json:"throughput"`
	Latency    []latency    `json:"latency"`
}

func env() environment {
	e := environment{Cores: runtime.NumCPU(), Go: runtime.Version(), Date: time.Now().UTC().Format("2006-01-02")}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "model name") {
				e.CPU = strings.TrimSpace(strings.SplitN(l, ":", 2)[1])
				break
			}
		}
	}
	if b, err := exec.Command("uname", "-r").Output(); err == nil {
		e.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				e.OS = strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), "\"")
			}
		}
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			switch d.Path {
			case "github.com/cloudflare/circl":
				e.CIRCL = d.Version
			case "github.com/miekg/dns":
				e.MiekDNS = d.Version
			}
		}
	}
	return e
}

func runAll(args []string) {
	fs := flag.NewFlagSet("all", flag.ExitOnError)
	quick := fs.Bool("quick", false, "small parameters, for a smoke test")
	outDir := fs.String("out", "results", "output directory")
	fs.Parse(args)
	os.MkdirAll(*outDir, 0o755)

	mapSize, proofSizes, perKind, reps := 1<<20, []int{1 << 10, 1 << 13, 1 << 16, 1 << 20, 1 << 23}, 200, 100
	secs, latN, conc := 10.0, 800, 8
	rtts := []int{10, 40, 150}
	if *quick {
		mapSize, proofSizes, perKind, reps = 1<<12, []int{1 << 10, 1 << 12}, 20, 5
		secs, latN, conc, rtts = 1.5, 40, 8, []int{10}
	}
	r := &results{Env: env()}
	r.Env.MapSize, r.Env.Quick = mapSize, *quick

	fmt.Println("== primitive costs")
	r.Micro = expMicro()
	for _, m := range r.Micro {
		fmt.Printf("  %-20s %9.2f us\n", m.Name, m.Micro)
	}
	fmt.Println("== map proofs")
	r.Proofs = expProofs(proofSizes)
	fmt.Println("== witness re-execution")
	r.Witness, r.Sizes = expWitness(mapSize, perKind)
	fmt.Printf("== building deployment with %d identities\n", mapSize)
	s := newSetup(mapSize)
	r.Sizes.Anchor = len(s.MatOD.Anchor)
	r.Sizes.Hint = 1 + 8 + 1 + 48 + 8 + 48
	r.Sizes.Placeholder = len(s.Holder.Certificate[0])
	fmt.Println("== client verification costs")
	r.Verify = expVerify(s)
	fmt.Printf("  anchor %.0f us, state proof %.1f us, credential %.0f us, handshake signature %.0f us, DNS proof %.0f us\n",
		r.Verify.AnchorUS, r.Verify.StateUS, r.Verify.CredUS, r.Verify.HandshakeUS, r.Verify.DNSProofUS)
	fmt.Println("== encoding")
	r.Encoding = expEncoding(s)
	fmt.Printf("  authenticator: binary %d B, JSON %d B\n", r.Encoding.BinaryBytes, r.Encoding.JSONBytes)
	fmt.Println("== latency")
	r.Latency = expLatency(s, rtts, latN, conc)
	fmt.Println("== handshake bytes")
	proofBytes := len(s.MatOD.Proof)
	r.Bytes = expBytes(s, reps)
	r.Bytes = append(r.Bytes, expComputed(s, r.Bytes, r.Sizes, proofBytes)...)
	s = nil
	runtime.GC()
	debug.FreeOSMemory()
	fmt.Println("== single-core server throughput")
	tmp, _ := os.MkdirTemp("", "ditbench")
	defer os.RemoveAll(tmp)
	r.Throughput = expThroughput(mapSize, secs, tmp)

	b, _ := json.MarshalIndent(r, "", "  ")
	if err := os.WriteFile(filepath.Join(*outDir, "results.json"), b, 0o644); err != nil {
		panic(err)
	}
	writeTeX(r, *outDir)
	fmt.Println("results written to", *outDir)
	_ = sim.Interval
}
