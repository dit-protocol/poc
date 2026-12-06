// Command ditnet runs the user-space network emulator for a testbed created
// by experiments/netbed.sh. It reads a JSON topology:
//
//	{"seed": 1, "hosts": [{"name": "h1", "ip": "10.77.0.1", "delay_ms": 10,
//	  "loss": 0.01, "rate_mbps": 100}, ...]}
//
// and also accepts link changes at run time on a control socket: each line
// written to the Unix socket is "NAME DELAY_MS LOSS RATE_MBPS". The line
// "stats" returns packet counters.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/dit-protocol/poc/netem"
)

type hostCfg struct {
	Name     string  `json:"name"`
	IP       string  `json:"ip"`
	DelayMs  float64 `json:"delay_ms"`
	Loss     float64 `json:"loss"`
	RateMbps float64 `json:"rate_mbps"`
}

type topo struct {
	Seed  int64     `json:"seed"`
	Dev   string    `json:"dev"`
	Hosts []hostCfg `json:"hosts"`
}

func link(h hostCfg) netem.Link {
	return netem.Link{Delay: time.Duration(h.DelayMs * float64(time.Millisecond)), Loss: h.Loss, RateMbps: h.RateMbps}
}

func main() {
	cfgPath := flag.String("topo", "topo.json", "topology file")
	ctl := flag.String("ctl", "/run/ditnet.sock", "control socket")
	flag.Parse()
	b, err := os.ReadFile(*cfgPath)
	if err != nil {
		panic(err)
	}
	var t topo
	if err := json.Unmarshal(b, &t); err != nil {
		panic(err)
	}
	if t.Dev == "" {
		t.Dev = "dit0"
	}
	em := netem.New(t.Seed)
	for _, h := range t.Hosts {
		tun, err := netem.OpenTun(h.Name, t.Dev)
		if err != nil {
			panic(err)
		}
		if err := em.AddHost(h.Name, net.ParseIP(h.IP), tun, link(h)); err != nil {
			panic(err)
		}
	}
	os.Remove(*ctl)
	l, err := net.Listen("unix", *ctl)
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					line := sc.Text()
					if line == "stats" {
						s := em.Stats()
						fmt.Fprintf(c, "sent %d delivered %d lost %d qdrop %d noroute %d\n", s.Sent, s.Delivered, s.Lost, s.QueueDrops, s.NoRoute)
						continue
					}
					var h hostCfg
					if _, err := fmt.Sscan(line, &h.Name, &h.DelayMs, &h.Loss, &h.RateMbps); err != nil {
						fmt.Fprintln(c, "error:", err)
						continue
					}
					if err := em.SetLink(h.Name, link(h)); err != nil {
						fmt.Fprintln(c, "error:", err)
						continue
					}
					fmt.Fprintln(c, "ok")
				}
			}(c)
		}
	}()
	fmt.Println("ditnet: running", len(t.Hosts), "hosts")
	em.Run()
}
