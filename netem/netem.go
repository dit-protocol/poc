// Package netem is a user-space network emulator. Each emulated host is a
// Linux network namespace with a TUN device; the emulator reads every IPv4
// packet a host sends, and delivers it to the destination host after the
// delay, loss and serialisation time of the two access links on its path.
// Endpoints run the unmodified kernel TCP/IP stack, so retransmission,
// congestion control and the initial congestion window behave as on a real
// network. It replaces tc-netem on kernels that do not provide it.
//
// Link model, for a packet of s bytes from host i to host j:
//
//	uplink of i:   lost with probability loss_i; else serialised at rate_i
//	               (FIFO, drop-tail queue) and propagated for delay_i
//	downlink of j: lost with probability loss_j; else serialised at rate_j
//	               and propagated for delay_j
//
// so the one-way delay is delay_i + delay_j plus queueing, and the round-trip
// time between i and j is 2(delay_i + delay_j).
package netem

import (
	"container/heap"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Link describes a host's access link (applied in both directions).
type Link struct {
	Delay    time.Duration // one-way propagation delay
	Loss     float64       // independent loss probability per packet and direction
	RateMbps float64       // serialisation rate; 0 means unlimited
	Queue    int           // queue limit in packets (drop-tail); 0 means 1000
}

// Device is a packet interface of one host (a TUN device in practice).
type Device interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(p []byte) error
}

type host struct {
	name    string
	ip      [4]byte
	dev     Device
	link    Link
	mu      sync.Mutex
	upFree  time.Time // when the uplink finishes its current backlog
	dnFree  time.Time
	upQueue int
	dnQueue int
}

type packet struct {
	at   time.Time
	to   *host
	data []byte
	seq  uint64
	down bool // true: packet is in the destination's downlink queue
}

type pq []*packet

func (q pq) Len() int { return len(q) }
func (q pq) Less(i, j int) bool {
	if q[i].at.Equal(q[j].at) {
		return q[i].seq < q[j].seq
	}
	return q[i].at.Before(q[j].at)
}
func (q pq) Swap(i, j int)       { q[i], q[j] = q[j], q[i] }
func (q *pq) Push(x interface{}) { *q = append(*q, x.(*packet)) }
func (q *pq) Pop() interface{} {
	o := *q
	p := o[len(o)-1]
	*q = o[:len(o)-1]
	return p
}

// Stats counts packets.
type Stats struct {
	Sent, Delivered, Lost, QueueDrops, NoRoute uint64
}

// Emulator forwards packets between hosts.
type Emulator struct {
	hosts []*host
	byIP  map[[4]byte]*host
	mu    sync.Mutex
	q     pq
	seq   uint64
	wake  chan struct{}
	rnd   *rand.Rand
	rmu   sync.Mutex
	st    struct{ sent, delivered, lost, qdrop, noroute atomic.Uint64 }
}

// New creates an emulator. seed makes loss decisions reproducible.
func New(seed int64) *Emulator {
	return &Emulator{byIP: map[[4]byte]*host{}, wake: make(chan struct{}, 1), rnd: rand.New(rand.NewSource(seed))}
}

// AddHost registers a host with its address and access link.
func (e *Emulator) AddHost(name string, ip net.IP, dev Device, l Link) error {
	v4 := ip.To4()
	if v4 == nil {
		return fmt.Errorf("netem: %s: IPv4 address required", name)
	}
	if l.Queue == 0 {
		l.Queue = 1000
	}
	h := &host{name: name, dev: dev, link: l}
	copy(h.ip[:], v4)
	e.hosts = append(e.hosts, h)
	e.byIP[h.ip] = h
	return nil
}

// SetLink changes a host's link parameters at run time.
func (e *Emulator) SetLink(name string, l Link) error {
	for _, h := range e.hosts {
		if h.name == name {
			if l.Queue == 0 {
				l.Queue = 1000
			}
			h.mu.Lock()
			h.link = l
			h.mu.Unlock()
			return nil
		}
	}
	return fmt.Errorf("netem: unknown host %s", name)
}

// Stats returns the packet counters.
func (e *Emulator) Stats() Stats {
	return Stats{e.st.sent.Load(), e.st.delivered.Load(), e.st.lost.Load(), e.st.qdrop.Load(), e.st.noroute.Load()}
}

func (e *Emulator) lose(p float64) bool {
	if p <= 0 {
		return false
	}
	e.rmu.Lock()
	defer e.rmu.Unlock()
	return e.rnd.Float64() < p
}

func serial(size int, mbps float64) time.Duration {
	if mbps <= 0 {
		return 0
	}
	return time.Duration(float64(size*8) / (mbps * 1e6) * float64(time.Second))
}

func (e *Emulator) schedule(p *packet) {
	e.mu.Lock()
	e.seq++
	p.seq = e.seq
	heap.Push(&e.q, p)
	e.mu.Unlock()
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Run starts the reader of every host and the delivery loop. It does not return.
func (e *Emulator) Run() {
	for _, h := range e.hosts {
		go e.read(h)
	}
	e.deliver()
}

func (e *Emulator) read(src *host) {
	buf := make([]byte, 65536)
	for {
		n, err := src.dev.ReadPacket(buf)
		if err != nil {
			return
		}
		if n < 20 || buf[0]>>4 != 4 {
			continue // IPv4 only
		}
		var dst [4]byte
		copy(dst[:], buf[16:20])
		e.st.sent.Add(1)
		to := e.byIP[dst]
		if to == nil {
			e.st.noroute.Add(1)
			continue
		}
		size := int(binary.BigEndian.Uint16(buf[2:4]))
		if size > n || size == 0 {
			size = n
		}
		src.mu.Lock()
		l := src.link
		if e.lose(l.Loss) {
			src.mu.Unlock()
			e.st.lost.Add(1)
			continue
		}
		now := time.Now()
		if src.upFree.Before(now) {
			src.upFree = now
			src.upQueue = 0
		}
		if src.upQueue >= l.Queue {
			src.mu.Unlock()
			e.st.qdrop.Add(1)
			continue
		}
		src.upQueue++
		src.upFree = src.upFree.Add(serial(size, l.RateMbps))
		left := src.upFree
		at := left.Add(l.Delay)
		src.mu.Unlock()
		data := append([]byte(nil), buf[:n]...)
		e.schedule(&packet{at: at, to: to, data: data})
		if l.RateMbps > 0 {
			go e.release(src, left)
		} else {
			e.release(src, left)
		}
	}
}

// release decrements the uplink queue length once a packet has left it.
func (e *Emulator) release(h *host, at time.Time) {
	time.Sleep(time.Until(at))
	h.mu.Lock()
	if h.upQueue > 0 {
		h.upQueue--
	}
	h.mu.Unlock()
}

func (e *Emulator) deliver() {
	t := time.NewTimer(time.Hour)
	for {
		e.mu.Lock()
		var next *packet
		if len(e.q) > 0 {
			next = e.q[0]
		}
		e.mu.Unlock()
		if next == nil {
			<-e.wake
			continue
		}
		d := time.Until(next.at)
		if d > 0 {
			t.Reset(d)
			select {
			case <-t.C:
			case <-e.wake:
				if !t.Stop() {
					select {
					case <-t.C:
					default:
					}
				}
			}
			continue
		}
		e.mu.Lock()
		p := heap.Pop(&e.q).(*packet)
		e.mu.Unlock()
		if !p.down {
			// Packet reached the switch: enter the destination's downlink.
			h := p.to
			h.mu.Lock()
			l := h.link
			if e.lose(l.Loss) {
				h.mu.Unlock()
				e.st.lost.Add(1)
				continue
			}
			now := time.Now()
			if h.dnFree.Before(now) {
				h.dnFree = now
				h.dnQueue = 0
			}
			if h.dnQueue >= l.Queue {
				h.mu.Unlock()
				e.st.qdrop.Add(1)
				continue
			}
			h.dnQueue++
			h.dnFree = h.dnFree.Add(serial(len(p.data), l.RateMbps))
			p.at = h.dnFree.Add(l.Delay)
			p.down = true
			h.mu.Unlock()
			e.schedule(p)
			continue
		}
		h := p.to
		h.mu.Lock()
		if h.dnQueue > 0 {
			h.dnQueue--
		}
		h.mu.Unlock()
		if err := h.dev.WritePacket(p.data); err == nil {
			e.st.delivered.Add(1)
		}
	}
}
