package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/dit-protocol/poc/client"
	"github.com/dit-protocol/poc/dittls"
	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/owner"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/sim"
	"github.com/dit-protocol/poc/x509prof"
)

// Server names select the configuration under test.
const (
	sniClassic = "classic.test" // TLS 1.3, X25519, ECDSA P-256 chain
	sniHybrid  = "hybrid.test"  // TLS 1.3, X25519MLKEM768, ECDSA P-256 chain
	sniOD      = "od.example"   // DIT, exporter binding, offline delegation
	sniLD      = "ld.example"   // DIT, exporter binding, logged delegation
)

// setup is everything a benchmark server holds.
type setup struct {
	W       *sim.World
	OD, LD  *owner.Identity
	MatOD   *dittls.Material
	MatLD   *dittls.Material
	Chain   *x509prof.Chain
	ChainTL tls.Certificate
	Holder  tls.Certificate
	MapSize int
}

// trustFile is what a benchmark client needs to know about the server's world.
type trustFile struct {
	Origin    string   `json:"origin"`
	Witnesses []string `json:"witnesses"`
	Quorum    int      `json:"quorum"`
	Now       uint64   `json:"now"`
	Root      string   `json:"root"`
}

// newSetup builds a deployment whose map holds mapSize identities and two
// enrolled domains, one per delegation mode.
func newSetup(mapSize int) *setup {
	s := &setup{W: sim.New(7, 5), MapSize: mapSize}
	w := s.W
	if mapSize > 0 {
		w.Populate(mapSize)
		w.Advance(sim.Interval)
	}
	s.OD = w.Enroll(sniOD, 0)
	s.LD = w.Enroll(sniLD, ident.FlagLoggedDelegation)
	if err := w.Activate(); err != nil {
		panic(err)
	}
	w.Advance(sim.Interval)
	ldKey := sig.Generate()
	w.Ledger.Submit(s.LD.Delegate(ldKey.Pub, w.Now, w.Now+7*86400))
	mustSeal(w)
	n := w.Ledger.Last().Number
	ek := s.OD.NewEpochKey(w.Now, w.Now+86400)
	lk, _ := w.Ledger.Lookup(sniOD)
	s.MatOD = dittls.NewMaterial(sniOD, n, w.Anchors[n], lk, ek.Key, ek.Cred)
	lk, _ = w.Ledger.Lookup(sniLD)
	s.MatLD = dittls.NewMaterial(sniLD, n, w.Anchors[n], lk, ldKey, nil)

	s.Chain = x509prof.NewChain("www."+sniHybrid, func() x509prof.Key { return x509prof.NewECDSA() }, 2, 4, 3)
	s.ChainTL = tls.Certificate{Certificate: [][]byte{s.Chain.Leaf, s.Chain.Intermediate},
		PrivateKey: s.Chain.LeafKey.(*x509prof.ECDSAKey).Priv}
	s.Holder = dittls.PlaceholderCert("dit.invalid")
	return s
}

func mustSeal(w *sim.World) {
	if _, err := w.Seal(); err != nil {
		panic(err)
	}
}

func (s *setup) trustFile() *trustFile {
	t := &trustFile{Origin: s.W.Ledger.Origin, Quorum: s.W.Quorum, Now: s.W.Now,
		Root: base64.StdEncoding.EncodeToString(s.Chain.Root)}
	for _, wt := range s.W.Witnesses {
		t.Witnesses = append(t.Witnesses, base64.StdEncoding.EncodeToString(wt.Key.Pub.Bytes()))
	}
	return t
}

func (t *trustFile) trust() *client.Trust {
	now := t.Now
	tr := &client.Trust{Origin: t.Origin, Quorum: t.Quorum, Freshness: sim.Freshness, Skew: sim.Skew,
		MaxCred: sim.MaxCred, MaxLag: sim.MaxLag, Activation: ident.DefaultParams.Activation,
		Clock: func() uint64 { return now }}
	for _, w := range t.Witnesses {
		b, _ := base64.StdEncoding.DecodeString(w)
		pk, err := sig.ParsePublicKey(b)
		if err != nil {
			panic(err)
		}
		tr.Witnesses = append(tr.Witnesses, pk)
	}
	return tr
}

func (t *trustFile) roots() *x509.CertPool {
	b, _ := base64.StdEncoding.DecodeString(t.Root)
	c, err := x509.ParseCertificate(b)
	if err != nil {
		panic(err)
	}
	p := x509.NewCertPool()
	p.AddCert(c)
	return p
}

func writeTrust(path string, t *trustFile) {
	b, _ := json.Marshal(t)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		panic(err)
	}
}

func readTrust(path string) *trustFile {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	t := &trustFile{}
	if err := json.Unmarshal(b, t); err != nil {
		panic(err)
	}
	return t
}

// tlsConfig returns the server configuration; tickets enables resumption.
func (s *setup) tlsConfig(tickets bool) *tls.Config {
	base := func(curve tls.CurveID, cert tls.Certificate, alpn string) *tls.Config {
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{curve}, NextProtos: []string{alpn},
			SessionTicketsDisabled: !tickets, DynamicRecordSizingDisabled: true}
	}
	cfgs := map[string]*tls.Config{
		sniClassic: base(tls.X25519, s.ChainTL, "bench"),
		sniHybrid:  base(tls.X25519MLKEM768, s.ChainTL, "bench"),
		sniOD:      base(tls.X25519MLKEM768, s.Holder, dittls.ALPN),
		sniLD:      base(tls.X25519MLKEM768, s.Holder, dittls.ALPN),
	}
	// One ticket key shared by all configurations of this server.
	var key [32]byte
	copy(key[:], "ditbench ticket key ............")
	for _, c := range cfgs {
		c.SetSessionTicketKeys([][32]byte{key})
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if c := cfgs[h.ServerName]; c != nil {
			return c, nil
		}
		return nil, fmt.Errorf("unknown server name %q", h.ServerName)
	}}
}

var served atomic.Int64

// handle serves one connection: handshake, DIT authenticator if applicable,
// then a one-byte echo until the client closes.
func (s *setup) handle(c net.Conn, cfg *tls.Config) {
	defer c.Close()
	tc := tls.Server(c, cfg)
	if err := tc.Handshake(); err != nil {
		return
	}
	switch tc.ConnectionState().ServerName {
	case sniOD:
		if dittls.Serve(tc, s.MatOD) != nil {
			return
		}
	case sniLD:
		if dittls.Serve(tc, s.MatLD) != nil {
			return
		}
	}
	served.Add(1)
	var b [1]byte
	for {
		if _, err := io.ReadFull(tc, b[:]); err != nil {
			return
		}
		if _, err := tc.Write(b[:]); err != nil {
			return
		}
	}
}

func (s *setup) listen(addr string, tickets bool) net.Listener {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	cfg := s.tlsConfig(tickets)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c, cfg)
		}
	}()
	return ln
}

// countConn counts the TCP payload bytes of a connection.
type countConn struct {
	net.Conn
	in, out int
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.in += n
	return n, err
}

func (c *countConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.out += n
	return n, err
}

// tester is a benchmark client.
type tester struct {
	addr  string
	trust *client.Trust
	roots *x509.CertPool
	now   uint64
	dit   *dittls.Client
	sess  tls.ClientSessionCache
}

func newTester(addr string, tf *trustFile) *tester {
	t := &tester{addr: addr, trust: tf.trust(), roots: tf.roots(), now: tf.Now}
	t.dit = dittls.NewClient(t.trust)
	return t
}

// baseline runs one conventional TLS 1.3 connection with certificate-chain
// validation and returns the connection for byte accounting.
func (t *tester) baseline(sni string, resume bool) (*countConn, *tls.Conn, error) {
	raw, err := net.Dial("tcp", t.addr)
	if err != nil {
		return nil, nil, err
	}
	cc := &countConn{Conn: raw}
	curve := tls.X25519MLKEM768
	if sni == sniClassic {
		curve = tls.X25519
	}
	cfg := &tls.Config{ServerName: sni, RootCAs: t.roots, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{curve}, NextProtos: []string{"bench"},
		DynamicRecordSizingDisabled: true,
		Time:                        time.Now,
		// The benchmark chain is issued for one name; both baseline server
		// names present it, so the name check is done against that name.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.DidResume {
				return nil
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: "www." + sniHybrid, Roots: t.roots,
				Intermediates: inter, CurrentTime: time.Now()})
			return err
		}}
	if resume {
		cfg.ClientSessionCache = t.sess
	}
	tc := tls.Client(cc, cfg)
	if err := tc.Handshake(); err != nil {
		raw.Close()
		return nil, nil, err
	}
	return cc, tc, nil
}

// ditConn runs one DIT connection (TLS 1.3 plus the exporter binding).
func (t *tester) ditConn(sni string) (*countConn, *tls.Conn, error) {
	raw, err := net.Dial("tcp", t.addr)
	if err != nil {
		return nil, nil, err
	}
	cc := &countConn{Conn: raw}
	tc, err := t.dit.Dial(cc, sni)
	if err != nil {
		raw.Close()
		return nil, nil, err
	}
	return cc, tc, nil
}

// ping exchanges one application byte, which also makes the client read the
// server's post-handshake session ticket.
func ping(tc *tls.Conn) error {
	if _, err := tc.Write([]byte{1}); err != nil {
		return err
	}
	var b [1]byte
	_, err := io.ReadFull(tc, b[:])
	return err
}
