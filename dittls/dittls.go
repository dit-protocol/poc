// Package dittls binds a DIT identity to a TLS 1.3 connection without
// changing TLS. The handshake is run by the unmodified crypto/tls stack with
// the X25519MLKEM768 hybrid key agreement; the certificate presented at the
// TLS layer is a placeholder that the client does not validate. Immediately
// after the handshake the server proves its DIT identity by signing, with its
// epoch authentication key, a value exported from that TLS connection
// (RFC 8446, Section 7.5). Because the exported value is bound to the whole
// handshake transcript, the signature authenticates exactly this connection.
//
// The exchange is two messages, sent as the first application data:
//
//	client -> server  Hint           what the client already holds
//	server -> client  Authenticator  what the client lacks, plus the signature
package dittls

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/dit-protocol/poc/client"
	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/ledger"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/smt"
	"github.com/dit-protocol/poc/wire"
)

// ExporterLabel is the TLS exporter label used for the binding.
const ExporterLabel = "EXPORTER-DIT-v3"

// ALPN is the application protocol identifier of the exporter binding.
const ALPN = "github.com/dit-protocol/poc/3"

// Hint tells the server which parts of the identity material the client
// already holds, so that they are not sent again.
type Hint struct {
	Anchor         uint64   // newest anchor the client holds (0: none)
	Have           uint8    // bit i set: the client holds anchor number Anchor-i
	State          sig.Hash // hash of the cached state record for the domain
	VerifiedAnchor uint64   // anchor under which that state was verified
	EpochKey       sig.Hash // fingerprint of the cached, verified epoch key
}

func (h *Hint) encode() []byte {
	var b wire.Builder
	b.U8(3) // version
	b.U64(h.Anchor)
	b.U8(h.Have)
	b.Raw(h.State[:])
	b.U64(h.VerifiedAnchor)
	b.Raw(h.EpochKey[:])
	return b.B
}

func decodeHint(p []byte) (*Hint, error) {
	r := &wire.Reader{B: p}
	if r.U8() != 3 {
		return nil, errors.New("dittls: unsupported version")
	}
	h := &Hint{Anchor: r.U64(), Have: r.U8()}
	copy(h.State[:], r.Raw(sig.HashSize))
	h.VerifiedAnchor = r.U64()
	copy(h.EpochKey[:], r.Raw(sig.HashSize))
	return h, r.Done()
}

// Authenticator is the server's proof of identity.
type Authenticator struct {
	AnchorNo uint64
	Anchor   []byte // encoded anchor, if the client lacks it
	State    []byte // encoded state, if not cached
	IK       []byte // identity public key, if needed and not cached
	Proof    []byte // encoded map proof, unless already verified for AnchorNo
	Cred     []byte // encoded epoch credential (offline delegation), if not cached
	EAK      []byte // epoch public key (logged delegation), if not cached
	Sig      []byte // epoch-key signature over the binding
}

func (a *Authenticator) encode() []byte {
	var b wire.Builder
	b.U64(a.AnchorNo)
	b.V24(a.Anchor)
	b.V16(a.State)
	b.V16(a.IK)
	b.V16(a.Proof)
	b.V16(a.Cred)
	b.V16(a.EAK)
	b.V16(a.Sig)
	return b.B
}

func decodeAuthenticator(p []byte) (*Authenticator, error) {
	r := &wire.Reader{B: p}
	a := &Authenticator{AnchorNo: r.U64()}
	a.Anchor = r.V24()
	a.State = r.V16()
	a.IK = r.V16()
	a.Proof = r.V16()
	a.Cred = r.V16()
	a.EAK = r.V16()
	a.Sig = r.V16()
	return a, r.Done()
}

// binding is the message signed by the epoch key. It ties together the TLS
// connection (through the exporter), the domain, the anchor and state the
// server claims, the epoch key, and the client's hint.
func binding(exporter []byte, domain string, anchorNo uint64, state, eak sig.Hash, hint []byte) []byte {
	var b wire.Builder
	b.V8(exporter)
	b.V8([]byte(domain))
	b.U64(anchorNo)
	b.Raw(state[:])
	b.Raw(eak[:])
	hh := sig.Sum("DIT hint", hint)
	b.Raw(hh[:])
	return b.B
}

func writeMsg(w io.Writer, p []byte) error {
	buf := make([]byte, 4+len(p))
	binary.BigEndian.PutUint32(buf, uint32(len(p)))
	copy(buf[4:], p)
	_, err := w.Write(buf)
	return err
}

func readMsg(r io.Reader, max int) ([]byte, error) {
	var l [4]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(l[:]))
	if n > max {
		return nil, errors.New("dittls: message too large")
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return p, err
}

// Material is the identity material a server staples: it is refreshed once
// per anchor (state, proof, anchor) and once per epoch (key, credential).
type Material struct {
	Domain   string
	AnchorNo uint64
	Anchor   []byte
	State    []byte
	IK       []byte
	Proof    []byte
	Key      *sig.PrivateKey
	Cred     []byte // nil with logged delegation

	stateHash sig.Hash
	eakFP     sig.Hash
}

// NewMaterial assembles stapling material from a log lookup.
func NewMaterial(domain string, anchorNo uint64, anchor []byte, lk *ledger.Lookup, key *sig.PrivateKey, cred *ident.EpochCredential) *Material {
	var pb wire.Builder
	lk.Proof.Encode(&pb)
	m := &Material{Domain: domain, AnchorNo: anchorNo, Anchor: anchor, State: lk.State, IK: lk.IK,
		Proof: pb.B, Key: key, stateHash: sig.Sum("DIT state record", lk.State), eakFP: key.Pub.Fingerprint()}
	if cred != nil {
		m.Cred = cred.Encode()
	}
	return m
}

// PlaceholderCert returns a self-signed Ed25519 certificate. It only fills
// the certificate slot of the TLS handshake; clients do not validate it, and
// DIT security does not depend on it.
func PlaceholderCert(domain string) tls.Certificate {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: domain},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0), DNSNames: []string{domain}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// ServerConfig returns a TLS configuration for a DIT server.
func ServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, NextProtos: []string{ALPN},
		DynamicRecordSizingDisabled: true}
}

// Serve completes the server side of the binding on an established TLS
// connection. On a resumed connection nothing is sent: the resumption secret
// is already bound to the earlier authenticated session.
func Serve(c *tls.Conn, m *Material) error {
	if err := c.Handshake(); err != nil {
		return err
	}
	cs := c.ConnectionState()
	if cs.DidResume {
		return nil
	}
	hb, err := readMsg(c, 1024)
	if err != nil {
		return err
	}
	h, err := decodeHint(hb)
	if err != nil {
		return err
	}
	exp, err := cs.ExportKeyingMaterial(ExporterLabel, nil, sig.HashSize)
	if err != nil {
		return err
	}
	a := &Authenticator{AnchorNo: m.AnchorNo}
	if d := h.Anchor - m.AnchorNo; h.Anchor < m.AnchorNo || d > 7 || h.Have&(1<<d) == 0 {
		a.Anchor = m.Anchor
	}
	haveState := h.State == m.stateHash
	if !haveState {
		a.State = m.State
		if m.Cred != nil {
			a.IK = m.IK
		}
	}
	if !(haveState && h.VerifiedAnchor == m.AnchorNo) {
		a.Proof = m.Proof
	}
	if h.EpochKey != m.eakFP {
		if m.Cred != nil {
			a.Cred = m.Cred
		} else {
			a.EAK = m.Key.Pub.Bytes()
		}
	}
	a.Sig = m.Key.Sign(sig.CtxHandshake, binding(exp, m.Domain, m.AnchorNo, m.stateHash, m.eakFP, hb))
	return writeMsg(c, a.encode())
}

// entry is what a client remembers about one domain.
type entry struct {
	state          []byte
	stateHash      sig.Hash
	verifiedAnchor uint64
	ik             []byte
	eak            *sig.PublicKey
	eakFP          sig.Hash
	eakNotAfter    uint64
	eakIssuer      sig.Hash // identity key that certified eak (offline delegation)
}

// ErrStaleCache means the client's cached material no longer matches the
// domain's identity (for example after an identity-key rotation). The cache
// entry has been dropped; the caller should reconnect.
var ErrStaleCache = errors.New("dittls: cached identity material is stale; reconnect")

// Client is a DIT relying party with its caches.
type Client struct {
	Trust   *client.Trust
	Anchors *client.Store
	Session tls.ClientSessionCache // optional: enables TLS resumption

	mu    sync.Mutex
	cache map[string]*entry
}

// NewClient creates a client with empty caches.
func NewClient(t *client.Trust) *Client {
	return &Client{Trust: t, Anchors: client.NewStore(t), cache: map[string]*entry{}}
}

// Forget drops the cached identity material for a domain.
func (c *Client) Forget(domain string) {
	c.mu.Lock()
	delete(c.cache, domain)
	c.mu.Unlock()
}

// resumable reports whether a resumed session for domain may be relied upon:
// the client must have authenticated the domain, the epoch key it verified
// must still be valid, and the anchor it verified against must still be fresh.
func (c *Client) resumable(domain string) bool {
	c.mu.Lock()
	e := c.cache[domain]
	c.mu.Unlock()
	if e == nil || e.eak == nil || c.Trust.Clock() > e.eakNotAfter {
		return false
	}
	cp, ok := c.Anchors.Get(e.verifiedAnchor)
	return ok && c.Trust.Fresh(cp) == nil
}

// guardedCache stores session tickets but hands one out only while the
// earlier authentication of the domain is still valid, so that a resumed
// session never outlives the evidence it rests on.
type guardedCache struct {
	c      *Client
	domain string
}

func (g guardedCache) Get(key string) (*tls.ClientSessionState, bool) {
	if !g.c.resumable(g.domain) {
		return nil, false
	}
	return g.c.Session.Get(key)
}

func (g guardedCache) Put(key string, cs *tls.ClientSessionState) { g.c.Session.Put(key, cs) }

// TLSConfig returns the client's TLS configuration for a domain. Certificate
// validation is disabled on purpose: authentication is performed by Verify.
// Session resumption is used only while the earlier authentication of the
// domain is still valid.
func (c *Client) TLSConfig(domain string) *tls.Config {
	cfg := &tls.Config{ServerName: domain, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, NextProtos: []string{ALPN},
		DynamicRecordSizingDisabled: true}
	if c.Session != nil {
		cfg.ClientSessionCache = guardedCache{c, domain}
	}
	return cfg
}

// Dial runs TLS 1.3 over conn and authenticates the server as domain.
func (c *Client) Dial(conn net.Conn, domain string) (*tls.Conn, error) {
	tc := tls.Client(conn, c.TLSConfig(domain))
	if err := tc.Handshake(); err != nil {
		return nil, err
	}
	if err := c.Verify(tc, domain); err != nil {
		tc.Close()
		return nil, err
	}
	return tc, nil
}

// Verify runs the client side of the binding on an established connection.
func (c *Client) Verify(tc *tls.Conn, domain string) error {
	cs := tc.ConnectionState()
	if cs.Version != tls.VersionTLS13 {
		return errors.New("dittls: TLS 1.3 required")
	}
	if cs.DidResume {
		return nil
	}
	c.mu.Lock()
	e := c.cache[domain]
	c.mu.Unlock()
	h := &Hint{Anchor: c.Anchors.Newest()}
	for i := uint64(0); i < 8 && i < h.Anchor; i++ {
		if _, ok := c.Anchors.Get(h.Anchor - i); ok {
			h.Have |= 1 << i
		}
	}
	now := c.Trust.Clock()
	if e != nil {
		h.State, h.VerifiedAnchor = e.stateHash, e.verifiedAnchor
		if e.eak != nil && now <= e.eakNotAfter {
			h.EpochKey = e.eakFP
		}
	}
	hb := h.encode()
	if err := writeMsg(tc, hb); err != nil {
		return err
	}
	ab, err := readMsg(tc, 1<<20)
	if err != nil {
		return err
	}
	a, err := decodeAuthenticator(ab)
	if err != nil {
		return err
	}

	// 1. Anchor: a quorum-cosigned, fresh checkpoint.
	if len(a.Anchor) != 0 {
		if _, err := c.Anchors.Add(a.Anchor); err != nil {
			return err
		}
	}
	if a.AnchorNo+c.Trust.MaxLag < c.Anchors.Newest() {
		return errors.New("dittls: server staple lags behind the anchors this client holds")
	}
	cp, ok := c.Anchors.Get(a.AnchorNo)
	if !ok {
		return errors.New("dittls: unknown anchor")
	}
	if err := c.Trust.Fresh(cp); err != nil {
		return err
	}

	// 2. State: the identity bound to the domain under that anchor.
	ne := &entry{}
	if e != nil {
		*ne = *e
	}
	if len(a.State) != 0 {
		ne.state, ne.stateHash = a.State, sig.Sum("DIT state record", a.State)
		ne.verifiedAnchor = 0
		if len(a.IK) != 0 {
			ne.ik = a.IK
		}
	}
	if ne.state == nil {
		return errors.New("dittls: server omitted the state")
	}
	var st *ident.State
	if ne.verifiedAnchor != a.AnchorNo {
		if len(a.Proof) == 0 {
			return errors.New("dittls: server omitted the map proof")
		}
		pr := &wire.Reader{B: a.Proof}
		proof, err := smt.DecodeProof(pr)
		if err != nil || pr.Done() != nil {
			return errors.New("dittls: malformed map proof")
		}
		if st, err = c.Trust.VerifyState(cp, domain, ne.state, proof); err != nil {
			return err
		}
		ne.verifiedAnchor = a.AnchorNo
	} else {
		if st, err = ident.DecodeState(ne.state); err != nil {
			return err
		}
		if err := c.Trust.Usable(st); err != nil {
			return err
		}
	}

	// 3. Epoch key: authorised by the identity key or listed in the state.
	stale := func(err error) error {
		c.Forget(domain)
		if e != nil {
			return ErrStaleCache
		}
		return err
	}
	if len(a.Cred) != 0 || len(a.EAK) != 0 || ne.eak == nil || now > ne.eakNotAfter {
		var cred *ident.EpochCredential
		eakBytes := a.EAK
		if len(a.Cred) != 0 {
			if cred, err = ident.DecodeEpochCredential(a.Cred); err != nil {
				return err
			}
		}
		pk, err := c.Trust.VerifyEpochKey(st, ne.ik, cred, eakBytes)
		if err != nil {
			return stale(err)
		}
		ne.eak, ne.eakFP = pk, pk.Fingerprint()
		if cred != nil {
			ne.eakNotAfter, ne.eakIssuer = cred.NotAfter, st.IK
		} else {
			for _, d := range st.Deleg {
				if d.EAK == ne.eakFP {
					ne.eakNotAfter = d.NotAfter
				}
			}
		}
	} else if st.Flags&ident.FlagLoggedDelegation != 0 {
		// A cached key must still be listed in the (possibly new) state.
		if _, err := c.Trust.VerifyEpochKey(st, nil, nil, ne.eak.Bytes()); err != nil {
			return stale(err)
		}
	} else if ne.eakIssuer != st.IK {
		// A cached credential is only as good as the identity key that
		// issued it; that key has since been replaced.
		return stale(errors.New("dittls: cached epoch key was issued by a replaced identity key"))
	}

	// 4. Possession: the epoch key signs this TLS connection.
	exp, err := cs.ExportKeyingMaterial(ExporterLabel, nil, sig.HashSize)
	if err != nil {
		return err
	}
	if !ne.eak.Verify(sig.CtxHandshake, binding(exp, domain, a.AnchorNo, ne.stateHash, ne.eakFP, hb), a.Sig) {
		return errors.New("dittls: bad handshake signature")
	}
	c.mu.Lock()
	c.cache[domain] = ne
	c.mu.Unlock()
	return nil
}
