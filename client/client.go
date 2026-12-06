// Package client implements the relying-party checks of DIT: accepting
// anchors, and deciding whether a server's identity material authenticates a
// domain at the current time.
package client

import (
	"errors"
	"sync"

	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/ledger"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/smt"
)

// Trust is a client's trust configuration: the log it follows, the witnesses
// it trusts and the quorum it requires, and its timing parameters.
type Trust struct {
	Origin    string
	Witnesses []*sig.PublicKey
	Quorum    int
	Freshness uint64 // maximum age of an anchor (seconds)
	Skew      uint64 // tolerated clock difference (seconds)
	MaxCred   uint64 // maximum lifetime of an epoch credential (seconds)
	// Activation is the protocol's activation delay: an identity is not
	// relied upon until this long after its genesis.
	Activation uint64
	// MaxLag is the number of anchors by which a server's staple may trail
	// the newest anchor this client has seen. It shortens the revocation
	// delay for clients that are in contact with the log's current state.
	MaxLag uint64
	Clock  func() uint64
}

// Store caches verified anchors.
type Store struct {
	T  *Trust
	mu sync.Mutex
	m  map[uint64]ledger.Checkpoint
	hi uint64
}

// NewStore creates an empty anchor store.
func NewStore(t *Trust) *Store { return &Store{T: t, m: map[uint64]ledger.Checkpoint{}} }

// Newest returns the number of the newest verified anchor (0 if none).
func (s *Store) Newest() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hi
}

// Get returns a verified anchor by number.
func (s *Store) Get(n uint64) (ledger.Checkpoint, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.m[n]
	return c, ok
}

// Add verifies an encoded anchor and stores it. It requires Quorum valid
// cosignatures from distinct trusted witnesses.
func (s *Store) Add(encoded []byte) (ledger.Checkpoint, error) {
	a, err := ledger.DecodeAnchor(encoded)
	if err != nil {
		return ledger.Checkpoint{}, err
	}
	if a.CP.Origin != s.T.Origin {
		return ledger.Checkpoint{}, errors.New("client: anchor is for another log")
	}
	msg := a.CP.Encode()
	ok := map[int]bool{}
	for _, c := range a.Cosigs {
		for i, w := range s.T.Witnesses {
			if ok[i] {
				continue
			}
			fp := w.Fingerprint()
			if [8]byte(fp[:8]) != c.KeyID {
				continue
			}
			if w.Verify(sig.CtxCosign, msg, c.Sig) {
				ok[i] = true
			}
		}
	}
	if len(ok) < s.T.Quorum {
		return ledger.Checkpoint{}, errors.New("client: not enough witness cosignatures")
	}
	s.mu.Lock()
	s.m[a.CP.Number] = a.CP
	if a.CP.Number > s.hi {
		s.hi = a.CP.Number
	}
	s.mu.Unlock()
	return a.CP, nil
}

// Fresh reports whether an anchor is recent enough to be relied upon.
func (t *Trust) Fresh(cp ledger.Checkpoint) error {
	now := t.Clock()
	if cp.Time > now+t.Skew {
		return errors.New("client: anchor is from the future")
	}
	if cp.Time+t.Freshness < now {
		return errors.New("client: anchor is stale")
	}
	return nil
}

// Usable checks the time conditions on a state: the lease has not lapsed and
// the identity is past its activation delay.
func (t *Trust) Usable(st *ident.State) error {
	now := t.Clock()
	if now > st.NotAfter {
		return errors.New("client: identity lease has lapsed")
	}
	if now+t.Skew < st.Since+t.Activation {
		return errors.New("client: identity is not yet active")
	}
	return nil
}

// VerifyState checks that encoded is the state bound to domain under the
// anchor, that the anchor is fresh, and that the lease has not lapsed.
func (t *Trust) VerifyState(cp ledger.Checkpoint, domain string, encoded []byte, proof *smt.Proof) (*ident.State, error) {
	if err := t.Fresh(cp); err != nil {
		return nil, err
	}
	st, err := ident.DecodeState(encoded)
	if err != nil {
		return nil, err
	}
	if st.Domain != domain {
		return nil, errors.New("client: state is for another domain")
	}
	v := ident.LeafValue(encoded)
	if !smt.Verify(cp.MapRoot, smt.KeyFor(domain), &v, proof) {
		return nil, errors.New("client: map proof does not verify")
	}
	if err := t.Usable(st); err != nil {
		return nil, err
	}
	return st, nil
}

// VerifyEpochKey decides whether eak is an authorised epoch key for the
// state, and returns it. With logged delegation the key must be listed in the
// state; otherwise cred must be a valid credential under the identity key ik.
func (t *Trust) VerifyEpochKey(st *ident.State, ik []byte, cred *ident.EpochCredential, eak []byte) (*sig.PublicKey, error) {
	now := t.Clock()
	if st.Flags&ident.FlagLoggedDelegation != 0 {
		if len(eak) == 0 {
			return nil, errors.New("client: domain requires an epoch key listed in the log")
		}
		pk, err := sig.ParsePublicKey(eak)
		if err != nil {
			return nil, err
		}
		fp := pk.Fingerprint()
		for _, d := range st.Deleg {
			if d.EAK == fp && d.NotBefore <= now+t.Skew && now <= d.NotAfter {
				return pk, nil
			}
		}
		return nil, errors.New("client: epoch key is not listed in the log for this time")
	}
	if cred == nil {
		return nil, errors.New("client: missing epoch credential")
	}
	ikp, err := sig.ParsePublicKey(ik)
	if err != nil {
		return nil, err
	}
	if ikp.Fingerprint() != st.IK {
		return nil, errors.New("client: identity key does not match the state")
	}
	if cred.Domain != st.Domain {
		return nil, errors.New("client: credential is for another domain")
	}
	if cred.NotAfter <= cred.NotBefore || cred.NotAfter-cred.NotBefore > t.MaxCred {
		return nil, errors.New("client: credential lifetime too long")
	}
	if cred.NotBefore > now+t.Skew || now > cred.NotAfter {
		return nil, errors.New("client: credential not valid now")
	}
	if !cred.Verify(ikp) {
		return nil, errors.New("client: bad credential signature")
	}
	return sig.ParsePublicKey(cred.EAK)
}
