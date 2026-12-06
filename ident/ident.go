// Package ident defines the per-domain identity state kept in the DIT map and
// the operations that may change it. Apply is the single state-transition
// function: the log operator, every witness and every auditor run exactly
// this code, so "valid" has one meaning throughout the system.
package ident

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/miekg/dns"

	"github.com/dit-protocol/poc/dnsproof"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/wire"
)

// Params are the public protocol parameters.
type Params struct {
	MaxLease      uint64 // maximum lease length L (seconds)
	Activation    uint64 // delay before a newly enrolled identity is active
	MaxDelegation uint64 // maximum lifetime of a logged delegation (seconds)
	MaxTrustees   int
}

// DefaultParams are the parameters used throughout the paper.
var DefaultParams = Params{
	MaxLease:      90 * 86400,
	Activation:    86400,
	MaxDelegation: 8 * 86400,
	MaxTrustees:   16,
}

// Flags stored in the identity state.
const (
	// FlagLoggedDelegation makes clients accept only epoch keys that are
	// listed in the state (delegation transparency); epoch credentials signed
	// offline by the identity key are then rejected.
	FlagLoggedDelegation = 1 << 0
)

// Policy is a recovery authority: any Threshold of the listed trustee keys
// may authorise a recovery. Only fingerprints are stored; a trustee's public
// key is disclosed when it signs.
type Policy struct {
	Threshold uint8
	Trustees  []sig.Hash
}

func (p *Policy) encode(b *wire.Builder) {
	b.U8(p.Threshold)
	b.U8(uint8(len(p.Trustees)))
	for _, t := range p.Trustees {
		b.Raw(t[:])
	}
}

func decodePolicy(r *wire.Reader) *Policy {
	p := &Policy{Threshold: r.U8()}
	n := int(r.U8())
	for i := 0; i < n && r.Err == nil; i++ {
		var h sig.Hash
		copy(h[:], r.Raw(sig.HashSize))
		p.Trustees = append(p.Trustees, h)
	}
	return p
}

// Hash returns the commitment to the policy that is stored in the state.
func (p *Policy) Hash() sig.Hash {
	var b wire.Builder
	p.encode(&b)
	return sig.Sum("DIT recovery policy", b.B)
}

func (p *Policy) valid(pr *Params) error {
	n := len(p.Trustees)
	if n < 1 || n > pr.MaxTrustees || p.Threshold < 1 || int(p.Threshold) > n {
		return errors.New("ident: invalid recovery policy")
	}
	seen := map[sig.Hash]bool{}
	for _, t := range p.Trustees {
		if seen[t] {
			return errors.New("ident: duplicate trustee")
		}
		seen[t] = true
	}
	return nil
}

// Delegation lists an epoch authentication key by fingerprint.
type Delegation struct {
	EAK       sig.Hash
	NotBefore uint64
	NotAfter  uint64
}

// State is the value bound to a domain in the map.
type State struct {
	Domain   string
	Seq      uint64   // number of operations applied to this domain
	IK       sig.Hash // fingerprint of the identity key
	RA       sig.Hash // commitment to the recovery policy
	NotAfter uint64   // end of the lease; the identity is void afterwards
	Since    uint64   // time of the genesis that started this identity
	RC       uint64   // number of recoveries applied to this identity
	LastOp   uint64   // log index of the operation that produced this state
	Flags    uint8
	Deleg    [2]Delegation // used only with FlagLoggedDelegation
}

// Encode returns the canonical encoding of the state.
func (s *State) Encode() []byte {
	var b wire.Builder
	b.V8([]byte(s.Domain))
	b.U64(s.Seq)
	b.Raw(s.IK[:])
	b.Raw(s.RA[:])
	b.U64(s.NotAfter)
	b.U64(s.Since)
	b.U64(s.RC)
	b.U64(s.LastOp)
	b.U8(s.Flags)
	if s.Flags&FlagLoggedDelegation != 0 {
		for _, d := range s.Deleg {
			b.Raw(d.EAK[:])
			b.U64(d.NotBefore)
			b.U64(d.NotAfter)
		}
	}
	return b.B
}

// DecodeState parses a state.
func DecodeState(p []byte) (*State, error) {
	r := &wire.Reader{B: p}
	s := &State{Domain: string(r.V8()), Seq: r.U64()}
	copy(s.IK[:], r.Raw(sig.HashSize))
	copy(s.RA[:], r.Raw(sig.HashSize))
	s.NotAfter = r.U64()
	s.Since = r.U64()
	s.RC = r.U64()
	s.LastOp = r.U64()
	s.Flags = r.U8()
	if s.Flags&FlagLoggedDelegation != 0 {
		for i := range s.Deleg {
			copy(s.Deleg[i].EAK[:], r.Raw(sig.HashSize))
			s.Deleg[i].NotBefore = r.U64()
			s.Deleg[i].NotAfter = r.U64()
		}
	}
	if err := r.Done(); err != nil {
		return nil, err
	}
	return s, nil
}

// LeafValue is the hash stored in the map for an encoded state.
func LeafValue(encoded []byte) sig.Hash { return sig.Sum("DIT state", encoded) }

// Commitment is the value a domain publishes in the DNS: it binds the name to
// one identity key and one recovery policy.
func Commitment(ik, ra sig.Hash) sig.Hash { return sig.Sum("DIT DNS commitment", ik[:], ra[:]) }

// CommitmentName is the owner name of the commitment record for a domain.
func CommitmentName(domain string) string { return "_dit." + dns.Fqdn(domain) }

// CommitmentTXT is the TXT record content for a commitment.
func CommitmentTXT(c sig.Hash) string {
	return "v=DIT3; id=" + base64.RawURLEncoding.EncodeToString(c[:])
}

// Operation types.
const (
	OpGenesis  = 1 // bind a name to keys; authorised by the DNS
	OpRenew    = 2 // extend the lease; authorised by the identity key and the DNS
	OpRotate   = 3 // replace the identity key; authorised by the identity key
	OpRecover  = 4 // replace identity key and policy; authorised by the trustees
	OpDelegate = 5 // list an epoch key; authorised by the identity key
)

// TrusteeSig is one trustee's approval of a recovery.
type TrusteeSig struct {
	Index  uint8
	PubKey []byte
	Sig    []byte
}

// Op is an operation on one domain's identity.
type Op struct {
	Type   uint8
	Domain string
	// Seq orders the operation. For a recovery it is the recovery counter the
	// resulting state will carry; for every other operation it is the
	// sequence number the resulting state will carry. Recoveries are counted
	// separately so that operations signed by a (possibly stolen) identity
	// key cannot invalidate a recovery the trustees have already signed.
	Seq uint64

	NewIK     []byte     // genesis, rotate, recover
	NewPolicy *Policy    // genesis; optional in recover
	NotAfter  uint64     // genesis, renew: requested end of lease
	Flags     uint8      // genesis, rotate, recover
	Deleg     Delegation // delegate
	DNSProof  []byte     // genesis, renew
	OldPolicy *Policy    // recover: opening of the stored policy commitment

	SigIK    []byte       // by the current identity key: renew, rotate, delegate
	SigNewIK []byte       // by the new identity key (possession): genesis, rotate, recover
	Trustees []TrusteeSig // recover
}

// Body returns the bytes covered by every signature on the operation.
func (o *Op) Body() []byte {
	var b wire.Builder
	b.U8(o.Type)
	b.V8([]byte(o.Domain))
	b.U64(o.Seq)
	b.V16(o.NewIK)
	if o.NewPolicy != nil {
		b.U8(1)
		o.NewPolicy.encode(&b)
	} else {
		b.U8(0)
	}
	b.U64(o.NotAfter)
	b.U8(o.Flags)
	b.Raw(o.Deleg.EAK[:])
	b.U64(o.Deleg.NotBefore)
	b.U64(o.Deleg.NotAfter)
	// The DNS proof is bound by hash so that trustees and key holders sign a
	// short message.
	dh := sig.Sum("DIT dns proof", o.DNSProof)
	b.Raw(dh[:])
	if o.OldPolicy != nil {
		b.U8(1)
		o.OldPolicy.encode(&b)
	} else {
		b.U8(0)
	}
	return b.B
}

// Encode returns the log entry for the operation.
func (o *Op) Encode() []byte {
	var b wire.Builder
	b.U8(o.Type)
	b.V8([]byte(o.Domain))
	b.U64(o.Seq)
	b.V16(o.NewIK)
	if o.NewPolicy != nil {
		b.U8(1)
		o.NewPolicy.encode(&b)
	} else {
		b.U8(0)
	}
	b.U64(o.NotAfter)
	b.U8(o.Flags)
	b.Raw(o.Deleg.EAK[:])
	b.U64(o.Deleg.NotBefore)
	b.U64(o.Deleg.NotAfter)
	b.V16(o.DNSProof)
	if o.OldPolicy != nil {
		b.U8(1)
		o.OldPolicy.encode(&b)
	} else {
		b.U8(0)
	}
	b.V16(o.SigIK)
	b.V16(o.SigNewIK)
	b.U8(uint8(len(o.Trustees)))
	for _, t := range o.Trustees {
		b.U8(t.Index)
		b.V16(t.PubKey)
		b.V16(t.Sig)
	}
	return b.B
}

// DecodeOp parses a log entry.
func DecodeOp(p []byte) (*Op, error) {
	r := &wire.Reader{B: p}
	o := &Op{Type: r.U8(), Domain: string(r.V8()), Seq: r.U64()}
	o.NewIK = r.V16()
	if r.U8() == 1 {
		o.NewPolicy = decodePolicy(r)
	}
	o.NotAfter = r.U64()
	o.Flags = r.U8()
	copy(o.Deleg.EAK[:], r.Raw(sig.HashSize))
	o.Deleg.NotBefore = r.U64()
	o.Deleg.NotAfter = r.U64()
	o.DNSProof = r.V16()
	if r.U8() == 1 {
		o.OldPolicy = decodePolicy(r)
	}
	o.SigIK = r.V16()
	o.SigNewIK = r.V16()
	n := int(r.U8())
	for i := 0; i < n && r.Err == nil; i++ {
		t := TrusteeSig{Index: r.U8()}
		t.PubKey = r.V16()
		t.Sig = r.V16()
		o.Trustees = append(o.Trustees, t)
	}
	if err := r.Done(); err != nil {
		return nil, err
	}
	return o, nil
}

// Verifier holds what a party needs in order to check operations.
type Verifier struct {
	Params Params
	Anchor *dns.DS // DNSSEC trust anchor
}

// CheckDNS verifies that proof is a valid DNSSEC chain, at time now, showing
// that the domain publishes the commitment to identity key ik and recovery
// policy ra.
func (v *Verifier) CheckDNS(domain string, proof []byte, ik, ra sig.Hash, now uint64) error {
	txts, err := dnsproof.Verify(proof, v.Anchor, CommitmentName(domain), now)
	if err != nil {
		return err
	}
	want := CommitmentTXT(Commitment(ik, ra))
	for _, t := range txts {
		if t == want {
			return nil
		}
	}
	return errors.New("ident: DNS does not commit to this identity")
}

// Apply validates op against the current state of its domain (nil if the
// domain has none) and returns the successor state. now is the timestamp of
// the checkpoint that will include the operation and index its log position.
// curIK is the current identity public key; it is required for operations
// signed by that key and must match the fingerprint in the state.
func (v *Verifier) Apply(cur *State, curIK []byte, o *Op, now, index uint64) (*State, error) {
	pr := &v.Params
	if o.Domain == "" || len(o.Domain) > 253 {
		return nil, errors.New("ident: bad domain")
	}
	live := cur != nil && now <= cur.NotAfter
	// A new identity is pending until its activation delay has passed.
	// While pending it can be displaced by a later genesis, i.e. by whoever
	// controls the name in the DNS at that later time.
	pending := cur != nil && now < cur.Since+pr.Activation
	body := o.Body()

	// Helpers.
	newIK := func() (*sig.PublicKey, error) {
		pk, err := sig.ParsePublicKey(o.NewIK)
		if err != nil {
			return nil, err
		}
		if !pk.Verify(sig.CtxOpNewIK, body, o.SigNewIK) {
			return nil, errors.New("ident: missing proof of possession of the new identity key")
		}
		return pk, nil
	}
	signedByIK := func() error {
		pk, err := sig.ParsePublicKey(curIK)
		if err != nil {
			return err
		}
		if pk.Fingerprint() != cur.IK {
			return errors.New("ident: supplied identity key does not match the state")
		}
		if !pk.Verify(sig.CtxOpIK, body, o.SigIK) {
			return errors.New("ident: bad identity-key signature")
		}
		return nil
	}
	next := func() *State {
		s := *cur
		s.Seq = cur.Seq + 1
		s.LastOp = index
		return &s
	}

	switch o.Type {
	case OpGenesis:
		if live && !pending {
			return nil, errors.New("ident: domain already has a live identity")
		}
		want := uint64(1)
		if cur != nil {
			want = cur.Seq + 1
		}
		if o.Seq != want {
			return nil, errors.New("ident: bad sequence number")
		}
		if o.NewPolicy == nil {
			return nil, errors.New("ident: genesis needs a recovery policy")
		}
		if err := o.NewPolicy.valid(pr); err != nil {
			return nil, err
		}
		if o.NotAfter <= now || o.NotAfter > now+pr.MaxLease {
			return nil, errors.New("ident: lease out of range")
		}
		pk, err := newIK()
		if err != nil {
			return nil, err
		}
		ik, ra := pk.Fingerprint(), o.NewPolicy.Hash()
		if err := v.CheckDNS(o.Domain, o.DNSProof, ik, ra, now); err != nil {
			return nil, err
		}
		return &State{Domain: o.Domain, Seq: o.Seq, IK: ik, RA: ra, NotAfter: o.NotAfter,
			Since: now, LastOp: index, Flags: o.Flags}, nil
	}

	// Every other operation needs a live identity and the next number in its
	// own sequence.
	if !live {
		return nil, errors.New("ident: domain has no live identity")
	}
	if cur.Domain != o.Domain {
		return nil, errors.New("ident: domain mismatch")
	}
	if o.Type == OpRecover {
		if o.Seq != cur.RC+1 {
			return nil, errors.New("ident: bad recovery counter")
		}
	} else if o.Seq != cur.Seq+1 {
		return nil, errors.New("ident: bad sequence number")
	}

	switch o.Type {
	case OpRenew:
		if err := signedByIK(); err != nil {
			return nil, err
		}
		if o.NotAfter <= cur.NotAfter || o.NotAfter > now+pr.MaxLease {
			return nil, errors.New("ident: lease out of range")
		}
		if err := v.CheckDNS(o.Domain, o.DNSProof, cur.IK, cur.RA, now); err != nil {
			return nil, err
		}
		s := next()
		s.NotAfter = o.NotAfter
		return s, nil

	case OpRotate:
		if err := signedByIK(); err != nil {
			return nil, err
		}
		pk, err := newIK()
		if err != nil {
			return nil, err
		}
		s := next()
		s.IK = pk.Fingerprint()
		s.Flags = o.Flags
		return s, nil

	case OpDelegate:
		if cur.Flags&FlagLoggedDelegation == 0 {
			return nil, errors.New("ident: domain does not use logged delegation")
		}
		if err := signedByIK(); err != nil {
			return nil, err
		}
		d := o.Deleg
		if d.NotAfter <= d.NotBefore || d.NotAfter-d.NotBefore > pr.MaxDelegation || d.NotAfter <= now {
			return nil, errors.New("ident: delegation window out of range")
		}
		s := next()
		s.Deleg[0] = s.Deleg[1]
		s.Deleg[1] = d
		return s, nil

	case OpRecover:
		if o.OldPolicy == nil || o.OldPolicy.Hash() != cur.RA {
			return nil, errors.New("ident: recovery policy does not open the stored commitment")
		}
		seen := map[uint8]bool{}
		for _, t := range o.Trustees {
			if int(t.Index) >= len(o.OldPolicy.Trustees) || seen[t.Index] {
				return nil, errors.New("ident: bad trustee index")
			}
			pk, err := sig.ParsePublicKey(t.PubKey)
			if err != nil {
				return nil, err
			}
			if pk.Fingerprint() != o.OldPolicy.Trustees[t.Index] {
				return nil, errors.New("ident: trustee key does not match the policy")
			}
			if !pk.Verify(sig.CtxOpTrustee, body, t.Sig) {
				return nil, errors.New("ident: bad trustee signature")
			}
			seen[t.Index] = true
		}
		if len(seen) < int(o.OldPolicy.Threshold) {
			return nil, fmt.Errorf("ident: %d trustee approvals, need %d", len(seen), o.OldPolicy.Threshold)
		}
		pk, err := newIK()
		if err != nil {
			return nil, err
		}
		s := next()
		s.RC = cur.RC + 1
		s.IK = pk.Fingerprint()
		s.Flags = o.Flags
		s.Deleg = [2]Delegation{} // delegations made by the replaced key are void
		if o.NewPolicy != nil {
			if err := o.NewPolicy.valid(pr); err != nil {
				return nil, err
			}
			s.RA = o.NewPolicy.Hash()
		}
		return s, nil
	}
	return nil, errors.New("ident: unknown operation type")
}

// EpochCredential is the offline delegation of a short-lived epoch
// authentication key by the identity key.
type EpochCredential struct {
	Domain    string
	EAK       []byte
	NotBefore uint64
	NotAfter  uint64
	Sig       []byte
}

func (c *EpochCredential) body() []byte {
	var b wire.Builder
	b.V8([]byte(c.Domain))
	b.V16(c.EAK)
	b.U64(c.NotBefore)
	b.U64(c.NotAfter)
	return b.B
}

// Encode returns the canonical encoding of the credential.
func (c *EpochCredential) Encode() []byte {
	var b wire.Builder
	b.Raw(c.body())
	b.V16(c.Sig)
	return b.B
}

// DecodeEpochCredential parses a credential.
func DecodeEpochCredential(p []byte) (*EpochCredential, error) {
	r := &wire.Reader{B: p}
	c := &EpochCredential{Domain: string(r.V8())}
	c.EAK = r.V16()
	c.NotBefore = r.U64()
	c.NotAfter = r.U64()
	c.Sig = r.V16()
	if err := r.Done(); err != nil {
		return nil, err
	}
	return c, nil
}

// IssueEpochCredential signs an epoch key with the identity key.
func IssueEpochCredential(ik *sig.PrivateKey, domain string, eak *sig.PublicKey, notBefore, notAfter uint64) *EpochCredential {
	c := &EpochCredential{Domain: domain, EAK: eak.Bytes(), NotBefore: notBefore, NotAfter: notAfter}
	c.Sig = ik.Sign(sig.CtxEpochCred, c.body())
	return c
}

// Verify checks the credential's signature under the identity key.
func (c *EpochCredential) Verify(ik *sig.PublicKey) bool {
	return ik.Verify(sig.CtxEpochCred, c.body(), c.Sig)
}
