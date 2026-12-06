// Package owner contains the domain-owner side of DIT: creating keys,
// building signed operations, and issuing epoch credentials.
package owner

import (
	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/sig"
)

// Identity is a domain owner's key material.
type Identity struct {
	Domain   string
	IK       *sig.PrivateKey
	Trustees []*sig.PrivateKey
	Policy   *ident.Policy
	Seq      uint64 // sequence number of the last operation known to the owner
	RC       uint64 // recovery counter
	Flags    uint8
}

// Sync sets the owner's counters from the domain's current state in the log.
// An owner does this before signing when someone else may have operated on
// the identity (for example a thief holding a stolen identity key).
func (id *Identity) Sync(st *ident.State) { id.Seq, id.RC = st.Seq, st.RC }

// New creates an identity key and a t-of-n recovery policy.
func New(domain string, t, n int, flags uint8) *Identity {
	id := &Identity{Domain: domain, IK: sig.Generate(), Flags: flags}
	pol := &ident.Policy{Threshold: uint8(t)}
	for i := 0; i < n; i++ {
		k := sig.Generate()
		id.Trustees = append(id.Trustees, k)
		pol.Trustees = append(pol.Trustees, k.Pub.Fingerprint())
	}
	id.Policy = pol
	return id
}

// Commitment returns the TXT record content the owner must publish at
// _dit.<domain>.
func (id *Identity) Commitment() string {
	return ident.CommitmentTXT(ident.Commitment(id.IK.Pub.Fingerprint(), id.Policy.Hash()))
}

// Genesis builds the operation that first binds the domain to this identity.
func (id *Identity) Genesis(notAfter uint64, dnsProof []byte) *ident.Op {
	id.Seq++
	op := &ident.Op{Type: ident.OpGenesis, Domain: id.Domain, Seq: id.Seq, NewIK: id.IK.Pub.Bytes(),
		NewPolicy: id.Policy, NotAfter: notAfter, Flags: id.Flags, DNSProof: dnsProof}
	op.SigNewIK = id.IK.Sign(sig.CtxOpNewIK, op.Body())
	return op
}

// Renew builds a lease renewal.
func (id *Identity) Renew(notAfter uint64, dnsProof []byte) *ident.Op {
	id.Seq++
	op := &ident.Op{Type: ident.OpRenew, Domain: id.Domain, Seq: id.Seq, NotAfter: notAfter, DNSProof: dnsProof}
	op.SigIK = id.IK.Sign(sig.CtxOpIK, op.Body())
	return op
}

// Rotate replaces the identity key with a fresh one, authorised by the old key.
func (id *Identity) Rotate() *ident.Op {
	id.Seq++
	nk := sig.Generate()
	op := &ident.Op{Type: ident.OpRotate, Domain: id.Domain, Seq: id.Seq, NewIK: nk.Pub.Bytes(), Flags: id.Flags}
	op.SigIK = id.IK.Sign(sig.CtxOpIK, op.Body())
	op.SigNewIK = nk.Sign(sig.CtxOpNewIK, op.Body())
	id.IK = nk
	return op
}

// Delegate lists an epoch key in the domain's state (logged delegation).
func (id *Identity) Delegate(eak *sig.PublicKey, notBefore, notAfter uint64) *ident.Op {
	id.Seq++
	op := &ident.Op{Type: ident.OpDelegate, Domain: id.Domain, Seq: id.Seq,
		Deleg: ident.Delegation{EAK: eak.Fingerprint(), NotBefore: notBefore, NotAfter: notAfter}}
	op.SigIK = id.IK.Sign(sig.CtxOpIK, op.Body())
	return op
}

// Recover replaces the identity key using the approvals of the trustees whose
// indices are given. It does not need the old identity key.
func (id *Identity) Recover(trustees []int) *ident.Op {
	id.RC++
	id.Seq++
	nk := sig.Generate()
	op := &ident.Op{Type: ident.OpRecover, Domain: id.Domain, Seq: id.RC, NewIK: nk.Pub.Bytes(),
		Flags: id.Flags, OldPolicy: id.Policy}
	body := op.Body()
	for _, i := range trustees {
		op.Trustees = append(op.Trustees, ident.TrusteeSig{Index: uint8(i),
			PubKey: id.Trustees[i].Pub.Bytes(), Sig: id.Trustees[i].Sign(sig.CtxOpTrustee, body)})
	}
	op.SigNewIK = nk.Sign(sig.CtxOpNewIK, body)
	id.IK = nk
	return op
}

// EpochKey is a short-lived server authentication key.
type EpochKey struct {
	Key  *sig.PrivateKey
	Cred *ident.EpochCredential // nil when the key is listed in the log instead
}

// NewEpochKey creates an epoch key with an offline credential.
func (id *Identity) NewEpochKey(notBefore, notAfter uint64) *EpochKey {
	k := sig.Generate()
	return &EpochKey{Key: k, Cred: ident.IssueEpochCredential(id.IK, id.Domain, k.Pub, notBefore, notAfter)}
}
