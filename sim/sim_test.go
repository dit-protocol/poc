package sim

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"

	"github.com/dit-protocol/poc/dittls"
	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/ledger"
	"github.com/dit-protocol/poc/owner"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/smt"
	"github.com/dit-protocol/poc/tlog"
	"github.com/dit-protocol/poc/witness"
)

// connect runs one TLS 1.3 connection over an in-memory pipe and returns the
// client's verification result.
func connect(t *testing.T, cl *dittls.Client, domain string, m *dittls.Material, cert tls.Certificate) error {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() {
		sc := tls.Server(b, dittls.ServerConfig(cert))
		err := dittls.Serve(sc, m)
		if err == nil {
			// Deliver the session ticket and wait for the client to finish.
			buf := make([]byte, 1)
			sc.Read(buf)
		}
		sc.Close()
		done <- err
	}()
	tc, err := cl.Dial(a, domain)
	if err == nil {
		tc.Close()
	} else {
		a.Close()
	}
	<-done
	return err
}

func material(w *World, id *owner.Identity, ek *owner.EpochKey) *dittls.Material {
	lk, err := w.Ledger.Lookup(id.Domain)
	if err != nil {
		panic(err)
	}
	n := w.Ledger.Last().Number
	return dittls.NewMaterial(id.Domain, n, w.Anchors[n], lk, ek.Key, ek.Cred)
}

// sealActive seals pending enrolments and waits out the activation delay.
func sealActive(t *testing.T, w *World) {
	t.Helper()
	if err := w.Activate(); err != nil {
		t.Fatal(err)
	}
}

func mustSeal(t *testing.T, w *World) {
	t.Helper()
	if _, err := w.Seal(); err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("want error containing %q, got %v", sub, err)
	}
}

func TestLifecycle(t *testing.T) {
	w := New(7, 5)
	const d = "bank.example"
	id := w.Enroll(d, 0)
	other := w.Enroll("shop.example", 0)
	sealActive(t, w)
	cert := dittls.PlaceholderCert(d)
	ek := id.NewEpochKey(w.Now, w.Now+86400)
	cl := dittls.NewClient(w.Trust())

	// First contact, then a warm connection.
	if err := connect(t, cl, d, material(w, id, ek), cert); err != nil {
		t.Fatal(err)
	}
	if err := connect(t, cl, d, material(w, id, ek), cert); err != nil {
		t.Fatal(err)
	}

	// A server holding another domain's valid identity cannot pose as d.
	oek := other.NewEpochKey(w.Now, w.Now+86400)
	lk, _ := w.Ledger.Lookup("shop.example")
	n := w.Ledger.Last().Number
	fake := dittls.NewMaterial(d, n, w.Anchors[n], lk, oek.Key, oek.Cred)
	wantErr(t, connect(t, dittls.NewClient(w.Trust()), d, fake, cert), "another domain")

	// An epoch key that the identity key never certified is rejected.
	rogue := owner.New(d, 3, 5, 0)
	rek := rogue.NewEpochKey(w.Now, w.Now+86400)
	lk, _ = w.Ledger.Lookup(d)
	fake = dittls.NewMaterial(d, n, w.Anchors[n], lk, rek.Key, rek.Cred)
	fake.IK = rogue.IK.Pub.Bytes()
	wantErr(t, connect(t, dittls.NewClient(w.Trust()), d, fake, cert), "does not match the state")

	// DNS hijack: an attacker who can obtain valid DNSSEC proofs for d still
	// cannot replace a live identity.
	att := owner.New(d, 1, 1, 0)
	att.Seq = id.Seq
	w.Ledger.Submit(att.Genesis(w.Now+86400, w.DNSProof(d, att.Commitment())))
	if errs := w.SealRejecting(); len(errs) != 1 || !strings.Contains(errs[0].Error(), "live identity") {
		t.Fatalf("hijack genesis: %v", errs)
	}

	// Renewal needs the DNS to still commit to this identity.
	w.Advance(Interval)
	bad := id.Renew(w.Now+ident.DefaultParams.MaxLease, w.DNSProof(d, att.Commitment()))
	w.Ledger.Submit(bad)
	if errs := w.SealRejecting(); len(errs) != 1 || !strings.Contains(errs[0].Error(), "DNS does not commit") {
		t.Fatalf("renew with foreign commitment: %v", errs)
	}
	id.Seq--
	w.Advance(Interval)
	w.Ledger.Submit(id.Renew(w.Now+ident.DefaultParams.MaxLease, w.DNSProof(d, id.Commitment())))
	mustSeal(t, w)
	// The renewed state verifies for a client that cached the old one.
	if err := connect(t, cl, d, material(w, id, ek), cert); err != nil {
		t.Fatal(err)
	}
}

// TestWitnessRefusesInvalid plays a malicious log operator against the
// witnesses: every forged bundle must be refused.
func TestWitnessRefusesInvalid(t *testing.T) {
	w := New(7, 5)
	const d = "bank.example"
	id := w.Enroll(d, 0)
	sealActive(t, w)
	wt := w.Witnesses[0]
	prev := w.Ledger.Last()
	lk, _ := w.Ledger.Lookup(d)
	key := smt.KeyFor(d)

	forge := func(op *ident.Op, mutate func(*ledger.Bundle)) error {
		st, _ := ident.DecodeState(lk.State)
		ns := *st
		ns.Seq, ns.LastOp = st.Seq+1, prev.Size
		if len(op.NewIK) != 0 {
			pk, _ := sig.ParsePublicKey(op.NewIK)
			ns.IK = pk.Fingerprint()
		}
		old := ident.LeafValue(lk.State)
		root, err := smt.Update(prev.MapRoot, key, &old, lk.Proof, ident.LeafValue(ns.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		entry := op.Encode()
		var l tlog.Log
		for i := uint64(0); i < prev.Size; i++ {
			l.Append(w.Ledger.Entry(i))
		}
		l.Append(entry)
		b := &ledger.Bundle{Prev: prev, Items: []ledger.Item{{Op: entry, PreState: lk.State, PreIK: lk.IK, Proof: lk.Proof}},
			Next: ledger.Checkpoint{Origin: prev.Origin, Number: prev.Number + 1, Size: prev.Size + 1,
				LogRoot: l.Root(prev.Size + 1), MapRoot: root, Time: w.Now + 1}}
		if mutate != nil {
			mutate(b)
		}
		_, err = wt.Cosign(b)
		return err
	}

	// Rotation signed by a key that is not the identity key.
	att := sig.Generate()
	nk := sig.Generate()
	op := &ident.Op{Type: ident.OpRotate, Domain: d, Seq: id.Seq + 1, NewIK: nk.Pub.Bytes()}
	op.SigIK = att.Sign(sig.CtxOpIK, op.Body())
	op.SigNewIK = nk.Sign(sig.CtxOpNewIK, op.Body())
	wantErr(t, forge(op, nil), "bad identity-key signature")

	// Recovery with fewer than the threshold of trustees.
	saveSeq, saveIK := id.Seq, id.IK
	wantErr(t, forge(id.Recover([]int{0, 1}), nil), "trustee approvals")
	id.Seq, id.IK, id.RC = saveSeq, saveIK, 0
	// Recovery with a repeated trustee.
	wantErr(t, forge(id.Recover([]int{0, 1, 1}), nil), "bad trustee index")
	id.Seq, id.IK, id.RC = saveSeq, saveIK, 0

	// A valid operation, but the operator lies about the resulting map root.
	wantErr(t, forge(id.Rotate(), func(b *ledger.Bundle) { b.Next.MapRoot[0] ^= 1 }), "map root mismatch")
	id.Seq, id.IK, id.RC = saveSeq, saveIK, 0
	// ... or about the log root, or drops the entry from the log.
	wantErr(t, forge(id.Rotate(), func(b *ledger.Bundle) { b.Next.LogRoot[0] ^= 1 }), "log root mismatch")
	id.Seq, id.IK, id.RC = saveSeq, saveIK, 0
	// ... or back-dates the checkpoint.
	wantErr(t, forge(id.Rotate(), func(b *ledger.Bundle) { b.Next.Time = w.Now - 86400 }), "outside the tolerated skew")
	id.Seq, id.IK, id.RC = saveSeq, saveIK, 0
	// ... or replays an old signed operation (sequence number).
	replay, _ := ident.DecodeOp(w.Ledger.Entry(0))
	wantErr(t, forge(replay, nil), "live identity")

	// Fork: two different valid successors of the same checkpoint. The
	// witness cosigns the first and refuses the second.
	if err := forge(id.Rotate(), nil); err != nil {
		t.Fatal(err)
	}
	id.Seq, id.IK, id.RC = saveSeq, saveIK, 0
	wantErr(t, forge(id.Rotate(), nil), "does not extend")
}

// TestRecoveryEndToEnd checks the full compromise-and-recovery story with
// live witnesses: after the owner's recovery is logged, the stolen key stops
// working for every client as soon as the pre-recovery anchor is stale.
func TestRecoveryEndToEnd(t *testing.T) {
	w := New(7, 5)
	const d = "bank.example"
	id := w.Enroll(d, 0)
	sealActive(t, w)
	cert := dittls.PlaceholderCert(d)
	stolen := &owner.Identity{Domain: d, IK: id.IK, Seq: id.Seq}
	// The trustees approve a recovery before the thief acts. Operations made
	// with the stolen key advance the identity's sequence number, but must
	// not be able to invalidate this approval.
	presigned := id.Recover([]int{0, 2, 4})
	stolenEK := stolen.NewEpochKey(w.Now, w.Now+48*3600)
	preMat := material(w, id, stolenEK)

	// Thief rotates to its own key.
	w.Advance(Interval)
	w.Ledger.Submit(stolen.Rotate())
	mustSeal(t, w)
	thiefEK := stolen.NewEpochKey(w.Now, w.Now+48*3600)
	thiefMat := material(w, stolen, thiefEK)
	if err := connect(t, dittls.NewClient(w.Trust()), d, thiefMat, cert); err != nil {
		t.Fatalf("thief's rotation should be effective until recovery: %v", err)
	}
	_ = preMat

	// The thief rotates twice more, trying to outrun the recovery.
	w.Advance(Interval)
	w.Ledger.Submit(stolen.Rotate())
	w.Ledger.Submit(stolen.Rotate())
	mustSeal(t, w)

	// Owner recovers with three of five trustees; no identity key needed.
	w.Advance(Interval)
	w.Ledger.Submit(presigned)
	mustSeal(t, w)
	lk, _ := w.Ledger.Lookup(d)
	st, _ := ident.DecodeState(lk.State)
	id.Sync(st)
	ownerEK := id.NewEpochKey(w.Now, w.Now+86400)
	if err := connect(t, dittls.NewClient(w.Trust()), d, material(w, id, ownerEK), cert); err != nil {
		t.Fatal(err)
	}
	// The thief can no longer rotate or delegate: its key is not the identity key.
	stolen.Seq = id.Seq
	w.Ledger.Submit(stolen.Rotate())
	if errs := w.SealRejecting(); len(errs) != 1 {
		t.Fatal("thief rotated after recovery")
	}
	// Nor can it reach the recovery policy: a recovery needs the trustees.
	stolen.Sync(st)
	stolen.Trustees, stolen.Policy = []*sig.PrivateKey{sig.Generate()}, id.Policy
	if errs := w.SealRejecting(); len(errs) != 0 {
		t.Fatal(errs)
	}
	w.Ledger.Submit(stolen.Recover([]int{0}))
	if errs := w.SealRejecting(); len(errs) != 1 {
		t.Fatal("thief recovered without trustees")
	}

	// Until the pre-recovery anchors go stale the thief can still replay
	// them; afterwards every client rejects them.
	if err := connect(t, dittls.NewClient(w.Trust()), d, thiefMat, cert); err != nil {
		t.Fatalf("replay inside the freshness window should still verify: %v", err)
	}
	// A client that has seen the log's current anchors rejects the replay
	// much earlier: the thief's staple trails by more than MaxLag anchors.
	seen := dittls.NewClient(w.Trust())
	for i := 0; i < MaxLag+1; i++ {
		w.Advance(Interval)
		mustSeal(t, w)
	}
	if _, err := seen.Anchors.Add(w.Anchors[w.Ledger.Last().Number]); err != nil {
		t.Fatal(err)
	}
	wantErr(t, connect(t, seen, d, thiefMat, cert), "lags behind")
	w.Advance(Freshness + 1)
	wantErr(t, connect(t, dittls.NewClient(w.Trust()), d, thiefMat, cert), "stale")
	wantErr(t, connect(t, dittls.NewClient(w.Trust()), d, preMat, cert), "stale")
}

// TestResumption checks that a resumed session is offered only while the
// authentication it inherits is still valid.
func TestResumption(t *testing.T) {
	w := New(7, 5)
	const d = "bank.example"
	id := w.Enroll(d, 0)
	sealActive(t, w)
	cert := dittls.PlaceholderCert(d)
	ek := id.NewEpochKey(w.Now, w.Now+86400)
	m := material(w, id, ek)
	cl := dittls.NewClient(w.Trust())
	cl.Session = tls.NewLRUClientSessionCache(4)
	cfg := dittls.ServerConfig(cert)
	// A real TCP connection is used here: with session tickets enabled the
	// server writes a ticket while the client writes its hint, which needs a
	// buffered transport (net.Pipe is synchronous).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dial := func() (resumed bool, err error) {
		a, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return false, err
		}
		b, err := ln.Accept()
		if err != nil {
			return false, err
		}
		done := make(chan error, 1)
		go func() {
			sc := tls.Server(b, cfg)
			err := dittls.Serve(sc, m)
			if err == nil {
				buf := make([]byte, 1)
				if _, err := sc.Read(buf); err == nil {
					sc.Write(buf)
				}
			}
			sc.Close()
			done <- err
		}()
		tc, err := cl.Dial(a, d)
		if err != nil {
			a.Close()
			<-done
			return false, err
		}
		tc.Write([]byte{1})
		tc.Read(make([]byte, 1)) // also reads the session ticket
		resumed = tc.ConnectionState().DidResume
		tc.Close()
		<-done
		return resumed, nil
	}
	if r, err := dial(); err != nil || r {
		t.Fatalf("first connection: resumed=%v err=%v", r, err)
	}
	if r, err := dial(); err != nil || !r {
		t.Fatalf("second connection should resume: resumed=%v err=%v", r, err)
	}
	// Once the epoch key the client verified has expired, the client must
	// not resume: it falls back to a full handshake and re-authenticates,
	// which fails here because the server still staples the expired key.
	w.Advance(86400 + 1)
	if r, err := dial(); err == nil {
		t.Fatalf("resumed past the verified key's lifetime (resumed=%v)", r)
	}
}

func TestLeaseLapse(t *testing.T) {
	w := New(7, 5)
	const d = "bank.example"
	id := w.Enroll(d, 0)
	sealActive(t, w)
	cert := dittls.PlaceholderCert(d)
	w.Advance(ident.DefaultParams.MaxLease + Interval)
	// Keep the log moving so that a fresh anchor exists.
	w.Enroll("other.example", 0)
	mustSeal(t, w)
	ek := id.NewEpochKey(w.Now, w.Now+86400)
	wantErr(t, connect(t, dittls.NewClient(w.Trust()), d, material(w, id, ek), cert), "lapsed")
	// Whoever controls the DNS can now bind the name afresh.
	nid := owner.New(d, 2, 3, 0)
	nid.Seq = id.Seq
	w.Ledger.Submit(nid.Genesis(w.Now+86400*30, w.DNSProof(d, nid.Commitment())))
	w.Advance(Interval)
	mustSeal(t, w)
	nek := nid.NewEpochKey(w.Now, w.Now+2*86400)
	// The new identity is not relied upon until its activation delay passes.
	wantErr(t, connect(t, dittls.NewClient(w.Trust()), d, material(w, nid, nek), cert), "not yet active")
	w.Advance(ident.DefaultParams.Activation)
	mustSeal(t, w)
	if err := connect(t, dittls.NewClient(w.Trust()), d, material(w, nid, nek), cert); err != nil {
		t.Fatal(err)
	}
}

// TestContestedEnrolment covers the first-enrolment window: a party with
// momentary control of the DNS enrols a name that has no identity. The
// rightful holder, once back in control of the DNS, displaces the pending
// identity before any client relies on it. After activation an identity can
// no longer be displaced through the DNS.
func TestContestedEnrolment(t *testing.T) {
	w := New(7, 5)
	const d = "bank.example"
	cert := dittls.PlaceholderCert(d)
	squat := owner.New(d, 1, 1, 0)
	w.Ledger.Submit(squat.Genesis(w.Now+ident.DefaultParams.MaxLease, w.DNSProof(d, squat.Commitment())))
	mustSeal(t, w)
	sek := squat.NewEpochKey(w.Now, w.Now+2*86400)
	wantErr(t, connect(t, dittls.NewClient(w.Trust()), d, material(w, squat, sek), cert), "not yet active")

	// Twelve hours later the holder has regained the DNS and re-asserts.
	w.Advance(12 * 3600)
	id := owner.New(d, 3, 5, 0)
	id.Seq = squat.Seq
	w.Ledger.Submit(id.Genesis(w.Now+ident.DefaultParams.MaxLease, w.DNSProof(d, id.Commitment())))
	mustSeal(t, w)
	// The squatter's keys no longer control anything.
	squat.Seq = id.Seq
	w.Ledger.Submit(squat.Rotate())
	if errs := w.SealRejecting(); len(errs) != 1 {
		t.Fatal("displaced identity still accepted")
	}
	w.Advance(ident.DefaultParams.Activation)
	mustSeal(t, w)
	ek := id.NewEpochKey(w.Now, w.Now+86400)
	if err := connect(t, dittls.NewClient(w.Trust()), d, material(w, id, ek), cert); err != nil {
		t.Fatal(err)
	}
	// Now active: a further DNS-authorised genesis is refused.
	again := owner.New(d, 1, 1, 0)
	again.Seq = id.Seq
	w.Ledger.Submit(again.Genesis(w.Now+86400, w.DNSProof(d, again.Commitment())))
	if errs := w.SealRejecting(); len(errs) != 1 || !strings.Contains(errs[0].Error(), "live identity") {
		t.Fatalf("genesis against an active identity: %v", errs)
	}
}

// TestWitnessCatchUp checks that a witness that missed checkpoints refuses to
// skip them, can re-execute them without vouching for them, and then resumes
// cosigning.
func TestWitnessCatchUp(t *testing.T) {
	w := New(7, 5)
	late := witness.New(w.Verifier, w.Clock, Skew)
	w.Enroll("a.example", 0)
	mustSeal(t, w)
	w.Advance(Interval)
	w.Enroll("b.example", 0)
	mustSeal(t, w)
	w.Advance(Interval)
	w.Enroll("c.example", 0)
	mustSeal(t, w)
	if _, err := late.Cosign(w.Bundles[2]); err == nil {
		t.Fatal("witness skipped checkpoints")
	}
	if _, err := late.Cosign(w.Bundles[0]); err == nil {
		t.Fatal("witness cosigned a checkpoint whose timestamp is long past")
	}
	for _, b := range w.Bundles[:2] {
		if err := late.CatchUp(b); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := late.Cosign(w.Bundles[2]); err != nil {
		t.Fatal(err)
	}
}

func TestLoggedDelegation(t *testing.T) {
	w := New(7, 5)
	const d = "bank.example"
	id := w.Enroll(d, ident.FlagLoggedDelegation)
	sealActive(t, w)
	cert := dittls.PlaceholderCert(d)
	k := sig.Generate()
	w.Advance(Interval)
	w.Ledger.Submit(id.Delegate(k.Pub, w.Now, w.Now+7*86400))
	mustSeal(t, w)
	listed := &owner.EpochKey{Key: k}
	cl := dittls.NewClient(w.Trust())
	if err := connect(t, cl, d, material(w, id, listed), cert); err != nil {
		t.Fatal(err)
	}
	if err := connect(t, cl, d, material(w, id, listed), cert); err != nil {
		t.Fatal(err)
	}
	// An offline credential, even one signed by the real identity key, is
	// rejected for a domain that requires logged delegation.
	off := id.NewEpochKey(w.Now, w.Now+86400)
	wantErr(t, connect(t, dittls.NewClient(w.Trust()), d, material(w, id, off), cert), "listed in the log")
}

func TestQuorum(t *testing.T) {
	w := New(7, 5)
	w.Enroll("bank.example", 0)
	enc, err := w.Seal()
	if err != nil {
		t.Fatal(err)
	}
	tr := w.Trust()
	// A client that trusts a disjoint witness set rejects the anchor.
	tr2 := *tr
	tr2.Witnesses = nil
	for i := 0; i < 7; i++ {
		tr2.Witnesses = append(tr2.Witnesses, sig.Generate().Pub)
	}
	if _, err := dittls.NewClient(&tr2).Anchors.Add(enc); err == nil {
		t.Fatal("accepted anchor without trusted cosignatures")
	}
	// Four cosignatures are not a quorum of five.
	a, _ := ledger.DecodeAnchor(enc)
	short := &ledger.Anchor{CP: a.CP}
	for i := 0; i < 4; i++ {
		var fp sig.Hash
		copy(fp[:8], a.Cosigs[i].KeyID[:])
		short.Cosigs = append(short.Cosigs, ledger.Cosignature{Witness: fp, Sig: a.Cosigs[i].Sig})
	}
	if _, err := dittls.NewClient(tr).Anchors.Add(short.Encode()); err == nil {
		t.Fatal("accepted anchor below quorum")
	}
	// The same cosignature repeated five times is still one witness.
	rep := &ledger.Anchor{CP: a.CP}
	for i := 0; i < 5; i++ {
		rep.Cosigs = append(rep.Cosigs, short.Cosigs[0])
	}
	if _, err := dittls.NewClient(tr).Anchors.Add(rep.Encode()); err == nil {
		t.Fatal("accepted repeated cosignature as quorum")
	}
	if _, err := dittls.NewClient(tr).Anchors.Add(enc); err != nil {
		t.Fatal(err)
	}
}
