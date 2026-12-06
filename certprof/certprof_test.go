package certprof_test

import (
	"strings"
	"testing"
	"time"

	"github.com/dit-protocol/poc/certprof"
	"github.com/dit-protocol/poc/client"
	"github.com/dit-protocol/poc/owner"
	"github.com/dit-protocol/poc/sim"
	"github.com/dit-protocol/poc/wire"
	"github.com/dit-protocol/poc/x509prof"
)

func TestCertificateProfile(t *testing.T) {
	w := sim.New(7, 5)
	w.Now = uint64(time.Now().Unix())
	const d = "bank.example"
	id := w.Enroll(d, 0)
	if err := w.Activate(); err != nil {
		t.Fatal(err)
	}
	n := w.Ledger.Last().Number
	lk, _ := w.Ledger.Lookup(d)
	var pb wire.Builder
	lk.Proof.Encode(&pb)
	staple := (&certprof.Staple{AnchorNo: n, State: lk.State, IK: lk.IK, Proof: pb.B}).Encode()
	eak := x509prof.NewMLDSA65Seeded()
	cert := certprof.IssueEpochCertificate(id.IK, d, eak, time.Unix(int64(w.Now), 0).Add(-time.Hour))
	tr := w.Trust()
	st := client.NewStore(tr)
	if _, err := st.Add(w.Anchors[n]); err != nil {
		t.Fatal(err)
	}
	if err := certprof.Verify(tr, st, d, cert, staple); err != nil {
		t.Fatal(err)
	}
	// Wrong name, and a certificate issued by another key, are rejected.
	if err := certprof.Verify(tr, st, "other.example", cert, staple); err == nil {
		t.Fatal("accepted staple for another domain")
	}
	rogue := owner.New(d, 1, 1, 0)
	bad := certprof.IssueEpochCertificate(rogue.IK, d, eak, time.Unix(int64(w.Now), 0).Add(-time.Hour))
	if err := certprof.Verify(tr, st, d, bad, staple); err == nil || !strings.Contains(err.Error(), "identity key") {
		t.Fatalf("accepted certificate from a foreign key: %v", err)
	}
}
