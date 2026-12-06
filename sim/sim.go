// Package sim assembles a complete DIT deployment in one process: a signed
// DNS hierarchy, a log operator, a set of witnesses, and a controllable
// clock. Tests, the demo and the benchmarks all run against it.
package sim

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"

	"github.com/dit-protocol/poc/client"
	"github.com/dit-protocol/poc/dnsproof"
	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/ledger"
	"github.com/dit-protocol/poc/owner"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/witness"
)

// World is a simulated deployment.
type World struct {
	Now       uint64
	Root      *dnsproof.Zone
	TLDs      map[string]*dnsproof.Zone
	Zones     map[string]*dnsproof.Zone
	Verifier  *ident.Verifier
	Ledger    *ledger.Ledger
	Witnesses []*witness.Witness
	Quorum    int
	Anchors   map[uint64][]byte // encoded anchors by checkpoint number
	Bundles   []*ledger.Bundle
}

// Timing parameters used by the simulated clients and witnesses.
const (
	Freshness = 24 * 3600
	Skew      = 300
	MaxCred   = 48 * 3600
	Interval  = 3600 // checkpoint cadence
	MaxLag    = 4    // anchors a staple may trail the newest one a client holds
)

// New creates a world with m witnesses and client quorum q.
func New(m, q int) *World {
	w := &World{Now: 1_800_000_000, TLDs: map[string]*dnsproof.Zone{}, Zones: map[string]*dnsproof.Zone{},
		Quorum: q, Anchors: map[uint64][]byte{}}
	// The root zone is signed with RSA-2048/SHA-256 and the lower zones with
	// ECDSA P-256, matching the algorithms of the production root and of
	// most signed TLDs.
	w.Root = dnsproof.NewZone(".", dns.RSASHA256, nil)
	w.Verifier = &ident.Verifier{Params: ident.DefaultParams, Anchor: w.Root.Anchor()}
	w.Ledger = ledger.New("log.dit.example", w.Verifier)
	for i := 0; i < m; i++ {
		w.Witnesses = append(w.Witnesses, witness.New(w.Verifier, w.Clock, Skew))
	}
	return w
}

// Populate adds n synthetic identities to the map (see
// ledger.LoadSynthetic) and restarts every witness from the resulting
// checkpoint. It is used to run experiments at a realistic map size.
func (w *World) Populate(n int) {
	w.Ledger.LoadSynthetic(n, 0x9e3779b97f4a7c15)
	b, _ := w.Ledger.Seal(w.Now)
	fr := w.Ledger.Log().Frontier()
	for i := range w.Witnesses {
		nw, err := witness.NewFrom(w.Verifier, w.Clock, Skew, b.Next, fr)
		if err != nil {
			panic(err)
		}
		w.Witnesses[i] = nw
	}
	a := &ledger.Anchor{CP: b.Next}
	for _, wt := range w.Witnesses[:w.Quorum] {
		a.Cosigs = append(a.Cosigs, ledger.Cosignature{Witness: wt.Key.Pub.Fingerprint(),
			Sig: wt.Key.Sign(sig.CtxCosign, b.Next.Encode())})
	}
	w.Anchors[b.Next.Number] = a.Encode()
}

// Clock returns the simulated time.
func (w *World) Clock() uint64 { return w.Now }

// Zone returns (creating if needed) the signed zone for a registrable domain.
func (w *World) Zone(domain string) *dnsproof.Zone {
	domain = dns.Fqdn(domain)
	if z := w.Zones[domain]; z != nil {
		return z
	}
	labels := dns.SplitDomainName(domain)
	tld := dns.Fqdn(labels[len(labels)-1])
	if w.TLDs[tld] == nil {
		w.TLDs[tld] = dnsproof.NewZone(tld, dns.ECDSAP256SHA256, w.Root)
	}
	z := dnsproof.NewZone(domain, dns.ECDSAP256SHA256, w.TLDs[tld])
	w.Zones[domain] = z
	return z
}

// DNSProof returns a chain proof that domain's zone currently publishes the
// given commitment TXT record, with signatures valid for one week.
func (w *World) DNSProof(domain, txt string) []byte {
	return w.Zone(domain).Prove(ident.CommitmentName(domain), []string{txt}, w.Now-3600, w.Now+7*86400)
}

// Seal closes a checkpoint at the current time and collects cosignatures
// from every witness that accepts it. It returns the encoded anchor.
func (w *World) Seal() ([]byte, error) {
	b, errs := w.Ledger.Seal(w.Now)
	if len(errs) != 0 {
		return nil, fmt.Errorf("sim: %d operations rejected by the log: %v", len(errs), errs[0])
	}
	return w.Cosign(b)
}

// SealRejecting closes a checkpoint one second later, cosigns it, and returns
// the errors of the operations the log refused. Tests use it to check that an
// unauthorised operation is rejected while the system keeps running.
func (w *World) SealRejecting() []error {
	w.Now++
	b, errs := w.Ledger.Seal(w.Now)
	if _, err := w.Cosign(b); err != nil {
		panic(err)
	}
	return errs
}

// Cosign submits a bundle to all witnesses and assembles the anchor.
func (w *World) Cosign(b *ledger.Bundle) ([]byte, error) {
	a := &ledger.Anchor{CP: b.Next}
	var firstErr error
	for _, wt := range w.Witnesses {
		cs, err := wt.Cosign(b)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		// Clients need only a quorum; keep the anchor as small as possible.
		if len(a.Cosigs) < w.Quorum {
			a.Cosigs = append(a.Cosigs, *cs)
		}
	}
	if len(a.Cosigs) < w.Quorum {
		return nil, fmt.Errorf("sim: quorum not reached: %v", firstErr)
	}
	enc := a.Encode()
	w.Anchors[b.Next.Number] = enc
	w.Bundles = append(w.Bundles, b)
	return enc, nil
}

// Trust returns a client trust configuration for this world.
func (w *World) Trust() *client.Trust {
	t := &client.Trust{Origin: w.Ledger.Origin, Quorum: w.Quorum, Freshness: Freshness, Skew: Skew,
		MaxCred: MaxCred, MaxLag: MaxLag, Activation: ident.DefaultParams.Activation, Clock: w.Clock}
	for _, wt := range w.Witnesses {
		t.Witnesses = append(t.Witnesses, wt.Key.Pub)
	}
	return t
}

// Enroll creates an identity for domain, publishes its commitment and
// submits the genesis operation (the caller seals the checkpoint).
func (w *World) Enroll(domain string, flags uint8) *owner.Identity {
	id := owner.New(domain, 3, 5, flags)
	w.Ledger.Submit(id.Genesis(w.Now+ident.DefaultParams.MaxLease, w.DNSProof(domain, id.Commitment())))
	return id
}

// Activate seals the pending operations, lets the activation delay pass and
// seals again, so that identities enrolled just before are usable and a
// fresh anchor exists.
func (w *World) Activate() error {
	if _, err := w.Seal(); err != nil {
		return err
	}
	w.Advance(ident.DefaultParams.Activation)
	_, err := w.Seal()
	return err
}

// Advance moves the clock forward.
func (w *World) Advance(seconds uint64) { w.Now += seconds }

// KeyID formats a fingerprint for display.
func KeyID(h sig.Hash) string { return strings.ToUpper(fmt.Sprintf("%x", h[:6])) }
