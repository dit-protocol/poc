// Command ditdemo walks through the life of a DIT identity in one process:
// enrolment, a TLS 1.3 connection authenticated without a certification
// authority, theft of the identity key, and recovery by the trustees.
package main

import (
	"crypto/tls"
	"fmt"
	"net"

	"github.com/dit-protocol/poc/dittls"
	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/owner"
	"github.com/dit-protocol/poc/sim"
)

func main() {
	w := sim.New(7, 5)
	const d = "bank.example"
	fmt.Println("1. Enrolment")
	id := w.Enroll(d, 0)
	fmt.Printf("   DNS:  _dit.%s TXT %q\n", d, id.Commitment())
	check(w.Activate())
	cp := w.Ledger.Last()
	fmt.Printf("   log:  checkpoint %d, %d entries, cosigned by %d of %d witnesses\n",
		cp.Number, cp.Size, w.Quorum, len(w.Witnesses))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	cert := dittls.PlaceholderCert(d)
	var mat *dittls.Material
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				tc := tls.Server(c, dittls.ServerConfig(cert))
				if dittls.Serve(tc, mat) == nil {
					buf := make([]byte, 1)
					tc.Read(buf)
				}
				tc.Close()
			}()
		}
	}()
	staple := func(o *owner.Identity, ek *owner.EpochKey) *dittls.Material {
		lk, err := w.Ledger.Lookup(d)
		check(err)
		n := w.Ledger.Last().Number
		return dittls.NewMaterial(d, n, w.Anchors[n], lk, ek.Key, ek.Cred)
	}
	dial := func() error {
		c, err := net.Dial("tcp", ln.Addr().String())
		check(err)
		tc, err := dittls.NewClient(w.Trust()).Dial(c, d)
		if err != nil {
			c.Close()
			return err
		}
		cs := tc.ConnectionState()
		fmt.Printf("   TLS 1.3, group %v, server authenticated as %s\n", cs.CurveID, d)
		return tc.Close()
	}

	fmt.Println("2. Connection (unmodified TLS 1.3 + exporter binding)")
	ek := id.NewEpochKey(w.Now, w.Now+86400)
	mat = staple(id, ek)
	check(dial())

	fmt.Println("3. The identity key is stolen; the thief rotates to its own key")
	thief := &owner.Identity{Domain: d, IK: id.IK, Seq: id.Seq}
	w.Advance(sim.Interval)
	w.Ledger.Submit(thief.Rotate())
	_, err = w.Seal()
	check(err)
	tek := thief.NewEpochKey(w.Now, w.Now+48*3600)
	thiefMat := staple(thief, tek)
	mat = thiefMat
	check(dial())
	fmt.Println("   (the thief can impersonate the domain until the owner recovers)")

	fmt.Println("4. Recovery by 3 of 5 trustees; the stolen key is not needed and cannot block it")
	w.Advance(sim.Interval)
	w.Ledger.Submit(id.Recover([]int{0, 2, 4}))
	_, err = w.Seal()
	check(err)
	lk, _ := w.Ledger.Lookup(d)
	st, _ := ident.DecodeState(lk.State)
	id.Sync(st)
	mat = staple(id, id.NewEpochKey(w.Now, w.Now+86400))
	check(dial())

	fmt.Println("5. The thief replays its old staple after the freshness window")
	w.Advance(sim.Freshness + 1)
	mat = thiefMat
	fmt.Printf("   client: %v\n", dial())
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
