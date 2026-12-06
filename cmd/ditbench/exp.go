package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"math"
	"runtime"
	"runtime/debug"
	"sort"
	"testing"
	"time"

	"github.com/dit-protocol/poc/client"
	"github.com/dit-protocol/poc/dittls"
	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/ledger"
	"github.com/dit-protocol/poc/owner"
	"github.com/dit-protocol/poc/sig"
	"github.com/dit-protocol/poc/sim"
	"github.com/dit-protocol/poc/smt"
	"github.com/dit-protocol/poc/wire"
	"github.com/dit-protocol/poc/witness"
	"github.com/dit-protocol/poc/x509prof"
)

// ---- micro-benchmarks -------------------------------------------------

type micro struct {
	Name  string  `json:"name"`
	Micro float64 `json:"us_per_op"`
}

func bench(name string, f func()) micro {
	r := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			f()
		}
	})
	return micro{name, float64(r.NsPerOp()) / 1e3}
}

func expMicro() []micro {
	var out []micro
	msg := make([]byte, 64)
	rand.Read(msg)

	k := sig.Generate()
	s := k.Sign(sig.CtxHandshake, msg)
	out = append(out,
		bench("mldsa65_keygen", func() { sig.Generate() }),
		bench("mldsa65_sign", func() { k.Sign(sig.CtxHandshake, msg) }),
		bench("mldsa65_verify", func() { k.Pub.Verify(sig.CtxHandshake, msg, s) }))

	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	h := sha256.Sum256(msg)
	es, _ := ecdsa.SignASN1(rand.Reader, ec, h[:])
	out = append(out,
		bench("ecdsa_p256_sign", func() { ecdsa.SignASN1(rand.Reader, ec, h[:]) }),
		bench("ecdsa_p256_verify", func() { ecdsa.VerifyASN1(&ec.PublicKey, h[:], es) }))

	ep, ek, _ := ed25519.GenerateKey(rand.Reader)
	eds := ed25519.Sign(ek, msg)
	out = append(out,
		bench("ed25519_sign", func() { ed25519.Sign(ek, msg) }),
		bench("ed25519_verify", func() { ed25519.Verify(ep, msg, eds) }))

	dk, _ := mlkem.GenerateKey768()
	ekem := dk.EncapsulationKey()
	_, ct := ekem.Encapsulate()
	out = append(out,
		bench("mlkem768_keygen", func() { mlkem.GenerateKey768() }),
		bench("mlkem768_encaps", func() { ekem.Encapsulate() }),
		bench("mlkem768_decaps", func() { dk.Decapsulate(ct) }))

	xa, _ := ecdh.X25519().GenerateKey(rand.Reader)
	xb, _ := ecdh.X25519().GenerateKey(rand.Reader)
	out = append(out,
		bench("x25519_keygen", func() { ecdh.X25519().GenerateKey(rand.Reader) }),
		bench("x25519_ecdh", func() { xa.ECDH(xb.PublicKey()) }))

	buf := make([]byte, 1024)
	out = append(out,
		bench("sha256_1k", func() { sha256.Sum256(buf) }),
		bench("sha384_1k", func() { sha512.Sum384(buf) }),
		bench("sha3_384_1k", func() { sha3.Sum384(buf) }))
	node := make([]byte, 97)
	out = append(out,
		bench("sha384_node", func() { sha512.Sum384(node) }),
		bench("sha3_384_node", func() { sha3.Sum384(node) }))
	return out
}

// ---- object sizes -----------------------------------------------------

type proofStat struct {
	N        int     `json:"n"`
	MeanB    float64 `json:"mean_bytes"`
	MaxB     int     `json:"max_bytes"`
	MeanSib  float64 `json:"mean_siblings"`
	VerifyUS float64 `json:"verify_us"`
	UpdateUS float64 `json:"update_us"`
	BuildS   float64 `json:"build_s"`
}

// expProofs measures map proof sizes and verification cost as the map grows.
func expProofs(sizes []int) []proofStat {
	var out []proofStat
	for _, n := range sizes {
		t0 := time.Now()
		var tr smt.Tree
		keys := make([]smt.Key, 0, 2000)
		x := uint64(0x9e3779b97f4a7c15)
		var k smt.Key
		for i := 0; i < n; i++ {
			for j := 0; j < smt.KeySize; j += 8 {
				x ^= x << 13
				x ^= x >> 7
				x ^= x << 17
				for b := 0; b < 8; b++ {
					k[j+b] = byte(x >> (8 * uint(b)))
				}
			}
			tr.Set(k, sig.Sum("v", k[:]))
			if i%(n/2000+1) == 0 && len(keys) < 2000 {
				keys = append(keys, k)
			}
		}
		st := proofStat{N: n, BuildS: time.Since(t0).Seconds()}
		root := tr.Root()
		var total, sibs int
		type pv struct {
			p *smt.Proof
			v smt.Hash
			k smt.Key
		}
		var ps []pv
		for _, k := range keys {
			p, v := tr.Prove(k)
			var b wire.Builder
			p.Encode(&b)
			total += len(b.B)
			sibs += len(p.Siblings)
			if len(b.B) > st.MaxB {
				st.MaxB = len(b.B)
			}
			ps = append(ps, pv{p, *v, k})
		}
		st.MeanB = float64(total) / float64(len(keys))
		st.MeanSib = float64(sibs) / float64(len(keys))
		i := 0
		st.VerifyUS = bench("", func() {
			q := ps[i%len(ps)]
			if !smt.Verify(root, q.k, &q.v, q.p) {
				panic("verify")
			}
			i++
		}).Micro
		nv := sig.Sum("new")
		st.UpdateUS = bench("", func() {
			q := ps[i%len(ps)]
			if _, err := smt.Update(root, q.k, &q.v, q.p, nv); err != nil {
				panic(err)
			}
			i++
		}).Micro
		out = append(out, st)
		fmt.Printf("  map n=%d: proof %.0f B (max %d), %.1f siblings, verify %.1f us, build %.1fs\n",
			n, st.MeanB, st.MaxB, st.MeanSib, st.VerifyUS, st.BuildS)
	}
	return out
}

type sizes struct {
	PublicKey   int `json:"mldsa65_public_key"`
	Signature   int `json:"mldsa65_signature"`
	State       int `json:"state"`
	StateLD     int `json:"state_ld"`
	EpochCred   int `json:"epoch_credential"`
	Anchor      int `json:"anchor"`
	Checkpoint  int `json:"checkpoint"`
	DNSProof    int `json:"dns_proof"`
	OpGenesis   int `json:"op_genesis"`
	OpRenew     int `json:"op_renew"`
	OpRotate    int `json:"op_rotate"`
	OpRecover   int `json:"op_recover"`
	OpDelegate  int `json:"op_delegate"`
	Hint        int `json:"hint"`
	EpochCertX  int `json:"x509_epoch_certificate"`
	LeafECDSA   int `json:"x509_leaf_ecdsa"`
	InterECDSA  int `json:"x509_intermediate_ecdsa"`
	Leaf65      int `json:"x509_leaf_mldsa65"`
	Inter65     int `json:"x509_intermediate_mldsa65"`
	Leaf44      int `json:"x509_leaf_mldsa44"`
	Inter44     int `json:"x509_intermediate_mldsa44"`
	SPKI65      int `json:"spki_mldsa65"`
	Placeholder int `json:"x509_placeholder_ed25519"`
}

// ---- witness cost -----------------------------------------------------

type opCost struct {
	Op       string  `json:"op"`
	Bytes    int     `json:"entry_bytes"`
	Bundle   float64 `json:"bundle_bytes_per_op"`
	VerifyUS float64 `json:"witness_us_per_op"`
}

// expWitness measures what it costs a witness to re-execute each kind of
// operation against a map of mapSize identities.
func expWitness(mapSize, perKind int) ([]opCost, *sizes) {
	w := sim.New(1, 1)
	w.Populate(mapSize)
	w.Advance(sim.Interval)
	sz := &sizes{PublicKey: sig.PublicKeySize, Signature: sig.SignatureSize}
	var out []opCost

	// One extra witness that we time; it starts from the same checkpoint.
	newTimed := func() *witness.Witness {
		tw, err := witness.NewFrom(w.Verifier, w.Clock, sim.Skew, w.Ledger.Last(), w.Ledger.Log().Frontier())
		if err != nil {
			panic(err)
		}
		return tw
	}
	run := func(name string, ops []*ident.Op) {
		tw := newTimed()
		for _, op := range ops {
			w.Ledger.Submit(op)
		}
		b, errs := w.Ledger.Seal(w.Now)
		if len(errs) != 0 {
			panic(errs[0])
		}
		// The collector is paused while timing: the benchmark process holds
		// the whole map in memory, which a real witness does not.
		runtime.GC()
		gc := debug.SetGCPercent(-1)
		t0 := time.Now()
		if _, err := tw.Cosign(b); err != nil {
			panic(err)
		}
		el := time.Since(t0)
		debug.SetGCPercent(gc)
		if _, err := w.Witnesses[0].Cosign(b); err != nil {
			panic(err)
		}
		c := opCost{Op: name, Bytes: len(b.Items[0].Op), Bundle: float64(b.Size()) / float64(len(ops)),
			VerifyUS: float64(el.Microseconds()) / float64(len(ops))}
		out = append(out, c)
		fmt.Printf("  witness %-9s entry %6d B, bundle %7.0f B/op, verify %7.1f us/op\n", name, c.Bytes, c.Bundle, c.VerifyUS)
		w.Advance(sim.Interval)
	}

	ids := make([]*owner.Identity, perKind)
	var ops []*ident.Op
	for i := range ids {
		d := fmt.Sprintf("d%05d.example", i)
		flags := uint8(0)
		if i%2 == 1 {
			flags = ident.FlagLoggedDelegation
		}
		ids[i] = owner.New(d, 3, 5, flags)
		proof := w.DNSProof(d, ids[i].Commitment())
		if i == 0 {
			sz.DNSProof = len(proof)
		}
		ops = append(ops, ids[i].Genesis(w.Now+ident.DefaultParams.MaxLease, proof))
	}
	run("genesis", ops)
	sz.OpGenesis = out[0].Bytes

	ops = nil
	for _, id := range ids {
		ops = append(ops, id.Renew(w.Now+ident.DefaultParams.MaxLease, w.DNSProof(id.Domain, id.Commitment())))
	}
	run("renew", ops)
	sz.OpRenew = out[1].Bytes

	ops = nil
	for _, id := range ids {
		ops = append(ops, id.Rotate())
	}
	run("rotate", ops)
	sz.OpRotate = out[2].Bytes

	ops = nil
	for i, id := range ids {
		if i%2 == 1 {
			ops = append(ops, id.Delegate(sig.Generate().Pub, w.Now, w.Now+7*86400))
		}
	}
	run("delegate", ops)
	sz.OpDelegate = out[3].Bytes

	ops = nil
	for _, id := range ids {
		ops = append(ops, id.Recover([]int{0, 1, 2}))
	}
	run("recover", ops)
	sz.OpRecover = out[4].Bytes

	lk, _ := w.Ledger.Lookup(ids[0].Domain)
	sz.State = len(lk.State)
	lk, _ = w.Ledger.Lookup(ids[1].Domain)
	sz.StateLD = len(lk.State)
	ek := ids[0].NewEpochKey(w.Now, w.Now+86400)
	sz.EpochCred = len(ek.Cred.Encode())
	cp := w.Ledger.Last()
	sz.Checkpoint = len(cp.Encode())
	return out, sz
}

// ---- client verification cost ----------------------------------------

type verifyCost struct {
	AnchorUS    float64 `json:"anchor_us"`
	StateUS     float64 `json:"state_proof_us"`
	CredUS      float64 `json:"epoch_credential_us"`
	HandshakeUS float64 `json:"handshake_signature_us"`
	DNSProofUS  float64 `json:"dns_proof_us"`
}

func expVerify(s *setup) verifyCost {
	var v verifyCost
	tr := s.W.Trust()
	n := s.W.Ledger.Last().Number
	enc := s.W.Anchors[n]
	v.AnchorUS = bench("", func() {
		if _, err := client.NewStore(tr).Add(enc); err != nil {
			panic(err)
		}
	}).Micro
	cp, _ := ledger.DecodeAnchor(enc)
	lk, _ := s.W.Ledger.Lookup(sniOD)
	v.StateUS = bench("", func() {
		if _, err := tr.VerifyState(cp.CP, sniOD, lk.State, lk.Proof); err != nil {
			panic(err)
		}
	}).Micro
	st, _ := ident.DecodeState(lk.State)
	cred, _ := ident.DecodeEpochCredential(s.MatOD.Cred)
	v.CredUS = bench("", func() {
		if _, err := tr.VerifyEpochKey(st, lk.IK, cred, nil); err != nil {
			panic(err)
		}
	}).Micro
	msg := make([]byte, 200)
	sg := s.MatOD.Key.Sign(sig.CtxHandshake, msg)
	v.HandshakeUS = bench("", func() { s.MatOD.Key.Pub.Verify(sig.CtxHandshake, msg, sg) }).Micro
	proof := s.W.DNSProof(sniOD, s.OD.Commitment())
	ikfp, ra := s.OD.IK.Pub.Fingerprint(), s.OD.Policy.Hash()
	v.DNSProofUS = bench("", func() {
		if err := s.W.Verifier.CheckDNS(sniOD, proof, ikfp, ra, s.W.Now); err != nil {
			panic(err)
		}
	}).Micro
	return v
}

// ---- handshake bytes (live) ------------------------------------------

type hsBytes struct {
	Config   string  `json:"config"`
	C2S      float64 `json:"client_to_server"`
	S2C      float64 `json:"server_to_client"`
	Total    float64 `json:"total"`
	Measured bool    `json:"measured"`
	Note     string  `json:"note,omitempty"`
}

func mean(xs []int) float64 {
	t := 0
	for _, x := range xs {
		t += x
	}
	return float64(t) / float64(len(xs))
}

// expBytes measures TCP payload bytes of the handshake over loopback. Each
// figure is the mean over reps connections (the only source of variation is
// the length of DER-encoded ECDSA signatures).
func expBytes(s *setup, reps int) []hsBytes {
	ln := s.listen("127.0.0.1:0", false)
	lnT := s.listen("127.0.0.1:0", true)
	defer ln.Close()
	defer lnT.Close()
	tf := s.trustFile()
	var out []hsBytes
	add := func(name string, f func() (*countConn, *tls.Conn, error)) {
		var in, o []int
		for i := 0; i < reps; i++ {
			cc, tc, err := f()
			if err != nil {
				panic(fmt.Sprintf("%s: %v", name, err))
			}
			in = append(in, cc.in)
			o = append(o, cc.out)
			tc.Close()
		}
		h := hsBytes{Config: name, C2S: mean(o), S2C: mean(in), Measured: true}
		h.Total = h.C2S + h.S2C
		out = append(out, h)
		fmt.Printf("  %-28s C->S %7.0f  S->C %8.0f  total %8.0f\n", name, h.C2S, h.S2C, h.Total)
	}
	t := newTester(ln.Addr().String(), tf)
	add("tls_classic_full", func() (*countConn, *tls.Conn, error) { return t.baseline(sniClassic, false) })
	add("tls_hybrid_full", func() (*countConn, *tls.Conn, error) { return t.baseline(sniHybrid, false) })

	for _, v := range []struct{ tag, sni string }{{"od", sniOD}, {"ld", sniLD}} {
		sni := v.sni
		// First contact: the client holds nothing.
		add("dit_"+v.tag+"_first", func() (*countConn, *tls.Conn, error) {
			t.dit = dittls.NewClient(t.trust)
			return t.ditConn(sni)
		})
		// New domain: the client holds the current anchor but nothing about the domain.
		add("dit_"+v.tag+"_newdomain", func() (*countConn, *tls.Conn, error) {
			t.dit.Forget(sni)
			return t.ditConn(sni)
		})
		// Repeat: state and epoch key cached and verified under the current anchor.
		add("dit_"+v.tag+"_repeat", func() (*countConn, *tls.Conn, error) { return t.ditConn(sni) })
	}
	// Returning after the anchor advanced: cached state and key, new proof.
	// (Produced by advancing the log by one checkpoint and re-stapling.)
	s.W.Advance(sim.Interval)
	s.W.Enroll("filler.example", 0)
	mustSeal(s.W)
	n := s.W.Ledger.Last().Number
	oldOD, oldLD := s.MatOD, s.MatLD
	lk, _ := s.W.Ledger.Lookup(sniOD)
	cred, _ := ident.DecodeEpochCredential(oldOD.Cred)
	s.MatOD = dittls.NewMaterial(sniOD, n, s.W.Anchors[n], lk, oldOD.Key, cred)
	lk, _ = s.W.Ledger.Lookup(sniLD)
	s.MatLD = dittls.NewMaterial(sniLD, n, s.W.Anchors[n], lk, oldLD.Key, nil)
	// The simulated time advanced by one interval; clients use the new time.
	tf = s.trustFile()
	for _, v := range []struct{ tag, sni string }{{"od", sniOD}, {"ld", sniLD}} {
		sni := v.sni
		warm := newTester(ln.Addr().String(), tf)
		// Prime a client under the old anchor, then present the new one.
		add("dit_"+v.tag+"_newanchor", func() (*countConn, *tls.Conn, error) {
			warm.dit = dittls.NewClient(warm.trust)
			s.MatOD, s.MatLD = oldOD, oldLD
			_, tc, err := warm.ditConn(sni)
			if err != nil {
				return nil, nil, err
			}
			tc.Close()
			lk, _ := s.W.Ledger.Lookup(sniOD)
			s.MatOD = dittls.NewMaterial(sniOD, n, s.W.Anchors[n], lk, oldOD.Key, cred)
			lk, _ = s.W.Ledger.Lookup(sniLD)
			s.MatLD = dittls.NewMaterial(sniLD, n, s.W.Anchors[n], lk, oldLD.Key, nil)
			// The client learns the new anchor out of band (it is global,
			// not per-domain), so only the per-domain proof is new.
			if _, err := warm.dit.Anchors.Add(s.W.Anchors[n]); err != nil {
				return nil, nil, err
			}
			return warm.ditConn(sni)
		})
	}

	// Resumption (tickets enabled on a second listener).
	tr := newTester(lnT.Addr().String(), tf)
	tr.sess = tls.NewLRUClientSessionCache(8)
	add("tls_hybrid_resumed", func() (*countConn, *tls.Conn, error) {
		_, tc, err := tr.baseline(sniHybrid, true)
		if err != nil {
			return nil, nil, err
		}
		if err := ping(tc); err != nil {
			return nil, nil, err
		}
		tc.Close()
		cc, tc2, err := tr.baseline(sniHybrid, true)
		if err == nil && !tc2.ConnectionState().DidResume {
			err = fmt.Errorf("did not resume")
		}
		return cc, tc2, err
	})
	add("dit_od_resumed", func() (*countConn, *tls.Conn, error) {
		tr.dit = dittls.NewClient(tr.trust)
		tr.dit.Session = tls.NewLRUClientSessionCache(8)
		_, tc, err := tr.ditConn(sniOD)
		if err != nil {
			return nil, nil, err
		}
		if err := ping(tc); err != nil {
			return nil, nil, err
		}
		tc.Close()
		cc, tc2, err := tr.ditConn(sniOD)
		if err == nil && !tc2.ConnectionState().DidResume {
			err = fmt.Errorf("did not resume")
		}
		return cc, tc2, err
	})
	return out
}

// ---- computed profiles -------------------------------------------------

// expComputed derives the handshake sizes of configurations that the Go TLS
// stack cannot run (it has no ML-DSA signature scheme) from the measured
// hybrid handshake: the ECDSA Certificate and CertificateVerify messages are
// replaced by byte-exact encodings of the alternative ones.
func expComputed(s *setup, measured []hsBytes, sz *sizes, proofBytes int) []hsBytes {
	var hy hsBytes
	for _, m := range measured {
		if m.Config == "tls_hybrid_full" {
			hy = m
		}
	}
	msgs := func(cert, cv int) float64 {
		return float64(cert + x509prof.RecordOverhead(cert) + cv + x509prof.RecordOverhead(cv))
	}
	leaf, inter := len(s.Chain.Leaf), len(s.Chain.Intermediate)
	sz.LeafECDSA, sz.InterECDSA = leaf, inter
	// Mean ECDSA P-256 DER signature length is 71 bytes (70-72).
	base := hy.S2C - msgs(x509prof.CertificateMsg([]int{leaf, inter}, nil), x509prof.CertificateVerifyMsg(71))

	var out []hsBytes
	add := func(name string, cert, cv int, note string) {
		h := hsBytes{Config: name, C2S: hy.C2S, S2C: base + msgs(cert, cv), Note: note}
		h.Total = h.C2S + h.S2C
		out = append(out, h)
		fmt.Printf("  %-28s C->S %7.0f  S->C %8.0f  total %8.0f  (computed)\n", name, h.C2S, h.S2C, h.Total)
	}
	c65 := x509prof.NewChain("www."+sniHybrid, func() x509prof.Key { return x509prof.NewMLDSA65() }, 2, 8, 0x12)
	sz.Leaf65, sz.Inter65 = len(c65.Leaf), len(c65.Intermediate)
	add("pki_mldsa65_full", x509prof.CertificateMsg([]int{sz.Leaf65, sz.Inter65}, nil),
		x509prof.CertificateVerifyMsg(sig.SignatureSize), "leaf with 2 SCTs + intermediate, ML-DSA-65")
	c44 := x509prof.NewChain("www."+sniHybrid, func() x509prof.Key { return x509prof.NewMLDSA44() }, 2, 8, 0x11)
	sz.Leaf44, sz.Inter44 = len(c44.Leaf), len(c44.Intermediate)
	add("pki_mldsa44_full", x509prof.CertificateMsg([]int{sz.Leaf44, sz.Inter44}, nil),
		x509prof.CertificateVerifyMsg(c44.LeafKey.SigSize()), "leaf with 2 SCTs + intermediate, ML-DSA-44")

	// DIT certificate profile, offline delegation: one epoch certificate
	// issued by the identity key; the staple (anchor number, state, identity
	// key, map proof) rides in the certificate-status slot.
	ik, eak := x509prof.NewMLDSA65(), x509prof.NewMLDSA65()
	ec := x509prof.EpochCertificate(sniOD, ik, eak, time.Unix(int64(s.W.Now), 0))
	sz.EpochCertX = len(ec)
	sz.SPKI65 = len(eak.SPKI())
	staple := 8 + 2 + sz.State + 2 + sig.PublicKeySize + 2 + proofBytes
	add("ditc_od_full", x509prof.CertificateMsg([]int{len(ec)}, []int{x509prof.StatusExt(staple)}),
		x509prof.CertificateVerifyMsg(sig.SignatureSize), "X.509 epoch certificate + staple, ML-DSA-65")
	// Logged delegation: the epoch key is a raw public key (RFC 7250); the
	// staple carries the state and the map proof only.
	stapleLD := 8 + 2 + sz.StateLD + 2 + proofBytes
	add("ditc_ld_full", x509prof.CertificateMsg([]int{sz.SPKI65}, []int{x509prof.StatusExt(stapleLD)}),
		x509prof.CertificateVerifyMsg(sig.SignatureSize), "raw public key + staple, ML-DSA-65")
	return out
}

// ---- JSON versus binary encoding -------------------------------------

type encCost struct {
	BinaryBytes int     `json:"binary_bytes"`
	JSONBytes   int     `json:"json_bytes"`
	BinaryEncUS float64 `json:"binary_encode_us"`
	BinaryDecUS float64 `json:"binary_decode_us"`
	JSONEncUS   float64 `json:"json_encode_us"`
	JSONDecUS   float64 `json:"json_decode_us"`
}

// jsonAuth mirrors the authenticator with JSON (base64) field encoding, the
// format of the earlier prototype.
type jsonAuth struct {
	AnchorNo uint64 `json:"anchor_no"`
	State    []byte `json:"state"`
	IK       []byte `json:"ik"`
	Proof    []byte `json:"proof"`
	Cred     []byte `json:"cred"`
	Sig      []byte `json:"sig"`
}

func expEncoding(s *setup) encCost {
	m := s.MatOD
	sg := m.Key.Sign(sig.CtxHandshake, []byte("x"))
	ja := jsonAuth{m.AnchorNo, m.State, m.IK, m.Proof, m.Cred, sg}
	enc := func() []byte {
		var b wire.Builder
		b.U64(ja.AnchorNo)
		b.V24(nil)
		b.V16(ja.State)
		b.V16(ja.IK)
		b.V16(ja.Proof)
		b.V16(ja.Cred)
		b.V16(nil)
		b.V16(ja.Sig)
		return b.B
	}
	bin := enc()
	js, _ := json.Marshal(ja)
	c := encCost{BinaryBytes: len(bin), JSONBytes: len(js)}
	c.BinaryEncUS = bench("", func() { enc() }).Micro
	c.BinaryDecUS = bench("", func() {
		r := &wire.Reader{B: bin}
		r.U64()
		r.V24()
		for i := 0; i < 6; i++ {
			r.V16()
		}
		if r.Done() != nil {
			panic("decode")
		}
	}).Micro
	c.JSONEncUS = bench("", func() { json.Marshal(ja) }).Micro
	c.JSONDecUS = bench("", func() {
		var x jsonAuth
		if json.Unmarshal(js, &x) != nil {
			panic("decode")
		}
	}).Micro
	return c
}

// ---- helpers -----------------------------------------------------------

func percentile(xs []float64, p float64) float64 {
	if len(xs) == 0 {
		return math.NaN()
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	i := int(math.Ceil(p/100*float64(len(s)))) - 1
	if i < 0 {
		i = 0
	}
	return s[i]
}
