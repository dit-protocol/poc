// Package dnsproof builds and verifies self-contained DNSSEC chain proofs:
// the DNSKEY, DS and answer RRsets, with their RRSIGs, that authenticate one
// TXT RRset from a configured trust anchor. The serialisation is the
// concatenation of the resource records in DNS wire format, as in the TLS
// DNSSEC chain extension (RFC 9102). A proof can be verified offline by
// anyone holding the trust anchor, which is what lets the witnesses and any
// later auditor check that a DIT genesis or renewal was authorised by the DNS.
//
// The package validates positive answers only (no wildcard expansion, no
// CNAME chasing, no authenticated denial); a DIT commitment record must be
// published at its owner name directly.
package dnsproof

import (
	"crypto"
	"errors"
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// Zone is a signed zone of the synthetic hierarchy used in the experiments.
type Zone struct {
	Name     string
	Alg      uint8
	KSK, ZSK *dns.DNSKEY
	ksk, zsk crypto.Signer
	Parent   *Zone
}

func genKey(name string, alg uint8, flags uint16) (*dns.DNSKEY, crypto.Signer) {
	k := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: alg,
	}
	bits := 256
	if alg == dns.RSASHA256 {
		bits = 2048
	}
	priv, err := k.Generate(bits)
	if err != nil {
		panic(err)
	}
	return k, priv.(crypto.Signer)
}

// NewZone creates a zone with a fresh KSK and ZSK. alg is a DNSSEC algorithm
// number (8 = RSA/SHA-256 with 2048-bit keys, 13 = ECDSA P-256/SHA-256).
func NewZone(name string, alg uint8, parent *Zone) *Zone {
	name = dns.Fqdn(name)
	z := &Zone{Name: name, Alg: alg, Parent: parent}
	z.KSK, z.ksk = genKey(name, alg, 257)
	z.ZSK, z.zsk = genKey(name, alg, 256)
	return z
}

// Anchor returns the DS record of the zone's KSK, to be used as trust anchor.
func (z *Zone) Anchor() *dns.DS { return z.KSK.ToDS(dns.SHA256) }

func sign(k *dns.DNSKEY, priv crypto.Signer, signer string, rrset []dns.RR, inc, exp uint32) *dns.RRSIG {
	s := &dns.RRSIG{
		Hdr:        dns.RR_Header{Name: rrset[0].Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: rrset[0].Header().Ttl},
		Algorithm:  k.Algorithm,
		Inception:  inc,
		Expiration: exp,
		KeyTag:     k.KeyTag(),
		SignerName: signer,
	}
	if err := s.Sign(priv, rrset); err != nil {
		panic(err)
	}
	return s
}

// Prove returns the chain proof for a TXT RRset at owner (inside zone z)
// whose signatures are valid from inception to expiration (Unix seconds).
func (z *Zone) Prove(owner string, txt []string, inception, expiration uint64) []byte {
	inc, exp := uint32(inception), uint32(expiration)
	var rrs []dns.RR
	// Walk from the answer up to the root; Verify accepts any order.
	ans := &dns.TXT{Hdr: dns.RR_Header{Name: dns.Fqdn(owner), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: txt}
	rrs = append(rrs, ans, sign(z.ZSK, z.zsk, z.Name, []dns.RR{ans}, inc, exp))
	for cur := z; cur != nil; cur = cur.Parent {
		keys := []dns.RR{cur.KSK, cur.ZSK}
		rrs = append(rrs, cur.KSK, cur.ZSK, sign(cur.KSK, cur.ksk, cur.Name, keys, inc, exp))
		if cur.Parent != nil {
			ds := cur.KSK.ToDS(dns.SHA256)
			ds.Hdr.Ttl = 86400
			rrs = append(rrs, ds, sign(cur.Parent.ZSK, cur.Parent.zsk, cur.Parent.Name, []dns.RR{ds}, inc, exp))
		}
	}
	var out []byte
	for _, rr := range rrs {
		buf := make([]byte, dns.Len(rr)+16)
		n, err := dns.PackRR(rr, buf, 0, nil, false)
		if err != nil {
			panic(err)
		}
		out = append(out, buf[:n]...)
	}
	return out
}

type rrkey struct {
	name string
	typ  uint16
}

// Verify validates a chain proof against the trust anchor and returns the
// strings of the TXT RRset at owner. now is the verification time (Unix
// seconds); every signature on the path must be within its validity period.
func Verify(proof []byte, anchor *dns.DS, owner string, now uint64) ([]string, error) {
	rrs, err := VerifyRRset(proof, []*dns.DS{anchor}, owner, dns.TypeTXT, now)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rr := range rrs {
		out = append(out, strings.Join(rr.(*dns.TXT).Txt, ""))
	}
	return out, nil
}

// Info describes a verified chain.
type Info struct {
	Zones      []string // zones on the path, from the root down
	Algorithms []uint8  // DNSSEC algorithm of the key that signed each zone's DNSKEY RRset
	Signatures int      // signatures verified
}

// VerifyRRset validates a chain proof against any of the trust anchors and
// returns the RRset of type qtype at owner.
func VerifyRRset(proof []byte, anchors []*dns.DS, owner string, qtype uint16, now uint64) ([]dns.RR, error) {
	rrs, _, err := VerifyRRsetInfo(proof, anchors, owner, qtype, now)
	return rrs, err
}

// VerifyRRsetInfo is VerifyRRset that also reports the path it validated.
func VerifyRRsetInfo(proof []byte, anchors []*dns.DS, owner string, qtype uint16, now uint64) ([]dns.RR, *Info, error) {
	info := &Info{}
	owner = strings.ToLower(dns.Fqdn(owner))
	sets := map[rrkey][]dns.RR{}
	sigs := map[rrkey][]*dns.RRSIG{}
	for off := 0; off < len(proof); {
		rr, n, err := dns.UnpackRR(proof, off)
		if err != nil {
			return nil, nil, fmt.Errorf("dnsproof: %w", err)
		}
		off = n
		name := strings.ToLower(rr.Header().Name)
		if s, ok := rr.(*dns.RRSIG); ok {
			k := rrkey{name, s.TypeCovered}
			sigs[k] = append(sigs[k], s)
			continue
		}
		k := rrkey{name, rr.Header().Rrtype}
		sets[k] = append(sets[k], rr)
	}
	checkSig := func(k rrkey, keys []dns.RR, zone string) (uint8, error) {
		for _, s := range sigs[k] {
			if strings.ToLower(s.SignerName) != zone || !validAt(s, now) {
				continue
			}
			if int(s.Labels) < dns.CountLabel(k.name) {
				continue // wildcard expansion: needs a denial proof, not supported
			}
			for _, kr := range keys {
				dk := kr.(*dns.DNSKEY)
				if dk.KeyTag() != s.KeyTag || dk.Algorithm != s.Algorithm {
					continue
				}
				if s.Verify(dk, sets[k]) == nil {
					info.Signatures++
					return s.Algorithm, nil
				}
			}
		}
		return 0, fmt.Errorf("dnsproof: no valid signature for %s type %d", k.name, k.typ)
	}

	if len(anchors) == 0 {
		return nil, nil, errors.New("dnsproof: no trust anchor")
	}
	zone := strings.ToLower(anchors[0].Hdr.Name)
	trusted := append([]*dns.DS(nil), anchors...)
	for depth := 0; depth < 16; depth++ {
		kk := rrkey{zone, dns.TypeDNSKEY}
		keys := sets[kk]
		if len(keys) == 0 {
			return nil, nil, fmt.Errorf("dnsproof: missing DNSKEY RRset for %s", zone)
		}
		// The DNSKEY RRset must be signed by a key that matches a trusted DS.
		var sep []dns.RR
		for _, kr := range keys {
			dk, ok := kr.(*dns.DNSKEY)
			if !ok || dk.Flags&dns.REVOKE != 0 {
				continue
			}
			for _, ds := range trusted {
				cand := dk.ToDS(ds.DigestType)
				if cand != nil && cand.KeyTag == ds.KeyTag && cand.Algorithm == ds.Algorithm &&
					strings.EqualFold(cand.Digest, ds.Digest) {
					sep = append(sep, dk)
					break
				}
			}
		}
		if len(sep) == 0 {
			return nil, nil, fmt.Errorf("dnsproof: no DNSKEY of %s matches the trusted DS", zone)
		}
		alg, err := checkSig(kk, sep, zone)
		if err != nil {
			return nil, nil, err
		}
		info.Zones = append(info.Zones, zone)
		info.Algorithms = append(info.Algorithms, alg)
		// Find the closest delegation towards owner, if any.
		child := ""
		for k := range sets {
			if k.typ != dns.TypeDS || k.name == zone {
				continue
			}
			if dns.IsSubDomain(k.name, owner) && dns.IsSubDomain(zone, k.name) {
				if child == "" || dns.CountLabel(k.name) < dns.CountLabel(child) {
					child = k.name
				}
			}
		}
		if child == "" {
			ak := rrkey{owner, qtype}
			if len(sets[ak]) == 0 {
				return nil, nil, errors.New("dnsproof: missing answer RRset")
			}
			if !dns.IsSubDomain(zone, owner) {
				return nil, nil, errors.New("dnsproof: answer is outside the validated zone")
			}
			if _, err := checkSig(ak, keys, zone); err != nil {
				return nil, nil, err
			}
			return sets[ak], info, nil
		}
		dk := rrkey{child, dns.TypeDS}
		if _, err := checkSig(dk, keys, zone); err != nil {
			return nil, nil, err
		}
		trusted = trusted[:0]
		for _, rr := range sets[dk] {
			trusted = append(trusted, rr.(*dns.DS))
		}
		zone = child
	}
	return nil, nil, errors.New("dnsproof: chain too deep")
}

func validAt(s *dns.RRSIG, now uint64) bool {
	return uint64(s.Inception) <= now && now <= uint64(s.Expiration)
}
