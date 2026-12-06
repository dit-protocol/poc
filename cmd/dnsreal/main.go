// Command dnsreal measures DIT's DNSSEC chain proofs on real, signed domains.
// For each domain it fetches the apex TXT RRset (SOA if there is none), the
// DS RRset of every zone cut from the top-level domain down to the zone that
// signs the answer, and the DNSKEY RRset of every zone on that path, with
// their signatures, over DNS-over-HTTPS (RFC 8484). It assembles them into a
// chain proof in the format DIT logs (dnsproof), verifies the proof offline
// against the IANA root trust anchors, and records its size, depth,
// algorithms and verification time. Real domains publish no _dit record; the
// apex RRset stands in for it, and has the same chain.
//
//	dnsreal -anchors root-anchors.xml -tranco top-1m.csv -top 5000 -sample 15000 \
//	        -out results/dnssec_real.json -proofs results/dnssec_real_proofs.bin.gz
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/dit-protocol/poc/dnsproof"
)

var resolver = flag.String("doh", "https://cloudflare-dns.com/dns-query", "DNS-over-HTTPS resolver")
var httpc = &http.Client{Timeout: 20 * time.Second}

// query sends one DNSSEC-enabled query (DO bit) over DoH.
func query(name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.SetEdns0(4096, true)
	m.Id = 0
	b, err := m.Pack()
	if err != nil {
		return nil, err
	}
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		req, _ := http.NewRequest("POST", *resolver, bytes.NewReader(b))
		req.Header.Set("content-type", "application/dns-message")
		req.Header.Set("accept", "application/dns-message")
		resp, err := httpc.Do(req)
		if err != nil {
			last = err
			time.Sleep(time.Duration(200<<attempt) * time.Millisecond)
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			last = fmt.Errorf("doh status %d", resp.StatusCode)
			time.Sleep(time.Duration(500<<attempt) * time.Millisecond)
			continue
		}
		r := new(dns.Msg)
		if err := r.Unpack(body); err != nil {
			return nil, err
		}
		return r, nil
	}
	return nil, last
}

// rrsetWithSigs returns the RRs of (name, type) and the RRSIGs covering them.
func rrsetWithSigs(m *dns.Msg, name string, qtype uint16) (set []dns.RR, sigs []dns.RR) {
	name = strings.ToLower(dns.Fqdn(name))
	for _, rr := range m.Answer {
		if strings.ToLower(rr.Header().Name) != name {
			continue
		}
		if s, ok := rr.(*dns.RRSIG); ok {
			if s.TypeCovered == qtype {
				sigs = append(sigs, rr)
			}
		} else if rr.Header().Rrtype == qtype {
			set = append(set, rr)
		}
	}
	return
}

type cache struct {
	mu sync.Mutex
	m  map[string]*dns.Msg
}

func (c *cache) get(name string, t uint16) (*dns.Msg, error) {
	k := fmt.Sprintf("%s/%d", strings.ToLower(name), t)
	c.mu.Lock()
	if m, ok := c.m[k]; ok {
		c.mu.Unlock()
		return m, nil
	}
	c.mu.Unlock()
	m, err := query(name, t)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.m[k] = m
	c.mu.Unlock()
	return m, nil
}

// Record is the result for one domain.
type Record struct {
	Rank       int      `json:"rank"`
	Domain     string   `json:"domain"`
	TLD        string   `json:"tld"`
	Status     string   `json:"status"` // ok | unsigned | nodata | error:...
	Type       string   `json:"type,omitempty"`
	Zones      []string `json:"zones,omitempty"`
	Algorithms []int    `json:"algorithms,omitempty"`
	Signatures int      `json:"signatures,omitempty"`
	DNSKEYs    int      `json:"dnskeys,omitempty"`
	ProofBytes int      `json:"proof_bytes,omitempty"`
	VerifyUs   float64  `json:"verify_us,omitempty"`
	MinValidH  float64  `json:"min_validity_hours,omitempty"` // hours until the first signature on the path expires
	proof      []byte
	qtype      uint16
}

func pack(rrs []dns.RR) []byte {
	var out []byte
	for _, rr := range rrs {
		buf := make([]byte, dns.Len(rr)+64)
		n, err := dns.PackRR(rr, buf, 0, nil, false)
		if err == nil {
			out = append(out, buf[:n]...)
		}
	}
	return out
}

func measure(d string, rank int, anchors []*dns.DS, c *cache, now uint64) *Record {
	r := &Record{Rank: rank, Domain: d, TLD: d[strings.LastIndex(d, ".")+1:]}
	var ans *dns.Msg
	var set, sigs []dns.RR
	var qt uint16
	for _, t := range []uint16{dns.TypeTXT, dns.TypeSOA} {
		m, err := query(d, t)
		if err != nil {
			r.Status = "error:query"
			return r
		}
		if m.Rcode != dns.RcodeSuccess {
			r.Status = "error:rcode-" + dns.RcodeToString[m.Rcode]
			return r
		}
		set, sigs = rrsetWithSigs(m, d, t)
		if len(set) > 0 {
			ans, qt = m, t
			break
		}
	}
	_ = ans
	if len(set) == 0 {
		r.Status = "nodata"
		return r
	}
	r.Type = dns.TypeToString[qt]
	r.qtype = qt
	if len(sigs) == 0 {
		r.Status = "unsigned"
		return r
	}
	signer := strings.ToLower(sigs[0].(*dns.RRSIG).SignerName)
	rrs := append(append([]dns.RR{}, set...), sigs...)
	// Zone cuts between the root and the signer.
	labels := dns.SplitDomainName(signer)
	zones := []string{"."}
	for i := len(labels) - 1; i >= 0; i-- {
		name := dns.Fqdn(strings.Join(labels[i:], "."))
		m, err := c.get(name, dns.TypeDS)
		if err != nil {
			r.Status = "error:query"
			return r
		}
		ds, dsig := rrsetWithSigs(m, name, dns.TypeDS)
		if len(ds) > 0 {
			rrs = append(rrs, ds...)
			rrs = append(rrs, dsig...)
			zones = append(zones, name)
		} else if name == signer {
			r.Status = "error:insecure-delegation"
			return r
		}
	}
	for _, z := range zones {
		m, err := c.get(z, dns.TypeDNSKEY)
		if err != nil {
			r.Status = "error:query"
			return r
		}
		k, ksig := rrsetWithSigs(m, z, dns.TypeDNSKEY)
		r.DNSKEYs += len(k)
		rrs = append(rrs, k...)
		rrs = append(rrs, ksig...)
	}
	proof := pack(rrs)
	_, info, err := dnsproof.VerifyRRsetInfo(proof, anchors, d, qt, now)
	if err != nil {
		r.Status = "error:verify:" + err.Error()
		return r
	}
	min := ^uint32(0)
	for _, rr := range rrs {
		if s, ok := rr.(*dns.RRSIG); ok && s.Expiration < min {
			min = s.Expiration
		}
	}
	var ts []float64
	for i := 0; i < 15; i++ {
		t0 := time.Now()
		dnsproof.VerifyRRset(proof, anchors, d, qt, now)
		ts = append(ts, float64(time.Since(t0).Nanoseconds())/1e3)
	}
	sort.Float64s(ts)
	r.Status, r.Zones, r.Signatures = "ok", info.Zones, info.Signatures
	for _, a := range info.Algorithms {
		r.Algorithms = append(r.Algorithms, int(a))
	}
	r.ProofBytes, r.VerifyUs, r.proof = len(proof), ts[len(ts)/2], proof
	r.MinValidH = float64(int64(min)-int64(now)) / 3600
	return r
}

type anchorsXML struct {
	KeyDigest []struct {
		ValidFrom  string `xml:"validFrom,attr"`
		ValidUntil string `xml:"validUntil,attr"`
		KeyTag     uint16 `xml:"KeyTag"`
		Algorithm  uint8  `xml:"Algorithm"`
		DigestType uint8  `xml:"DigestType"`
		Digest     string `xml:"Digest"`
	} `xml:"KeyDigest"`
}

func loadAnchors(path string) []*dns.DS {
	b, err := os.ReadFile(path)
	check(err)
	var x anchorsXML
	check(xml.Unmarshal(b, &x))
	var out []*dns.DS
	for _, k := range x.KeyDigest {
		if k.ValidUntil != "" {
			if t, err := time.Parse(time.RFC3339, k.ValidUntil); err == nil && t.Before(time.Now()) {
				continue
			}
		}
		out = append(out, &dns.DS{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeDS, Class: dns.ClassINET},
			KeyTag: k.KeyTag, Algorithm: k.Algorithm, DigestType: k.DigestType, Digest: k.Digest})
	}
	return out
}

func main() {
	anchorsPath := flag.String("anchors", "root-anchors.xml", "IANA root-anchors.xml")
	tranco := flag.String("tranco", "top-1m.csv", "Tranco list (rank,domain)")
	top := flag.Int("top", 5000, "take the top N domains")
	sample := flag.Int("sample", 15000, "plus a random sample of this many from the rest of the list")
	seed := flag.Int64("seed", 20261206, "sampling seed")
	conc := flag.Int("conc", 24, "concurrent domains")
	listID := flag.String("tranco-id", "", "Tranco list identifier, recorded with the results")
	out := flag.String("out", "dnssec_real.json", "results")
	proofs := flag.String("proofs", "dnssec_real_proofs.bin.gz", "verified proofs (for re-verification)")
	flag.Parse()
	anchors := loadAnchors(*anchorsPath)
	f, err := os.Open(*tranco)
	check(err)
	type entry struct {
		rank   int
		domain string
	}
	var all []entry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e entry
		parts := strings.SplitN(strings.TrimSpace(sc.Text()), ",", 2)
		if len(parts) != 2 {
			continue
		}
		fmt.Sscan(parts[0], &e.rank)
		e.domain = strings.ToLower(parts[1])
		all = append(all, e)
	}
	f.Close()
	var pick []entry
	if *top > len(all) {
		*top = len(all)
	}
	pick = append(pick, all[:*top]...)
	rest := all[*top:]
	rnd := rand.New(rand.NewSource(*seed))
	for _, i := range rnd.Perm(len(rest))[:min(*sample, len(rest))] {
		pick = append(pick, rest[i])
	}
	now := uint64(time.Now().Unix())
	c := &cache{m: map[string]*dns.Msg{}}
	recs := make([]*Record, len(pick))
	var next, done atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < *conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= len(pick) {
					return
				}
				recs[i] = measure(pick[i].domain, pick[i].rank, anchors, c, now)
				if n := done.Add(1); n%1000 == 0 {
					fmt.Fprintf(os.Stderr, "dnsreal: %d/%d\n", n, len(pick))
				}
			}
		}()
	}
	wg.Wait()
	res := map[string]interface{}{"collected_unix": now, "tranco_list": *listID, "resolver": *resolver, "anchors": len(anchors),
		"top": *top, "sample": *sample, "seed": *seed, "records": recs}
	b, _ := json.MarshalIndent(res, "", " ")
	check(os.WriteFile(*out, b, 0o644))
	pf, err := os.Create(*proofs)
	check(err)
	gz := gzip.NewWriter(pf)
	for _, r := range recs {
		if r.Status != "ok" {
			continue
		}
		var hdr [2]byte
		gz.Write([]byte{byte(len(r.Domain))})
		gz.Write([]byte(r.Domain))
		binary.BigEndian.PutUint16(hdr[:], r.qtype)
		gz.Write(hdr[:])
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(r.proof)))
		gz.Write(l[:])
		gz.Write(r.proof)
	}
	gz.Close()
	pf.Close()
	n := 0
	for _, r := range recs {
		if r.Status == "ok" {
			n++
		}
	}
	fmt.Fprintf(os.Stderr, "dnsreal: %d domains, %d verified chains\n", len(recs), n)
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "dnsreal:", err)
		os.Exit(1)
	}
}
