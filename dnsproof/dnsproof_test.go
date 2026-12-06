package dnsproof

import (
	"testing"

	"github.com/miekg/dns"
)

func TestChain(t *testing.T) {
	root := NewZone(".", dns.RSASHA256, nil)
	com := NewZone("com.", dns.ECDSAP256SHA256, root)
	ex := NewZone("example.com.", dns.ECDSAP256SHA256, com)
	other := NewZone("other.com.", dns.ECDSAP256SHA256, com)
	now := uint64(1_800_000_000)
	p := ex.Prove("_dit.example.com", []string{"v=DIT3; id=abc"}, now-3600, now+86400)
	t.Logf("proof size: %d bytes", len(p))
	txt, err := Verify(p, root.Anchor(), "_dit.example.com", now)
	if err != nil || len(txt) != 1 || txt[0] != "v=DIT3; id=abc" {
		t.Fatalf("verify: %v %v", txt, err)
	}
	if _, err := Verify(p, root.Anchor(), "_dit.example.com", now+2*86400); err == nil {
		t.Fatal("accepted expired signatures")
	}
	if _, err := Verify(p, root.Anchor(), "_dit.other.com", now); err == nil {
		t.Fatal("accepted proof for a different name")
	}
	// A proof produced by a sibling zone must not validate for example.com.
	q := other.Prove("_dit.example.com", []string{"v=DIT3; id=evil"}, now-3600, now+86400)
	if _, err := Verify(q, root.Anchor(), "_dit.example.com", now); err == nil {
		t.Fatal("accepted answer signed by a sibling zone")
	}
	// A different root must not validate.
	root2 := NewZone(".", dns.RSASHA256, nil)
	if _, err := Verify(p, root2.Anchor(), "_dit.example.com", now); err == nil {
		t.Fatal("accepted proof under the wrong trust anchor")
	}
	// Tampering with the answer must fail.
	bad := append([]byte(nil), p...)
	for i := range bad {
		if bad[i] == 'a' && i+2 < len(bad) && bad[i+1] == 'b' && bad[i+2] == 'c' {
			bad[i] = 'x'
			break
		}
	}
	if _, err := Verify(bad, root.Anchor(), "_dit.example.com", now); err == nil {
		t.Fatal("accepted tampered answer")
	}
}
