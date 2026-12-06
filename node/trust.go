package node

import (
	"encoding/base64"
	"encoding/json"
	"os"

	"github.com/dit-protocol/poc/client"
	"github.com/dit-protocol/poc/ident"
	"github.com/dit-protocol/poc/sig"
)

// TrustFile is a client trust configuration in JSON: the log origin, the
// witness public keys (base64), the quorum and the timing parameters. Now, if
// non-zero, fixes the client clock (experiments with a simulated clock).
type TrustFile struct {
	Origin     string   `json:"origin"`
	Witnesses  []string `json:"witnesses"`
	Quorum     int      `json:"quorum"`
	Freshness  uint64   `json:"freshness"`
	Skew       uint64   `json:"skew"`
	MaxCred    uint64   `json:"max_cred"`
	MaxLag     uint64   `json:"max_lag"`
	Activation uint64   `json:"activation"`
	Now        uint64   `json:"now"`
	Root       string   `json:"root,omitempty"`
}

// WriteTrust writes a trust configuration.
func WriteTrust(path string, t *client.Trust, now uint64) error {
	f := TrustFile{Origin: t.Origin, Quorum: t.Quorum, Freshness: t.Freshness, Skew: t.Skew, MaxCred: t.MaxCred,
		MaxLag: t.MaxLag, Activation: t.Activation, Now: now}
	for _, w := range t.Witnesses {
		f.Witnesses = append(f.Witnesses, base64.StdEncoding.EncodeToString(w.Bytes()))
	}
	b, _ := json.MarshalIndent(f, "", "  ")
	return os.WriteFile(path, b, 0o644)
}

// LoadTrust reads a trust configuration.
func LoadTrust(path string) (*client.Trust, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f TrustFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	t := &client.Trust{Origin: f.Origin, Quorum: f.Quorum, Freshness: f.Freshness, Skew: f.Skew, MaxCred: f.MaxCred,
		MaxLag: f.MaxLag, Activation: f.Activation}
	if t.Activation == 0 {
		t.Activation = ident.DefaultParams.Activation
	}
	now := f.Now
	t.Clock = func() uint64 { return now }
	for _, w := range f.Witnesses {
		raw, err := base64.StdEncoding.DecodeString(w)
		if err != nil {
			return nil, err
		}
		pk, err := sig.ParsePublicKey(raw)
		if err != nil {
			return nil, err
		}
		t.Witnesses = append(t.Witnesses, pk)
	}
	return t, nil
}
