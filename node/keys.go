package node

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"

	"github.com/miekg/dns"

	"github.com/dit-protocol/poc/sig"
)

// NewKeyFile writes a fresh 32-byte ML-DSA-65 seed (hex) to path and the
// public key (hex) to path+".pub".
func NewKeyFile(path string) error {
	var seed [32]byte
	rand.Read(seed[:])
	k := sig.FromSeed(&seed)
	if err := os.WriteFile(path, []byte(hex.EncodeToString(seed[:])+"\n"), 0o600); err != nil {
		return err
	}
	return os.WriteFile(path+".pub", []byte(hex.EncodeToString(k.Pub.Bytes())+"\n"), 0o644)
}

// LoadKey reads a seed file written by NewKeyFile.
func LoadKey(path string) (*sig.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("node: bad key file")
	}
	var seed [32]byte
	copy(seed[:], raw)
	return sig.FromSeed(&seed), nil
}

// LoadPub reads a public key written by NewKeyFile.
func LoadPub(path string) (*sig.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, err
	}
	return sig.ParsePublicKey(raw)
}

// LoadAnchor reads a DNSSEC trust anchor (a DS record in presentation format).
func LoadAnchor(path string) (*dns.DS, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	rr, err := dns.NewRR(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, err
	}
	ds, ok := rr.(*dns.DS)
	if !ok {
		return nil, errors.New("node: anchor is not a DS record")
	}
	return ds, nil
}
