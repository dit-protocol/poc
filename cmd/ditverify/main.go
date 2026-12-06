// Command ditverify verifies DIT certificate-profile servers for clients
// written in other languages (the OpenSSL measurements). It loads a trust
// configuration and an anchor, then answers requests on stdin/stdout:
//
//	request:  U32 length, then V8 domain, V24 certificate (DER), V24 staple
//	response: U8 status (0 = accepted), V16 message
package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/dit-protocol/poc/certprof"
	"github.com/dit-protocol/poc/client"
	"github.com/dit-protocol/poc/node"
	"github.com/dit-protocol/poc/wire"
)

func main() {
	trustPath := flag.String("trust", "trust.json", "trust configuration (from ditbench export)")
	anchorPath := flag.String("anchor", "anchor.bin", "encoded anchor the client already holds")
	flag.Parse()
	tr, err := node.LoadTrust(*trustPath)
	check(err)
	store := client.NewStore(tr)
	a, err := os.ReadFile(*anchorPath)
	check(err)
	_, err = store.Add(a)
	check(err)
	in := bufio.NewReader(os.Stdin)
	out := bufio.NewWriter(os.Stdout)
	for {
		var l [4]byte
		if _, err := io.ReadFull(in, l[:]); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint32(l[:]))
		if _, err := io.ReadFull(in, req); err != nil {
			return
		}
		r := &wire.Reader{B: req}
		domain, cert, staple := string(r.V8()), r.V24(), r.V24()
		err := r.Done()
		if err == nil {
			err = certprof.Verify(tr, store, domain, cert, staple)
		}
		var b wire.Builder
		if err != nil {
			b.U8(1)
			b.V16([]byte(err.Error()))
		} else {
			b.U8(0)
			b.V16(nil)
		}
		out.Write(b.B)
		out.Flush()
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ditverify:", err)
		os.Exit(1)
	}
}
