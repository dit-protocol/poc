# DIT proof of concept. See README.md.
GO      ?= go
PY      ?= python3
BIN     := bin
CMDS    := ditbench ditcerts ditdemo ditload ditlog ditnet ditverify ditwitness dnsreal

.PHONY: all build test vet demo bench formal experiments analyze paper clean

all: build test

build:
	@mkdir -p $(BIN)
	@for c in $(CMDS); do $(GO) build -o $(BIN)/$$c ./cmd/$$c || exit 1; done

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

# End-to-end walk through enrolment, handshakes, rotation, theft and recovery.
demo: build
	$(BIN)/ditdemo

# Single-process benchmarks only (no root needed): primitives, proofs,
# witness re-execution, Go TLS handshake bytes and processor time.
bench: build
	$(BIN)/ditbench all -out results/bench

# Symbolic analysis of the TLS exporter binding (needs ProVerif 2.05).
formal:
	formal/run.sh

# Every experiment in the paper (needs root for network namespaces and TUN,
# and Python with cryptography + pyOpenSSL for the OpenSSL measurements).
experiments: build
	PY=$(PY) experiments/run_all.sh

# Regenerate the paper's numbers and plot data from results/.
analyze:
	$(PY) -I experiments/analyze.py results paper/generated

paper: analyze
	paper/build.sh

clean:
	rm -rf $(BIN)
	cd paper && rm -f *.aux *.log *.out *.build.log *.pdf
