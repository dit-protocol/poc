# DIT: post-quantum web authentication with witness-validated identity transitions

This repository holds the implementation, experiments, formal models and
article sources for **DIT** (Decentralized Identity and Trust), revision 3.
DIT authenticates web servers over unmodified TLS 1.3 without certification
authorities. The DNS decides who may first claim a name; everything after
that claim is recorded in a public log of identity changes.

It is a research prototype for the accompanying article. It is not meant
for production use.

## What DIT contributes

1. **Witnesses validate every identity-state transition.** Domain identities
   form a replicated state machine with five operations (`genesis`, `renew`,
   `rotate`, `delegate`, `recover`) and one validity function. The log
   operator is not trusted. Independent witnesses re-execute every
   operation and recompute the log and map roots from proofs. They cosign
   only valid checkpoints, so a quorum-signed checkpoint (5 of 7) certifies
   that every domain's current state results from authorised operations.
2. **Revocation is bounded.** A client accepts a domain's state only under a
   checkpoint younger than 24 hours, and the server staples the proof. A key
   change therefore binds every client within that bound, and no third
   party is queried at connection time.
3. **Recovery cannot be blocked by a thief.** A threshold of trustees can
   replace the identity key. The identity key cannot alter the trustees,
   and operations signed with a stolen key cannot invalidate a recovery that
   is already signed. A brief DNS compromise cannot displace an identity
   once it is active.

There are two dependencies:

- **DNSSEC is classical.** It is consulted at enrolment and at each lease
  renewal (every 60 days, lease 90 days), and DIT works only for signed
  zones. A forged DNSSEC chain at those moments is the one path a quantum
  adversary has, and it is bounded by the activation delay and witness
  checks (Corollary 1 in the article).
- **Measured and computed results are kept apart.** Every number in the
  article is labelled *measured*, *computed* or *projected* (see the table
  below and Table 6 of the article).

All signatures use ML-DSA-65 (FIPS 204), and key agreement is TLS 1.3's
X25519MLKEM768.

## Layout

| Path | Contents |
|---|---|
| `wire/`, `sig/` | Canonical binary encoding; ML-DSA-65 keys (CIRCL), including RFC 9881 seed-form export |
| `tlog/`, `smt/` | RFC 9162 Merkle log (SHA-384); sparse Merkle map with update proofs |
| `dnsproof/` | DNSSEC chain proofs: building and verifying from a root trust anchor |
| `ident/` | Identity state, operations and the transition function `Apply` |
| `ledger/` | Log operator: sequencing, checkpoints, bundles, anchors |
| `witness/` | Witness: re-executes bundles, cosigns, catches up, persists state |
| `client/`, `owner/` | Client verification (Algorithm 2); domain owner and trustees |
| `dittls/` | Exporter profile over Go's unmodified `crypto/tls` |
| `x509prof/`, `certprof/` | Certificate profile: epoch certificate issued by the identity key, staple encoding |
| `node/` | Log operator and witness as HTTP services: bundles, catch-up, equivocation experiment |
| `netem/`, `cmd/ditnet` | Packet-level network emulator (namespaces + TUN; delay, loss, rate per host) |
| `sim/` | In-process world with a signed DNS hierarchy, used by tests and benchmarks |
| `cmd/` | `ditbench`, `ditlog`, `ditwitness`, `ditload`, `ditverify`, `ditcerts`, `dnsreal`, `ditdemo` |
| `experiments/` | Experiment scripts (`run_all.sh`), OpenSSL harness (`ossl.py`), analysis (`analyze.py`) |
| `formal/` | ProVerif models of the exporter binding, with a negative control |
| `results/` | Raw output of every experiment in the article, plus `summary.json` |
| `paper/` | Article, Supplementary Information and response to reviewers (LaTeX) |

## Quick start

Requires Go 1.25 or later (the toolchain in `go.mod` is fetched automatically).

```bash
make test    # unit, adversarial and networked log/witness tests
make demo    # enrolment, handshakes, key theft and recovery, end to end
make bench   # single-process benchmarks into results/bench (no root needed)
```

## Reproducing the article

```bash
sudo make experiments PY=/path/to/python   # all experiments (about 2 hours)
experiments/dnssec_real.sh                 # real DNSSEC chains (needs Internet; result depends on date)
make paper                                 # numbers -> paper/generated, then main.pdf, supplementary.pdf, response.pdf
make formal                                # ProVerif 2.05
```

`run_all.sh` needs root for network namespaces and a TUN device, `iproute2`,
and Python 3 with `cryptography` and `pyOpenSSL` linked against OpenSSL 3.5
or later, which has ML-DSA. We used OpenSSL 4.1.1 through `cryptography`
51.0.1 and `pyOpenSSL` 26.5.1. `FROM=3 experiments/run_all.sh` resumes at
step 3. No number in the article is typed by hand. `ditbench` and
`experiments/analyze.py` write every value into `paper/generated/*.tex`
and `*.dat`, and the LaTeX sources read them.

### Experiments

| Step | What runs | Output |
|---|---|---|
| 1 | Single-process benchmarks: primitives, map proofs, witness re-execution, Go TLS handshake bytes and single-core server CPU | `results/bench/` |
| 2 | OpenSSL 4.1: handshake bytes and server CPU for ECDSA, ML-DSA-44 and ML-DSA-65 chains and the DIT certificate profile | `results/openssl/` |
| 3 | Time to an authenticated connection between two emulated hosts, at 40 and 150 ms RTT and 0/1/2/5 % loss, 200 connections each, Go and OpenSSL | `results/net/` |
| 4 | Log operator + 7 witnesses + load driver as separate processes on 9 emulated hosts (RTT 10–222 ms), 10/100/1000 operations per checkpoint, 0/1/5 % loss | `results/witnessnet/per*_loss*` |
| 5 | Faults: 2 witnesses down; 3 down then 1 back; crash and restart from saved state; equivocating log operator | `results/witnessnet/fault_*` |
| — | DNSSEC chains from the root for Tranco domains (top 5,000 + 15,000 sampled from the top million) | `results/dnssec/` |

### Measured, computed, projected

| Result | Source | Kind |
|---|---|---|
| Handshake size, CPU, latency: TLS with ECDSA chain; DIT exporter profile; resumption | Go `crypto/tls`, unmodified | measured |
| Handshake size, CPU, latency: ML-DSA-44/65 chains; DIT certificate profile (offline delegation) | OpenSSL 4.1, unmodified; staple carried in a certificate extension (+19 B, subtracted in size comparisons) | measured |
| Witness cosigning latency, bundle size, witness CPU; fault behaviour | separate processes on emulated hosts | measured |
| DNSSEC chain sizes and verification time | real domains, real root trust anchor | measured |
| DIT certificate profile with logged delegation | byte-exact encoding (needs raw public keys in TLS) | computed |
| Log and witness load at 10^7 to 10^9 domains | measured per-operation costs × population model | projected |

Where a size is both computed and measured, the two agree within one byte:
the ML-DSA-44 chain, the ML-DSA-65 chain and the certificate profile.

### Testbed and its limits

The kernel we used has no `tc netem`, so `cmd/ditnet` forwards IPv4 packets
between Linux network namespaces through a TUN device. It applies per-host
propagation delay, independent loss and serialisation rate with a drop-tail
queue. The endpoints use the kernel's own TCP (CUBIC, initial window 10,
MSS 1448), so retransmission timeouts and slow start behave as on a real
network.

These experiments have limits, and the article states them:

- All hosts share one physical machine and its four cores. This affects
  processing time but not round-trip counts.
- The distributed runs use a synthetic DNSSEC hierarchy. Real chains were
  measured separately and are larger (median about 3.3 kB against 2.2 kB),
  and the article's projections use the real median.
- The OpenSSL server runs under Python bindings, so absolute CPU times
  include interpreter overhead. Only the ratios between configurations are
  meaningful.
- The certificate profile with logged delegation is computed, not measured.

## Headline results (2026-12-06 run)

All values below are measured. The full set is in `results/summary.json`
and in the article.

- **Witnesses over a WAN.** The log operator and 7 witnesses ran as
  separate processes, with RTT 10–222 ms and quorum 5. Median time to
  quorum was 183 ms for 10 operations per checkpoint, 263 ms for 100
  operations (0.92 MB bundle) and 1,595 ms for 1,000 operations (9.2 MB).
  With 5 % loss on every witness link, 100 operations took 563 ms. Every
  checkpoint was anchored in all 9 runs.
- **Faults.**
  - 2 witnesses down: 17 of 17 checkpoints were anchored.
  - 3 witnesses down: 6 of 6 checkpoints stalled (safety over liveness).
    One witness then returned, re-executed the 6 missed checkpoints
    without cosigning them, and anchoring resumed.
  - Crash with `kill -9`: the witness restored from disk and re-executed
    5 missed checkpoints.
  - Equivocating log: one version got 3 cosignatures, the other 4. Neither
    reached quorum, and no later checkpoint was anchored (the log halts
    rather than split views).
- **Real DNSSEC.** Of 20,000 Tranco domains, 1,451 had a chain that
  verified from the root (7.4 % of those resolving). Median proof size was
  3,266 B (99th percentile 8,314 B), and median verification took 362 µs.
- **Handshake bytes on OpenSSL 4.1:**
  - ECDSA chain: 4,583
  - ML-DSA-44 chain: 18,824
  - ML-DSA-65 chain: 24,571
  - DIT certificate profile: 14,842 (offline delegation)
  - DIT with logged delegation: 9,440 (computed)

  Measured and computed sizes agree within 1 byte.
- **Time to an authenticated connection (40 ms RTT, no loss, median):**
  - ECDSA chain: 85 ms (2 RTT)
  - DIT certificate profile: 88 ms (2 RTT)
  - ML-DSA-44 / ML-DSA-65 chains: 129 / 135 ms (3 RTT)
  - DIT exporter profile: 131 ms (3 RTT)

  At 5 % loss, all tails are dominated by TCP retransmission timeouts.
  No connection failed.
- **Server CPU per handshake.**
  - Go: the DIT exporter takes 0.59 ms against 0.31 ms for ECDSA.
  - OpenSSL, as a ratio to ECDSA: 1.22 for ML-DSA-44, 1.36 for ML-DSA-65
    and 1.48 for the DIT certificate profile.

## Status of earlier versions

This branch (`v3-revision`) replaces the v2.2 proof of concept. That
version had a custom handshake, FROST recovery and a benchmark that did not
compile, and its quantitative claims are withdrawn in the article's
response to reviewers. The old code is still in the git history.

## License

Apache License 2.0; see `LICENSE`.
