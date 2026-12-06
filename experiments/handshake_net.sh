#!/bin/bash
# Time to an authenticated connection under emulated round-trip time and loss.
#
#   handshake_net.sh OUT [N] [CONC]
#
# Hosts: dh1 runs the servers (Go: TLS 1.3 and DIT exporter profile;
# OpenSSL: ECDSA, ML-DSA-44 and ML-DSA-65 chains, DIT certificate profile),
# dh2 runs the clients. Server link: 1 ms, 1 Gbit/s, no loss. Client link:
# 50 Mbit/s, delay set for the target RTT, loss LOSS in each direction.
# Every sample is timed from the TCP SYN until the client has authenticated
# the server, so a lost SYN or a retransmitted flight counts.
set -u
OUT=$1; N=${2:-200}; CONC=${3:-4}
BIN=${BIN:-/usr/local/bin}
PY=${PY:-python3}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
"$HERE"/netbed.sh down 2 >/dev/null 2>&1
"$HERE"/netbed.sh up 2
cat > "$OUT/topo.json" <<J
{"seed": 11, "hosts": [
 {"name":"dh1","ip":"10.77.0.1","delay_ms":1,"rate_mbps":1000},
 {"name":"dh2","ip":"10.77.0.2","delay_ms":19,"rate_mbps":50}]}
J
"$BIN"/ditnet -topo "$OUT/topo.json" -ctl "$OUT/ditnet.sock" > "$OUT/ditnet.log" 2>&1 &
NETPID=$!
sleep 0.5
ctl() { printf '%s\n' "$1" | python3 -c "
import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect('$OUT/ditnet.sock'); s.sendall(sys.stdin.read().encode()); s.shutdown(1); print(s.recv(300).decode().strip())"; }
# Servers. The Go server also exports the OpenSSL material for the same deployment.
rm -rf "$OUT/ox"
ip netns exec dh1 "$BIN"/ditbench serve -map 1048576 -trust "$OUT/trust.json" -full 10.77.0.1:9443 -res 10.77.0.1:9444 \
   -export "$OUT/ox" -daemon < /dev/null > "$OUT/goserver.log" 2>&1 &
GOPID=$!
while ! grep -q READY "$OUT/goserver.log" 2>/dev/null; do sleep 0.5; done
ip netns exec dh1 $PY -I "$HERE"/ossl.py serve --dir "$OUT/ox" --host 10.77.0.1 --port 9500 > "$OUT/osslserver.log" 2>&1 &
OSPID=$!
while ! grep -q READY "$OUT/osslserver.log" 2>/dev/null; do sleep 0.2; done
RTTS=${RTTS:-40 150}
LOSSES=${LOSSES:-0 0.01 0.02 0.05}
GOCONFIGS=${GOCONFIGS:-tls_hybrid_full dit_od_newdomain dit_od_repeat tls_hybrid_resumed dit_od_resumed}
OSSLCONFIGS=${OSSLCONFIGS:-ecdsa mldsa44 mldsa65 ditc}
for RTT in $RTTS; do
  for LOSS in $LOSSES; do
    D=$(python3 -c "print($RTT/2 - 1)")
    ctl "dh2 $D $LOSS 50" >/dev/null
    for C in $GOCONFIGS; do
      ip netns exec dh2 "$BIN"/ditbench probe -trust "$OUT/trust.json" -addr 10.77.0.1:9443 -res 10.77.0.1:9444 \
         -config $C -n $N -conc $CONC -timeout 30s -out "$OUT/hs_${RTT}_${LOSS}_$C.json"
    done
    for C in $OSSLCONFIGS; do
      ip netns exec dh2 $PY -I "$HERE"/ossl.py probe --dir "$OUT/ox" --host 10.77.0.1 --port 9500 --config $C \
         --n $N --conc $CONC --timeout 30 --ditverify "$BIN"/ditverify --out "$OUT/hs_${RTT}_${LOSS}_ossl_$C.json"
    done
    echo "rtt $RTT loss $LOSS done: $(ctl stats)"
  done
done
kill $GOPID $OSPID $NETPID 2>/dev/null
wait 2>/dev/null
"$HERE"/netbed.sh down 2
echo "done: $OUT"
