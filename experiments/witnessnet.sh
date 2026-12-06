#!/bin/bash
# Distributed witness experiment on the emulated network.
#
#   witnessnet.sh OUT PER ROUNDS LOSS INTERVAL SCENARIO
#
# Hosts: dh1 log operator, dh2..dh8 witnesses w1..w7, dh9 load driver.
# Witness access links have one-way delays of 4, 12, 20, 37, 55, 75, 110 ms
# (round trips to the log of about 10, 26, 42, 76, 112, 152, 222 ms) and
# 100 Mbit/s; LOSS is the per-direction loss rate on every witness link.
# SCENARIO: normal | down2 | down3 | crash | fork
#   down2  witnesses w6, w7 (the two farthest) are stopped from checkpoint 4
#   down3  witnesses w5, w6, w7 are stopped from checkpoint 4; w5 restarts at 10
#   crash  witness w3 is killed at checkpoint 4 and restarted at checkpoint 10
#   fork   the log operator equivocates at checkpoint 6
set -u
OUT=$1; PER=$2; ROUNDS=$3; LOSS=$4; INTERVAL=$5; SCEN=$6
BIN=${BIN:-/usr/local/bin}
POP=${POP:-1048576}
mkdir -p "$OUT"; rm -f "$OUT"/*.state "$OUT"/*.log
DELAYS=(4 12 20 37 55 75 110)
"$(dirname "$0")"/netbed.sh down 9 >/dev/null 2>&1
"$(dirname "$0")"/netbed.sh up 9
{
  echo '{"seed": 7, "hosts": ['
  echo "{\"name\":\"dh1\",\"ip\":\"10.77.0.1\",\"delay_ms\":1,\"rate_mbps\":1000},"
  for i in 0 1 2 3 4 5 6; do
    echo "{\"name\":\"dh$((i+2))\",\"ip\":\"10.77.0.$((i+2))\",\"delay_ms\":${DELAYS[$i]},\"loss\":$LOSS,\"rate_mbps\":100},"
  done
  echo "{\"name\":\"dh9\",\"ip\":\"10.77.0.9\",\"delay_ms\":1,\"rate_mbps\":1000}"
  echo ']}'
} > "$OUT/topo.json"
"$BIN"/ditnet -topo "$OUT/topo.json" -ctl "$OUT/ditnet.sock" > "$OUT/ditnet.log" 2>&1 &
NETPID=$!
sleep 0.5
: > "$OUT/witnesses.txt"
for i in 1 2 3 4 5 6 7; do
  "$BIN"/ditwitness -keygen -key "$OUT/w$i.key"
  echo "w$i http://10.77.0.$((i+1)):8080 $OUT/w$i.key.pub" >> "$OUT/witnesses.txt"
done
LOG=http://10.77.0.1:8080
rm -f "$OUT/ready"
ip netns exec dh9 "$BIN"/ditload -anchor-out "$OUT/root.ds" -ready "$OUT/ready" -log $LOG -per "$PER" -rounds "$ROUNDS" > "$OUT/load.log" 2>&1 &
LOADPID=$!
while [ ! -f "$OUT/ready" ]; do sleep 0.1; done
declare -A WPID
start_witness() {
  local i=$1
  ip netns exec dh$((i+1)) "$BIN"/ditwitness -listen 10.77.0.$((i+1)):8080 -key "$OUT/w$i.key" -anchor "$OUT/root.ds" \
     -state "$OUT/w$i.state" -bootstrap $LOG >> "$OUT/w$i.log" 2>&1 &
  WPID[$i]=$!
}
for i in 1 2 3 4 5 6 7; do start_witness $i; done
FORK=0; [ "$SCEN" = fork ] && FORK=6
ip netns exec dh1 "$BIN"/ditlog -listen 10.77.0.1:8080 -anchor "$OUT/root.ds" -witnesses "$OUT/witnesses.txt" \
   -quorum 5 -interval "$INTERVAL" -timeout 60s -metrics "$OUT/rounds.jsonl" -populate "$POP" -forkat $FORK \
   -rounds $((ROUNDS + 3)) > "$OUT/log.log" 2>&1 &
LOGPID=$!
sealed() { ip netns exec dh9 curl -s -m 2 $LOG/v1/status | sed -n 's/.*"sealed":\([0-9]*\).*/\1/p'; }
wait_sealed() { while :; do s=$(sealed); [ -n "$s" ] && [ "$s" -ge "$1" ] && return; kill -0 $LOGPID 2>/dev/null || return; sleep 0.2; done; }
case $SCEN in
down2) wait_sealed 4; kill ${WPID[6]} ${WPID[7]} ;;
down3) wait_sealed 4; kill ${WPID[5]} ${WPID[6]} ${WPID[7]}; wait_sealed 10; start_witness 5 ;;
crash) wait_sealed 4; kill -9 ${WPID[3]}; wait_sealed 10; start_witness 3 ;;
esac
wait $LOGPID
for i in 1 2 3 4 5 6 7; do
  ip netns exec dh9 curl -s -m 5 http://10.77.0.$((i+1)):8080/v1/stats > "$OUT/w$i.stats.json" || true
done
printf 'stats\n' | python3 -c "
import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect('$OUT/ditnet.sock'); s.sendall(b'stats\n'); s.shutdown(1); print(s.recv(300).decode().strip())" > "$OUT/ditnet.stats"
kill $LOADPID ${WPID[@]} $NETPID 2>/dev/null
wait 2>/dev/null
"$(dirname "$0")"/netbed.sh down 9
echo "done: $OUT"
