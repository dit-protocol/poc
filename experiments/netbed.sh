#!/bin/sh
# Create or remove an emulated testbed of N hosts. Host i is the network
# namespace "dhI" with TUN device dit0 and address 10.77.0.I/16; ditnet
# forwards packets between them.
#   netbed.sh up N        create hosts dh1..dhN
#   netbed.sh down N      remove them
set -e
cmd=$1; n=$2
for i in $(seq 1 "$n"); do
  ns=dh$i
  case $cmd in
  up)
    ip netns add $ns
    ip -n $ns link set lo up
    ip -n $ns tuntap add dev dit0 mode tun
    ip -n $ns addr add 10.77.0.$i/16 dev dit0
    ip -n $ns link set dit0 mtu 1500 up
    ;;
  down)
    ip netns del $ns 2>/dev/null || true
    ;;
  esac
done
