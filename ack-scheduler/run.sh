#!/usr/bin/env bash
# Run the whole experiment from node0: build, copy the sender to the other nodes,
# start it there, run the receiver here, and stop the senders again.
#
# Usage: ./run.sh [MESSAGES_PER_NODE] [receiver options, such as -r 50 -b 500,1000]
set -euo pipefail
cd "$(dirname "$0")"

NODES=(node1 node2 node3)
RECEIVER_IP="10.10.1.1"
# The network card with that address. To choose it by hand: IFACE=... ./run.sh
IFACE="${IFACE:-$(ip -o -4 addr show | awk -v ip="$RECEIVER_IP" '{ sub("/.*", "", $4); if ($4 == ip) print $2 }')}"
REMOTE="/tmp/ack-sender" # a name of its own, so that stopping it is safe

if [[ -z "$IFACE" ]]; then
    echo "No network card has the address $RECEIVER_IP: set RECEIVER_IP in run.sh" >&2
    exit 1
fi

count="${1:-20}"
shift || true

stop_senders() {
    for node in "${NODES[@]}"; do
        ssh "$node" "pkill -x ack-sender" || true
    done
}

make -s -C test
stop_senders # left over from an interrupted run
trap stop_senders EXIT

for node in "${NODES[@]}"; do
    scp -q test/sender "$node:$REMOTE"
    ssh -f "$node" "exec $REMOTE $RECEIVER_IP $count >/dev/null 2>&1"
done

sudo ./test/receiver -n $((count * ${#NODES[@]})) "$@" "$IFACE"
