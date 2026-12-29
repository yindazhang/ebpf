#!/usr/bin/env bash
# Run the whole experiment from node0: build, copy the sender to the other nodes,
# start it there, run the receiver here, and stop the senders again.
#
# Usage: ./run.sh [MESSAGES_PER_NODE] [receiver options, such as -r 50 -b 500,1000]
set -euo pipefail
cd "$(dirname "$0")"

NODES=(node1 node2 node3)
RECEIVER_IP="10.10.1.1"
IFACE="enp65s0f0np0"
REMOTE="/tmp/ack-sender" # a name of its own, so that stopping it is safe

count="${1:-20}"
shift || true

stop_senders() {
    for node in "${NODES[@]}"; do
        ssh "$node" "pkill -x ack-sender" || true
    done
}

make -s -C sender
make -s -C receiver
stop_senders # left over from an interrupted run
trap stop_senders EXIT

for node in "${NODES[@]}"; do
    scp -q sender/sender "$node:$REMOTE"
    ssh -f "$node" "exec $REMOTE $RECEIVER_IP $count >/dev/null 2>&1"
done

sudo ./receiver/receiver -n $((count * ${#NODES[@]})) "$@" "$IFACE"
