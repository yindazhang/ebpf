#!/usr/bin/env bash
# Run the whole experiment from node0: build, copy the sender to the other nodes,
# start it there, run the receiver here, and stop the senders again.
#
# Usage: ./run.sh [MESSAGES_PER_NODE] [receiver options, such as -r 50 -a 0.5,1]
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

# Check what the test needs, before anything starts
missing=()
for tool in make g++ clang-20 bpftool thrift ethtool; do
    command -v "$tool" >/dev/null || missing+=("$tool")
done
[[ -e /usr/include/thrift/Thrift.h ]] || missing+=(libthrift-dev)
[[ -e /usr/local/include/bpf/libbpf.h ]] || missing+=(libbpf)
grep -qx CONFIG_NET_SCH_BPF=y "/boot/config-$(uname -r)" || missing+=("a kernel with CONFIG_NET_SCH_BPF")
if ((${#missing[@]})); then
    printf 'Missing on this node: %s\n' "${missing[@]}" >&2
    echo "Run ../commands/install.sh to install it" >&2
    exit 1
fi
for node in "${NODES[@]}"; do
    # BatchMode: fail instead of asking for a password, or whether to trust a new host key
    if ! ssh -o BatchMode=yes -o ConnectTimeout=5 "$node" "sudo -n true && command -v ethtool" >/dev/null; then
        echo "$node: needs SSH without a password, sudo without a password, and ethtool." >&2
        echo "Log in once by hand to accept its host key (ssh $node). See \"Set up on other servers\" in NOTES.md" >&2
        exit 1
    fi
done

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

# On AMD servers with a 100 Gb/s card, the IOMMU translates the addresses of the card too slowly. Then the card drops
# packets, see NOTES.md. So let node0's card use the memory directly (type "identity"). This lasts until a reboot.
# Linux allows it only without a driver, so the link is down for a few seconds.
disable_iommu() {
    local device driver group mtu addresses
    device="$(readlink -f "/sys/class/net/$IFACE/device")"
    driver="$(readlink -f "$device/driver")"
    group="$(readlink -f "$device/iommu_group")"

    grep -q AuthenticAMD /proc/cpuinfo || return 0
    [[ "$(cat "/sys/class/net/$IFACE/speed")" == 100000 ]] || return 0
    [[ -e "$group/type" && "$(cat "$group/type")" != identity ]] || return 0
    # Never take away the card of the SSH login, or other devices of the same group
    if ip route show default | grep -qw "$IFACE" || [[ "$(ls "$group/devices" | wc -l)" != 1 ]]; then
        echo "Warning: cannot disable the IOMMU for $IFACE, so it may drop packets" >&2
        return 0
    fi

    echo "Disabling the IOMMU for $IFACE: the link is down for a few seconds"
    mtu="$(cat "/sys/class/net/$IFACE/mtu")"
    addresses="$(ip -o -4 addr show dev "$IFACE" | awk '{ print $4 }')"
    device="$(basename "$device")"
    echo "$device" | sudo tee "$driver/unbind" >/dev/null
    echo identity | sudo tee "$group/type" >/dev/null || true # the card needs its driver again in any case
    echo "$device" | sudo tee "$driver/bind" >/dev/null
    for ((i = 0; i < 60; i++)); do # until the card is back
        [[ -e "/sys/class/net/$IFACE" ]] && break
        sleep 0.5
    done
    sudo ip link set "$IFACE" mtu "$mtu" up
    for address in $addresses; do
        sudo ip addr replace "$address" dev "$IFACE"
    done
    for ((i = 0; i < 60; i++)); do # until the link works
        ping -c 1 -W 1 "${NODES[0]}" >/dev/null 2>&1 && break
        sleep 0.5
    done
    [[ "$(cat "$group/type")" == identity ]] || echo "Warning: the IOMMU is still on for $IFACE" >&2
}
disable_iommu

# Let the kernel merge packets: GRO when they arrive, TSO and GSO when it sends them. This is usually the default, but
# the results depend on it, and a reboot resets it.
merge_packets="rx-gro on tx-tcp-segmentation on tx-generic-segmentation on"
sudo ethtool -K "$IFACE" $merge_packets
for node in "${NODES[@]}"; do
    # The card of the sender is the one that leads to the receiver: "10.10.1.1 dev IFACE src ..."
    ssh "$node" "sudo ethtool -K \$(ip route get $RECEIVER_IP | grep -oP 'dev \K\S+') $merge_packets"
done

for node in "${NODES[@]}"; do
    scp -q build/sender "$node:$REMOTE"
    ssh -f "$node" "exec $REMOTE $RECEIVER_IP $count >/dev/null 2>&1"
done

sudo ./build/receiver -n $((count * ${#NODES[@]})) "$@" "$IFACE"
