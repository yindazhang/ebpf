# ACK scheduler

Receiver-based priority scheduling of incoming messages, in the style of
[PAC (ICNP'14)](https://cse.hkust.edu.hk/~kaichen/papers/pac-icnp14.pdf), using an eBPF qdisc.
node1, node2 and node3 each send a 500 KB message to node0 at the same time.
node0 serves the message that can finish soonest first, by delaying the ACKs of the others.
The aim is a lower average completion time than sharing the link fairly.

| Folder | Runs on | Contents |
|---|---|---|
| `receiver/` | node0 | `ack_sched.bpf.c` (delays ACKs), `receiver.c` (receives and measures) |
| `sender/` | node1-node3 | `sender.c` (plain TCP, no eBPF) |

## Run

    make -C receiver run        # node0
    make -C sender run          # node1, node2, node3

The receiver alternates between normal TCP and priority rounds, then prints the
average time until the first, second and third message finished.
For options, run `./receiver/receiver` without arguments. `-t` sets the threshold.

## How an ACK is scheduled

- Messages are ordered by bytes left, fewest first. Ties go in arrival order.
- ACKs of the first message in that order are never delayed.
- An ACK of another message is released only if
  `in-flight bytes + bytes it triggers <= threshold`.
- No ACK is held longer than 10 ms, so TCP does not time out.

## Limits

- The first 10 packets of each message (about 89 KB) need no ACK, so they cannot be delayed.
- Senders are assumed to be in slow start. After packet loss, in-flight bytes are overestimated.
- The message size is fixed in `common.h`, which must be the same on all nodes.
- Replacing the interface's queue can crash systemd-networkd 255 (Ubuntu 24.04).
  It restarts by itself and keeps the addresses.
- If the receiver is killed with `kill -9`, remove the scheduler with
  `sudo tc qdisc del dev enp65s0f0np0 root`.
