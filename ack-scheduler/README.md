# ACK scheduler

Receiver-based priority scheduling of incoming messages, in the style of
[PAC (ICNP'14)](https://cse.hkust.edu.hk/~kaichen/papers/pac-icnp14.pdf), using an eBPF qdisc.
node1, node2 and node3 each send a 500 KB message to node0 at the same time.
node0 serves the message that can finish soonest first, by delaying the ACKs of the others.
The aim is a lower average completion time than sharing the link fairly.

Progress, results, setup on other servers and TODO: [NOTES.md](NOTES.md).

| Folder | Runs on | Contents |
|---|---|---|
| `receiver/` | node0 | `single_queue.bpf.c`, `multi_queue.bpf.c` and `pac.bpf.c` (delay ACKs), `receiver.c` (receives and measures) |
| `run.sh` | node0 | Runs the whole experiment |
| `sender/` | node1-node3 | `sender.c` (plain TCP, no eBPF) |

## Run

From node0, which must be able to log in to the other nodes with SSH:

    ./run.sh                          # 20 messages at once from each node
    ./run.sh 4 -r 50 -t 1000,2000     # 4 from each node, with receiver options

`run.sh` builds everything, copies the sender to the nodes, and stops it at the end.
To start the parts by hand instead:

    make -C sender run COUNT=20       # node1, node2, node3
    make -C receiver run COUNT=60     # node0: 60 messages in total

The senders keep running until Ctrl+C, so only the receiver has to be restarted.
It compares:

- **TCP, no eBPF**: the interface's default queues
- **TCP, empty eBPF**: eBPF queues that only pass packets on, to show their basic cost
- **PAC**: the scheduler of the paper, with several thresholds
- **Priority**: our ACK scheduler, with several thresholds

Empty eBPF and Priority run in both versions, one queue and multi-queue.

Times are taken on node0 only, from the go signal until the program has read the
last byte of a message. Each number is the median over all rounds.
`timeouts` counts the rounds in which a sender had to wait for TCP's 200 ms timeout. This
happens when node0's card drops packets in a burst (`rx_discards_phy` in `ethtool -S`),
also without eBPF.

For options, run `./receiver/receiver` without arguments.

## Two versions

| | One queue | Multi-queue |
|---|---|---|
| Queues | One for all CPUs | One for each CPU, under `mq` |
| Sending | One CPU at a time | All CPUs in parallel |
| Comparing messages | Exact | Exact within a queue, approximate between queues |
| Unfinished messages | At most 64 | At most 4096 |

In the multi-queue version, the queues share only a few numbers, updated without a lock:
the bytes in flight, the time when the link is free, the message closest to completion,
and how many ACKs wait at each of 8 levels of progress. These may be slightly out of date.
A queue cannot wake another one, so a queue that holds ACKs sets a timer to look again.

## The PAC baseline

`pac.bpf.c` follows the paper. Like our scheduler, it releases an ACK only if the in-flight
bytes stay below the threshold. The differences:

| | PAC | Priority |
|---|---|---|
| Order | Flows below 20 KB first, then round robin | Fewest bytes left first |
| Message size | Unknown | Known |
| ACKs kept | All | Newest of each message |
| Bytes an ACK triggers | Acknowledged bytes + 1 packet (slow start) | Slow start up to a largest window (`-w`) |
| Wrong estimate | Corrected when throughput drops | Bounded by the message size |
| ACK rate limit | No | Yes (`-g`) |

Not included: ECN, which our network does not use, and the handling of TCP timeouts.
PAC needs to see that a flow has ended, so the sender sends a FIN after each message.
Without it, PAC waits for data that never comes, and is much slower.

## How an ACK is scheduled

This is how Priority works.

- Messages are ordered by bytes left, fewest first.
- All ACKs are rate limited, even without congestion: the traffic they trigger must fit
  in the link's bandwidth (`-g`, default 100 Gb/s, 0 for no limit).
- ACKs of the first message in that order have to wait only for this rate limit.
- An ACK of another message is released only if
  `in-flight bytes + bytes it triggers <= threshold`.
- A message holds only its newest ACK, because ACKs are cumulative.
- No ACK is held longer than 10 ms, so TCP does not time out.

## Limits

- The first 10 packets of each message (about 89 KB) need no ACK, so they cannot be delayed.
- In-flight bytes are an estimate: slow start up to a fixed largest window (`-w`).
  If it is too high, ACKs are held while the link is idle.
- With one queue, only one CPU can send at a time. That costs throughput even if the queue
  does nothing, and also with the single queues of Linux itself (fq, sfq).
- The rate limit costs a few Gb/s when the link is full.
- The message size is fixed in `common.h`, which must be the same on all nodes.
- Replacing the interface's queue can crash systemd-networkd 255 (Ubuntu 24.04).
  It restarts by itself and keeps the addresses.
- If the receiver is killed with `kill -9`, remove the scheduler with
  `sudo tc qdisc del dev enp65s0f0np0 root`.
