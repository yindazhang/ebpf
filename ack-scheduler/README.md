# ACK scheduler

Receiver-based priority scheduling of incoming messages, in the style of
[PAC (ICNP'14)](https://cse.hkust.edu.hk/~kaichen/papers/pac-icnp14.pdf), using an eBPF qdisc.
Several senders (node1, node2 and node3) each send 500 KB messages to one receiver (node0) at the same time.
node0 serves the message that can finish soonest first, by delaying the ACKs of the others.
The aim is a lower average completion time than sharing the link fairly.

Progress, results, setup on other servers and TODO: [NOTES.md](NOTES.md).

| Folder | Runs on | Contents |
|---|---|---|
| `ebpf/` | node0 | The schedulers: `single_queue.bpf.c`, `multi_queue.bpf.c` and `pac.bpf.c`. `messages.bpf.h` is shared by the first two, `common.bpf.h` by all. `ack_sched.h` is what a program needs to use them |
| `test/` | all | A test: `sender.c` (node1-node3, plain TCP, no eBPF) and `receiver.c` (node0, attaches the schedulers and measures) |
| `run.sh` | node0 | Runs the whole test |

To write another test, include `ebpf/ack_sched.h`. `test/receiver.c` is an example:

    struct sched_config config = {.port = 9000, .msg_size = 500000, .rate_gbps = 10, .mtu = 1500, .max_window = 200000};
    struct ack_sched_bpf *skel = sched_load(&config);
    sched_set_limits(skel, 35, 35, 1244);     // minimum RTT and t in microseconds, limit in KB
    sched_attach("eth1", "ack_mq_prio");      // or ack_prio, ack_pac
    ...
    sched_detach("eth1", "ack_mq_prio");
    ack_sched_bpf__destroy(skel);

## Run

From node0, which must be able to log in to the other nodes with SSH:

    ./run.sh                          # 20 messages at once from each node
    ./run.sh 4 -r 50 -b 500,1000      # 4 from each node, with receiver options

`run.sh` builds everything, copies the sender to the nodes, and stops it at the end.
To start the parts by hand instead:

    make -C test run-sender COUNT=20       # node1, node2, node3
    make -C test run-receiver COUNT=60     # node0: 60 messages in total

The senders keep running until Ctrl+C, so only the receiver has to be restarted.
It compares:

- **TCP, no eBPF**: the interface's default queues
- **TCP, empty eBPF**: eBPF queues that only pass packets on, to show their basic cost
- **PAC**: the scheduler of the paper
- **Priority**: our ACK scheduler

Empty eBPF and Priority run in both versions, one queue and multi-queue.

Priority has one limiter with two parameters, alpha and beta. The receiver calculates from them:

    t     = alpha x minimum RTT             how far ahead ACKs may book the link
    limit = link speed x t + beta           bytes that may be in flight

The link speed is read from the interface. The minimum RTT is the smallest one that TCP measures
when a connection opens, over all connections of the first baseline. Beta (in KB) is the buffer that
keeps the link busy although data arrives in bursts. Set them with `-a` and `-b`. Several values can
be compared in one run: `-a 0.5,1,2 -b 800,1200` tries all 6 pairs. The table shows `t` in
microseconds and `limit` in KB. PAC uses only the limit and the minimum RTT. With few rounds, the measured minimum RTT
is a little too high. To use the same value in every run, set it with `-t`, such as `-t 28`.

Times are taken on node0 only, from the go signal until the program has read the
last byte of a message. Each number is the median over all rounds.
`GRO` is how many arriving packets the kernel merged into one before TCP saw them, on
average: packets counted by the card divided by packets counted by IP. It can merge up to 64 KB:
7 packets at MTU 9000, about 45 at MTU 1500. More merging means less work for node0's CPUs, and fewer ACKs.
`timeouts` counts the rounds in which a sender had to wait for TCP's 200 ms timeout. This
happens when packets are lost in a burst, also without eBPF. To see if node0's card drops them, compare
`ethtool -S IFACE | grep -iE 'discard|drop'` before and after a run. If the numbers do not change, the
packets are lost elsewhere, for example in the switch.

For options, run `./test/receiver` without arguments.

## Two versions

| | One queue | Multi-queue |
|---|---|---|
| Queues | One for all CPUs | One for each CPU, under `mq` |
| Sending | One CPU at a time | All CPUs in parallel |
| Comparing messages | Exact | Exact within a queue, approximate between queues |
| Best message | Ignores the bytes in flight | Obeys the limit |
| Unfinished messages | At most 4096. The others are sent without scheduling | Same |
| Messages on one connection | All, if each has `MSG_SIZE` bytes | Same |

In the multi-queue version, the queues share only three things, updated without a lock: the time when the
link is free and the bytes in flight (limiter), and how many messages still need ACKs at each of 8 levels of
progress (priority). These may be slightly out of date.
A queue cannot wake another one, so a queue that holds ACKs sets a timer to look again.

Which one is better depends on the server. On a fast link, one CPU cannot send all ACKs in time, so
multi-queue wins (100 Gb/s). On a slower link, one queue is slightly better (10 Gb/s), except when node0 also
sends much data itself. `run.sh` compares both.

## The PAC baseline

`pac.bpf.c` follows the paper. Like our scheduler, it releases an ACK only if the in-flight
bytes stay below the threshold. The differences:

| | PAC | Priority |
|---|---|---|
| Order | Flows below 20 KB first, then round robin | Fewest bytes left first |
| Message size | Unknown | Known |
| ACKs kept | All | Newest of each message |
| Bytes an ACK triggers | Acknowledged bytes + 1 packet (slow start) | First message of a connection: slow start up to a largest window (`-w`). Later ones: newly acknowledged bytes |
| Wrong estimate | Corrected when throughput drops | Bounded by the message size, and corrected when bytes do not arrive in time |
| ACK rate limit | No | Yes (`-g`) |

Not included: ECN, which our network does not use, and the handling of TCP timeouts.
PAC needs to see that a flow has ended, so the sender sends a FIN after each message.
Without it, PAC waits for data that never comes, until the flow has been idle for 100 ms (`STALE_NS`).

## How an ACK is scheduled

This is how Priority works.

- Messages are ordered by bytes left, fewest first.
- One limiter decides how long an ACK must wait (`limiter` in `common.bpf.h`), also without
  congestion. It takes the longer of two times:
  - until the link is not booked too far ahead: at most `t`, not counting this ACK. So on average,
    the ACKs trigger no more than the link's bandwidth (`-g`, default: link speed).
  - until there is room in flight: `in-flight bytes + bytes it triggers <= limit`. This matters
    when data arrives later than planned.
- One queue: ACKs of the first message in that order have to wait only for the first of these.
- There is less room for worse messages (`limit_of` in `messages.bpf.h`), like three colors:

  | Bytes in flight | Which ACKs may go |
  |---|---|
  | Green: below a quarter of the limit | All, because the link could run empty |
  | Yellow: up to the limit | Only those of good messages |
  | Red: above the limit | None. With one queue, those of the best message |

  A message is good if no message that still needs ACKs is at a higher one of 8 levels of progress.
- An ACK that has to wait sleeps until the link can have delivered enough bytes. A queue cannot wake another
  one, so this is a timer.
- A message holds only its newest ACK, because ACKs are cumulative.
- No ACK is held longer than about 10 ms at 100 Gb/s, and longer on slower links, but at most 50 ms
  (`max_hold` in `common.bpf.h`). So TCP, which waits at least 200 ms, does not time out.
- Only pure ACKs from our port are held. All other packets of node0 pass through the queue but are
  never held, also those that carry data on our connections. ACKs that may go are sent before them, so
  that they cannot block the ACKs.

## Limits

- The first 10 packets of each connection need no ACK, so they cannot be delayed: about 89 KB at MTU 9000,
  14 KB at MTU 1500. On a connection that has sent messages before, it is a whole window, often more. So the
  gain is much smaller there.
- In-flight bytes are an estimate. If it is too high, ACKs are held while the link is idle, until the missing
  bytes are overdue and stop counting (`correct` in `messages.bpf.h`).
- With one queue, only one CPU can send at a time. At 100 Gb/s that costs throughput even if the queue
  does nothing, and also with the single queues of Linux itself (fq, sfq). At 10 Gb/s it does not.
- The rate limit costs about 4 Gb/s at 100 Gb/s. At 10 Gb/s, Priority reaches the same throughput as TCP.
- The limiter assumes that the whole link is ours.
- All messages must have the same size. Every test passes it to the schedulers, together with the port. In
  `test/`, `PORT` and `MSG_SIZE` must be the same in `sender.c` and `receiver.c`.
- Replacing the interface's queue can crash systemd-networkd 255 (Ubuntu 24.04).
  It restarts by itself and keeps the addresses.
- If the receiver is killed with `kill -9`, the queue and the schedulers stay, and the next run cannot load
  them. Remove both (`IFACE` is the network card):

      sudo tc qdisc del dev IFACE root
      for s in ack_prio ack_empty ack_mq_prio ack_mq_empty ack_pac; do sudo bpftool struct_ops unregister name $s; done
