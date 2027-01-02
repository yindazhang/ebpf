# ACK scheduler

Receiver-based priority scheduling of incoming messages, in the style of
[PAC (ICNP'14)](https://cse.hkust.edu.hk/~kaichen/papers/pac-icnp14.pdf), using an eBPF qdisc.
Several senders (node1, node2 and node3) send RPC messages with [Thrift](https://thrift.apache.org) to one receiver
(node0) at the same time.
The scheduler reads the size of each message from its first packet, so the messages can have different sizes.
node0 serves the message that can finish soonest first, by delaying the ACKs of the others. Each ACK also announces how
much the sender may send.
The aim is a lower average completion time than sharing the link fairly.

Progress, results, setup on other servers and TODO: [NOTES.md](NOTES.md).

| Folder | Runs on | Contents |
|---|---|---|
| `ebpf/` | node0 | The scheduler, see [Code](#code), and `ack_sched.h`, which a program needs to use it |
| `test/` | all | A test with Thrift: `sender.cc` (node1-node3, no eBPF), and on node0 `server.cc` (the RPC server) and `receiver.c` (attaches the schedulers and measures). `counters.h` measures GRO, TSO and CPU on all nodes. `message.thrift` is the RPC service. `unit/` tests each file of the scheduler alone |
| `build/` | all | Everything that `make` generates, not in git |
| `run.sh` | node0 | Runs the whole test |

To write another test, include `ebpf/ack_sched.h`. `test/receiver.c` is an example:

    struct sched_config config = {.port = 9000, .rate_gbps = 10, .ranking_unit_bytes = 5792};
    struct ack_sched_bpf *skel = sched_load(&config);
    sched_set_limits(skel, 35, 35);           // minimum RTT and t in microseconds
    sched_attach(skel, "eth1", "ack_mq_prio"); // or ack_mq_empty, which only passes packets on
    ...
    sched_detach(skel, "eth1");
    ack_sched_bpf__destroy(skel);

The messages must use Thrift with its framed transport (`TFramedTransport`), without encryption.

## Run

From node0, which must be able to log in to the other nodes with SSH:

    ./run.sh                          # 20 messages at once from each node
    ./run.sh 4 -r 50 -a 0.5,1         # 4 from each node, with receiver options
    ./run.sh 20 -o                    # connections stay open

`run.sh` builds everything, copies the sender to the nodes, and stops it at the end. It also turns on GRO, TSO and GSO on
the network card of every node (`ethtool -K`), because the results depend on them. The test programs set `TCP_NODELAY`. On AMD servers with a 100 Gb/s card, it also disables the
IOMMU for node0's card until the next reboot, because the card drops packets otherwise, see [NOTES.md](NOTES.md). The first
time, the link is down for a few seconds.
To start the parts by hand instead:

    make -C test run-sender COUNT=20       # node1, node2, node3
    make -C test run-receiver COUNT=60     # node0: 60 messages in total

The senders keep running until Ctrl+C, so only the receiver has to be restarted.
It compares:

- **TCP, no eBPF**: the interface's default queues
- **TCP, empty eBPF**: eBPF queues that only pass packets on, to show their basic cost
- **Priority**: our ACK scheduler

Priority has one parameter, alpha. The receiver calculates from it:

    t = alpha x minimum RTT             how far ahead ACKs may reserve the link

Set alpha with `-a`. Several values can be compared in one run: `-a 0.5,1,2`. The table shows `t` in
microseconds. The minimum RTT is the smallest one that TCP measures when a connection opens, over all
connections of the first baseline. With few rounds it is a little too high. To use the same value in every
run, set it with `-t`, such as `-t 28`. The link speed is read from the interface.

Every sender has its own thread and connection. It opens a new connection for each message, or with `-o`, it keeps one
open for all messages of a mode, as most RPC systems do. All messages of a round
start together: `ready()` returns when all senders have called it. Then each one calls `put()` with 500 KB.
Times are taken on node0 only, from that start until Thrift has the whole message and calls our function. Each number
is the median over all rounds.
`GRO` is how many arriving packets the kernel merged into one before TCP saw them, on
average: packets counted by the card divided by packets counted by IP. It can merge up to 64 KB:
7 packets at MTU 9000, about 45 at MTU 1500. More merging means less work for node0's CPUs, and fewer ACKs.
`CPU` is how long node0's CPUs were busy in a round, in milliseconds, on average: all programs, the kernel and interrupts,
over all CPUs. It is what Linux counts in `/proc/stat`, so nothing else should run on node0. For the share of the whole
machine, divide it by the number of CPUs and the length of a round: 100 ms in a round of 27 ms on 16 CPUs is 23%.
The last three columns are for the senders, as the average of the three nodes. `GRO`: ACKs that arrive there. It is
always 1, because Linux does not merge pure ACKs. `TSO`: how many data packets the kernel hands to the card at once. More
means less work for the CPUs, and longer bursts. `CPU`: as for node0, but for one sending node.
`timeouts` counts the rounds in which a sender had to wait for TCP's 200 ms timeout. This
happens when packets are lost in a burst, also without eBPF. To see if node0's card drops them, compare
`ethtool -S IFACE | grep -iE 'discard|drop'` before and after a run. If the numbers do not change, the
packets are lost elsewhere, for example in the switch.

For options, run `./build/receiver` without arguments.

## Code

Each file in `ebpf/` has one job, and its own test. Two of them have the functions that the kernel calls:

| | File | Job |
|---|---|---|
| **Data arrives** | `connection.bpf.h` | The connections with their messages: each one opens, sends one message after the other, and closes. How far is its message, and what does an ACK trigger? |
| **ACKs leave** | `ack_sched.bpf.c` | An ACK gets our window, may go or has to wait, and leaves |
| **Policy** | `schedule.bpf.h` | Which message is more important, and how long does an ACK have to wait? To schedule in another way, change this file |
| **Data** | `queue.bpf.h` | For each CPU, the packets between `mq_enqueue` and `mq_dequeue`: `held_acks` (ACKs of connections that we know) and `mq_queue` (all others) |
| | `ranking.bpf.h` | Which message is the best: in one queue (queue ranking), and in all of them (global ranking) |
| **Input** | `thrift.bpf.h` | Finds the messages in the data that arrives, and their sizes. The only file that knows the format |
| | `packet.bpf.h` | Reads packet headers |
| **Basics** | `config.bpf.h` | All settings |
| | `kernel.bpf.h` | What we use of the kernel, and how a qdisc works |

A good order to read them: `schedule`, `connection`, `ack_sched`. The others only when you need them.

`make` compiles them into one object and turns it into `build/ack_sched.skel.h`. `ack_sched.h` includes that file, so
a program needs no other file at runtime.

### Tests

    make -C test check            # all files, a few seconds
    make -C test check-schedule   # one file

They need no kernel, no network and no `sudo`: `test/unit/fake.h` replaces what the kernel provides. Each test includes
only the file that it tests. `connection` also lets 16 threads open and close connections at the same time, `ranking` compares with
a simple array, and `ack_sched` simulates 20 senders and a link.

## Queues

Every hardware queue of the network card has its own qdisc instance, under `mq`. So all CPUs send in parallel:

1. The card hashes the addresses and ports of a data packet, which selects a receive queue. Each receive
   queue interrupts one CPU.
2. That CPU creates the ACK, and sends it through its own queue. Linux selects the queue by CPU (XPS). Other
   ACKs come from the CPU of the receiving program instead. So almost every message has ACKs in two or more queues.

Nothing moves a connection to another CPU if one is busy. The order of messages is nearly exact within a
queue, and approximate between queues. The queues share only two things, updated without a lock: the time when the link is
free (limiter), and the global ranking: how many messages are at each of 64 levels (priority). These may be
slightly out of date.

Every open connection has its own state (`connection.bpf.h`), with the message that it sends now. It gets it with its
first data, and loses it when Linux closes the socket, also if the sending program has died. But if a whole machine
crashes, Linux keeps the connection open, and so do we: use a timeout or TCP keepalive in the server. The slot of a
connection is used again for the next one, like a file descriptor. We schedule only connections that we know. The packets
of all others are sent as usual: no ACK waits, and we do not change the window.

At most 4096 connections can be open at once (`MAX_CONNECTIONS` in `config.bpf.h`). More are an error: the scheduler counts them in
`connections_over_limit`, and a program has to check that. `receiver.c` stops with an error message.

A connection can carry several messages, one after the other. They cannot overtake each other, because TCP delivers
their bytes in order. So only messages on different connections are scheduled against each other.

## How an ACK is scheduled

- Every Thrift message starts with 4 bytes, which tell its length. `track_incoming_messages` sees all packets that
  arrive. It follows each connection from one message to the next and reads these 4 bytes, so we know the size before
  the first ACK.
- Messages are ordered by what is left of them, least first, in 64 levels (`calculate_priority_level` in
  `schedule.bpf.h`). It is counted in units of `ranking_unit_bytes`, which the program sets when it loads the scheduler.
  `receiver.c` uses 4 packets of the card's MTU, but at most 64 KB. Up to 7 units, each number has its own level. Above
  that, each time the units double, there are 4 levels.
- One limiter decides whether an ACK may go (`calculate_ack_wait_time` in `schedule.bpf.h`), also without
  congestion. It uses only the **planned work**: the time that the link still needs for all data that ACKs have
  triggered so far. Every released ACK adds the bytes that it triggers, and the work goes down as time passes.
  So on average, the ACKs trigger no more than the link's bandwidth (`-g`, default: link speed).
- We decide how many bytes an ACK triggers: `limit_announced_window` makes the window smaller that it announces. A
  message starts with 10 packets, and the window grows by one byte for each acknowledged byte, as in TCP's slow start. At the end, it
  allows the rest of the message and the first 10 packets of the next one. So on an open connection, where TCP would allow
  much more, the next message also starts with only 10 packets.
- The planned work is also how much data is buffered, as time. Like three colors:

  | Planned work | Which ACKs may go |
  |---|---|
  | Green: none | All, because the link would run empty |
  | Yellow: up to `t` | Only those of good messages |
  | Red: more than `t` | None |

  A message is good if no message in the global ranking is at a higher level. A message is in this ranking if it needs
  more ACKs, and either an ACK of it waits or its data is on the way. So the message of a dead sender
  leaves it a few RTTs after its data was due.
  An ACK that would have to wait for less than `t / 16` (about 2 us) goes at once, because such a short timer is
  not worth it.
- An ACK that has to wait sleeps until enough planned work is done. A queue cannot wake another
  one, so this is a timer.
- Every ACK of a connection that we know waits in `held_acks` for its turn (`queue.bpf.h`). An ACK that triggers nothing
  gets the highest level, so it goes at once. Only `mq_dequeue` decides what goes.
- A connection has only one slot there, for its newest ACK, because ACKs are cumulative. All queues share the slot. If
  another queue gets a newer ACK, it replaces the packet, and the queue whose turn comes first sends it.
- No ACK is held longer than about 10 ms at 100 Gb/s, and longer on slower links, but at most 50 ms
  (`choose_next_held_ack` in `ack_sched.bpf.c`). So TCP, which waits at least 200 ms, does not time out.
- All other packets of node0 pass through `mq_queue` and are never held, also those that carry data on our connections: a
  newer ACK must not replace them. ACKs that may go are sent before them, so that they cannot block the ACKs.

## Limits

- The first 10 packets of each message need no ACK, so they cannot be delayed: 14 KB at MTU 1500, and
  65 KB at MTU 9000, because a new connection cannot send more at first. Each connection has its own value: the sender
  tells its packet size when it opens the connection. But we assume that it starts with 10 packets, as Linux does.
- The planned work is an estimate, which assumes that data arrives on time. If it is late, the link is idle for a moment.
  Bytes that do not arrive in time stop counting for their message (`stop_counting_late_data` in `connection.bpf.h`).
- The network card must have several send queues, because `mq` needs them.
- The rate limit costs about 4 Gb/s at 100 Gb/s. At 10 Gb/s, Priority reaches the same throughput as TCP.
- The limiter assumes that the whole link is ours.
- Only IPv4. The server must listen on an IPv4 address such as `0.0.0.0`, not on `::`.
- The scheduler must be attached before a connection sends its first data. Otherwise it does not know where the messages
  start, and sends the packets of this connection as usual.
- If a sender does not wait for the answer before it sends the next message, and packets are lost, we may miss the start
  of a message. Then later messages of this connection are not scheduled.
- `PORT` must be the same in `sender.cc` and `receiver.c`.
- Replacing the interface's queue can crash systemd-networkd 255 (Ubuntu 24.04).
  It restarts by itself and keeps the addresses.
- If the receiver is killed with `kill -9`, the queue and the schedulers stay, and the next run cannot load
  them. Remove both (`IFACE` is the network card):

      sudo tc qdisc del dev IFACE root
      for s in ack_mq_prio ack_mq_empty; do sudo bpftool struct_ops unregister name $s; done
