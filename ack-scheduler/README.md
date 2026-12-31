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
| `test/` | all | A test with Thrift: `sender.cc` (node1-node3, no eBPF), and on node0 `server.cc` (the RPC server) and `receiver.c` (attaches the schedulers and measures). `message.thrift` is the RPC service. `unit/` tests each file of the scheduler alone |
| `build/` | all | Everything that `make` generates, not in git |
| `run.sh` | node0 | Runs the whole test |

To write another test, include `ebpf/ack_sched.h`. `test/receiver.c` is an example:

    struct sched_config config = {.port = 9000, .rate_gbps = 10, .mtu = 1500};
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

`run.sh` builds everything, copies the sender to the nodes, and stops it at the end.
To start the parts by hand instead:

    make -C test run-sender COUNT=20       # node1, node2, node3
    make -C test run-receiver COUNT=60     # node0: 60 messages in total

The senders keep running until Ctrl+C, so only the receiver has to be restarted.
It compares:

- **TCP, no eBPF**: the interface's default queues
- **TCP, empty eBPF**: eBPF queues that only pass packets on, to show their basic cost
- **Priority**: our ACK scheduler

Priority has one parameter, alpha. The receiver calculates from it:

    t = alpha x minimum RTT             how far ahead ACKs may book the link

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
`timeouts` counts the rounds in which a sender had to wait for TCP's 200 ms timeout. This
happens when packets are lost in a burst, also without eBPF. To see if node0's card drops them, compare
`ethtool -S IFACE | grep -iE 'discard|drop'` before and after a run. If the numbers do not change, the
packets are lost elsewhere, for example in the switch.

For options, run `./build/receiver` without arguments.

## Code

Each file in `ebpf/` has one job, and can be understood and tested alone. Only `ack_sched.bpf.c` knows the others, and
connects them.

| | File | Job |
|---|---|---|
| **Entry** | `ack_sched.bpf.c` | What the kernel calls when a packet is sent. Start here |
| **Decision** | `policy.bpf.h` | How long does an ACK have to wait? Only calculations |
| **Data** | `progress.bpf.h` | One message: what has arrived, and what does an ACK trigger? |
| | `messages.bpf.h` | The table of messages |
| | `queue.bpf.h` | For each CPU: packets that may go now, and ACKs that wait |
| | `ranking.bpf.h` | The order of the ACKs that wait |
| | `link.bpf.h` | What all CPUs share: the planned work, and who competes |
| **Input** | `thrift.bpf.h` | Finds the messages in the data that arrives, and their sizes. The only file that knows the format |
| | `packet.bpf.h` | Reads packet headers |
| **Basics** | `config.bpf.h` | All settings |
| | `kernel.bpf.h` | What we use of the kernel, and how a qdisc works |

`queue` uses `ranking`, `progress` uses the `struct msg` of `messages`, and `thrift` uses `packet`. All others need only
the basics.

`make` compiles them into one object and turns it into `build/ack_sched.skel.h`. `ack_sched.h` includes that file, so
a program needs no other file at runtime.

### Tests

    make -C test check            # all files, a few seconds
    make -C test check-policy     # one file

They need no kernel, no network and no `sudo`: `test/unit/fake.h` replaces what the kernel provides. Each test includes
only the file that it tests. `messages` also lets 16 threads use the table at the same time, `ranking` compares with
a simple array, and `ack_sched` simulates 20 senders and a link.

## Queues

Every hardware queue of the network card has its own eBPF queue, under `mq`. So all CPUs send in parallel:

1. The card hashes the addresses and ports of a data packet, which selects a receive queue. Each receive
   queue interrupts one CPU.
2. That CPU creates the ACK, and sends it through its own queue. Linux selects the queue by CPU (XPS). A few ACKs
   come from the CPU of the receiving program instead, so a message can have ACKs in two queues.

Nothing moves a connection to another CPU if one is busy. The order of messages is exact within a queue, and
approximate between queues. The queues share only two things, updated without a lock: the time when the link is
free (limiter), and how many messages compete at each of 64 levels (priority). These may be
slightly out of date.

The messages are in a hash table with 4096 places (`messages.bpf.h`). Every connection has
`HASHES` possible places (`config.bpf.h`, now 2). If all are taken, the ACKs of its message are sent without scheduling.
How many messages that affects, by simulation:

| Messages at once | 1 hash | **2 hashes** | 3 hashes | 4 hashes |
|---|---|---|---|---|
| 60 | 0.7% | **0.005%** | 0% | 0% |
| 240 | 2.9% | **0.1%** | 0.004% | 0% |
| 1000 | 11% | **1.9%** | 0.4% | 0.07% |
| 2000 | 21% | **7.2%** | 2.8% | 1.1% |

A connection can carry several messages, one after the other. They cannot overtake each other, because TCP delivers
their bytes in order. So only messages on different connections are scheduled against each other.

## How an ACK is scheduled

- Every Thrift message starts with 4 bytes, which tell its length. `read_data` sees all packets that arrive. It follows
  each connection from one message to the next and reads these 4 bytes, so we know the size before the first ACK.
- Messages are ordered by bytes left, fewest first, in 64 levels. Each time the bytes double, there are 4 levels.
- One limiter decides whether an ACK may go (`time_to_wait` in `policy.bpf.h`), also without
  congestion. It uses only the **planned work**: the time that the link still needs for all data that ACKs have
  triggered so far. Every released ACK adds the bytes that it triggers, and the work goes down as time passes.
  So on average, the ACKs trigger no more than the link's bandwidth (`-g`, default: link speed).
- We decide how many bytes an ACK triggers: `limit_window` makes the window smaller that it announces. A message starts
  with 10 packets, and the window grows by one byte for each acknowledged byte, as in TCP's slow start. At the end, it
  allows the rest of the message and the first 10 packets of the next one. So on an open connection, where TCP would allow
  much more, the next message also starts with only 10 packets.
- The planned work is also how much data is buffered, as time. Like three colors:

  | Planned work | Which ACKs may go |
  |---|---|
  | Green: none | All, because the link would run empty |
  | Yellow: up to `t` | Only those of good messages |
  | Red: more than `t` | None |

  A message is good if no competing message is at a higher level. A message competes if it needs
  more ACKs, and either an ACK of it waits or its data is on the way. So a sender that has died stops competing
  a few RTTs after its data was due.
  An ACK that would have to wait for less than `t / 16` (about 2 us) goes at once, because such a short timer is
  not worth it.
- An ACK that has to wait sleeps until enough planned work is done. A queue cannot wake another
  one, so this is a timer.
- A message holds only its newest ACK, because ACKs are cumulative.
- No ACK is held longer than about 10 ms at 100 Gb/s, and longer on slower links, but at most 50 ms
  (`max_hold` in `policy.bpf.h`). So TCP, which waits at least 200 ms, does not time out.
- Only pure ACKs from our port are held. All other packets of node0 pass through the queue but are
  never held, also those that carry data on our connections. ACKs that may go are sent before them, so
  that they cannot block the ACKs.

## Limits

- The first 10 packets of each message need no ACK, so they cannot be delayed: about 89 KB at MTU 9000, 14 KB at
  MTU 1500.
- The planned work is an estimate, which assumes that data arrives on time. If it is late, the link is idle for a moment:
  a round takes 0-6% longer than with TCP (10 Gb/s, up to 60 messages). With 240 messages, open connections take about
  14% longer than new ones. A larger alpha helps a little. Bytes that do not arrive in time stop counting for their
  message (`give_up` in `progress.bpf.h`).
- The network card must have several send queues, because `mq` needs them.
- The rate limit costs about 4 Gb/s at 100 Gb/s. At 10 Gb/s, Priority reaches the same throughput as TCP.
- The limiter assumes that the whole link is ours.
- The scheduler knows only connections that open after it is attached, because it must see where the first message starts.
- If a sender does not wait for the answer before it sends the next message, and packets are lost, we may miss the start
  of a message. Then later messages of this connection are not scheduled.
- `PORT` must be the same in `sender.cc` and `receiver.c`.
- Replacing the interface's queue can crash systemd-networkd 255 (Ubuntu 24.04).
  It restarts by itself and keeps the addresses.
- If the receiver is killed with `kill -9`, the queue and the schedulers stay, and the next run cannot load
  them. Remove both (`IFACE` is the network card):

      sudo tc qdisc del dev IFACE root
      for s in ack_mq_prio ack_mq_empty; do sudo bpftool struct_ops unregister name $s; done
