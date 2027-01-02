# Notes: progress, setup on other servers, TODO

Last updated: 2027-01-01. How the schedulers work and how to read the output: [README.md](README.md).

## Status

Working, and compared by one `./run.sh`:

| Mode | Scheduler | Queues | ACKs sent | Order |
|---|---|---|---|---|
| TCP, no eBPF | - | Linux default, one per CPU | all | - |
| TCP, empty eBPF | `ack_mq_empty` | one per CPU | all | - |
| Priority | `ack_mq_prio` | one per CPU | newest of each message | least left, approximate |

The code has one file for each job, see "Code" in the README.

## Set up on other servers

Needs one receiver (node0) and at least one sender, connected by a fast network.

1. **Push the latest code first.** A new server gets only what is on GitHub. Include new and
   renamed files: `git add -A ack-scheduler`.
2. **Install, on every node:** run `commands/install.sh` (also installs Thrift, which only node0 needs). If the kernel is older than 7.0, the
   script upgrades it and reboots. Then run it again. It needs Ubuntu 24.04 (package names). At the end, it also installs
   the packages that the version in the repo lists, in case you ran an older one. `run.sh` checks that nothing is missing.
3. **SSH from node0:** put node0's public key in `NODE0_PUBKEY` in `install.sh` before running it
   on the senders. Then log in once by hand (`ssh node1`) to accept each host key.
   `sudo` must not ask for a password, on all nodes: `run.sh` sets up their network cards.
4. **Check the settings that depend on the machine.** The first two must be right. The others are
   detected, or have a default that worked at 10 and 100 Gb/s:

   | Setting | Where | Value now | How to find it |
   |---|---|---|---|
   | Sender names | `NODES` in `run.sh` | node1 node2 node3 | |
   | Receiver address | `RECEIVER_IP` in `run.sh` | 10.10.1.1 | `ip -br addr` on node0 |
   | Same, to run by hand | `RECEIVER` in `test/Makefile` | same | |
   | Network card | `IFACE=... ./run.sh` | the card with that address | `ip -br addr` on node0 |
   | Rate limit | option `-g` | link speed | read from the interface |
   | Minimum RTT | option `-t` | measured in every run | to fix it: the smallest value printed in several runs of 50 rounds |
   | Alpha | option `-a` | 1, good at 10 and at 100 Gb/s | try several, such as `-a 0.5,1,2` |

   The card must have several send queues: `ls /sys/class/net/IFACE/queues | grep -c tx` must print more than 1.

   **`IFACE` must be the experiment network, not the one that carries your SSH login:** its queues
   are replaced during a run.
5. **Check, then run from node0:**

       grep CONFIG_NET_SCH_BPF /boot/config-$(uname -r)   # must be =y
       cd /mydata/ebpf/ack-scheduler
       ./run.sh 20 -r 5     # quick test
       ./run.sh 20 -r 50    # 60 messages at once with 3 senders
       ./run.sh 8 -r 50     # 24 messages at once

Limits: at most 4096 open connections (`MAX_CONNECTIONS`). More are reported as an error. At most 128 hardware queues (`MAX_QUEUES`). `receiver.c` has no limit of its own.
The sender is built on node0 and copied, so all nodes need the same CPU type and Ubuntu version. It contains Thrift.

After a run the card must have its default queues again. If not, for example after `kill -9`:

    tc qdisc show dev IFACE                # should not list ack_...
    sudo tc qdisc del dev IFACE root       # restores the default

After `kill -9`, the schedulers also stay registered, and the next run says "Could not load the eBPF program":

    for s in ack_mq_prio ack_mq_empty; do sudo bpftool struct_ops unregister name $s; done

## Results so far

Until 2026-12-30 there were also PAC, the scheduler of the paper, as a baseline (`pac.bpf.c`), and a version of
Priority with one queue for all CPUs (`single_queue.bpf.c`). Their results stay here. Their code is only in the
git history, such as `git show 1c42d5d:ack-scheduler/ebpf/pac.bpf.c`. The one-queue version was 1-3% better at
10 Gb/s, but much worse when node0 also sent bulk data, and worse at 100 Gb/s. "Multi-queue" below is the version
that we keep, now just called Priority.

### With Thrift (now the default test)

10 Gb/s servers, a new connection for each message, 2026-12-30. For 100 Gb/s, see below. The scheduler reads the sizes from the packets.
Average completion time, and rounds with timeouts:

| Messages at once | TCP, no eBPF | TCP, empty eBPF | Priority | Better than TCP |
|---|---|---|---|---|
| 24 of 500 KB, 40 rounds | 9.7 ms (2) | 9.7 ms (0) | **6.8 ms (0)** | 30% |
| 60 of 500 KB, 50 rounds | 22.1 ms (15) | 22.1 ms (16) | **15.2 ms (0)** | 31% |
| 240 of 500 KB, 10 rounds | 95 ms (10) | 97 ms (10) | **58 ms (0)** | 39% |
| 60 of 50 KB to 1 MB, 40 rounds | 17.6 ms (13) | 17.7 ms (14) | **11.6 ms (0)** | 34% |

For the different sizes, the best possible average is about 9.4 ms.

The same with **open connections** (option `-o`), and with our own window in every ACK. Without that window, Priority
gained only 0-2% there:

| Messages at once | TCP, no eBPF | TCP, empty eBPF | Priority | Better than TCP |
|---|---|---|---|---|
| 24 of 500 KB, 50 rounds | 9.6 ms (0) | 9.7 ms (0) | **7.2 ms (0)** | 25% |
| 60 of 500 KB, 50 rounds | 22.4 ms (0) | 22.4 ms (1) | **16.1 ms (0)** | 28% |
| 240 of 500 KB, 10 rounds | 96 ms (10) | 96 ms (10) | **60 ms (0)** | 37% |
| 60 of 50 KB to 1 MB, 40 rounds | 19.2 ms (1) | 19.1 ms (0) | **12.2 ms (0)** | 36% |

With the window, new connections stay the same (60 messages: 15.3 ms). A limit of 200 KB for the window made everything
slower (17.2 instead of 16.1-16.5 ms), so there is none. Alpha 4 was slightly better than 1 with open connections (16.0
against 16.5 ms, 20 rounds), and the same with new ones.

GRO and CPU time of node0, 60 messages of 500 KB, 100 rounds (packets sent: another run of 150 rounds):

| | GRO, new / open connections | CPU per round, new / open | Packets sent per round, new / open |
|---|---|---|---|
| TCP, no eBPF | 2.9 / 5.9 | 116 / 127 ms | 4388 / 1792 |
| TCP, empty eBPF | 3.0 / 5.9 | 126 / 132 ms | 4379 / 1807 |
| Priority | 4.5 / 9.2 | **92** / 132 ms | 3193 / 1374 |

Priority needs less CPU than TCP with new connections, and about the same with open ones. All are 20-30% of the 16 CPUs.

The senders (10 Gb/s, MTU 1500, 500 KB messages), new / open connections, 3 runs of 50 rounds. 240 messages: 15 rounds,
new connections. CPU is for one sending node in a round.

| | GRO of ACKs | TSO, 60 messages | CPU, 60 messages | TSO, 240 | CPU, 240 |
|---|---|---|---|---|---|
| TCP, no eBPF | 1.0 / 1.0 | 7.4 / 10.2 | 22-23 / 9-11 ms | 3.6 | 105 ms |
| Priority | 1.0 / 1.0 | 15.5 / 20.3 | **16-17** / 8-10 ms | 15.3 | **63 ms** |

- The senders need about 25% less CPU with Priority and new connections, and the same with open ones. This is 2-5% of
  their 16 CPUs. An idle sender needs 2 ms per second.
- Linux does not merge pure ACKs, so GRO does nothing at the senders.
- With Priority, a sender hands about twice as many packets to its card at once. The probable reason: an ACK that we hold
  includes the ones before it, so it allows more data at once when it goes.
- The sender must not look up its network card for every connection: that raised the measured minimum RTT from 50 to
  150 us, and so also t.

**gRPC** (C++), also with that version, gained only 0-4%, with new connections too. It did not fill the link: a round took
31-38 ms instead of 27. The reason is not its CPU time, not the window of HTTP/2, and not that threads share a process.
gRPC can also mix the bytes of several messages in one connection. The scheduler cannot read its format now.

### With Thrift, 100 Gb/s servers

2027-01-01. 4 CloudLab nodes, AMD EPYC 7452 (64 CPUs), ConnectX-5 100 Gb/s, MTU 9000, kernel 7.0.0-56, cubic. 500 KB messages,
alpha 1, IOMMU disabled for node0's card (see "What we learned"). 3 runs of 150 rounds for each row, with 60 messages also one of
100, with 240 messages 3 runs of 20. Times are medians over all rounds, in ms. Each cell: TCP without eBPF / Priority.

| Messages, connections | Average | Change | 99% of the messages | Gb/s | Rounds with timeouts |
|---|---|---|---|---|---|
| 3, new | 0.85 / 0.89 | +5% | 1.02 / 1.13 | 13.4 / 12.7 | 0 / 0 |
| 3, open | 0.68 / 0.73 | +8% | 0.79 / 0.90 | 16.9 / 15.4 | 0 / 0 |
| 24, new | 1.04 / 1.01 | -3% | 1.42 / 1.49 | 70.4 / 67.7 | 0 / 0 |
| 24, open | 1.04 / **0.90** | -14% | 1.30 / 1.29 | 74.6 / 77.3 | 0 / 0 |
| 60, new | 2.21 / **1.93** | -13% | 2.94 / 2.94 | 83.5 / 82.2 | 53 / **0** of 550 |
| 60, open | 2.19 / **1.86** | -15% | 2.82 / 2.77 | 86.2 / 86.8 | 35 / **0** of 550 |
| 240, new | 16.8 / **6.4** | -62% | 213 / 10.7 | 4.4 / 89.3 | 60 / **5** of 60 |
| 240, open | 10.2 / **6.4** | -38% | 50 / 10.8 | 4.5 / 86.9 | 56 / **7** of 60 |

| Messages, connections | CPU of node0 per round, ms | CPU of a sender, ms | GRO of node0 | TSO of the senders |
|---|---|---|---|---|
| 3, new | 1.2 / 1.4 | 0.5 / 0.6 | 5.5 / 4.5 | 6.2 / 4.9 |
| 3, open | 1.0 / 1.0 | 0.6 / 0.4 | 6.5 / 5.8 | 7.0 / 6.7 |
| 24, new | 14.9 / 15.2 | 1.6 / 1.6 | 4.0 / 4.0 | 5.6 / 5.0 |
| 24, open | 6.1 / 7.1 | 1.1 / 0.8 | 4.9 / 5.0 | 6.6 / 6.2 |
| 60, new | 42.8 / 41.6 | 4.6 / 3.9 | 2.9 / 3.7 | 5.1 / 4.7 |
| 60, open | 30.8 / **22.2** | 3.4 / 1.6 | 2.3 / 4.9 | 5.5 / 6.2 |
| 240, new | 289 / **169** | 37 / 28 | 1.7 / 3.1 | 2.7 / 4.3 |
| 240, open | 284 / **153** | 21 / 11 | 1.7 / 3.4 | 2.3 / 5.1 |

- TCP with empty eBPF queues is within about 3% of TCP without eBPF.
- Medians hide rare timeouts. With them, the mean for 60 messages with new connections is 2.62 / 1.93 ms.
- With 240 messages, TCP waits for a timeout in nearly every round. This is why it has only 4 Gb/s there.
- Alpha 0.5, 1, 2 and 4 differ by less than 2% (60 messages, new and open connections, 100 rounds each).
- Drops of node0's card: none for Priority with up to 60 messages. With 240 messages and new connections, 114 / 40 in a round.

### With our own sender

The tests below used a simple sender without RPC (`sender.c`, in the git history), and messages of a fixed size.

### 10 Gb/s servers

4 CloudLab nodes, Xeon D-1548 (16 CPUs), ConnectX-3 (mlx4_en) 10 Gb/s, MTU 1500, kernel 7.0.0-56, cubic.
500 KB messages, alpha 1, PAC with beta 1200. Current version. Each run has 50 rounds. Times in ms, ranges over
3 runs (60 messages) and 2 runs (24 messages). Timeouts are the sum over these runs.

| 60 messages | First | Last | Average | Gb/s | GRO | Timeouts |
|---|---|---|---|---|---|---|
| TCP, no eBPF | 11.4-11.6 | 25.9-26.0 | 21.4-21.6 | 9.2-9.3 | 4.7-4.8 | 31 of 150 |
| TCP, empty eBPF, one queue | 11.0-11.6 | 25.9-26.1 | 21.5 | 9.2-9.3 | 4.9-5.0 | 42 |
| TCP, empty eBPF, multi-queue | 10.9-11.5 | 25.9-26.0 | 21.3-21.5 | 9.2-9.3 | 4.9 | 31 |
| PAC | 10.8-11.3 | 25.8-26.0 | 21.3-21.5 | 9.2-9.3 | 5.2-5.3 | 31 |
| **Priority, one queue** | 2.0 | 25.9-26.1 | **14.0** | 9.2-9.3 | 13.6-13.8 | 0 |
| Priority, multi-queue | 2.3 | 25.9 | 14.2-14.3 | 9.3 | 10.9-11.1 | 0 |

| 24 messages | First | Last | Average | Gb/s | GRO | Timeouts |
|---|---|---|---|---|---|---|
| TCP, no eBPF | 6.0-6.2 | 10.5-10.6 | 9.1-9.3 | 9.0-9.1 | 6.6-6.7 | 2 of 100 |
| TCP, empty eBPF, one queue | 5.9-6.2 | 10.5-10.6 | 9.3 | 9.1 | 6.9-7.0 | 1 |
| TCP, empty eBPF, multi-queue | 6.2 | 10.6 | 9.2-9.3 | 9.0 | 6.8-7.0 | 5 |
| PAC | 5.8-6.2 | 10.5 | 9.2 | 9.1 | 7.5-7.7 | 2 |
| **Priority, one queue** | 1.4 | 10.5 | **6.0** | 9.2 | 13.6 | 0 |
| Priority, multi-queue | 1.5-1.7 | 10.5 | 6.2 | 9.1-9.2 | 11.3-11.6 | 0 |

- Priority is 33-35% better than TCP, at the same throughput.
- Repeated on 2026-12-30 with 200 rounds of 60 messages: Priority (multi-queue) 14.2 ms, no timeouts. TCP 21.4 ms, 56
  rounds with timeouts.
- One queue is slightly better than multi-queue here, the reverse of the 100 Gb/s servers. Probably because one CPU
  is enough for 10 Gb/s, so the exact order counts more.
- CPU time of node0 per round (60 messages): one queue 88-89 ms, multi-queue 114-115 ms, TCP 141 ms, PAC 149 ms.

Open connections, which have sent messages before (60 messages at once, average time in ms). The schedulers always
expect 500 KB:

| | TCP | Priority, one queue | Priority, multi-queue |
|---|---|---|---|
| 500 KB | 21.7-21.8 | 19.3-19.7 | 19.3-20.3 |
| 100 KB | 4.3 | 4.3-4.4 | 4.3-4.4 |
| 1.3 MB | 56.9-57.1 | 54.4-56.1 | 54.8-56.5 |

With 500 KB, about 10% of the rounds with Priority have a timeout (13 of 128), and none of 40 with TCP. See below for the
reason.

Bulk data from node0 to all senders at the same time (one TCP connection each, 60 messages). The rows of TCP are from
earlier runs:

| | Messages, average | Rounds with a timeout | Bulk data |
|---|---|---|---|
| TCP, no eBPF | 21.5 ms | 17 of 102 | 9.83 Gb/s |
| TCP, empty eBPF, one queue | 25.7 ms | 13 of 97 | 9.84 Gb/s |
| TCP, empty eBPF, multi-queue | 24.2 ms | 15 of 73 | 9.83 Gb/s |
| Priority, one queue | 25.0-25.3 ms | 0 of 40 | not measured again |
| **Priority, multi-queue** | **15.1-15.9 ms** | 0 of 40 | not measured again |

## What we learned

### On every server

Measured on the 10 Gb/s servers. It should hold on others too, but that is not tested yet.

- **Worse messages only fill the link when it has no planned work (green, yellow, red).** Without colors, about half
  of the ACKs that trigger data belonged to worse messages, although enough data was on its way. The first version
  with colors also limited the bytes in flight (a quarter of the limit for worse messages). The current one uses only
  the planned work, which is simpler. Average time in ms:

  | | One queue: no colors | With in-flight limit | Now | Multi-queue: no colors | With in-flight limit | Now |
  |---|---|---|---|---|---|---|
  | 60 messages | 15.1 | 14.0 | 14.0 | 16.2 | 14.3 | 14.2-14.3 |
  | 24 messages | 6.4 | 6.1 | 6.0 | 6.6 | 6.3 | 6.2 |
  | 60, open connections | 19.6 | 15.8-16.0 | 19.3-19.7 | 19.6 | 16.0-16.2 | 19.3-20.3 |
  | 60, with bulk data from node0 | 21-23 | 21.1-24.1 | 25.0-25.3 | 16.1 | 15.3-15.6 | 15.1-15.9 |

- **Known limit: open connections gain less.** Only the in-flight limit and a longer wait for late data (about 1 ms
  instead of 5 minimum RTTs) together bring back 16 ms without timeouts. One of them alone does not. The probable reason: the
  first window there is much larger than the 10 packets that we assume. The rest waits in the switch, and the
  planned work does not include it. We keep the simpler limiter, because it is as good with new connections.
- (Older versions.) **A wrong message size no longer raises the average.** 100 KB messages on open connections take as long as with TCP, whether the
  schedulers expect 100 or 500 KB (4.3-4.4 ms). With the in-flight limit it was 4.2 ms with the right size and 5.8 ms with
  the wrong one. But timeouts are more frequent with the wrong size: 11 of 80 rounds, TCP 2 of 40.
- **ACKs must go before other packets of node0.** Before, held ACKs were looked at only when no other packet
  was queued. With bulk data from node0 they starved, up to 6 s: multi-queue 26.7 ms, one queue about 2 s.
- **Never hold packets that carry data.** Before, Priority treated data sent on port 9000 as an ACK, and dropped
  it when a newer ACK came. With 20 KB replies, node0 had to resend thousands of packets. Now almost none.
  The same holds for FIN and RST. A packet with data also carries an ACK, so it replaces a held ACK of its message.
- **The longest hold time depends on the link speed** (`choose_next_held_ack`): 10 ms at 100 Gb/s, 50 ms at 10 Gb/s. With 10 ms
  at 10 Gb/s, 240 messages were no better than TCP, because most ACKs were released without priority.

  | 10 Gb/s, average time | 240 messages |
  |---|---|
  | TCP | 94 ms |
  | PAC | 93 ms |
  | Priority, one queue | 55 ms |
  | Priority, multi-queue, 10 ms limit (older version) | 96-100 ms |
  | Priority, multi-queue, now | 55 ms |
- **The senders must not block their ports.** The side that closes a connection first keeps the port blocked for 60 s.
  When it was the sender (`shutdown` after each message), long tests ran out of free ports: above about 14000 on a node (of 28232),
  the gap between rounds grew from 2.4 to 18 ms. The times inside a round did not change. When
  the receiver closed first, the gap stayed at 2.5-2.7 ms up to 20500 connections on a node. With Thrift, the client closes
  first, so it closes with a reset (`setLinger`), which blocks no port.
- **Which CPU does what** (16 CPUs, 16 queues, 60 messages at once): the card spreads the messages over nearly all queues,
  at most 9 on one. 93% of the ACKs come from the CPU that the card interrupts, always the same one for a
  connection. The other 7% come from the CPU of the receiving program. Each CPU uses only its own send queue.
- **One queue for all CPUs cost little at 10 Gb/s:** CPUs waited for its lock about 0.6 ms per round, of 88-89 ms of CPU
  time. 43% of the ACKs were sent by another CPU than the one that created them.
- **Tracing changes the results.** With `strace` on the receiver, Priority took 15.4-16.1 ms instead of 14.0-14.2 ms.
- **Having a place and being in the global ranking are two things.** Before, a message counted as active until it lost its place. If its
  sender died early, it held back all others for at least 100 ms, and for as long as node0 sent nothing. Now it stops
  competing when its data is late and no ACK of it waits: after 0.26 ms, on a virtual link. A place is only
  memory: a connection keeps it until it closes.
- **The first data often arrives before the connection is open for Linux** (99% of new connections): the kernel passes
  several packets to our program before TCP has processed the first of them. So the event "connection opened" is too
  late. We ask the socket when the first data arrives. Its closing is an event, also if the sending program dies.
- **Tracing programs can miss events.** The kernel skips one that is already running on the same CPU, for example when an
  interrupt closes another connection. With `tp_btf/inet_sock_set_state`, 24-35 of about 60000 new connections found an
  old one with the same port in the table. A `sockops` program is not skipped: 0 of 56820.
- **The first 10 packets depend on the sender.** Measured on the wire, with a packet size (MSS) of 1460, 1000 and 500 in the
  opening packet: 14480, 9880 and 4880 bytes arrive before our first ACK can have an effect, which is 10 x (MSS - 12).
  So every connection has its own `estimated_initial_window`. Before, all used the value of the card's MTU.
- **Linux does not report the end of a connection that never opened completely.** It can have sent data already, if too
  many connections were waiting for `accept()`. We forget it when the same port opens again.
- **Open connections behave differently.** Their window is not the one of a new connection, and it differs between
  connections (11-89 packets at 10 Gb/s). Assuming slow start up to 200 KB made them slower than TCP (32 against 22 ms).
  Now an ACK of a later message counts as many bytes as it newly acknowledges.
- **Bytes that never arrive must not count for long.** At the end of a message of another size we expect more bytes.
  In an older version, that made such messages 1.7-2.5 times slower than TCP. Now they stop counting 5 minimum RTTs after
  they were due (`LATE_RTTS`), about 0.17 ms here.
- **No loops over all messages in multi-queue.** Searching for the ACK that had waited 10 ms made dequeue slower with
  more messages: 1.1 us with 60, 3.4 us with 3000. Now held ACKs form a list, oldest first: 1.1 and 0.5 us. Average
  completion times did not change.
- **One condition variable for 60 threads** made the test hang once with open connections, inside the C++ library. Now
  `server.cc` uses semaphores.
- **Thrift ended open connections after 100 MiB,** 209 messages of 500 KB, also with plain TCP. So `-o` with more than about
  200 rounds (all values of alpha together) stopped without a result or an error message. Its limit `maxMessageSize` should
  count each message, but a server's incoming transport never starts again. `IncomingTransport` in `server.cc` does.
- **Test replies during and after a message,** not only one-way messages. PAC once stalled only when node0
  replied after the sender had closed its side.

### On the 100 Gb/s servers

Measured with older versions, before the current limiter, except for the IOMMU.

Not repeated on the 10 Gb/s servers, where some of it is different: a single queue is no bottleneck there, PAC
is as fast as TCP, and node0's card reported no drops.

- **A single queue is a bottleneck.** Only one CPU can send at a time. Even an empty queue costs
  throughput, and so do Linux's own single queues (fq, sfq, pfifo).
- **Sending only the newest ACK helps.** It took our one-queue version from 69 to 80 Gb/s.
- **PAC is slower than TCP** because of its single queue, because it sends every ACK, and probably
  because round robin makes all messages finish late. Holding ACKs is not the reason: it is just as
  slow with a threshold so high that it never holds one.
- **One limiter, two parameters (older version):** t = alpha x minimum RTT, limit = link speed x t + beta. It
  replaced a separate rate limit and threshold, and was as fast. Now Priority uses only t.
- **Use the minimum RTT** (26-36 us with 50 rounds), not the median: with all connections opening
  at once, the median includes queueing and changes from run to run (57-84 us).
- **Alpha 1, beta 1200 KB:** t of about 30 us and a limit of about 1600 KB. Smaller limits left the link
  idle at times (at t = 31 us, beta 800 was 2-4% slower). t = 60 us with the same limit was equally good.
  t = 10 us was worse, because timers are never exact and unused time is lost. The card itself can
  buffer only 262 KB (`dcb buffer show dev IFACE`).
- **Checking in-flight bytes only every t** (token bucket refilled every 10-80 us) works too, but needs
  a larger limit, because new room is used only at the next refill. No faster, no simpler.
- **Either limit is enough to hold ACKs.** Without both parts of the limiter, Priority is no better
  than TCP.
- **What the multi-queue version needs to share.** Without the count of messages that still need ACKs (now the global ranking,
  `active`), about half of the gain was lost. `leader` (the best message, which ignored the threshold) was not needed.
- **Without the in-flight limit, check the drops.** In that older version, the average looked almost the same without
  it, but node0's card dropped 3.7 times as many packets, and 12% of rounds had a TCP timeout instead of 2%
  (60 messages, 720 rounds each). Lowering the rate limit to 95 did not fix that. The current limiter has no
  in-flight limit either, but holds back worse messages more. Tested again with Thrift: see the results.
- **How long an ACK waits for a better message** hardly mattered: four rules differed by about 1% (1708-1731 us with 60
  messages, 816-820 us with 24, 240 rounds each). Now an ACK of a worse message waits until no planned work is left.
- **Compare small changes round by round:** separate runs differ by up to 10% because of packet loss,
  which hides or fakes differences of a few percent.
- **Throughput is lost at the end of a round.** From about 2500 of 2850 us on (60 messages), no ACK is
  held, and the bytes in flight fall from 1400 to below 300 KB: the last messages started too late, and
  each one can only have one TCP window on its way. Until about 2000 us the link is full.
- **Compare `timeouts` over many rounds,** not only averages. The problem above was invisible in
  the medians of a few short runs.
- **Holding ACKs makes GRO merge more packets.** Multi-queue, 60 messages: about 3 packets merged
  into one with empty queues, 4 with the threshold only, 4.8 with the rate limit. At most 7 are
  possible. With 24 messages it is 4.8 against 5.3. PAC also merges 4.6 but is slower than TCP, so
  merging alone does not make messages finish sooner.
- **GRO must be on.** `run.sh` turns it on, with TSO and GSO, on all nodes. Without it node0 sends 3
  times as many ACKs and every mode is slower: TCP 2394 us, Priority multi-queue 2556 us, PAC 17194 us.
- **The connection remembers the window that we have written into the newest ACK** (`receive_window`). Before, we
  calculated it again to plan the link, which was wrong if the window of TCP was smaller than ours. In our test that never
  happened in 1 million ACKs, because the server asks for a receive buffer of 4 MB. So the results are the same.
- **How large should our window be?** Average completion time in ms, 2 runs each. "By priority": 4 x as fast for the best
  message, and 2 packets for all others.

  | | Now: + received | At most + 50 KB | + 4 x received | By priority |
  |---|---|---|---|---|
  | 60, new | **15.0** | 16.5 | 16.5 | 16.7 |
  | 60, open | 15.6 | 18.3 | **15.2** | 15.3 |
  | 240, open | 55.8 | 58.8 | 56.8 | **55.5** |

  A faster window helps a little on open connections. On new ones, the congestion window of the sender is smaller than
  ours. Then we plan more data than it sends, and the link is only filled to 8.0 instead of 9.0 Gb/s.
- **All ACKs of known connections take the same way.** Before, `mq_enqueue` put an ACK that could go now into `mq_queue`,
  next to the packets of other programs. Now it goes to `held_acks` too, and only `mq_dequeue` decides. Same results, and
  less code. Packets with our data stay in `mq_queue`: a newer ACK would replace them, and the data would be lost.
- **A held ACK can overtake a packet with data and an older ACK number.** TCP then ignores only the old number, not the
  data. Tested with the real kernel, also with a timestamp that is 2 s older.
- **Held ACKs must go before other packets.** With the opposite order in `mq_dequeue`, and 9.4 Gb/s of bulk data from node0,
  ACKs waited up to 11 s, and the test only continued when the bulk data had ended: `mq_queue` was never empty. The bulk
  data has the same speed with both orders.
- **A timer in each connection (`bpf_timer`) finds late data.** Before, every queue had a list of the data that should
  arrive, with an entry for each released ACK. Starting a timer for each released ACK costs no measurable CPU time. The
  results are the same, with 13 MB less memory.
- **One held ACK for each connection, not for each connection in each queue.** Before, an older ACK could wait in another
  queue, and was sent later, although it was useless. Now a newer one replaces it there, without a lock. Priority, old and
  new version in turn, 2 runs each, time of the last message / average in ms:

  | | Before | Now | TSO before / now |
  |---|---|---|---|
  | 60 messages, new | 27.8 / 15.2 | **26.6** / 15.1 | 15.7 / 19.2 |
  | 60, open | 27.2-27.9 / 15.8 | **26.7** / 15.6 | 21 / 29 |
  | 24, new | 11.0 / 6.6 | 10.9 / 6.6 | 19.6 / 20.3 |
  | 240, new | 108.7 / 58.4 | **105.1** / 56.9 | 15.5 / 18.4 |
  | 240, open | 120.1 / 61.5 | **103.6** / 55.9 | 14.4 / 28.1 |

  The held ACKs need 0.2 MB instead of 25 MB.
- **Most messages have ACKs in more than one queue.** 60 messages of 500 KB, 100 rounds, new / open connections: 90 / 94% of
  the messages. 17 / 22% of the ACKs are in another queue than the one before. When a queue starts to hold an ACK, another
  queue holds one of the same message in 37 / 33% of the cases. So all queues must share one slot for each connection.
- **The unit of the rankings makes almost no difference.** Average completion time in us with a unit of 1, 4 and 16 packets
  and 64 KB, 60 messages, 2 runs each. Mixed: 30 KB to 1 MB. GRO and TSO did not change either.

  | | 1448 | 5792 | 23168 | 65536 |
  |---|---|---|---|---|
  | 500 KB, new | 15136-15222 | 15174-15238 | 15211-15281 | 15176-15266 |
  | 500 KB, open | 16071-16235 | 16134-16331 | 15990-16053 | 15997-16280 |
  | 100 KB, new | 3630-3638 | 3610-3631 | 3635-3649 | 3631-3649 |
  | Mixed, new | 4122-4158 | 4116-4125 | 4111-4112 | 4065-4081 |
  | Mixed, open | 4364-4371 | 4383-4392 | 4373-4380 | 4345-4353 |

  So we use 4 packets, which is easy to explain: the same unit for all connections.
- **`TCP_NODELAY` makes no difference for our messages,** of 5 KB or 500 KB, on new or open connections: each one is a single
  write. But it does for several small writes in a row: 3 writes of 100 bytes and an answer take 55 us with it, and 41 ms
  without (Nagle's algorithm waits for a delayed ACK). Thrift sets it by default. We also set it ourselves.
- **The rate limit costs about 4 Gb/s** but does not change the average. Kept on purpose.
- **The IOMMU makes the card drop packets** (2027-01-01, AMD EPYC 7452, ConnectX-5, MTU 9000). It translates every address
  that the card writes to. Sometimes this is too slow for 100 Gb/s, and the card's buffer of 262 KB overflows
  (`rx_discards_phy`). Without it, 60 messages with new connections have no drops. node1 as the receiver, 320 rounds each:

  | IOMMU | Drops, Priority | Rounds with a timeout, Priority / TCP | Average, Priority |
  |---|---|---|---|
  | On | 10071 | 71 / 45 | 1959-2081 us |
  | Off | 0 | 0 / 29 | 1920-1932 us |
  | On again | 9171 | 63 / 51 | 1963-2022 us |

  So `run.sh` disables it for node0's card, only on AMD with 100 Gb/s. To enable it again: reboot. With the IOMMU, a smaller
  receive ring (`ethtool -G IFACE rx 256`) gives 5 times fewer drops at MTU 9000, but many more at MTU 1500. With 240 messages
  the card still drops packets without the IOMMU. The reason is not known yet.
- **node0's card drops packets in bursts**, also with plain TCP. This causes 200 ms TCP timeouts,
  in random streaks. If a row shows many `timeouts`, repeat the run instead of trusting that row.
  Count drops with `ethtool -S IFACE | grep rx_discards_phy`.

Tried and dropped: initial congestion window 4 instead of 10 (worse), and closing each connection as
soon as its message is complete (senders reconnect during the round, which slows every mode). `TCP_NODELAY` is not
needed: messages are written in one piece.

Not tried: using fewer queues when the load is low. It could gain at most the 1-3% that one queue was better at
10 Gb/s, and it needs thresholds for each machine. 

## TODO

- [ ] **Rare stall:** one run of 24 messages stopped with "no data for 5 seconds". It had only plain
      TCP and Priority, with one queue and multi-queue. Mode unknown. It did not come back in 31 more
      runs. Possible cause, no longer in the code: in the one-queue version, a held ACK that triggers
      nothing could be replaced by one that does, which confused the bookkeeping. Not proven: it did
      not happen in 460 test rounds. If the stall comes back: print the mode and round in that error message.
- [x] **Timeouts of Priority (100 Gb/s):** none with up to 60 messages, since the IOMMU is disabled for node0's card.
- [ ] **Drops with 240 messages (100 Gb/s):** node0's card still drops packets without the IOMMU, and Priority has timeouts in 12
      of 120 rounds. Idea, not tested: the first 10 packets of all messages together are 16 MB, and no ACK can delay them.
- [ ] **3 messages (100 Gb/s):** Priority is 5-8% slower than TCP. The reason is not known.
- [x] **Throughput (100 Gb/s):** was 84-86 Gb/s, TCP 90-93. Now with 60 messages, Priority and TCP differ by less than 2 Gb/s.
- [ ] **Other traffic on the link:** done for data that node0 sends (see the results). Still open: data that
      node0 receives from others. The rate limit assumes that the whole link is ours. Test
      it while another flow uses part of the link.
- [x] **Different message sizes:** the size is read from the first bytes of each message (`thrift.bpf.h`).
- [x] **Repeat on other servers**, all modes in one session: done on 10 Gb/s, see the results.
- [x] **Repeat on the 100 Gb/s servers:** done with Thrift, see the results.
- [x] **Open connections,** which real RPC systems use: our ACKs announce a smaller window, so every message starts with
      only 10 packets.
- [ ] **Window on open connections:** growing 4 x as fast made the average 3% shorter with 60 messages. But it must not be used
      on new connections, see the results.
- [ ] **Initial window:** we guess that a sender starts with 10 packets, the default of Linux (`initialize_connection` in
      `connection.bpf.h`). Adjust it for each sender, for example by measuring how much arrives before our first ACK can
      have an effect. Also, we only know the packet size of the sender: if ours is smaller, the value is too large.
- [x] **Throughput:** a round took 0-6% longer than with TCP, and with 240 messages on open connections 14% longer. Solved
      with one held ACK for each connection, see the results.
- [ ] **gRPC again,** now that open connections work. It needs its own `thrift.bpf.h`.
- [ ] **More than 4096 open connections:** needs a larger ranking. Tested
      with at most 240.
- [x] **100 Gb/s:** the window and `thrift.bpf.h` work there too, see the results.

## Rules we agreed on

- Test on the real card, not on virtual links.
- Always include both baselines: TCP without eBPF, and TCP with an empty eBPF queue.
- Keep the initial congestion window at 10, and keep the ACK rate limit.
- Keep the code simple: `<linux/bpf.h>` and a few local structs, no `vmlinux.h`.
- Each file has one job, and its own test (`make -C test check`). `connection.bpf.h` is about arriving data,
  `ack_sched.bpf.c` about ACKs, and the others do not know them. Nothing that is not used. Generated files go to `build/`.
