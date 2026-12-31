# Notes: progress, setup on other servers, TODO

Last updated: 2026-12-30. How the schedulers work and how to read the output: [README.md](README.md).

## Status

Working, and compared by one `./run.sh`:

| Mode | File | Queues | ACKs sent | Order |
|---|---|---|---|---|
| TCP, no eBPF | - | Linux default, one per CPU | all | - |
| TCP, empty eBPF | `single_queue.bpf.c`, `multi_queue.bpf.c` | one, or one per CPU | all | - |
| PAC (baseline from the paper) | `pac.bpf.c` | one | all | round robin |
| Priority, one queue | `single_queue.bpf.c` | one | newest of each message | fewest bytes left, exact |
| Priority, multi-queue | `multi_queue.bpf.c` | one per CPU | newest of each message | fewest bytes left, approximate |

## Set up on other servers

Needs one receiver (node0) and at least one sender, connected by a fast network.

1. **Push the latest code first.** A new server gets only what is on GitHub. Include new and
   renamed files: `git add -A ack-scheduler`.
2. **Install, on every node:** run `commands/install.sh`. If the kernel is older than 7.0, the
   script upgrades it and reboots. Then run it again. It needs Ubuntu 24.04 (package names).
3. **SSH from node0:** put node0's public key in `NODE0_PUBKEY` in `install.sh` before running it
   on the senders. Then log in once by hand (`ssh node1`) to accept each host key.
   `sudo` on node0 must not ask for a password.
4. **Check the settings that depend on the machine.** The first two must be right. The others are
   detected, or have a default that worked at 10 and 100 Gb/s:

   | Setting | Where | Value now | How to find it |
   |---|---|---|---|
   | Sender names | `NODES` in `run.sh` | node1 node2 node3 | |
   | Receiver address | `RECEIVER_IP` in `run.sh` | 10.10.1.1 | `ip -br addr` on node0 |
   | Same, to run by hand | `RECEIVER` in `test/Makefile` | same | |
   | Network card | `IFACE=... ./run.sh` | the card with that address | `ip -br addr` on node0 |
   | Rate limit | option `-g` | link speed | read from the interface |
   | MTU | option `-m` | MTU of the card | read from the interface |
   | Minimum RTT | option `-t` | measured in every run | to fix it: the smallest value printed in several runs of 50 rounds |
   | Alpha (Priority and PAC) | option `-a` | 1, good at 10 and at 100 Gb/s | try several, such as `-a 0.5,1,2` |
   | Beta (only PAC) | option `-b` | 1200 (KB), good at 10 and at 100 Gb/s | try several, such as `-b 800,1200,1600` |

   **`IFACE` must be the experiment network, not the one that carries your SSH login:** its queues
   are replaced during a run.
5. **Check, then run from node0:**

       grep CONFIG_NET_SCH_BPF /boot/config-$(uname -r)   # must be =y
       cd /mydata/ebpf/ack-scheduler
       ./run.sh 20 -r 5     # quick test
       ./run.sh 20 -r 50    # 60 messages at once with 3 senders
       ./run.sh 8 -r 50     # 24 messages at once

Limits: all schedulers handle at most 4096 messages at once (`MAX_MSGS`), the others are sent without scheduling. At most 128 hardware queues (`MAX_QUEUES`). `receiver.c` has no limit of its own.
The sender is built on node0 and copied, so all nodes need the same CPU type and Ubuntu version.

After a run the card must have its default queues again. If not, for example after `kill -9`:

    tc qdisc show dev IFACE                # should not list ack_...
    sudo tc qdisc del dev IFACE root       # restores the default

After `kill -9`, the schedulers also stay registered, and the next run says "Could not load the eBPF program":

    for s in ack_prio ack_empty ack_mq_prio ack_mq_empty ack_pac; do sudo bpftool struct_ops unregister name $s; done

## Results so far

### 100 Gb/s servers

4 CloudLab nodes, 64 CPUs, ConnectX-5 100 Gb/s, MTU 9000, kernel 7.0.0-56, cubic.
500 KB messages, average completion time, one run of 50 rounds for each column pair. **These are from an older
version,** before the current limiter. They must be repeated (see TODO).

| | 60 messages | Gb/s | 24 messages | Gb/s |
|---|---|---|---|---|
| TCP, no eBPF | 2032 us (7 timeouts) | 89.9 | 950 us (13 timeouts) | 74.4 |
| TCP, empty eBPF, one queue | 2148 us (1 timeout) | 87.6 | 1001 us | 77.9 |
| TCP, empty eBPF, multi-queue | 1991 us (4 timeouts) | 91.0 | 932 us (3 timeouts) | 78.3 |
| PAC | 2542 us | 76.6 | 1118 us | 72.2 |
| Priority, one queue | 1860 us | 80.8 | 951 us | 71.7 |
| **Priority, multi-queue** | **1745 us** | **83.2** | **862 us** | **74.5** |

- 60 messages: multi-queue is about 13-14% better than TCP, in many runs.
- 24 messages: about 8-10% better. With the old settings (burst 10 us) it was often only 0-3%.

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
- **A wrong message size no longer raises the average.** 100 KB messages on open connections take as long as with TCP, whether the
  schedulers expect 100 or 500 KB (4.3-4.4 ms). With the in-flight limit it was 4.2 ms with the right size and 5.8 ms with
  the wrong one. But timeouts are more frequent with the wrong size: 11 of 80 rounds, TCP 2 of 40.
- **ACKs must go before other packets of node0.** Before, held ACKs were looked at only when no other packet
  was queued. With bulk data from node0 they starved, up to 6 s: multi-queue 26.7 ms, one queue about 2 s.
- **Never hold packets that carry data.** Before, Priority treated data sent on port 9000 as an ACK, and dropped
  it when a newer ACK came. With 20 KB replies, node0 had to resend thousands of packets. Now almost none.
  The same holds for FIN and RST. A packet with data also carries an ACK, so it replaces a held ACK of its message.
- **The longest hold time depends on the link speed** (`max_hold`): 10 ms at 100 Gb/s, 50 ms at 10 Gb/s. With 10 ms
  at 10 Gb/s, 240 messages were no better than TCP, because most ACKs were released without priority.

  | 10 Gb/s, average time | 240 messages |
  |---|---|
  | TCP | 94 ms |
  | PAC | 93 ms |
  | Priority, one queue | 55 ms |
  | Priority, multi-queue, 10 ms limit (older version) | 96-100 ms |
  | Priority, multi-queue, now | 55 ms |
- **Long tests run slower because the senders run out of free ports,** not because of a scheduler. Every message opens
  a connection, and a closed one keeps its port for 60 s. Above about 14000 on a node (of 28232), the gap between
  rounds grows from 2.4 to 18 ms. The times inside a round do not change. Wait a minute between long tests.
- **One queue and multi-queue share `messages.bpf.h`,** also the decision which ACK may go (`may_go`). Before, each had
  its own code, and fixes in one were missing in the other. Since then, one queue also handles more than 64
  messages: 120 at once took 31.6 ms, before 69.6 ms, TCP 48.0 ms (older version).
- **Priority works like a cache that never evicts active messages.** A message gets one of 4096 places at its
  first ACK, and loses it only when it is complete, its connection closes, or no data arrives for 100 ms
  (`STALE_NS`). Without a free place, its ACKs are sent without scheduling.
- **Open connections behave differently.** Their window is not the one of a new connection, and it differs between
  connections (11-89 packets at 10 Gb/s). Assuming slow start up to 200 KB made them slower than TCP (32 against 22 ms).
  Now an ACK of a later message counts as many bytes as it newly acknowledges.
- **Bytes that never arrive must not count for long.** At the end of a message of another size we expect more bytes.
  In an older version, that made such messages 1.7-2.5 times slower than TCP. Now they stop counting 5 minimum RTTs after
  they were due (`LATE_RTTS`), about 0.17 ms here.
- **No loops over all messages in multi-queue.** Searching for the ACK that had waited 10 ms made dequeue slower with
  more messages: 1.1 us with 60, 3.4 us with 3000. Now held ACKs form a list, oldest first: 1.1 and 0.5 us. The check
  for broken connections looks at 64 messages at a time. Average completion times did not change.
- **Test replies during and after a message,** not only one-way messages. PAC once stalled only when node0
  replied after the sender had closed its side.

### On the 100 Gb/s servers

All of this was measured with older versions, before the current limiter.

Not repeated on the 10 Gb/s servers, where some of it is different: a single queue is no bottleneck there, PAC
is as fast as TCP, and node0's card reported no drops.

- **A single queue is a bottleneck.** Only one CPU can send at a time. Even an empty queue costs
  throughput, and so do Linux's own single queues (fq, sfq, pfifo).
- **Sending only the newest ACK helps.** It took our one-queue version from 69 to 80 Gb/s.
- **PAC is slower than TCP** because of its single queue, because it sends every ACK, and probably
  because round robin makes all messages finish late. Holding ACKs is not the reason: it is just as
  slow with a threshold so high that it never holds one.
- **One limiter, two parameters (older version):** t = alpha x minimum RTT, limit = link speed x t + beta. It
  replaced a separate rate limit and threshold, and was as fast. Now Priority uses only t, and PAC only the limit.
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
- **What the multi-queue version needs to share.** Without the count of messages that still need ACKs (now
  `active`), about half of the gain was lost. `leader` (the best message, which ignored the threshold) was not needed.
- **Without the in-flight limit, check the drops.** In that older version, the average looked almost the same without
  it, but node0's card dropped 3.7 times as many packets, and 12% of rounds had a TCP timeout instead of 2%
  (60 messages, 720 rounds each). Lowering the rate limit to 95 did not fix that. The current limiter has no
  in-flight limit either, but holds back worse messages more. So this must be tested again (see TODO).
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
- **GRO must be on** (`ethtool -k IFACE | grep generic-receive-offload`). Without it node0 sends 3
  times as many ACKs and every mode is slower: TCP 2394 us, Priority multi-queue 2556 us, PAC 17194 us.
- **The rate limit costs about 4 Gb/s** but does not change the average. Kept on purpose.
- **node0's card drops packets in bursts**, also with plain TCP. This causes 200 ms TCP timeouts,
  in random streaks. If a row shows many `timeouts`, repeat the run instead of trusting that row.
  Count drops with `ethtool -S IFACE | grep rx_discards_phy`.

Tried and dropped: initial congestion window 4 instead of 10 (worse), and closing each connection as
soon as its message is complete (senders reconnect during the round, which slows every mode).

## TODO

- [ ] **Optimized PAC** as an extra baseline: one queue per CPU and newest ACK only, but still round
      robin. Then the main difference from Priority is the order. Suggested, not decided.
- [ ] **Rare stall:** one run of 24 messages stopped with "no data for 5 seconds". It had only plain
      TCP and the two Priority versions, so PAC is not involved. Mode unknown. It did not come back
      in 31 more runs. Possible cause, now fixed: in the one-queue version, a held ACK that triggers
      nothing could be replaced by one that does, which confused the bookkeeping. Not proven: it did
      not happen in 460 test rounds. If the stall comes back: print the mode and round in that error message.
- [ ] **Timeouts of multi-queue Priority (100 Gb/s):** 5.8% of rounds with 24 messages, against 3.9% for TCP and
      2.4% for one-queue Priority (2200 rounds each). May be chance, because timeouts come in streaks.
- [ ] **Throughput (100 Gb/s):** Priority reaches 84-86 Gb/s, TCP 90-93. The rate limit explains only a part.
      The rest is lost at the end of a round (see above). Idea, not tested: when little data is left
      overall, stop holding ACKs for better messages, so that the last ones run in parallel.
- [ ] **Other traffic on the link:** done for data that node0 sends (see the results). Still open: data that
      node0 receives from others. The rate limit assumes that the whole link is ours. Test
      it while another flow uses part of the link.
- [ ] **Different message sizes:** the order assumes that all messages have `MSG_SIZE` bytes
      (`test/receiver.c`). Mixed sizes need the size of each message, for example from its first bytes.
- [x] **Repeat on other servers**, all modes in one session: done on 10 Gb/s, see the results.
- [ ] **Repeat on the 100 Gb/s servers:** much has changed since the results above. The current limiter has no
      in-flight limit, so compare not only the average, but also the throughput, `timeouts` over many rounds, and
      the drops of the card (`ethtool -S IFACE | grep rx_discards_phy`).
- [ ] **Open connections:** Priority gains only about 10% there, with timeouts (see above). Idea, not tested: also
      add data that arrives without being planned to the planned work.

## Rules we agreed on

- Test on the real card, not on virtual links.
- Always include both baselines: TCP without eBPF, and TCP with an empty eBPF queue.
- Keep the initial congestion window at 10, and keep the ACK rate limit.
- Keep the code simple: `<linux/bpf.h>` and a few local structs, no `vmlinux.h`.
