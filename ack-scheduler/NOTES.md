# Notes: progress, setup on other servers, TODO

Last updated: 2026-12-29. How the schedulers work and how to read the output: [README.md](README.md).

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
4. **Change the settings that depend on the machine:**

   | Setting | Where | Value now | How to find it |
   |---|---|---|---|
   | Sender names | `NODES` in `run.sh` | node1 node2 node3 | |
   | Receiver address | `RECEIVER_IP` in `run.sh` | 10.10.1.1 | `ip -br addr` on node0 |
   | Network card | `IFACE` in `run.sh` | enp65s0f0np0 | the card with that address |
   | Same two, to run by hand | `receiver/Makefile`, `sender/Makefile` | same | |
   | Rate limit | option `-g` | link speed | read from the interface |
   | MTU | option `-m` | 9000 | `ip link show IFACE` |
   | RTT when idle | `BASE_RTT_NS` in `pac.bpf.c` | 50000 (50 us) | `ping` between the nodes |
   | Minimum RTT | option `-t` | measured (26-36 us) | smallest value printed in several runs of 50 rounds |
   | Alpha and beta | options `-a`, `-b` | 1, 1200 (KB) | try several, such as `-a 0.5,1,2 -b 800,1200,1600` |

   **`IFACE` must be the experiment network, not the one that carries your SSH login:** its queues
   are replaced during a run.
5. **Check, then run from node0:**

       grep CONFIG_NET_SCH_BPF /boot/config-$(uname -r)   # must be =y
       cd /mydata/ebpf/ack-scheduler
       ./run.sh 20 -r 5     # quick test
       ./run.sh 20 -r 50    # 60 messages at once with 3 senders
       ./run.sh 8 -r 50     # 24 messages at once

Limits: at most 64 messages at once in total (`MAX_CONNS`), and 128 hardware queues (`MAX_QUEUES`).
The sender is built on node0 and copied, so all nodes need the same CPU type and Ubuntu version.

After a run the card must have its default queues again. If not, for example after `kill -9`:

    tc qdisc show dev IFACE                # should not list ack_...
    sudo tc qdisc del dev IFACE root       # restores the default

## Results so far

4 CloudLab nodes, 64 CPUs, ConnectX-5 100 Gb/s, MTU 9000, kernel 7.0.0-56, cubic.
500 KB messages, average completion time, one run of 50 rounds for each column pair:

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

## What we learned

- **A single queue is a bottleneck.** Only one CPU can send at a time. Even an empty queue costs
  throughput, and so do Linux's own single queues (fq, sfq, pfifo).
- **Sending only the newest ACK helps.** It took our one-queue version from 69 to 80 Gb/s.
- **PAC is slower than TCP** because of its single queue, because it sends every ACK, and probably
  because round robin makes all messages finish late. Holding ACKs is not the reason: it is just as
  slow with a threshold so high that it never holds one.
- **One limiter, two parameters:** t = alpha x minimum RTT, limit = link speed x t + beta. It replaces
  the separate rate limit and threshold, and is as fast as they were.
- **Use the minimum RTT** (26-36 us here with 50 rounds), not the median: with all connections opening
  at once, the median includes queueing and changes from run to run (57-84 us).
- **Alpha 1, beta 1200 KB:** t of about 30 us and a limit of about 1600 KB. Smaller limits leave the link
  idle at times (at t = 31 us, beta 800 is 2-4% slower). t = 60 us with the same limit is equally good.
  t = 10 us is worse, because timers are never exact and unused time is lost. The card itself can
  buffer only 262 KB (`dcb buffer show dev IFACE`).
- **Checking in-flight bytes only every t** (token bucket refilled every 10-80 us) works too, but needs
  a larger limit, because new room is used only at the next refill. No faster, no simpler.
- **Either limit is enough to hold ACKs.** Without both parts of the limiter, Priority is no better
  than TCP.
- **What the multi-queue version needs to share.** `leader` (the best message, which ignored the
  threshold) was not needed and is removed. The others are: without `waiting`, about half of the
  gain is lost. Without `in_flight` and the threshold, the average looks almost the same, but node0's
  card drops 3.7 times as many packets, and 12% of rounds have a TCP timeout instead of 2%
  (60 messages, 720 rounds each). Lowering the rate limit to 95 does not fix that.
- **Waiting for a better message:** an ACK used to sleep for (better ACKs x its own bytes), often past
  the moment when the planned work of the link ran out. Now it sleeps for (better ACKs x 4 x MTU,
  `ACK_PACKETS`), but at most until then. All rules took turns in every round, 240 rounds each:

  | Wait | 60 messages | 24 messages |
  |---|---|---|
  | Old: own bytes, no bound | 1731 us | 816 us |
  | Bound only | 1712 us | 820 us |
  | 4 x MTU per better ACK, with bound (now) | 1708 us | 816 us |
  | 140 KB per better ACK, with bound | 1714 us | 818 us |

  So the bound helps a little with 60 messages (about 1%), and the size does not matter.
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
- [ ] **Timeouts of multi-queue Priority:** 5.8% of rounds with 24 messages, against 3.9% for TCP and
      2.4% for one-queue Priority (2200 rounds each). May be chance, because timeouts come in streaks.
- [ ] **Throughput:** Priority reaches 84-86 Gb/s, TCP 90-93. The rate limit explains only a part.
      The rest is lost at the end of a round (see above). Idea, not tested: when little data is left
      overall, stop holding ACKs for better messages, so that the last ones run in parallel.
- [ ] **Other traffic on the link:** the rate limit assumes that the whole link is ours. Test
      it while another flow uses part of the link.
- [ ] **Different message sizes:** the order assumes that all messages have `MSG_SIZE` bytes
      (`common.h`). Mixed sizes need the size of each message, for example from its first bytes.
- [ ] **Repeat on other servers**, all modes in one session, to see if the results hold.

## Rules we agreed on

- Test on the real card, not on virtual links.
- Always include both baselines: TCP without eBPF, and TCP with an empty eBPF queue.
- Keep the initial congestion window at 10, and keep the ACK rate limit.
- Keep the code simple: `<linux/bpf.h>` and a few local structs, no `vmlinux.h`.
