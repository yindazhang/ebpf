# Notes: progress, setup on other servers, TODO

Last updated: 2026-12-27. How the schedulers work and how to read the output: [README.md](README.md).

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
   | Link speed | option `-g` | 100 (Gb/s) | `ethtool IFACE` |
   | MTU | option `-m` | 9000 | `ip link show IFACE` |
   | RTT when idle | `BASE_RTT_NS` in `pac.bpf.c` | 50000 (50 us) | `ping` between the nodes |
   | Thresholds | option `-t` | 1500,3000 (KB) | above link speed x RTT |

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
500 KB messages, threshold 3000 KB, average completion time:

| | 60 messages | Gb/s | 24 messages |
|---|---|---|---|
| TCP, no eBPF | 2010 us | 90.2 | 921 us |
| TCP, empty eBPF, one queue | 2128 us | 87.1 | about 1000 us |
| PAC | 2551 us | 77.4 | 1152 us |
| Priority, one queue | 1810 us | 83.9 | 962 us |
| **Priority, multi-queue** | **1728 us** | **84.1** | **916 us** |

60 messages: one run of 50 rounds. 24 messages: mean of three runs of 40 rounds, except the
empty queue, which is from a separate run.

- 60 messages: multi-queue is about 14% better than TCP, in several runs.
- 24 messages: only 0-3% better than TCP. An earlier 9% was one lucky run.

## What we learned

- **A single queue is a bottleneck.** Only one CPU can send at a time. Even an empty queue costs
  throughput, and so do Linux's own single queues (fq, sfq, pfifo).
- **Sending only the newest ACK helps.** It took our one-queue version from 69 to 80 Gb/s.
- **PAC is slower than TCP** because of its single queue, because it sends every ACK, and probably
  because round robin makes all messages finish late. Holding ACKs is not the reason: it is just as
  slow with a threshold so high that it never holds one.
- **The threshold hardly matters** for Priority either, from 2000 KB up. 1000 KB is worse.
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
      in 31 more runs. First step: print the mode and round in that error message.
- [ ] **Timeouts of multi-queue Priority:** 5.8% of rounds with 24 messages, against 3.9% for TCP and
      2.4% for one-queue Priority (2200 rounds each). May be chance, because timeouts come in streaks.
- [ ] **Throughput:** Priority reaches 84-86 Gb/s, TCP 90-93. The rate limit explains only a part.
- [ ] **Different message sizes:** the order assumes that all messages have `MSG_SIZE` bytes
      (`common.h`). Mixed sizes need the size of each message, for example from its first bytes.
- [ ] **Repeat on other servers**, all modes in one session, to see if the results hold.

## Rules we agreed on

- Test on the real card, not on virtual links.
- Always include both baselines: TCP without eBPF, and TCP with an empty eBPF queue.
- Keep the initial congestion window at 10, and keep the ACK rate limit.
- Keep the code simple: `<linux/bpf.h>` and a few local structs, no `vmlinux.h`.
