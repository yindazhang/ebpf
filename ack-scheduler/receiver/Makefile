CLANG ?= clang-20
IFACE ?= enp65s0f0np0
# The -I path is where Ubuntu keeps <asm/types.h>, which <linux/bpf.h> needs
BPF_CFLAGS := -g -O2 -Wall -target bpf -mcpu=v4 -D__TARGET_ARCH_x86 \
	-I/usr/include/$(shell uname -m)-linux-gnu

receiver: receiver.c ack_sched.skel.h ../common.h
	$(CC) -O2 -Wall $< -o $@ -lbpf

ack_sched.skel.h: ack_sched.bpf.o
	bpftool gen skeleton $< name ack_sched_bpf > $@

ack_sched.bpf.o: ack_sched.bpf.c ../common.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

.PHONY: run clean
run: receiver
	sudo ./receiver $(IFACE)

clean:
	rm -f receiver ack_sched.skel.h ack_sched.bpf.o

.DELETE_ON_ERROR:
