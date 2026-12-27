CLANG ?= clang-20
IFACE ?= enp65s0f0np0
COUNT ?= 60
# The -I path is where Ubuntu keeps <asm/types.h>, which <linux/bpf.h> needs
BPF_CFLAGS := -g -O2 -Wall -target bpf -mcpu=v4 -D__TARGET_ARCH_x86 \
	-I/usr/include/$(shell uname -m)-linux-gnu

receiver: receiver.c ack_sched.skel.h ../common.h
	$(CC) -O2 -Wall $< -o $@ -lbpf

ack_sched.skel.h: ack_sched.bpf.o
	bpftool gen skeleton $< name ack_sched_bpf > $@

# Link all schedulers into one object
ack_sched.bpf.o: single_queue.bpf.o multi_queue.bpf.o pac.bpf.o
	bpftool gen object $@ $^

%.bpf.o: %.bpf.c common.bpf.h one_queue.bpf.h ../common.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

.PHONY: run clean
run: receiver
	sudo ./receiver -n $(COUNT) $(IFACE)

clean:
	rm -f receiver ack_sched.skel.h *.bpf.o

.DELETE_ON_ERROR:
