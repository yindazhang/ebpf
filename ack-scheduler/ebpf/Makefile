# Builds ack_sched.skel.h, which contains all schedulers. Programs that use them include ack_sched.h.
CLANG ?= clang-20
# The -I path is where Ubuntu keeps <asm/types.h>, which <linux/bpf.h> needs
BPF_CFLAGS := -g -O2 -Wall -target bpf -mcpu=v4 -D__TARGET_ARCH_x86 \
	-I/usr/include/$(shell uname -m)-linux-gnu

ack_sched.skel.h: ack_sched.bpf.o
	bpftool gen skeleton $< name ack_sched_bpf > $@

# Link all schedulers into one object
ack_sched.bpf.o: single_queue.bpf.o multi_queue.bpf.o pac.bpf.o
	bpftool gen object $@ $^

%.bpf.o: %.bpf.c common.bpf.h messages.bpf.h one_queue.bpf.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

.PHONY: clean
clean:
	rm -f ack_sched.skel.h *.bpf.o

.DELETE_ON_ERROR:
