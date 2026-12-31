# Builds ../build/ack_sched.skel.h, which contains the schedulers. Programs that use them include ack_sched.h.
CLANG ?= clang-20
# The -I path is where Ubuntu keeps <asm/types.h>, which <linux/bpf.h> needs
BPF_CFLAGS := -g -O2 -Wall -target bpf -mcpu=v4 -D__TARGET_ARCH_x86 \
	-I/usr/include/$(shell uname -m)-linux-gnu

../build/ack_sched.skel.h: ../build/ack_sched.bpf.o
	bpftool gen skeleton $< name ack_sched_bpf > $@

../build/ack_sched.bpf.o: ack_sched.bpf.c $(wildcard *.bpf.h) | ../build
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

../build:
	mkdir -p $@

.PHONY: clean
clean:
	rm -rf ../build

.DELETE_ON_ERROR:
