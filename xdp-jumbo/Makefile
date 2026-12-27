CLANG ?= clang-20
IFACE ?= enp65s0f0np0
SECONDS ?= 20
# The -I path is where Ubuntu keeps <asm/types.h>, which <linux/bpf.h> needs
BPF_CFLAGS := -g -O2 -Wall -target bpf -mcpu=v4 -I/usr/include/$(shell uname -m)-linux-gnu

xdp_jumbo: xdp_jumbo.c xdp_jumbo.skel.h
	$(CC) -O2 -Wall $< -o $@ -lbpf

xdp_jumbo.skel.h: xdp_jumbo.bpf.o
	bpftool gen skeleton $< name xdp_jumbo_bpf > $@

xdp_jumbo.bpf.o: xdp_jumbo.bpf.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

.PHONY: run clean
# A real interface; send it TCP traffic from another node meanwhile
run: xdp_jumbo
	sudo ./xdp_jumbo $(IFACE) $(SECONDS)

clean:
	rm -f xdp_jumbo xdp_jumbo.skel.h xdp_jumbo.bpf.o

.DELETE_ON_ERROR:
