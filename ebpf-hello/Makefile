CLANG ?= clang-20
# The -I path is where Ubuntu keeps <asm/types.h>, which <linux/bpf.h> needs
BPF_CFLAGS := -g -O2 -Wall -target bpf -mcpu=v4 -I/usr/include/$(shell uname -m)-linux-gnu

hello: hello.c hello.skel.h
	$(CC) -O2 -Wall $< -o $@ -lbpf

hello.skel.h: hello.bpf.o
	bpftool gen skeleton $< name hello_bpf > $@

hello.bpf.o: hello.bpf.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

.PHONY: run clean
run: hello
	sudo ./hello

clean:
	rm -f hello hello.skel.h hello.bpf.o

.DELETE_ON_ERROR:
