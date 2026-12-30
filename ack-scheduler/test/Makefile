RECEIVER ?= 10.10.1.1
# The network card with that address
IFACE ?= $(shell ip -o -4 addr show | awk -v ip=$(RECEIVER) '{ sub("/.*", "", $$4); if ($$4 == ip) print $$2 }')

all: sender receiver

sender: sender.c
	$(CC) -O2 -Wall -pthread $< -o $@

receiver: receiver.c ../ebpf/ack_sched.h ../ebpf/ack_sched.skel.h
	$(CC) -O2 -Wall $< -o $@ -lbpf

# Always ask the other Makefile, which knows if the schedulers have changed
../ebpf/ack_sched.skel.h: FORCE
	@$(MAKE) -s -C ../ebpf
FORCE:

.PHONY: all run-sender run-receiver clean FORCE
# On each sender, and on the receiver: COUNT is the number of messages at once
run-sender: COUNT ?= 20
run-sender: sender
	./sender $(RECEIVER) $(COUNT)

run-receiver: COUNT ?= 60
run-receiver: receiver
	sudo ./receiver -n $(COUNT) $(IFACE)

clean:
	rm -f sender receiver
	$(MAKE) -C ../ebpf clean
