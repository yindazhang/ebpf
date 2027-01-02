RECEIVER ?= 10.10.1.1
# The network card with that address
IFACE ?= $(shell ip -o -4 addr show | awk -v ip=$(RECEIVER) '{ sub("/.*", "", $$4); if ($$4 == ip) print $$2 }')

all: ../build/sender ../build/receiver

# The sender contains Thrift (libthrift.a), so that the other nodes need nothing
../build/sender: sender.cc ../build/gen/Message.o counters.h
	$(CXX) -O2 -Wall -pthread $(filter-out %.h,$^) -o $@ -l:libthrift.a

../build/receiver: ../build/receiver.o ../build/server.o ../build/gen/Message.o
	$(CXX) -pthread $^ -o $@ -lbpf -lthrift

../build/receiver.o: receiver.c server.h counters.h ../ebpf/ack_sched.h ../build/ack_sched.skel.h
	$(CC) -O2 -Wall -c $< -o $@

../build/server.o: server.cc server.h counters.h ../build/gen/Message.o
	$(CXX) -std=c++20 -O2 -Wall -c $< -o $@

# Thrift generates the code of the service
../build/gen/Message.o: message.thrift
	mkdir -p $(@D)
	thrift --gen cpp:no_skeleton -out $(@D) $<
	$(CXX) -O2 -c $(@D)/Message.cpp -o $@

# Always ask the other Makefile, which knows if the schedulers have changed
../build/ack_sched.skel.h: FORCE
	@$(MAKE) -s -C ../ebpf
FORCE:

../build:
	mkdir -p $@

# Test each file in ebpf/ alone, as a normal program. This needs no kernel, no network and no sudo.
UNITS := $(patsubst unit/%.c,%,$(wildcard unit/*.c))

check: $(addprefix check-,$(UNITS))

check-%: ../build/unit/%
	@$< && echo "$*: ok"

../build/unit/%: unit/%.c unit/fake.h $(wildcard ../ebpf/*.bpf.*)
	@mkdir -p $(@D)
	@$(CC) -O2 -Wall -Wno-attributes -Wno-unused -fno-strict-aliasing -pthread -I/usr/include/$(shell uname -m)-linux-gnu $< -o $@

.PRECIOUS: ../build/unit/%
.PHONY: all check run-sender run-receiver clean FORCE
# On each sender, and on the receiver: COUNT is the number of messages at once
run-sender: COUNT ?= 20
run-sender: ../build/sender
	../build/sender $(RECEIVER) $(COUNT)

run-receiver: COUNT ?= 60
run-receiver: ../build/receiver
	sudo ../build/receiver -n $(COUNT) $(IFACE)

clean:
	rm -rf ../build
