sender: sender.c ../common.h
	$(CC) -O2 -Wall -pthread $< -o $@

.PHONY: run clean
RECEIVER ?= 10.10.1.1
COUNT ?= 20
run: sender
	./sender $(RECEIVER) $(COUNT)

clean:
	rm -f sender
