sender: sender.c ../common.h
	$(CC) -O2 -Wall $< -o $@

.PHONY: run clean
RECEIVER ?= 10.10.1.1
run: sender
	./sender $(RECEIVER)

clean:
	rm -f sender
