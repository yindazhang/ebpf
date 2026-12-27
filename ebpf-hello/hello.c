// User side: load the eBPF program, make some system calls, read the count.
#include <stdio.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include "hello.skel.h"

#define CALLS 5

int main(void)
{
    struct hello_bpf *skel = hello_bpf__open();

    if (!skel) {
        perror("open");
        return 1;
    }
    skel->rodata->target_pid = getpid();
    if (hello_bpf__load(skel) || hello_bpf__attach(skel)) {
        fprintf(stderr, "Could not load or attach the eBPF program (run with sudo?)\n");
        hello_bpf__destroy(skel);
        return 1;
    }

    for (int i = 0; i < CALLS; i++)
        getppid();

    // A plain memory read: no system call or map lookup needed
    unsigned long long count = skel->arena->count;

    printf("Made %d calls, eBPF counted %llu: %s\n", CALLS, count, count == CALLS ? "OK" : "MISMATCH");
    hello_bpf__destroy(skel);
    return count != CALLS;
}
