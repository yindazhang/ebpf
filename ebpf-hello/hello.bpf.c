// Kernel side: count the getppid() system calls made by hello.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

// Memory shared directly by the kernel program and user space (kernel 6.9+)
struct {
    __uint(type, 33); // BPF_MAP_TYPE_ARENA, missing from Ubuntu 24.04's headers
    __uint(map_flags, BPF_F_MMAPABLE);
    __uint(max_entries, 16); // pages
} arena SEC(".maps");

const volatile __u32 target_pid; // set by hello.c before loading
__u64 __attribute__((address_space(1))) count; // lives in the arena

SEC("tracepoint/syscalls/sys_enter_getppid")
int count_calls(void *ctx)
{
    if (bpf_get_current_pid_tgid() >> 32 == target_pid)
        count++;
    return 0;
}
