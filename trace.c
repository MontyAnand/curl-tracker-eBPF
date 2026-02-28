//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define MAX_FILENAME_LEN 64

// The structure of the event we will send to user-space
struct event {
    u32 pid;
    u8 filename[MAX_FILENAME_LEN];
};

// Define our Ring Buffer map
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); // 16 MB buffer
} events SEC(".maps");

// Simplified struct for the execve tracepoint arguments
struct execve_args {
    u64 pad;
    int __syscall_nr;
    const char *filename;
};

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct execve_args *ctx) {
    struct event *e;

    // Reserve space in the ring buffer
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0; // Drop the event if the buffer is full
    }

    // Get the Process ID (PID)
    e->pid = bpf_get_current_pid_tgid() >> 32;

    // Read the filename being executed from user-space memory safely
    bpf_probe_read_user_str(&e->filename, sizeof(e->filename), ctx->filename);

    // Submit the event to our Go program
    bpf_ringbuf_submit(e, 0);

    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";