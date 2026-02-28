**1. The Setup & Headers**

```
//go:build ignore

```

This isn't C code; it's a directive for Go. It tells the Go compiler, "Hey, don't try to compile this file as Go code." Our //go:generate command in the main.go file handles compiling this using the bpf2go tool instead.


```

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

```

**"vmlinux.h"**: This is the massive, generated header file containing every single data structure used by your specific Linux kernel. This is what makes CO-RE possible.

**bpf_helpers.h**: Gives us access to built-in eBPF helper functions like getting the PID or time.

**bpf_core_read.h**: Provides the CO-RE specific macros for safely reading kernel memory


```
#define MAX_FILENAME_LEN 64
```

We define a hard limit for our string. The eBPF verifier hates uncertainty—it needs to know exactly how much memory your program will use at compile time.


**2. Defining Our Data Structures**


```

struct event {
    u32 pid;
    u8 filename[MAX_FILENAME_LEN];
};

```


This defines the exact shape of the data "package" we are going to send from the kernel up to our Go program. It holds an unsigned 32-bit integer for the Process ID and a byte array for the command's filename.


3. Creating the Map


```

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); // 16 MB buffer
} events SEC(".maps");


```

This is where we declare our Ring Buffer map.

**type**: Tells the kernel we want a Ring Buffer.

**max_entries**: Sets the size. 1 << 24 is bitwise math for 16 Megabytes.

**SEC(".maps")**: This is a "section definition." It tells the eBPF loader (our Go app) to intercept this block and ask the kernel to create a map before loading the rest of the program.


**4. The Tracepoint Context**

```

struct execve_args {
    u64 pad;
    int __syscall_nr;
    const char *filename;
};

```

When a tracepoint fires, the kernel passes a block of data (the context) to your eBPF program. This struct maps out that data so we can read it. We care specifically about the filename pointer.


**5. The Main Event Loop**

```

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct execve_args *ctx) {

```


**SEC(...):** Another section definition! This tells the loader exactly where in the kernel this function should be attached.

**ctx**: This is the pointer to the context data (defined just above) that the kernel hands us.


```

struct event *e;
e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
if (!e) {
    return 0; 
}

```


**bpf_ringbuf_reserve**: We ask the kernel to block off a chunk of space in our Ring Buffer exactly the size of our event struct.

if (!e): Crucial step. If the buffer is full, it returns NULL. The eBPF verifier will aggressively reject your code if you try to use a pointer without checking if it's NULL first. If it's full, we simply drop the event and return 0.

```

e->pid = bpf_get_current_pid_tgid() >> 32;

```

We grab the ID of the process making the system call. The helper function bpf_get_current_pid_tgid() returns a 64-bit number containing both the Thread Group ID (top 32 bits) and the Process ID (bottom 32 bits). We use >> 32 to shift the bits and isolate just the PID.

```

bpf_probe_read_user_str(&e->filename, sizeof(e->filename), ctx->filename);

```

This is where the magic happens. The ctx->filename is a memory pointer living in user-space memory, but our eBPF program is running in kernel-space. We cannot just read it directly (that would cause a page fault and crash). bpf_probe_read_user_str is a special helper that safely copies the string across that boundary into our event struct.

```

bpf_ringbuf_submit(e, 0);
    return 0;
}

```

We tell the kernel, "I'm done filling out this event, send it!" and then return 0 to end the execution of our eBPF program for this specific syscall.


**6. The License**

```

char LICENSE[] SEC("license") = "Dual BSD/GPL";

```

The Linux kernel is licensed under the GPL. Many powerful eBPF helper functions (like the ones we used to read memory) are restricted. If you don't declare a GPL-compatible license here, the kernel verifier will flat-out refuse to load your program.
