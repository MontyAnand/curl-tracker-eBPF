# eBPF Exploration & Tracing Guide 🐧

A comprehensive guide to understanding eBPF CO-RE, memory maps, and building a custom system tracer on Ubuntu 24.

---

## 1. eBPF CO-RE (Compile Once – Run Everywhere)
CO-RE is the modern standard for eBPF development. It solves the problem of shifting Linux kernel data structures across different kernel versions without requiring heavy on-the-fly compilation in production.



**How it works:**
* **BTF (BPF Type Format):** A compressed metadata format describing kernel data layouts.
* **Clang/LLVM:** Compiles the eBPF C code and records "relocations" for memory offsets.
* **libbpf (or Go cilium/ebpf):** The loader that intercepts the program, compares compiled BTF with live kernel BTF, and mathematically patches memory offsets before running.

---

## 2. eBPF Data Structures (Maps)
eBPF programs are event-driven and temporary. To store state and communicate with user-space, they use **Maps**.



1. **Hash Maps (`BPF_MAP_TYPE_HASH`):** General-purpose key-value stores (e.g., tracking network connections).
2. **Array Maps (`BPF_MAP_TYPE_ARRAY`):** High-speed, pre-allocated memory using integer indexes.
3. **Ring Buffers (`BPF_MAP_TYPE_RINGBUF`):** Multi-producer, single-consumer queues for streaming events to user-space.
   
4. **LRU Maps (`BPF_MAP_TYPE_LRU_HASH`):** Hash maps that automatically evict the oldest entries when full.
5. **Program Arrays (`BPF_MAP_TYPE_PROG_ARRAY`):** Arrays holding file descriptors to other eBPF programs for "tail calls."

---

## 3. Project: Tracing `curl` via `execve`
This project hooks into the `sys_enter_execve` tracepoint to detect when a command is executed and streams it to a Go application.

