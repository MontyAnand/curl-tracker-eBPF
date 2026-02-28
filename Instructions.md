# Install dependencies
sudo apt update
sudo apt install clang llvm libbpf-dev linux-tools-$(uname -r) linux-tools-common bpfcc-tools

# Initialize your Go module
mkdir curl-Tracker && cd curl-Tracker
go mod init curl-Tracker
go get github.com/cilium/ebpf

# Generate vmlinux.h from your current kernel
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h


## Building the program form the code

# 1. Compile the eBPF C code into Go files
go generate

# 2. Compile the Go application
go build

# 3. Run the tracer (requires root to load eBPF into the kernel)
sudo ./curl-Tracker