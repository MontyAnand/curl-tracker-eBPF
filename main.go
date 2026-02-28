package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// This magical comment tells Go to compile the C code using cilium/ebpf
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go bpf trace.c

// This must match the struct defined in trace.c
type Event struct {
	PID      uint32
	Filename [64]byte
}

func main() {
	// Remove resource limits so eBPF can lock kernel memory
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("Removing memlock:", err)
	}

	// Load pre-compiled eBPF programs and maps into the kernel
	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("Loading objects: %v", err)
	}
	defer objs.Close()

	// Attach our eBPF program to the sys_enter_execve tracepoint
	tp, err := link.Tracepoint("syscalls", "sys_enter_execve", objs.TraceExecve, nil)
	if err != nil {
		log.Fatalf("Opening tracepoint: %v", err)
	}
	defer tp.Close()

	// Open a reader for the Ring Buffer
	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("Opening ringbuf reader: %v", err)
	}
	defer rd.Close()

	log.Println("🚀 Tracer loaded! Waiting for events... Try running 'curl' in another terminal.")

	// Setup graceful shutdown
	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stopper
		log.Println("\nExiting...")
		rd.Close()
	}()

	// Loop and read events from the kernel
	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			log.Printf("Reading from ringbuf: %s", err)
			continue
		}

		// Parse the raw byte data into our Event struct
		var event Event
		if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &event); err != nil {
			log.Printf("Parsing event: %s", err)
			continue
		}

		// Convert the C character array to a Go string
		filename := string(bytes.TrimRight(event.Filename[:], "\x00"))

		// Filter for our target command
		if strings.Contains(filename, "curl") {
			log.Printf("🔥 Detected 'curl'! PID: %d, Path: %s\n", event.PID, filename)
		}
	}
}