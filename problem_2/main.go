package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Println("Invalid num of args")
		os.Exit(1)
	}

	bpfObjectPath := os.Args[1]
	pidStr := os.Args[2]
	portStr := os.Args[3]

	pid, err := strconv.Atoi(pidStr)
	if err != nil {
		log.Fatalf("Invalid PID: %v", err)
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		log.Fatalf("Invalid port: %v", err)
	}
	if port < 1 || port > 65535 {
		log.Fatalf("Port out of range")
	}

	portBE := uint16(port)
	portBE = (portBE<<8)&0xff00 | (portBE>>8)&0x00ff

	spec, err := ebpf.LoadCollectionSpec(bpfObjectPath)
	if err != nil {
		log.Fatalf("Failed to load BPF spec: %v", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("Failed to load BPF collection: %v", err)
	}
	defer coll.Close()

	allowedPorts, ok := coll.Maps["allowed_ports"]
	if !ok {
		log.Fatalf("Map 'allowed_ports' not found")
	}

	pidKey := uint32(pid)
	portVal := portBE
	if err := allowedPorts.Put(pidKey, portVal); err != nil {
		log.Fatalf("Failed to update allowed_ports map: %v", err)
	}

	cgroupPath := fmt.Sprintf("/sys/fs/cgroup/my_process_%d", pid)
	if err := os.MkdirAll(cgroupPath, 0755); err != nil {
		log.Fatalf("Failed to create cgroup: %v", err)
	}

	tasksFile := cgroupPath + "/cgroup.procs"
	if err := os.WriteFile(tasksFile, []byte(pidStr), 0644); err != nil {
		log.Fatalf("Failed to add pid to cgroup: %v", err)
	}

	prog, ok := coll.Programs["filter_connect"]
	if !ok {
		log.Fatalf("Program 'filter_connect' not found")
	}

	lnk, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupInet4Connect,
		Program: prog,
	})
	if err != nil {
		log.Fatalf("Failed to attach cgroup program: %v", err)
	}
	defer lnk.Close()

	fmt.Printf("Process %d allowed to connect at:  %d\n", pid, port)

	sig := make(chan os.Signal, 1)
	wg := sync.WaitGroup{}
	wg.Add(1)

	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-sig
		fmt.Println("sig detected")
		wg.Done()
	}()

	wg.Wait()
}
