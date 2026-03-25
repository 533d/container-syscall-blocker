package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// LSMEvent structure for LSM hook events
// Must match the BPF C event structure exactly
type LSMEvent struct {
	Pid         uint32
	Tgid        uint32
	SyscallNr   uint32    // Reserved/padding field (must match BPF struct)
	CgroupId    uint64
	Timestamp   uint64
	ContainerId [128]byte
	Blocked     uint32
	Operation   [32]byte
}

// Config holds the runtime configuration
type Config struct {
	ContainerID    string
	SyscallList    []uint32
	CgroupV2Path   string
}

// resolveContainerID attempts to resolve a container name/short ID to the full container ID
// using Docker CLI
func resolveContainerID(nameOrID string) string {
	// If it already looks like a full container ID (64 hex chars), use it
	if len(nameOrID) == 64 && isHexString(nameOrID) {
		return nameOrID
	}

	// Try to get the full ID from Docker
	cmd := exec.Command("docker", "inspect", "-f", "{{.Id}}", nameOrID)
	output, err := cmd.Output()
	if err != nil {
		// Docker not available or container not found, return original
		return nameOrID
	}

	fullID := strings.TrimSpace(string(output))
	if fullID != "" {
		log.Printf("Resolved container '%s' to ID: %s", nameOrID, fullID[:12])
		return fullID
	}

	return nameOrID
}

// isHexString checks if a string contains only hex characters
func isHexString(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func main() {
	var config Config

	// Parse command line flags
	flag.StringVar(&config.ContainerID, "container", "", "Target container ID or name (will try to resolve via Docker)")
	flag.StringVar(&config.CgroupV2Path, "cgroup", "", "Cgroup v2 path for the target container (optional, will auto-detect)")
	syscalls := flag.String("syscalls", "", "Comma-separated list of syscall numbers to block")
	flag.Parse()

	// Validate input
	if config.ContainerID == "" {
		log.Fatalf("Container ID is required. Use -container flag")
	}

	// Resolve container name to full ID if needed
	config.ContainerID = resolveContainerID(config.ContainerID)

	// Auto-detect cgroup path if not provided
	if config.CgroupV2Path == "" {
		// Try multiple cgroup path patterns
		patterns := []string{
			// Direct path by container ID
			fmt.Sprintf("/sys/fs/cgroup/%s", config.ContainerID),
			// Docker with systemd
			fmt.Sprintf("/sys/fs/cgroup/system.slice/docker-%s.scope", config.ContainerID),
			// Docker without systemd
			fmt.Sprintf("/sys/fs/cgroup/docker/%s", config.ContainerID),
			// Containerd with systemd
			fmt.Sprintf("/sys/fs/cgroup/system.slice/containerd-%s.scope", config.ContainerID),
			// Podman
			fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%%s.slice/user@%%s.service/user.slice/libpod-%s.scope", config.ContainerID),
		}

		// Try to find which path exists
		for _, path := range patterns {
			if _, err := os.Stat(path); err == nil {
				config.CgroupV2Path = path
				log.Printf("Auto-detected cgroup path: %s", config.CgroupV2Path)
				break
			}
		}

		if config.CgroupV2Path == "" {
			log.Printf("Warning: Could not auto-detect cgroup path, using default")
			config.CgroupV2Path = fmt.Sprintf("/sys/fs/cgroup/%s", config.ContainerID)
		}
	}

	if *syscalls == "" {
		log.Fatalf("Syscall list is required. Use -syscalls flag (e.g., -syscalls 1,2,3)")
	}

	// Parse syscall list
	syscallStrings := strings.Split(*syscalls, ",")
	for _, s := range syscallStrings {
		syscallNum, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
		if err != nil {
			log.Fatalf("Invalid syscall number: %s", s)
		}
		config.SyscallList = append(config.SyscallList, uint32(syscallNum))
	}

	// Log configuration
	log.Println("=" + strings.Repeat("=", 60))
	log.Println("eBPF LSM Security Prototype - Starting")
	log.Println("=" + strings.Repeat("=", 60))
	log.Printf("Target Container: %s", config.ContainerID)
	log.Printf("Cgroup Path: %s", config.CgroupV2Path)
	log.Printf("Blocked Syscalls: %v", config.SyscallList)
	log.Printf("LSM Hooks: file_open, inode_create, socket_create, bprm_check_security")

	// Check if BPF LSM is enabled
	checkBPFLSM()

	// Remove resource limits for eBPF
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("Failed to remove memlock limit: %v", err)
	}

	// Get cgroup ID
	cgroupID, err := getCgroupID(config.CgroupV2Path)
	if err != nil {
		log.Fatalf("Failed to get cgroup ID: %v", err)
	}
	log.Printf("Cgroup ID: %d", cgroupID)

	// Load eBPF objects
	var objs lsmObjects
	if err := loadLsmObjects(&objs, nil); err != nil {
		log.Fatalf("Failed to load LSM eBPF objects: %v\nMake sure your kernel supports BPF LSM and it's enabled (CONFIG_BPF_LSM=y)", err)
	}
	defer objs.Close()

	// Set target container info
	var containerInfo lsmContainerInfo
	// Copy string to int8 array
	for i, b := range []byte(config.ContainerID) {
		if i >= len(containerInfo.ContainerId) {
			break
		}
		containerInfo.ContainerId[i] = int8(b)
	}
	containerInfo.CgroupId = uint64(cgroupID)

	key := uint32(0)
	if err := objs.TargetContainer.Update(key, containerInfo, ebpf.UpdateAny); err != nil {
		log.Fatalf("Failed to update target container map: %v", err)
	}

	// Set block list
	var blockList lsmSyscallBlockList
	if len(config.SyscallList) > 64 {
		log.Fatalf("Too many syscalls to block. Max is %d", 64)
	}
	for i, syscallNum := range config.SyscallList {
		blockList.Syscalls[i] = syscallNum
	}
	blockList.Count = uint32(len(config.SyscallList))

	if err := objs.BlockList.Update(key, blockList, ebpf.UpdateAny); err != nil {
		log.Fatalf("Failed to update block list map: %v", err)
	}

	// Attach LSM hooks
	log.Println("Attaching LSM hooks...")

	// Attach file_open hook
	fileOpenLink, err := link.AttachLSM(link.LSMOptions{
		Program: objs.LsmFileOpen,
	})
	if err != nil {
		log.Printf("Warning: Failed to attach file_open LSM hook: %v", err)
	} else {
		log.Println("✓ Attached file_open LSM hook")
		defer fileOpenLink.Close()
	}

	// Attach inode_create hook
	inodeCreateLink, err := link.AttachLSM(link.LSMOptions{
		Program: objs.LsmInodeCreate,
	})
	if err != nil {
		log.Printf("Warning: Failed to attach inode_create LSM hook: %v", err)
	} else {
		log.Println("✓ Attached inode_create LSM hook")
		defer inodeCreateLink.Close()
	}

	// Attach socket_create hook
	socketCreateLink, err := link.AttachLSM(link.LSMOptions{
		Program: objs.LsmSocketCreate,
	})
	if err != nil {
		log.Printf("Warning: Failed to attach socket_create LSM hook: %v", err)
	} else {
		log.Println("✓ Attached socket_create LSM hook")
		defer socketCreateLink.Close()
	}

	// Attach bprm_check_security hook (execve)
	bprmCheckLink, err := link.AttachLSM(link.LSMOptions{
		Program: objs.LsmBprmCheckSecurity,
	})
	if err != nil {
		log.Printf("Warning: Failed to attach bprm_check_security LSM hook: %v", err)
	} else {
		log.Println("✓ Attached bprm_check_security LSM hook")
		defer bprmCheckLink.Close()
	}

	log.Println("=" + strings.Repeat("=", 60))
	log.Println("eBPF LSM Security Module loaded successfully!")
	log.Println("Monitoring for blocked operations...")
	log.Println("Press Ctrl+C to stop")
	log.Println("=" + strings.Repeat("=", 60))

	// Read events from ring buffer
	reader, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("Failed to create ring buffer reader: %v", err)
	}
	defer reader.Close()

	// Setup signal handling
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	// Event processing loop
	go func() {
		for {
			record, err := reader.Read()
			if err != nil {
				if err == ringbuf.ErrClosed {
					return
				}
				log.Printf("Failed to read from ring buffer: %v", err)
				continue
			}

			// Parse event
			var event LSMEvent
			if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &event); err != nil {
				log.Printf("Failed to parse event: %v", err)
				continue
			}

			// Format and log event
			containerID := string(event.ContainerId[:])
			containerID = string(bytes.Trim([]byte(containerID), "\x00"))
			
			operation := string(event.Operation[:])
			operation = string(bytes.Trim([]byte(operation), "\x00"))

			status := "ALLOWED"
			if event.Blocked == 1 {
				status = "BLOCKED"
			}

			log.Printf("[%s] PID=%d Operation=%s Container=%s Cgroup=%d",
				status, event.Pid, operation, containerID, event.CgroupId)
		}
	}()

	// Wait for signal
	<-sigChan
	log.Println("\nShutting down...")
}

// checkBPFLSM checks if BPF LSM is enabled
func checkBPFLSM() {
	// Check if BPF LSM is enabled in the kernel
	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		log.Println("Warning: Cannot check LSM status:", err)
		return
	}

	lsmList := string(data)
	log.Printf("Active LSMs: %s", lsmList)

	if !strings.Contains(lsmList, "bpf") {
		log.Println("⚠️  WARNING: BPF LSM is not active!")
		log.Println("To enable BPF LSM, add 'bpf' to the LSM list:")
		log.Println("  1. Edit /etc/default/grub")
		log.Println("  2. Add 'lsm=bpf' or 'lsm=lockdown,yama,bpf' to GRUB_CMDLINE_LINUX_DEFAULT")
		log.Println("  3. Run: sudo update-grub && sudo reboot")
		log.Println("")
		log.Println("Attempting to load anyway...")
	} else {
		log.Println("✓ BPF LSM is active")
	}
}

// getCgroupID retrieves the cgroup ID from a cgroup path
// It tries multiple common cgroup path patterns if the direct path fails
func getCgroupID(cgroupPath string) (uint64, error) {
	// Try the provided path first
	cgroupID, err := tryGetCgroupID(cgroupPath)
	if err == nil {
		return cgroupID, nil
	}

	// Extract container ID from the path (whether it's a full path or just a name)
	containerID := filepath.Base(cgroupPath)
	if containerID == "" || containerID == "/" {
		return 0, fmt.Errorf("could not extract container ID from path: %s", cgroupPath)
	}

	// Common Docker cgroup path patterns to try
	patterns := []string{
		// Docker with systemd (most common on modern Linux distros)
		fmt.Sprintf("/sys/fs/cgroup/system.slice/docker-%s.scope", containerID),
		// Docker without systemd
		fmt.Sprintf("/sys/fs/cgroup/docker/%s", containerID),
		// Containerd with systemd
		fmt.Sprintf("/sys/fs/cgroup/system.slice/containerd-%s.scope", containerID),
		// Podman
		fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%%s.slice/user@%%s.service/user.slice/libpod-%s.scope", containerID),
	}

	for _, path := range patterns {
		log.Printf("Trying alternative cgroup path: %s", path)
		cgroupID, err := tryGetCgroupID(path)
		if err == nil {
			log.Printf("✓ Found cgroup at: %s", path)
			return cgroupID, nil
		}
	}

	return 0, fmt.Errorf("failed to get cgroup ID from path %s: %w", cgroupPath, err)
}

// tryGetCgroupID attempts to get the cgroup ID from a single path
func tryGetCgroupID(cgroupPath string) (uint64, error) {
	f, err := os.Open(cgroupPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	var statx syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &statx); err != nil {
		return 0, err
	}

	return statx.Ino, nil
}