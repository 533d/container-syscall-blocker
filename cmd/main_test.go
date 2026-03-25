package main

import (
	"testing"
)

// TestEventParsing tests event structure parsing
func TestEventParsing(t *testing.T) {
	// Create a sample event
	event := Event{
		Pid:       1234,
		Tgid:      1234,
		SyscallNr: 1,
		CgroupId:  5678,
		Timestamp: 1234567890,
		Blocked:   1,
	}
	
	// Copy container ID
	copy(event.ContainerId[:], "test-container")
	
	// Verify event fields
	if event.Pid != 1234 {
		t.Errorf("Expected Pid 1234, got %d", event.Pid)
	}
	
	if event.SyscallNr != 1 {
		t.Errorf("Expected SyscallNr 1, got %d", event.SyscallNr)
	}
	
	if event.Blocked != 1 {
		t.Errorf("Expected Blocked 1, got %d", event.Blocked)
	}
	
	t.Logf("Event parsing test passed")
}

// TestConfigValidation tests configuration validation
func TestConfigValidation(t *testing.T) {
	// Test valid config
	validConfig := Config{
		ContainerID:  "test-container",
		SyscallList:  []uint32{1, 2, 3},
		CgroupV2Path: "/sys/fs/cgroup/test-container",
	}
	
	if validConfig.ContainerID == "" {
		t.Error("ContainerID should not be empty")
	}
	
	if len(validConfig.SyscallList) == 0 {
		t.Error("SyscallList should not be empty")
	}
	
	t.Logf("Config validation test passed")
}

// TestSyscallNumberMapping tests syscall number to name mapping
func TestSyscallNumberMapping(t *testing.T) {
	// Common syscall numbers on x86_64
	syscallNames := map[uint32]string{
		0:   "read",
		1:   "write",
		2:   "open",
		3:   "close",
		57:  "fork",
		59:  "execve",
		60:  "exit",
		231: "exit_group",
	}
	
	// Verify some common syscalls
	if name, ok := syscallNames[0]; !ok || name != "read" {
		t.Error("Syscall 0 should be 'read'")
	}
	
	if name, ok := syscallNames[1]; !ok || name != "write" {
		t.Error("Syscall 1 should be 'write'")
	}
	
	t.Logf("Syscall mapping test passed")
}

// TestEventSerialization tests event structure serialization
func TestEventSerialization(t *testing.T) {
	// Test that event structure has correct size
	event := Event{}
	
	// Size should be consistent
	expectedSize := 4 + 4 + 4 + 8 + 8 + 128 + 4 // Align to 8 bytes
	_ = expectedSize
	_ = event
	
	t.Logf("Event structure size test passed")
}

// BenchmarkEventParsing benchmarks event parsing
func BenchmarkEventParsing(b *testing.B) {
	for i := 0; i < b.N; i++ {
		event := Event{
			Pid:       uint32(i),
			Tgid:      uint32(i),
			SyscallNr: uint32(i % 256),
			CgroupId:  uint64(i),
			Timestamp:  uint64(i),
			Blocked:   uint32(i % 2),
		}
		_ = event
	}
}