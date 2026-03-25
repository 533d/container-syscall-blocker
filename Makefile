# eBPF LSM Security Prototype Makefile
# Builds the LSM-based container syscall blocker

# Directories
BPF_DIR := bpf
CMD_DIR := cmd
BIN_DIR := bin

# Tools
CLANG := clang
BPF2GO := bpf2go
GO := go

# Flags
BPF_CFLAGS := -O2 -g -Wall -D__TARGET_ARCH_x86

# Ensure bin directory exists
$(shell mkdir -p $(BIN_DIR))

.PHONY: all build clean docker-build docker-run deps help

# Default target
all: build

# Generate vmlinux.h from kernel BTF if it doesn't exist
$(BPF_DIR)/vmlinux.h:
	@echo "Generating vmlinux.h from kernel BTF..."
	@if command -v bpftool >/dev/null 2>&1; then \
		bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@; \
	else \
		echo "Error: bpftool not found. Please install it (usually in linux-tools package)."; \
		exit 1; \
	fi
	@echo "✓ Generated $@"

# Build the LSM-based eBPF security module
build: $(BPF_DIR)/vmlinux.h
	@echo "Building LSM-based eBPF security module..."
	$(BPF2GO) -cc $(CLANG) -target bpf -go-package main -output-dir $(CMD_DIR) lsm \
		$(BPF_DIR)/lsm_security.c \
		-- $(BPF_CFLAGS) -I$(BPF_DIR)
	$(GO) build -o $(BIN_DIR)/ebpf-security-lsm ./$(CMD_DIR)/
	@echo "✓ Build complete: $(BIN_DIR)/ebpf-security-lsm"

# Generate eBPF code without building Go
generate:
	@echo "Generating eBPF code..."
	$(BPF2GO) -cc $(CLANG) -target bpf -go-package main -output-dir $(CMD_DIR) lsm \
		$(BPF_DIR)/lsm_security.c \
		-- $(BPF_CFLAGS) -I$(BPF_DIR)


# Docker build
docker-build:
	@echo "Building Docker image..."
	docker build -t ebpf-security-lsm:latest -f Dockerfile.lsm .

# Docker run with privileged access (required for eBPF)
docker-run:
	@echo "Running in Docker (privileged mode required)..."
	docker run --privileged --pid=host --cgroupns=host \
		-v /sys/kernel/debug:/sys/kernel/debug:ro \
		-v /sys/fs/cgroup:/sys/fs/cgroup:ro \
		ebpf-security-lsm:latest \
		-container $(CONTAINER) -syscalls $(SYSCALLS)

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	rm -rf $(BIN_DIR)/
	rm -f lsm_bpfeb.go lsm_bpfel.go
	@echo "✓ Clean complete"

# Install dependencies
deps:
	@echo "Installing dependencies..."
	$(GO) install github.com/cilium/ebpf/cmd/bpf2go@latest
	$(GO) mod download
	@echo "✓ Dependencies installed"

# Show help
help:
	@echo "eBPF LSM Security Prototype - Makefile"
	@echo ""
	@echo "Targets:"
	@echo "  all              - Build the LSM-based eBPF security module (default)"
	@echo "  build            - Build the LSM-based eBPF security module"
	@echo "  generate         - Generate eBPF code without building Go"
	@echo "  docker-build     - Build Docker image"
	@echo "  docker-run       - Run in Docker (privileged)"
	@echo "  deps             - Install dependencies"
	@echo "  clean            - Clean build artifacts"
	@echo "  help             - Show this help"
	@echo ""
	@echo "Environment Variables:"
	@echo "  CONTAINER        - Target container ID (for docker-run)"
	@echo "  SYSCALLS         - Comma-separated syscall numbers (for docker-run)"
	@echo ""
	@echo "Examples:"
	@echo "  make build"
	@echo "  make docker-build"
	@echo "  CONTAINER=test-container SYSCALLS=2,59 make docker-run"
