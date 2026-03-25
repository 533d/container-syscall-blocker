# Container Syscall Blocker

An eBPF-based container security tool that **guarantees blocking** of specific syscalls from target containers using **LSM (Linux Security Modules) hooks**.

## 🎯 What It Does

This tool intercepts and blocks specific system calls from designated Docker containers **before they execute**, using eBPF LSM hooks at the kernel level.

### Example Use Case
```
Container A tries to: open("/etc/shadow", O_RDONLY)
                              ↓
                    LSM hook: lsm_file_open()
                              ↓
                    Check: Is this syscall blocked?
                              ↓
                    YES → Return -EPERM (BLOCKED!)
                    NO  → Allow to proceed
```

### Event Log Format

The tool outputs events in the following format:
```
[STATUS] PID=<pid> Operation=<operation> Container=<container_id> Cgroup=<cgroup_id>
```

- **STATUS**: `ALLOWED` or `BLOCKED`
- **Operation**: The LSM hook that was triggered (e.g., `file_open`, `inode_create`)
- **Container**: The container ID (may show partial ID or have display issues due to struct alignment)
- **Cgroup**: The cgroup ID (64-bit inode number)

## 🚀 Features

- ✅ **LSM Hooks** - Guaranteed syscall blocking (not just monitoring)
- ✅ **Container-Aware** - Targets specific containers via cgroup v2
- ✅ **Configurable** - Runtime-configurable syscall block list
- ✅ **Event Logging** - Real-time event reporting via ring buffer
- ✅ **Docker Support** - Full Docker containerization support

## 📋 LSM Hooks Implemented

| LSM Hook | Blocks | Syscalls Covered |
|----------|--------|------------------|
| `lsm/file_open` | File open | `open`, `openat` |
| `lsm/inode_create` | File creation | `creat`, `open` with `O_CREAT` |
| `lsm/socket_create` | Socket creation | `socket`, `socketpair` |
| `lsm/bprm_check_security` | Program execution | `execve`, `execveat` |

## 📦 Installation

### Requirements

- Linux kernel 5.7+ with `CONFIG_BPF_LSM=y`
- Docker (for containerized deployment)
- Go 1.21+
- Clang/LLVM

### Check BPF LSM Support

```bash
# Check if BPF LSM is enabled
cat /sys/kernel/security/lsm
# Should include "bpf"
```

## 🛠️ Building

### Prerequisites

Ensure you have the following installed:
- Go (version 1.18 or later)
- Make
- Docker (for running the application in a container)
- Clang/LLVM (for compiling eBPF programs)

### From Source

```bash
# Clone the repository
git clone https://github.com/ch4xer/container-syscall-blocker.git
cd container-syscall-blocker

# Install dependencies
make deps

# Build the LSM-based implementation
make build

# Or just use default target
make
```

After building, the binary will be located at `bin/ebpf-security-lsm`.

### Docker Build

```bash
# Build Docker image
docker build -t ebpf-security-lsm:latest -f Dockerfile.lsm .
```

## 🚀 Usage

### Basic Usage

```bash
# Run with root privileges (required for eBPF LSM)
# Uses container name or ID (auto-resolves via Docker)
sudo ./bin/ebpf-security-lsm \
  -container mycontainer \
  -syscalls 2,59,85

# Or use full container ID
sudo ./bin/ebpf-security-lsm \
  -container 8137b1d56a52bc3f09c508435fdd1ccb13299c640465297fcac46c3af902cdb9 \
  -syscalls 2,59,85

# Manually specify cgroup path (optional, auto-detected by default)
sudo ./bin/ebpf-security-lsm \
  -container mycontainer \
  -syscalls 2,59,85 \
  -cgroup /sys/fs/cgroup/system.slice/docker-8137b1d56a52bc3f09c508435fdd1ccb13299c640465297fcac46c3af902cdb9.scope
```

### Parameters

| Flag | Description | Required | Example |
|------|-------------|----------|---------|
| `-container` | Target container name or ID | Yes | `mycontainer` or full ID |
| `-syscalls` | Comma-separated syscall numbers to block | Yes | `2,59,85` |
| `-cgroup` | Cgroup v2 path (auto-detected if not specified) | No | `/sys/fs/cgroup/...` |


### Common Syscall Numbers (x86_64)

| Number | Name | Description |
|--------|------|-------------|
| 0 | read | Read from file |
| 1 | write | Write to file |
| 2 | open | Open file |
| 3 | close | Close file |
| 59 | execve | Execute program |
| 85 | creat | Create file |
| 257 | openat | Open file relative to directory |

### Docker Usage

```bash
# Build Docker image
docker build -t ebpf-security-lsm:latest -f Dockerfile.lsm .

# Run with privileged access (required for eBPF LSM)
docker run --privileged --pid=host --cgroupns=host \
  -v /sys/kernel/debug:/sys/kernel/debug:ro \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  ebpf-security-lsm:latest \
  -container target-container \
  -syscalls 2,59,85
```

## 📄 License

GPL-2.0 (required for LSM hooks)

## 🙏 Acknowledgments

- [Cilium eBPF](https://github.com/cilium/ebpf) - Go eBPF library
- [Linux Kernel](https://www.kernel.org/) - BPF and LSM subsystems
