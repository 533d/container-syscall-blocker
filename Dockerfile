# Multi-stage build for eBPF security prototype

# Stage 1: Build environment
FROM golang:1.21-bookworm AS builder

# Install build dependencies
RUN apt-get update && apt-get install -y \
    clang \
    llvm \
    libbpf-dev \
    linux-headers-generic \
    bpftool \
    && rm -rf /var/lib/apt/lists/*

# Install bpf2go
RUN go install github.com/cilium/ebpf/cmd/bpf2go@latest

WORKDIR /build

# Copy source files
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Generate eBPF code and build
RUN make build

# Stage 2: Runtime environment
FROM debian:bookworm-slim

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    ca-certificates \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

# Copy the built binary
COPY --from=builder /build/bin/ebpf-security /usr/local/bin/

# Create directory for eBPF programs
RUN mkdir -p /opt/ebpf-security

ENTRYPOINT ["/usr/local/bin/ebpf-security"]