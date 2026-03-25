// SPDX-License-Identifier: GPL-2.0
// LSM-based eBPF security hooks for container syscall blocking
// This provides guaranteed syscall blocking via LSM hooks

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_SYSCALLS 64

/* Define error codes that may not be in vmlinux.h */
#ifndef EPERM
#define EPERM 1
#endif
#define MAX_CONTAINER_ID_LEN 128
#define MAX_PATH_LEN 256

// Container and block list structures (same as before)
struct syscall_block_list {
    __u32 syscalls[MAX_SYSCALLS];
    __u32 count;
};

struct container_info {
    char container_id[MAX_CONTAINER_ID_LEN];
    __u64 cgroup_id;
};

struct event {
    __u32 pid;
    __u32 tgid;
    __u32 syscall_nr;
    __u64 cgroup_id;
    __u64 timestamp;
    char container_id[MAX_CONTAINER_ID_LEN];
    __u32 blocked;
    char operation[32];
} __attribute__((packed));

// Maps
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct container_info);
} target_container SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct syscall_block_list);
} block_list SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// Helper function to get cgroup ID from task
// Uses the reliable bpf_get_current_cgroup_id() helper
static __always_inline __u64 get_cgroup_id(struct task_struct *task)
{
    // bpf_get_current_cgroup_id() returns the cgroup ID of the current process
    // This is available in kernel 4.18+ and is more reliable than manual traversal
    return bpf_get_current_cgroup_id();
}

// Check if current process is in target container
static __always_inline int is_target_container(void)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct container_info *target_info;
    __u64 cgroup_id;
    __u32 key = 0;

    cgroup_id = get_cgroup_id(task);
    if (cgroup_id == 0)
        return 0;

    target_info = bpf_map_lookup_elem(&target_container, &key);
    if (!target_info)
        return 0;

    return (cgroup_id == target_info->cgroup_id) ? 1 : 0;
}

// Send event to userspace
static __always_inline void send_event(const char *operation, int blocked)
{
    struct event *e;
    struct task_struct *task;
    struct container_info *target_info;
    __u32 key = 0;
    __u64 cgroup_id;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return;

    task = (struct task_struct *)bpf_get_current_task();
    cgroup_id = get_cgroup_id(task);

    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->tgid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
    e->cgroup_id = cgroup_id;
    e->timestamp = bpf_ktime_get_ns();
    e->blocked = blocked ? 1 : 0;

    // Copy operation name
    #pragma unroll
    for (int i = 0; i < 32 && operation[i]; i++) {
        e->operation[i] = operation[i];
    }

    // Get container info
    target_info = bpf_map_lookup_elem(&target_container, &key);
    if (target_info) {
        __builtin_memcpy(e->container_id, target_info->container_id, MAX_CONTAINER_ID_LEN);
    }

    bpf_ringbuf_submit(e, 0);
}

// ============================================================
// LSM Hooks - These provide GUARANTEED blocking
// ============================================================

// LSM hook for file operations - blocks file open
SEC("lsm/file_open")
int BPF_PROG(lsm_file_open, struct file *file)
{
    if (!is_target_container())
        return 0; // Allow

    // Check if open syscall is blocked (syscall 2 on x86_64)
    struct syscall_block_list *block_list_ptr;
    __u32 key = 0;
    
    block_list_ptr = bpf_map_lookup_elem(&block_list, &key);
    if (block_list_ptr) {
        #pragma unroll
        for (int i = 0; i < MAX_SYSCALLS; i++) {
            if (i >= block_list_ptr->count)
                break;
            // Check if open (2) is in block list
            if (block_list_ptr->syscalls[i] == 2) {
                send_event("file_open", 1);
                return -EPERM; // BLOCK!
            }
        }
    }

    send_event("file_open", 0);
    return 0; // Allow
}

// LSM hook for file creation - blocks file creation operations
SEC("lsm/inode_create")
int BPF_PROG(lsm_inode_create, struct inode *dir, struct dentry *dentry, umode_t mode)
{
    if (!is_target_container())
        return 0;

    // Check if create-related operations are blocked
    struct syscall_block_list *block_list_ptr;
    __u32 key = 0;
    
    block_list_ptr = bpf_map_lookup_elem(&block_list, &key);
    if (block_list_ptr) {
        #pragma unroll
        for (int i = 0; i < MAX_SYSCALLS; i++) {
            if (i >= block_list_ptr->count)
                break;
            // Check for creat syscall (85) or open with O_CREAT
            if (block_list_ptr->syscalls[i] == 85 || block_list_ptr->syscalls[i] == 2) {
                send_event("inode_create", 1);
                return -EPERM;
            }
        }
    }

    send_event("inode_create", 0);
    return 0;
}

// LSM hook for socket operations
SEC("lsm/socket_create")
int BPF_PROG(lsm_socket_create, int family, int type, int protocol, int kern)
{
    if (!is_target_container())
        return 0;

    // Check if socket syscalls are blocked (socket=41, socketpair=53)
    struct syscall_block_list *block_list_ptr;
    __u32 key = 0;
    
    block_list_ptr = bpf_map_lookup_elem(&block_list, &key);
    if (block_list_ptr) {
        #pragma unroll
        for (int i = 0; i < MAX_SYSCALLS; i++) {
            if (i >= block_list_ptr->count)
                break;
            if (block_list_ptr->syscalls[i] == 41 || block_list_ptr->syscalls[i] == 53) {
                send_event("socket_create", 1);
                return -EPERM;
            }
        }
    }

    send_event("socket_create", 0);
    return 0;
}

// LSM hook for program execution (execve)
SEC("lsm/bprm_check_security")
int BPF_PROG(lsm_bprm_check_security, struct linux_binprm *bprm)
{
    if (!is_target_container())
        return 0;

    // Check if execve is blocked (59 on x86_64)
    struct syscall_block_list *block_list_ptr;
    __u32 key = 0;
    
    block_list_ptr = bpf_map_lookup_elem(&block_list, &key);
    if (block_list_ptr) {
        #pragma unroll
        for (int i = 0; i < MAX_SYSCALLS; i++) {
            if (i >= block_list_ptr->count)
                break;
            if (block_list_ptr->syscalls[i] == 59 || block_list_ptr->syscalls[i] == 322) {
                send_event("execve", 1);
                return -EPERM;
            }
        }
    }

    send_event("execve", 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
