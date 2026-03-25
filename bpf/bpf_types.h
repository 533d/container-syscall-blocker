// SPDX-License-Identifier: GPL-2.0
// Type definitions for eBPF program

#ifndef __BPF_TYPES_H__
#define __BPF_TYPES_H__

#define MAX_SYSCALLS 64
#define MAX_CONTAINER_ID_LEN 128

struct syscall_block_list {
    __u32 syscalls[MAX_SYSCALLS];
    __u32 count;
};

struct container_info {
    char container_id[MAX_CONTAINER_ID_LEN];
    __u32 cgroup_id;
};

#endif // __BPF_TYPES_H__