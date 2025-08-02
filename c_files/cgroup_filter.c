#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u16);
} allowed_ports SEC(".maps");


SEC("cgroup/connect4")
int filter_connect(struct bpf_sock_addr *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    __u16 *allowed_port;

    allowed_port = bpf_map_lookup_elem(&allowed_ports, &pid);
    if (!allowed_port) {
        return 0;
    }

    if (ctx->user_port != *allowed_port) {
        return 0;
    }

    return 1;
}
