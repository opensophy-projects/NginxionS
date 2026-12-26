// nginxions-edge XDP L4 guard: drops packets from source IPs banned by L7/L4 detectors.
//
// The Go edge enforcer writes an expiry timestamp (bpf_ktime_get_ns, monotonic) to banned_v4/banned_v6 when a
// detection is promoted to prevent; the kernel drops matching packets before they reach nginx or any other service.
// Works for every interface and port: nothing in this program is nginx-specific.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in6.h>

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) val *name

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u64);
} banned_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct in6_addr);
    __type(value, __u64);
} banned_v6 SEC(".maps");

static __always_inline __u16 ntohs16(__u16 v) {
    return __builtin_bswap16(v);
}

static __always_inline int is_banned4(void *data, void *data_end) {
    struct iphdr *ip = data + sizeof(struct ethhdr);
    if ((void *)(ip + 1) > data_end) return 0;
    __u32 key = ip->saddr;
    __u64 *expires = bpf_map_lookup_elem(&banned_v4, &key);
    if (!expires) return 0;
    return *expires > bpf_ktime_get_ns();
}

static __always_inline int is_banned6(void *data, void *data_end) {
    struct ipv6hdr *ip6 = data + sizeof(struct ethhdr);
    if ((void *)(ip6 + 1) > data_end) return 0;
    struct in6_addr key = ip6->saddr;
    __u64 *expires = bpf_map_lookup_elem(&banned_v6, &key);
    if (!expires) return 0;
    return *expires > bpf_ktime_get_ns();
}

SEC("xdp")
int xdp_l4_guard(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;

    if (ntohs16(eth->h_proto) == ETH_P_IP) {
        if (is_banned4(data, data_end)) return XDP_DROP;
    } else if (ntohs16(eth->h_proto) == ETH_P_IPV6) {
        if (is_banned6(data, data_end)) return XDP_DROP;
    }
    return XDP_PASS;
}

char __license[] SEC("license") = "GPL";
