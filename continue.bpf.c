#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800
#define IPPROTO_TCP 6

struct event
{
    __u32 source_address;
    __u16 source_port;
    __u32 destination_address;
    __u16 destination_port;
    __u64 packets_per_sec;
    __u64 total_packets;
    __u8 flags;
};

struct flow_key
{
    __u32 source_address;
    __u16 source_port;
    __u32 destination_address;
    __u16 destination_port;
};

struct flow_tracking
{
    __u64 last_packet_time;
    __u64 total_time_nanos;
    __u64 total_packets;
};

struct rule_key
{
    __u32 address;
    __u16 port;
    __u8 is_destination;
    __u8 padding;
};

struct rule_value
{
    __u64 max_packets_per_sec;
};

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct flow_key);
    __type(value, struct flow_tracking);
    __uint(max_entries, 65536);
} flow_table SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct rule_key);
    __type(value, struct rule_value);
    __uint(max_entries, 1024);
} rules SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

#define PACKET_DROPPED 1
#define NANOS_PER_SEC 1000000000ULL

static __always_inline int check_rate_limit(
    struct flow_key *key,
    __u64 current_time,
    struct event *event)
{
    struct flow_tracking *stats = bpf_map_lookup_elem(&flow_table, key);
    struct flow_tracking new_stats = {0};

    if (!stats)
    {
        new_stats.last_packet_time = current_time;
        new_stats.total_time_nanos = 0;
        new_stats.total_packets = 1;
        bpf_map_update_elem(&flow_table, key, &new_stats, BPF_ANY);
        return 0;
    }

    __u64 time_delta = current_time - stats->last_packet_time;
    __u64 new_total_time = stats->total_time_nanos + time_delta;
    __u64 new_total_packets = stats->total_packets + 1;

    new_stats.last_packet_time = current_time;
    new_stats.total_time_nanos = new_total_time;
    new_stats.total_packets = new_total_packets;

    __u64 avg_packets_per_sec = 0;
    if (new_total_time > 0)
    {
        avg_packets_per_sec = (new_total_packets * NANOS_PER_SEC * 1000000) / new_total_time;
    }

    // Check source-based rules
    struct rule_key rule_key_src_full = {
        .address = key->source_address,
        .port = key->source_port,
        .is_destination = 0,
        .padding = 0
    };

    struct rule_key rule_key_src_host = {
        .address = key->source_address,
        .port = 0,
        .is_destination = 0,
        .padding = 0
    };

    // Check destination-based rules
    struct rule_key rule_key_dst_full = {
        .address = key->destination_address,
        .port = key->destination_port,
        .is_destination = 1,
        .padding = 0
    };

    struct rule_key rule_key_dst_host = {
        .address = key->destination_address,
        .port = 0,
        .is_destination = 1,
        .padding = 0
    };

    struct rule_value *rule = bpf_map_lookup_elem(&rules, &rule_key_src_full);
    if (!rule)
    {
        rule = bpf_map_lookup_elem(&rules, &rule_key_src_host);
    }
    if (!rule)
    {
        rule = bpf_map_lookup_elem(&rules, &rule_key_dst_full);
    }
    if (!rule)
    {
        rule = bpf_map_lookup_elem(&rules, &rule_key_dst_host);
    }

    int should_drop = 0;

    if (rule && avg_packets_per_sec > rule->max_packets_per_sec)
    {
        should_drop = 1;

        if (event)
        {
            event->source_address = key->source_address;
            event->source_port = key->source_port;
            event->destination_address = key->destination_address;
            event->destination_port = key->destination_port;
            event->packets_per_sec = avg_packets_per_sec;
            event->total_packets = new_total_packets;
            event->flags = PACKET_DROPPED;

            bpf_ringbuf_submit(event, 0);
        }
    }
    else
    {
        bpf_map_update_elem(&flow_table, key, &new_stats, BPF_ANY);
    }

    return should_drop;
}

SEC("xdp")
int ratelimit(struct xdp_md *context)
{
    void *data = (void *)(__u64)context->data;
    void *end = (void *)(__u64)context->data_end;

    struct ethhdr *ethernet_header = data;

    if ((void *)(ethernet_header + 1) > end)
    {
        return XDP_PASS;
    }

    if (ethernet_header->h_proto != bpf_htons(ETH_P_IP))
    {
        return XDP_PASS;
    }

    struct iphdr *ip_header = (struct iphdr *)(ethernet_header + 1);

    if ((void *)(ip_header + 1) > end)
    {
        return XDP_PASS;
    }

    if (ip_header->protocol != IPPROTO_TCP)
    {
        return XDP_PASS;
    }

    int ip_header_length = ip_header->ihl * 4;

    struct tcphdr *tcp_header = (struct tcphdr *)((char *)ip_header + ip_header_length);

    if ((void *)(tcp_header + 1) > end)
    {
        return XDP_PASS;
    }

    if (bpf_ntohs(tcp_header->dest) == 22)
    {
        return XDP_PASS;
    }

    struct flow_key key = {
        .source_address = ip_header->saddr,
        .source_port = tcp_header->source,
        .destination_address = ip_header->daddr,
        .destination_port = tcp_header->dest
    };

    __u64 current_time = bpf_ktime_get_ns();

    struct event *event = bpf_ringbuf_reserve(&events, sizeof(struct event), 0);

    int should_drop = check_rate_limit(&key, current_time, event);

    if (event && !should_drop)
    {
        bpf_ringbuf_discard(event, 0);
    }

    if (should_drop)
    {
        return XDP_DROP;
    }

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
