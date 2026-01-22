#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <bpf/libbpf.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <errno.h>

static int running = 1;

void stop(int sig)
{
    running = 0;
}

struct event
{
    uint32_t source_address;
    uint16_t source_port;
    uint32_t destination_address;
    uint16_t destination_port;
    uint64_t packets_per_sec;
    uint64_t total_packets;
    uint8_t flags;
};

struct rule_key
{
    uint32_t address;
    uint16_t port;
    uint8_t is_destination;  // 0 = source, 1 = destination
    uint8_t padding;
};

struct rule_value
{
    uint64_t max_packets_per_sec;
};

#define PACKET_DROPPED 1

int process_event(void *context, void *data, size_t data_size)
{
    struct event *event = data;

    char destination_address[INET_ADDRSTRLEN];
    char source_address[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, (void *)&event->destination_address, destination_address, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, (void *)&event->source_address, source_address, INET_ADDRSTRLEN);

    if (event->flags & PACKET_DROPPED)
    {
        double rate = (double)event->packets_per_sec / 1000000.0;
        fprintf(stderr,
                "[DROPPED] %s:%d -> %s:%d | Rate: %.2f pps | Total: %lu packets\n",
                source_address,
                ntohs(event->source_port),
                destination_address,
                ntohs(event->destination_port),
                rate,
                event->total_packets);
    }

    fflush(NULL);

    return 0;
}

void cleanup(
    struct ring_buffer *event_buffer,
    struct bpf_object *object,
    unsigned int if_index)
{
    if (event_buffer)
    {
        ring_buffer__free(event_buffer);
    }

    if (if_index != (unsigned int)-1)
    {
        bpf_xdp_detach(if_index, 0, NULL);
    }

    if (object)
    {
        bpf_object__close(object);
    }
}

void print_usage(const char *prog_name)
{
    printf("Usage: %s <interface> <rule1> [rule2] [rule3] ...\n\n", prog_name);
    printf("Rule formats:\n");
    printf("  <ip_address>:<rate>              - Rate limit traffic FROM this IP (source)\n");
    printf("  <ip_address>:<port>:<rate>       - Rate limit traffic FROM this IP:port\n");
    printf("  dst:<ip_address>:<rate>          - Rate limit traffic TO this IP (destination)\n");
    printf("  dst:<ip_address>:<port>:<rate>   - Rate limit traffic TO this IP:port\n\n");
    printf("Rate can be integer or decimal (e.g., 1000, 100.5, 0.5)\n\n");
    printf("Examples:\n");
    printf("  %s eth0 192.168.1.100:1000\n", prog_name);
    printf("    Rate limit traffic FROM 192.168.1.100 to 1000 packets/sec\n\n");
    printf("  %s eth0 dst:45.77.126.18:100\n", prog_name);
    printf("    Rate limit traffic TO 45.77.126.18 to 100 packets/sec\n\n");
    printf("  %s eth0 dst:45.77.126.18:80:500.5\n", prog_name);
    printf("    Rate limit traffic TO 45.77.126.18:80 to 500.5 packets/sec\n\n");
    printf("  %s eth0 192.168.1.100:0.5\n", prog_name);
    printf("    Rate limit FROM 192.168.1.100 to 0.5 packets/sec (1 packet every 2 seconds)\n\n");
}

int parse_rule(const char *rule_str, struct rule_key *key, struct rule_value *value)
{
    char ip_str[INET_ADDRSTRLEN];
    char *first_colon, *second_colon;
    const char *parse_start = rule_str;
    int is_destination = 0;

    // Check for dst: prefix
    if (strncmp(rule_str, "dst:", 4) == 0)
    {
        is_destination = 1;
        parse_start = rule_str + 4;
    }

    first_colon = strchr(parse_start, ':');
    if (!first_colon)
    {
        fprintf(stderr, "Invalid rule format: %s\n", rule_str);
        return -1;
    }

    size_t ip_len = first_colon - parse_start;
    if (ip_len >= INET_ADDRSTRLEN)
    {
        fprintf(stderr, "IP address too long: %s\n", rule_str);
        return -1;
    }

    memcpy(ip_str, parse_start, ip_len);
    ip_str[ip_len] = '\0';

    struct in_addr addr;
    if (inet_pton(AF_INET, ip_str, &addr) != 1)
    {
        fprintf(stderr, "Invalid IP address: %s\n", ip_str);
        return -1;
    }

    key->address = addr.s_addr;
    key->is_destination = is_destination;
    key->padding = 0;

    second_colon = strchr(first_colon + 1, ':');

    const char *direction = is_destination ? "TO" : "FROM";

    if (second_colon)
    {
        int port = atoi(first_colon + 1);
        if (port < 0 || port > 65535)
        {
            fprintf(stderr, "Invalid port: %s\n", first_colon + 1);
            return -1;
        }
        key->port = htons(port);

        double rate = atof(second_colon + 1);
        if (rate <= 0)
        {
            fprintf(stderr, "Invalid rate: %s\n", second_colon + 1);
            return -1;
        }
        value->max_packets_per_sec = (uint64_t)(rate * 1000000);

        printf("Rule: %s %s:%d limited to %.2f pps\n", direction, ip_str, port, rate);
    }
    else
    {
        key->port = 0;
        double rate = atof(first_colon + 1);
        if (rate <= 0)
        {
            fprintf(stderr, "Invalid rate: %s\n", first_colon + 1);
            return -1;
        }
        value->max_packets_per_sec = (uint64_t)(rate * 1000000);

        printf("Rule: %s %s (all ports) limited to %.2f pps\n", direction, ip_str, rate);
    }

    return 0;
}

int main(int argc, char **argv)
{
    struct bpf_object *object = NULL;
    struct bpf_program *program = NULL;
    struct bpf_map *events = NULL;
    struct bpf_map *rules_map = NULL;
    struct ring_buffer *event_buffer = NULL;
    int error = 0;
    unsigned int if_index = (unsigned int)-1;

    if (argc < 3)
    {
        print_usage(argv[0]);
        return 1;
    }

    signal(SIGINT, stop);
    signal(SIGTERM, stop);

    object = bpf_object__open_file("./continue.o", NULL);

    error = libbpf_get_error(object);
    if (error)
    {
        fprintf(stderr, "Failed to open BPF object: %s\n", strerror(-error));
        cleanup(event_buffer, object, if_index);
        return error;
    }

    error = bpf_object__load(object);
    if (error)
    {
        fprintf(stderr, "Failed to load BPF object: %s\n", strerror(-error));
        cleanup(event_buffer, object, if_index);
        return error;
    }

    program = bpf_object__find_program_by_name(object, "ratelimit");
    if (!program)
    {
        fprintf(stderr, "Failed to find ratelimit program\n");
        cleanup(event_buffer, object, if_index);
        return 2;
    }

    int program_fd = bpf_program__fd(program);

    events = bpf_object__find_map_by_name(object, "events");
    if (!events)
    {
        fprintf(stderr, "Failed to find events map\n");
        cleanup(event_buffer, object, if_index);
        return 3;
    }

    rules_map = bpf_object__find_map_by_name(object, "rules");
    if (!rules_map)
    {
        fprintf(stderr, "Failed to find rules map\n");
        cleanup(event_buffer, object, if_index);
        return 3;
    }

    printf("\n");
    printf("=== Rate Limiter Configuration ===\n");

    for (int i = 2; i < argc; i++)
    {
        struct rule_key key = {0};
        struct rule_value value = {0};

        if (parse_rule(argv[i], &key, &value) < 0)
        {
            cleanup(event_buffer, object, if_index);
            return 1;
        }

        error = bpf_map__update_elem(
            rules_map,
            &key,
            sizeof(key),
            &value,
            sizeof(value),
            BPF_ANY);

        if (error)
        {
            fprintf(stderr, "Failed to add rule: %s\n", strerror(-error));
            cleanup(event_buffer, object, if_index);
            return error;
        }
    }

    printf("\n");

    int events_fd = bpf_map__fd(events);

    if_index = if_nametoindex(argv[1]);
    if (!if_index)
    {
        fprintf(stderr, "Invalid interface: %s\n", argv[1]);
        cleanup(event_buffer, object, if_index);
        return 1;
    }

    event_buffer = ring_buffer__new(events_fd, process_event, NULL, NULL);
    if (!event_buffer)
    {
        fprintf(stderr, "Failed to create ring buffer\n");
        cleanup(event_buffer, object, if_index);
        return 1;
    }

    error = bpf_xdp_attach(if_index, program_fd, 0, NULL);
    if (error)
    {
        fprintf(stderr, "Failed to attach XDP program: %s\n", strerror(-error));
        cleanup(event_buffer, object, if_index);
        return error;
    }

    printf("Rate limiter active on interface %s\n", argv[1]);
    printf("Press Ctrl+C to stop...\n\n");

    while (running)
    {
        (void)ring_buffer__poll(event_buffer, 100);
    }

    printf("\nShutting down...\n");
    cleanup(event_buffer, object, if_index);

    return 0;
}
