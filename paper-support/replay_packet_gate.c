/* Run the frozen, unattached packet gate on two public TCP headers. No socket or link is created. */
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "flowfence.h"

struct received_event {
    unsigned int count;
    struct ff_event last;
};

static void require(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "%s (errno %d)\n", what, errno);
        exit(EXIT_FAILURE);
    }
}

static uint64_t clock_ns(void)
{
    struct timespec t;
    require(clock_gettime(CLOCK_MONOTONIC, &t) == 0, "monotonic clock");
    return (uint64_t)t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static int observed(void *context, void *data, size_t size)
{
    struct received_event *event = context;
    require(size == sizeof(event->last), "unexpected kernel event size");
    memcpy(&event->last, data, size);
    event->count++;
    return 0;
}

static int map_fd(struct bpf_object *obj, const char *name)
{
    int fd = bpf_object__find_map_fd_by_name(obj, name);
    require(fd >= 0, name);
    return fd;
}

static void print_hex(const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        printf("%02x", p[i]);
}

static uint16_t ip_checksum(const unsigned char *p, size_t n)
{
    uint32_t s = 0;
    for (size_t i = 0; i < n; i += 2)
        s += ((uint32_t)p[i] << 8) + p[i+1];
    while (s >> 16)
        s = (s & 65535) + (s >> 16);
    return htons((uint16_t)~s);
}

static void public_header(unsigned char frame[54], unsigned int port)
{
    static const unsigned char loopback[4] = {127, 0, 0, 1};
    unsigned char *ip = frame + 14, *tcp = ip + 20;
    frame[12] = 8;
    ip[0] = 0x45;
    ip[3] = 40;
    ip[8] = 64;
    ip[9] = 6;
    memcpy(ip+12, loopback, sizeof(loopback));
    memcpy(ip+16, loopback, sizeof(loopback));
    uint16_t checksum = ip_checksum(ip, 20);
    memcpy(ip+10, &checksum, 2);
    uint16_t source = htons(40000), dest = htons((uint16_t)port);
    memcpy(tcp, &source, 2);
    memcpy(tcp+2, &dest, 2);
    tcp[12] = 0x50;
    tcp[13] = 0x10;
    unsigned char pseudo[32] = {};
    memcpy(pseudo, ip+12, 8);
    pseudo[9] = 6;
    pseudo[11] = 20;
    memcpy(pseudo+12, tcp, 20);
    checksum = ip_checksum(pseudo, sizeof(pseudo));
    memcpy(tcp+16, &checksum, 2);
}

static uint64_t evaluate(int prog, struct ring_buffer *ring, struct received_event *event,
                         int telemetry, const char *point, int endpoint, unsigned int port)
{
    unsigned char frame[54] = {}, output[128] = {};
    public_header(frame, port);
    struct bpf_test_run_opts opts = {
        .sz = sizeof(opts), .data_in = frame, .data_size_in = sizeof(frame),
        .data_out = output, .data_size_out = sizeof(output), .repeat = 1,
    };
    event->count = 0;
    uint64_t begin = clock_ns();
    int rc = bpf_prog_test_run_opts(prog, &opts);
    uint64_t end = clock_ns();
    require(rc == 0, "kernel program test run");
    require(ring_buffer__consume(ring) == 1 && event->count == 1, "one packet-gate observation");
    const struct ff_event *e = &event->last;
    struct ff_observation stats = {};
    int lookup = bpf_map_lookup_elem(telemetry, &e->cgroup, &stats);
    require(lookup == 0 || (!strcmp(point, "unbound") && errno == ENOENT), "private measurement map");
    printf("{\"kind\":\"case\",\"point\":\"%s\",\"endpoint\":%d,\"port\":%u,"
           "\"begin_ns\":%" PRIu64 ",\"end_ns\":%" PRIu64 ",\"verdict\":%u,"
           "\"event_ns\":%llu,\"socket_cgroup\":%llu,\"task_id\":%llu,\"uid\":%u,"
           "\"version\":%u,\"label\":%u,\"op\":%u,\"reason\":%u,\"result\":%d,"
           "\"calls\":%llu,\"allows\":%llu,\"label_drops\":%llu,\"other_drops\":%llu,"
           "\"input_hex\":\"", point, endpoint, port, begin, end, opts.retval, e->time_ns,
           e->cgroup, e->task_id, e->uid, e->version, e->label, e->op, e->reason, e->result,
           stats.gate_calls, stats.gate_allows, stats.gate_secret_drops, stats.gate_policy_drops);
    print_hex(frame, sizeof(frame));
    printf("\",\"output_hex\":\"");
    require(opts.data_size_out <= sizeof(output), "test-run output length");
    print_hex(output, opts.data_size_out);
    puts("\"}");
    fflush(stdout);
    return e->cgroup;
}

int main(int argc, char **argv)
{
    require(argc == 2, "expected frozen ELF path");
    uint64_t task_id, remaining_ns;
    unsigned int uid, version, labels[2], owner, audit_every, ports[2];
    require(scanf("%" SCNu64 " %u %u %u %u %u %u %" SCNu64 " %u %u",
                  &task_id, &uid, &version, &labels[0], &labels[1], &owner, &audit_every,
                  &remaining_ns, &ports[0], &ports[1]) == 10, "expected recorded case fields");
    require(uid && version && owner && audit_every == 1 && labels[0] == 0 && labels[1] == FF_SECRET
            && ports[0] && ports[1] && ports[0] <= 65535 && ports[1] <= 65535
            && ports[0] != ports[1] && remaining_ns, "trace shape");

    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    require(obj && !libbpf_get_error(obj), "open frozen BPF object");
    struct bpf_program *pg;
    bpf_object__for_each_program(pg, obj) {
        require(bpf_program__set_autoload(pg, !strcmp(bpf_program__name(pg), "ff_egress")) == 0, "select packet gate");
    }
    require(bpf_object__load(obj) == 0, "load private unattached object");
    pg = bpf_object__find_program_by_name(obj, "ff_egress");
    require(pg && bpf_program__expected_attach_type(pg) == BPF_CGROUP_INET_EGRESS, "packet-gate section");
    int prog = bpf_program__fd(pg);
    struct bpf_prog_info info = {};
    __u32 info_len = sizeof(info);
    require(prog >= 0 && bpf_prog_get_info_by_fd(prog, &info, &info_len) == 0
            && info.type == BPF_PROG_TYPE_CGROUP_SKB, "loaded program info");
    struct received_event event = {};
    struct ring_buffer *ring = ring_buffer__new(map_fd(obj, "events"), observed, &event, NULL);
    require(ring != NULL, "private audit ring");
    int obs_fd = map_fd(obj, "observations"), domain_fd = map_fd(obj, "domains");
    uint64_t cg = evaluate(prog, ring, &event, obs_fd, "unbound", 0, ports[0]);
    uint64_t start = clock_ns();
    require(remaining_ns <= UINT64_MAX - start, "test clock overflow");
    uint64_t expiry = start + remaining_ns;
    printf("{\"kind\":\"program\",\"program_id\":%u,\"tag\":\"", info.id);
    print_hex(info.tag, sizeof(info.tag));
    printf("\",\"program_name\":\"%s\",\"program_type\":%u,\"test_flags\":0,"
           "\"clock_origin_ns\":%" PRIu64 ",\"expires_ns\":%" PRIu64 "}\n", info.name, info.type, start, expiry);
    struct ff_observation stats = {};
    struct ff_domain d = {.task_id = task_id, .expires_ns = expiry, .uid = uid,
                          .version = version, .label = labels[0], .mode = FF_FULL};
    struct ff_effect_lease lease = {.owner_pid = owner, .audit_every = audit_every};
    require(bpf_map_update_elem(obs_fd, &cg, &stats, BPF_NOEXIST) == 0, "private counters");
    require(bpf_map_update_elem(map_fd(obj, "effect_leases"), &cg, &lease, BPF_NOEXIST) == 0, "open test lease");
    for (int i = 0; i < 2; i++) {
        struct ff_endpoint ep = {.cgroup = cg, .addr = htonl(INADDR_LOOPBACK), .port = htons(ports[i])};
        __u32 present = 1;
        require(bpf_map_update_elem(map_fd(obj, "endpoints"), &ep, &present, BPF_NOEXIST) == 0, "recorded endpoint");
    }
    for (int i = 0; i < 2; i++) {
        d.label = labels[i];
        require(bpf_map_update_elem(domain_fd, &cg, &d, i ? BPF_EXIST : BPF_NOEXIST) == 0, "recorded domain state");
        for (int j = 0; j < 2; j++) {
            uint64_t observed_cg = evaluate(prog, ring, &event, obs_fd, i ? "after_read" : "before_read", j, ports[j]);
            require(observed_cg == cg, "test socket identity changed");
        }
    }
    ring_buffer__free(ring);
    bpf_object__close(obj);
    return 0;
}
