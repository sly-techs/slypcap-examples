/*
 * Sly Technologies SDK - example ex807: protocol and byte counter with capture statistics (C)
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Overview
 * --------
 * Counts packets and bytes per protocol (TCP, UDP, ARP, other) using
 * sly_netpcap_loop() and demonstrates querying sly_netpcap_stats()
 * (which reports kernel counters on live handles).
 *
 * Start here
 * ----------
 * main()   tallies per-protocol packet and byte counters
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * cpp/ex807_packet_counter.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/netpcap.h>
#include <sly/protocol/core/protocol_ids.h>

#include "pcap_fixture.h"

struct counters {
    uint64_t total_packets;
    uint64_t total_bytes;
    uint64_t tcp_packets;
    uint64_t udp_packets;
    uint64_t arp_packets;
    uint64_t other_packets;
};

static void count_packet(void *user, sly_packet_t *pkt)
{
    struct counters *c = (struct counters *)user;
    c->total_packets++;
    c->total_bytes += sly_packet_length(pkt);

    if (sly_packet_is_present_id(pkt, SLY_PROTO_TCP)) {
        c->tcp_packets++;
    } else if (sly_packet_is_present_id(pkt, SLY_PROTO_UDP)) {
        c->udp_packets++;
    } else if (sly_packet_is_present_id(pkt, SLY_PROTO_ARP)) {
        c->arp_packets++;
    } else {
        c->other_packets++;
    }
}

int main(void)
{
    char path[256];
    sly_error_info_t err;
    sly_netpcap_t *np;
    struct counters c = {0u, 0u, 0u, 0u, 0u, 0u};
    sly_netpcap_stats_t st;
    int32_t rc;

    sly_error_info_init(&err);
    snprintf(path, sizeof(path), "/tmp/sly_c_ex807_%ld.pcap", (long)getpid());
    if (example_write_sample_pcap(path, 3u) != 0) {
        fprintf(stderr, "failed to write fixture %s\n", path);
        return 1;
    }

    np = sly_netpcap_open_offline(path, NULL, &err);
    if (np == NULL) {
        fprintf(stderr, "open_offline failed: %s\n", err.message);
        unlink(path);
        return 1;
    }

    rc = sly_netpcap_loop(np, 0, count_packet, &c, &err);
    if (rc < 0) {
        fprintf(stderr, "loop failed: %s\n", err.message);
        sly_netpcap_close(np, &err);
        unlink(path);
        return 1;
    }

    if (!sly_netpcap_is_offline(np)
        && sly_netpcap_stats(np, &st, &err) == SLY_OK) {
        printf("kernel stats: recv=%u drop=%u ifdrop=%u\n",
            (unsigned)st.received, (unsigned)st.dropped, (unsigned)st.interface_dropped);
    }

    sly_netpcap_close(np, &err);
    unlink(path);

    printf("packets=%llu bytes=%llu (tcp=%llu udp=%llu arp=%llu other=%llu)\n",
        (unsigned long long)c.total_packets,
        (unsigned long long)c.total_bytes,
        (unsigned long long)c.tcp_packets,
        (unsigned long long)c.udp_packets,
        (unsigned long long)c.arp_packets,
        (unsigned long long)c.other_packets);

    return 0;
}
