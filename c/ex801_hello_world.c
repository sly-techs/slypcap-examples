/*
 * Sly Technologies SDK - example ex801: minimal offline capture and IPv4/TCP print (C)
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
 * Writes a deterministic temporary .pcap file, opens it with
 * sly_netpcap_open_offline(), iterates packets with
 * sly_netpcap_next(), and prints dissected IPv4 and TCP fields.
 *
 * Start here
 * ----------
 * main()   opens an offline .pcap file and prints IPv4/TCP packet summaries
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * cpp/ex801_hello_world.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/netpcap.h>
#include <sly/protocol/tcpip/ip4/ip4.h>
#include <sly/protocol/tcpip/tcp/tcp.h>

#include "pcap_fixture.h"

static void format_ip4(uint32_t addr, char out[16])
{
    snprintf(out, 16u, "%u.%u.%u.%u",
        (unsigned)((addr >> 24) & 0xFFu),
        (unsigned)((addr >> 16) & 0xFFu),
        (unsigned)((addr >> 8) & 0xFFu),
        (unsigned)(addr & 0xFFu));
}

int main(void)
{
    char path[256];
    sly_error_info_t err;
    sly_netpcap_t *np;
    sly_packet_t *pkt = NULL;

    sly_error_info_init(&err);
    snprintf(path, sizeof(path), "/tmp/sly_c_ex801_%ld.pcap", (long)getpid());
    if (example_write_sample_pcap(path, 1u) != 0) {
        fprintf(stderr, "failed to write fixture %s\n", path);
        return 1;
    }

    np = sly_netpcap_open_offline(path, NULL, &err);
    if (np == NULL) {
        fprintf(stderr, "open_offline failed: %s\n", err.message);
        unlink(path);
        return 1;
    }

    while (sly_netpcap_next(np, &pkt, &err) == SLY_NETPCAP_PACKET) {
        sly_ip4_t ip4;
        sly_tcp_t tcp;

        sly_ip4_init(&ip4);
        sly_tcp_init(&tcp);
        if (sly_packet_has_header(pkt, &ip4.hdr)
            && sly_packet_has_header(pkt, &tcp.hdr)) {
            char src[16];
            char dst[16];
            format_ip4(sly_ip4_src(&ip4), src);
            format_ip4(sly_ip4_dst(&ip4), dst);
            printf("frame #%llu: %s:%u -> %s:%u (%u bytes)\n",
                (unsigned long long)sly_packet_frame_number(pkt),
                src, (unsigned)sly_tcp_src_port(&tcp),
                dst, (unsigned)sly_tcp_dst_port(&tcp),
                (unsigned)sly_packet_length(pkt));
        }
    }

    sly_netpcap_close(np, &err);
    unlink(path);

    return 0;
}
