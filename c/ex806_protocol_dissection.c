/*
 * Sly Technologies SDK - example ex806: protocol dissection across tcpip, infra and web packs (C)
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
 * Reads an offline .pcap file through NetPcap's default packet_dissector
 * and inspects Ethernet, IPv4, TCP, UDP, ARP, and (when linked) DNS and
 * HTTP headers using typed header views.
 *
 * Start here
 * ----------
 * main()   dissects mixed traffic and prints per-layer header fields
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * cpp/ex806_protocol_dissection.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/netpcap.h>
#include <sly/protocol/tcpip/arp/arp.h>
#include <sly/protocol/tcpip/ethernet/ethernet.h>
#include <sly/protocol/tcpip/ip4/ip4.h>
#include <sly/protocol/tcpip/tcp/tcp.h>
#include <sly/protocol/tcpip/udp/udp.h>
#ifdef SLY_HAVE_PROTOCOL_INFRA
#include <sly/protocol/infra/dns/dns.h>
#endif
#ifdef SLY_HAVE_PROTOCOL_WEB
#include <sly/protocol/web/http/http.h>
#endif

#include "pcap_fixture.h"

int main(void)
{
    char path[256];
    sly_error_info_t err;
    sly_netpcap_t *np;
    sly_packet_t *pkt = NULL;
    uint32_t eth_n = 0u;
    uint32_t ip4_n = 0u;
    uint32_t tcp_n = 0u;
    uint32_t udp_n = 0u;
    uint32_t arp_n = 0u;
    uint32_t dns_n = 0u;
    uint32_t http_n = 0u;

    sly_error_info_init(&err);
    snprintf(path, sizeof(path), "/tmp/sly_c_ex806_%ld.pcap", (long)getpid());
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
        sly_eth_t eth;
        sly_ip4_t ip4;
        sly_tcp_t tcp;
        sly_udp_t udp;
        sly_arp_t arp;

        sly_eth_init(&eth);
        sly_ip4_init(&ip4);
        sly_tcp_init(&tcp);
        sly_udp_init(&udp);
        sly_arp_init(&arp);

        printf("frame #%llu (%u headers):",
            (unsigned long long)sly_packet_frame_number(pkt),
            (unsigned)sly_packet_header_count(pkt));

        if (sly_packet_has_header(pkt, &eth.hdr)) {
            eth_n++;
            printf(" Eth(0x%04x)", (unsigned)sly_eth_type(&eth));
        }
        if (sly_packet_has_header(pkt, &ip4.hdr)) {
            ip4_n++;
            printf(" IPv4(proto=%u,ttl=%u)",
                (unsigned)sly_ip4_protocol(&ip4),
                (unsigned)sly_ip4_ttl(&ip4));
        }
        if (sly_packet_has_header(pkt, &tcp.hdr)) {
            tcp_n++;
            printf(" TCP(%u->%u)",
                (unsigned)sly_tcp_src_port(&tcp),
                (unsigned)sly_tcp_dst_port(&tcp));
        }
        if (sly_packet_has_header(pkt, &udp.hdr)) {
            udp_n++;
            printf(" UDP(%u->%u)",
                (unsigned)sly_udp_src_port(&udp),
                (unsigned)sly_udp_dst_port(&udp));
        }
        if (sly_packet_has_header(pkt, &arp.hdr)) {
            arp_n++;
            printf(" ARP(op=%u)", (unsigned)sly_arp_operation(&arp));
        }
#ifdef SLY_HAVE_PROTOCOL_INFRA
        {
            sly_dns_t dns;
            sly_dns_init(&dns);
            if (sly_packet_has_header(pkt, &dns.hdr)) {
                dns_n++;
                printf(" DNS(qd=%u)", (unsigned)sly_dns_question_count(&dns));
            }
        }
#endif
#ifdef SLY_HAVE_PROTOCOL_WEB
        {
            sly_http_t http;
            sly_http_init(&http);
            if (sly_packet_has_header(pkt, &http.hdr)) {
                size_t mlen = 0u;
                const char *method = sly_http_method(&http, &mlen);
                http_n++;
                printf(" HTTP(%.*s)", (int)mlen, method != NULL ? method : "");
            }
        }
#endif
        printf("\n");
    }

    sly_netpcap_close(np, &err);
    unlink(path);

    printf("dissected: eth=%u ip4=%u tcp=%u udp=%u arp=%u dns=%u http=%u\n",
        (unsigned)eth_n, (unsigned)ip4_n, (unsigned)tcp_n, (unsigned)udp_n,
        (unsigned)arp_n, (unsigned)dns_n, (unsigned)http_n);

    return 0;
}
