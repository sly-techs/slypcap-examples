/*
 * Sly Technologies SDK - deterministic offline sample pcap builder for netpcap examples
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
 * Generates a small, self-contained libpcap (.pcap, DLT_EN10MB) file on disk
 * using the stateless WireFrames builders from slypack-protocol-core so every
 * example runs deterministically without root privileges or live network
 * traffic.
 *
 * Start here
 * ----------
 * example_write_sample_pcap()  write repeat_count * 5 diverse frames to path
 *
 * See also
 * --------
 * <sly/protocol/core/wire_frames.h>
 * <sly/netpcap.h>
 */

#ifndef SLY_NETPCAP_EXAMPLES_SAMPLE_PCAP_H
#define SLY_NETPCAP_EXAMPLES_SAMPLE_PCAP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <sly/protocol/core/wire_frames.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Number of frames emitted per repeat cycle by example_write_sample_pcap(). */
#define EXAMPLE_SAMPLE_PCAP_FRAMES_PER_CYCLE 5u

static inline void example_put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void example_put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline int example_write_record(
    FILE *fp,
    uint32_t ts_sec,
    uint32_t ts_usec,
    const uint8_t *frame,
    size_t frame_len)
{
    uint8_t rec[16];
    example_put_le32(rec + 0u, ts_sec);
    example_put_le32(rec + 4u, ts_usec);
    example_put_le32(rec + 8u, (uint32_t)frame_len);
    example_put_le32(rec + 12u, (uint32_t)frame_len);
    if (fwrite(rec, 1u, sizeof(rec), fp) != sizeof(rec)) {
        return -1;
    }
    if (fwrite(frame, 1u, frame_len, fp) != frame_len) {
        return -1;
    }
    return 0;
}

/**
 * Writes a valid libpcap file (DLT_EN10MB) at path containing
 * repeat_count * EXAMPLE_SAMPLE_PCAP_FRAMES_PER_CYCLE frames built via
 * sly_wire_frames_*.
 * Returns 0 on success, -1 on I/O failure.
 */
static inline int example_write_sample_pcap(const char *path, uint32_t repeat_count)
{
    static const uint8_t arp_payload[28] = {
        0x00u, 0x01u,             /* HTYPE: Ethernet */
        0x08u, 0x00u,             /* PTYPE: IPv4 */
        0x06u, 0x04u,             /* HLEN=6, PLEN=4 */
        0x00u, 0x01u,             /* OPER: request */
        0x66u, 0x77u, 0x88u, 0x99u, 0xAAu, 0xBBu, /* SHA */
        192u, 0u, 2u, 10u,        /* SPA: 192.0.2.10 */
        0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, /* THA */
        192u, 0u, 2u, 1u          /* TPA: 192.0.2.1 */
    };
    uint8_t ghdr[24];
    uint8_t frame[512];
    FILE *fp;
    uint32_t cycle;
    uint32_t ts_sec = 1700000000u;
    uint32_t ts_usec = 0u;

    if (path == NULL || repeat_count == 0u) {
        return -1;
    }

    fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }

    example_put_le32(ghdr + 0u, 0xA1B2C3D4u); /* magic */
    example_put_le16(ghdr + 4u, 2u);          /* version major */
    example_put_le16(ghdr + 6u, 4u);          /* version minor */
    example_put_le32(ghdr + 8u, 0u);          /* thiszone */
    example_put_le32(ghdr + 12u, 0u);         /* sigfigs */
    example_put_le32(ghdr + 16u, 65535u);     /* snaplen */
    example_put_le32(ghdr + 20u, 1u);         /* DLT_EN10MB */
    if (fwrite(ghdr, 1u, sizeof(ghdr), fp) != sizeof(ghdr)) {
        fclose(fp);
        return -1;
    }

    for (cycle = 0u; cycle < repeat_count; ++cycle) {
        size_t len;

        /* 1. TCP HTTP GET on port 80 */
        len = sly_wire_frames_http_get(
            frame, sizeof(frame),
            NULL, NULL,
            (uint16_t)(54321u + cycle),
            "example.com", "/index.html");
        if (len == 0u || example_write_record(fp, ts_sec, ts_usec, frame, len) != 0) {
            fclose(fp);
            return -1;
        }
        ts_usec += 1000u;

        /* 2. TCP frame on port 443 */
        len = sly_wire_frames_tcp(
            frame, sizeof(frame),
            (uint16_t)(54400u + cycle), 443u,
            16u, 44u, 64u, (uint8_t)cycle);
        if (len == 0u || example_write_record(fp, ts_sec, ts_usec, frame, len) != 0) {
            fclose(fp);
            return -1;
        }
        ts_usec += 1000u;

        /* 3. UDP DNS query on port 53 (untagged) */
        len = sly_wire_frames_dns(
            frame, sizeof(frame),
            NULL, NULL,
            (uint16_t)(53001u + cycle), 53u,
            "example.com", SLY_WIRE_FRAMES_NO_VLAN);
        if (len == 0u || example_write_record(fp, ts_sec, ts_usec, frame, len) != 0) {
            fclose(fp);
            return -1;
        }
        ts_usec += 1000u;

        /* 4. UDP datagram on port 5000 */
        len = sly_wire_frames_udp(
            frame, sizeof(frame),
            (uint16_t)(40000u + cycle), 5000u,
            18u, 50u, 64u, (uint8_t)cycle);
        if (len == 0u || example_write_record(fp, ts_sec, ts_usec, frame, len) != 0) {
            fclose(fp);
            return -1;
        }
        ts_usec += 1000u;

        /* 5. ARP request (Ethernet II EtherType 0x0806) */
        len = sly_wire_frames_eth(
            frame, sizeof(frame),
            0x0806u, arp_payload, (uint16_t)sizeof(arp_payload), 0u);
        if (len == 0u || example_write_record(fp, ts_sec, ts_usec, frame, len) != 0) {
            fclose(fp);
            return -1;
        }
        ts_usec += 1000u;
    }

    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* SLY_NETPCAP_EXAMPLES_SAMPLE_PCAP_H */
