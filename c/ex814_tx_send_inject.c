/*
 * Sly Technologies SDK - example ex814: pooled TxBuffer, send/inject, and Packet::compact() (C)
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
 * Allocates a pooled transmit buffer (sly_view_t) with
 * sly_netpcap_tx_alloc(), populates an Ethernet/IPv4/UDP frame, and
 * recycles it cleanly. Also constructs a two-segment chained packet and makes its bytes
 * contiguous with
 * sly_packet_compact(). Pass --live <iface> to transmit on wire.
 *
 * Start here
 * ----------
 * main()   exercises TxBuffer lifecycle, compact(), and optional --live TX
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * <sly/protocol/core/packet.h>
 * cpp/ex814_tx_send_inject.cpp
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/common/internal/memory_backend.h>
#include <sly/common/memory.h>
#include <sly/common/pool.h>
#include <sly/netpcap.h>

#include "pcap_fixture.h"


int main(int argc, char **argv)
{
    bool live = false;
    const char *iface = "lo";
    char path[256];
    uint8_t frame[128];
    size_t frame_len;
    sly_error_info_t err;
    sly_netpcap_t *np = NULL;
    sly_memory_pool_t *pool;
    sly_view_t *tx;
    sly_memory_t *seg1;
    sly_memory_t *seg2;
    sly_packet_t pkt;
    int i;
    int status = 0;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--live") == 0) {
            live = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                iface = argv[++i];
            }
        }
    }

    frame_len = sly_wire_frames_udp(frame, sizeof(frame), 40000u, 5000u, 18u, 50u, 64u, 0u);

    sly_error_info_init(&err);
    snprintf(path, sizeof(path), "/tmp/sly_c_ex814_%ld.pcap", (long)getpid());

    if (live) {
        np = sly_netpcap_open_live(iface, NULL, &err);
        if (np == NULL) {
            fprintf(stderr, "open_live(%s) failed: %s\n", iface, err.message);
            return 1;
        }
    } else {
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
    }
    pool = sly_netpcap_packet_pool(np);

    /* 1. Allocate a pooled transmit buffer, fill it, and send it when live. */
    tx = sly_netpcap_tx_alloc(np, &err);
    if (tx == NULL) {
        fprintf(stderr, "tx_alloc failed: %s\n", err.message);
        status = 1;
        goto cleanup;
    }
    memcpy(tx->data, frame, frame_len);
    sly_netpcap_tx_set_length(np, tx, (uint32_t)frame_len, &err);
    printf("tx buffer: %zu-byte frame in a %u-byte buffer\n",
        frame_len, (unsigned)sly_netpcap_tx_capacity(tx));
    if (live) {
        sly_netpcap_send_tx(np, tx, &err);
        printf("inject_tx sent %d bytes on %s\n",
            (int)sly_netpcap_inject_tx(np, tx, &err), iface);
    }
    sly_netpcap_tx_recycle(np, tx, &err);

    /* 2. Build one frame from two linked segments, then compact() it into one segment. */
    seg1 = sly_memory_pool_alloc(pool, &err);
    seg2 = sly_memory_pool_alloc(pool, &err);
    if (seg1 == NULL || seg2 == NULL) {
        fprintf(stderr, "segment alloc failed: %s\n", err.message);
        status = 1;
        goto cleanup;
    }

    sly_memory_set_window(seg1, 0u, 34u, &err);
    memcpy(sly_memory_data(seg1), frame, 34u);
    sly_memory_set_window(seg2, 0u, (uint32_t)(frame_len - 34u), &err);
    memcpy(sly_memory_data(seg2), frame + 34u, frame_len - 34u);

    sly_memory_link(seg1, seg2, &err);
    sly_memory_release(seg2);

    sly_packet_init(&pkt);
    sly_packet_bind(&pkt, seg1, 0u, 34u, &err);
    /*
     * bind() covers bytes inside the first segment only. compact() copies
     * the packet length, so extend it over the whole chain.
     */
    pkt.view.len = (uint32_t)frame_len;
    printf("chained packet: %u bytes bound, %u segments in the chain\n",
        (unsigned)sly_packet_length(&pkt),
        (unsigned)sly_memory_chain_count(pkt.view.mem));

    /* Transmit sends one contiguous buffer, so compact the chain first. */
    if (sly_packet_compact(&pkt, NULL, &err) != SLY_OK) {
        fprintf(stderr, "packet_compact failed: %s\n", err.message);
        status = 1;
    } else {
        printf("after compact(): %u contiguous bytes\n",
            (unsigned)sly_packet_length(&pkt));
        if (live && sly_netpcap_send_packet(np, &pkt, &err) != SLY_OK) {
            fprintf(stderr, "send_packet failed: %s\n", err.message);
            status = 1;
        }
    }

    /* A packet that is not pooled leaves the old chain with its owner. */
    if (pkt.view.mem != seg1) {
        sly_memory_release(seg1);
    }

    {
        sly_memory_t *compacted = pkt.view.mem;
        sly_packet_unbind(&pkt, &err);
        if (compacted != NULL) {
            sly_memory_release(compacted);
        }
    }
    printf("packet pool: %u of %u buffers free\n",
        (unsigned)sly_memory_pool_remaining(pool),
        (unsigned)sly_memory_pool_capacity(pool));

cleanup:
    sly_netpcap_close(np, &err);
    if (!live) {
        unlink(path);
    }
    return status;
}
