/*
 * Sly Technologies SDK - example ex811: pool-backed burst capture with next_burst() and dispatch_burst() (C)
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
 * Demonstrates pool-backed burst capture with sly_netpcap_next_burst()
 * and sly_netpcap_dispatch_burst(). Persists DNS/UDP packets inside a
 * burst via sly_packet_persist(), recycles the burst so non-persisted
 * packets return immediately, inspects the persisted packets, and recycles
 * them cleanly.
 *
 * Start here
 * ----------
 * main()   captures bursts with next_burst() and dispatch_burst()
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * <sly/protocol/core/packet_burst.h>
 * cpp/ex811_burst_capture.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/common/pool.h>
#include <sly/netpcap.h>
#include <sly/protocol/core/packet_burst.h>
#include <sly/protocol/tcpip/udp/udp.h>

#include "pcap_fixture.h"

struct burst_cb_ctx {
    uint32_t bursts;
    uint32_t packets;
};

static void on_burst(void *user, sly_packet_burst_t *burst)
{
    struct burst_cb_ctx *ctx = (struct burst_cb_ctx *)user;
    ctx->bursts++;
    ctx->packets += sly_packet_burst_count(burst);
    printf("  burst %u: %u packets\n",
        (unsigned)ctx->bursts, (unsigned)sly_packet_burst_count(burst));
}

int main(void)
{
    char path[256];
    sly_error_info_t err;
    sly_netpcap_settings_t settings;
    sly_netpcap_t *np;
    sly_memory_pool_t *pool;
    sly_packet_burst_t burst;
    sly_packet_t *slots[8];
    sly_packet_t *persisted[16];
    uint32_t persisted_count = 0u;
    uint32_t total_next = 0u;
    uint32_t i;
    int32_t n;
    struct burst_cb_ctx cb_ctx = {0u, 0u};

    sly_error_info_init(&err);
    snprintf(path, sizeof(path), "/tmp/sly_c_ex811_%ld.pcap", (long)getpid());
    if (example_write_sample_pcap(path, 4u) != 0) {
        fprintf(stderr, "failed to write fixture %s\n", path);
        return 1;
    }

    sly_netpcap_settings_init(&settings);
    settings.burst_size = 8u;

    /* Pass 1: next_burst() fills caller-provided slots; persist() keeps selected packets. */
    np = sly_netpcap_open_offline(path, &settings, &err);
    if (np == NULL) {
        fprintf(stderr, "open_offline failed: %s\n", err.message);
        unlink(path);
        return 1;
    }
    pool = sly_netpcap_packet_pool(np);

    if (sly_packet_burst_init(&burst, slots, 8u, &err) != SLY_OK) {
        fprintf(stderr, "burst_init failed: %s\n", err.message);
        sly_netpcap_close(np, &err);
        unlink(path);
        return 1;
    }

    while ((n = sly_netpcap_next_burst(np, &burst, 8u, &err)) > 0) {
        const uint32_t cnt = sly_packet_burst_count(&burst);
        total_next += cnt;
        for (i = 0u; i < cnt; ++i) {
            sly_packet_t *pkt = sly_packet_burst_at(&burst, i);
            sly_udp_t udp;
            sly_udp_init(&udp);
            if (sly_packet_has_header(pkt, &udp.hdr)
                && sly_udp_dst_port(&udp) == 53u
                && persisted_count < 16u) {
                sly_packet_t *kept = sly_packet_persist(pkt, &err);
                if (kept != NULL) {
                    persisted[persisted_count++] = kept;
                }
            }
        }
        /* Returns every slot to the pool; persisted packets stay alive. */
        sly_packet_burst_recycle(&burst, &err);
    }
    printf("next_burst: %u packets, persisted %u DNS packets\n",
        (unsigned)total_next, (unsigned)persisted_count);

    for (i = 0u; i < persisted_count; ++i) {
        sly_packet_recycle(persisted[i], &err);
    }
    printf("packet pool after recycle: %u of %u buffers free\n",
        (unsigned)sly_memory_pool_remaining(pool),
        (unsigned)sly_memory_pool_capacity(pool));
    sly_packet_burst_destroy(&burst);
    sly_netpcap_close(np, &err);

    /* Pass 2: dispatch_burst() delivers each burst to a callback and recycles it. */
    np = sly_netpcap_open_offline(path, &settings, &err);
    if (np == NULL) {
        fprintf(stderr, "second open_offline failed: %s\n", err.message);
        unlink(path);
        return 1;
    }
    printf("dispatch_burst:\n");
    while ((n = sly_netpcap_dispatch_burst(np, 8u, on_burst, &cb_ctx, &err)) > 0) {
    }
    sly_netpcap_close(np, &err);
    unlink(path);

    printf("dispatch_burst: %u packets in %u bursts\n",
        (unsigned)cb_ctx.packets, (unsigned)cb_ctx.bursts);
    return 0;
}
