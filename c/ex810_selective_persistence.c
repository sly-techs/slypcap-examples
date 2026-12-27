/*
 * Sly Technologies SDK - example ex810: zero-copy dispatch with selective persist_to() and recycle() (C)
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
 * Captures packets zero-copy via sly_netpcap_dispatch(), selectively
 * persists only TCP packets into the handle's packet pool using
 * sly_packet_persist_to(), inspects those packets after dispatch()
 * returns, and recycles each one with sly_packet_recycle().
 *
 * Start here
 * ----------
 * main()   persists matching packets from a zero-copy dispatch callback
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * <sly/protocol/core/packet.h>
 * cpp/ex810_selective_persistence.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/common/pool.h>
#include <sly/netpcap.h>
#include <sly/protocol/tcpip/tcp/tcp.h>

#include "pcap_fixture.h"

#define MAX_SAVED 32u

struct persist_ctx {
    sly_memory_pool_t *pool;
    sly_packet_t *saved[MAX_SAVED];
    uint32_t saved_count;
};

/** Keeps a copy of every TCP packet; copies stay valid after the callback returns. */
static void on_packet(void *user, sly_packet_t *pkt)
{
    struct persist_ctx *ctx = (struct persist_ctx *)user;
    sly_tcp_t tcp;

    sly_tcp_init(&tcp);
    if (sly_packet_has_header(pkt, &tcp.hdr) && ctx->saved_count < MAX_SAVED) {
        sly_error_info_t err;
        sly_error_info_init(&err);
        sly_packet_t *kept = sly_packet_persist_to(pkt, ctx->pool, &err);
        if (kept != NULL) {
            ctx->saved[ctx->saved_count++] = kept;
        }
    }
}

int main(void)
{
    char path[256];
    sly_error_info_t err;
    sly_netpcap_t *np;
    struct persist_ctx ctx = {0};
    uint32_t i;

    sly_error_info_init(&err);
    snprintf(path, sizeof(path), "/tmp/sly_c_ex810_%ld.pcap", (long)getpid());
    if (example_write_sample_pcap(path, 2u) != 0) {
        fprintf(stderr, "failed to write fixture %s\n", path);
        return 1;
    }

    np = sly_netpcap_open_offline(path, NULL, &err);
    if (np == NULL) {
        fprintf(stderr, "open_offline failed: %s\n", err.message);
        unlink(path);
        return 1;
    }

    ctx.pool = sly_netpcap_packet_pool(np);
    printf("packet pool: %u of %u buffers free\n",
        (unsigned)sly_memory_pool_remaining(ctx.pool),
        (unsigned)sly_memory_pool_capacity(ctx.pool));

    if (sly_netpcap_dispatch(np, 0, on_packet, &ctx, &err) < 0) {
        fprintf(stderr, "dispatch failed: %s\n", err.message);
        sly_netpcap_close(np, &err);
        unlink(path);
        return 1;
    }
    printf("persisted %u TCP packets; packet pool: %u of %u buffers free\n",
        (unsigned)ctx.saved_count,
        (unsigned)sly_memory_pool_remaining(ctx.pool),
        (unsigned)sly_memory_pool_capacity(ctx.pool));

    /* Persisted packets stay valid after dispatch() returns. */
    for (i = 0u; i < ctx.saved_count; ++i) {
        sly_tcp_t tcp;
        sly_tcp_init(&tcp);
        if (sly_packet_has_header(ctx.saved[i], &tcp.hdr)) {
            printf("  persisted[%u]: frame #%llu tcp %u -> %u (%u bytes)\n",
                (unsigned)i,
                (unsigned long long)sly_packet_frame_number(ctx.saved[i]),
                (unsigned)sly_tcp_src_port(&tcp),
                (unsigned)sly_tcp_dst_port(&tcp),
                (unsigned)sly_packet_length(ctx.saved[i]));
        }
        sly_packet_recycle(ctx.saved[i], &err);
    }
    printf("after recycle: packet pool: %u of %u buffers free\n",
        (unsigned)sly_memory_pool_remaining(ctx.pool),
        (unsigned)sly_memory_pool_capacity(ctx.pool));

    sly_netpcap_close(np, &err);
    unlink(path);
    return 0;
}
