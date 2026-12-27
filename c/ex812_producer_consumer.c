/*
 * Sly Technologies SDK - example ex812: producer-consumer burst handoff across worker threads (C)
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
 * Uses a thread-safe sly_memory_pool_t with NetPcap burst capture so a
 * capture producer thread persists packets from bursts and hands them
 * through a mutex-protected queue to two worker pthreads that inspect
 * headers and call sly_packet_recycle().
 *
 * Start here
 * ----------
 * main()   runs a capture thread and two worker threads with shared pool
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * <sly/common/pool.h>
 * cpp/ex812_producer_consumer.cpp
 */

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/common/pool.h>
#include <sly/netpcap.h>
#include <sly/protocol/core/packet_burst.h>
#include <sly/protocol/core/protocol_ids.h>

#include "pcap_fixture.h"

#define QUEUE_CAP 64u
#define WORKER_COUNT 2u

struct work_queue {
    pthread_mutex_t mu;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;
    sly_packet_t *items[QUEUE_CAP];
    uint32_t head;
    uint32_t tail;
    uint32_t size;
    bool done;
};

struct producer_args {
    sly_netpcap_t *np;
    struct work_queue *q;
    uint32_t produced;
};

struct worker_args {
    struct work_queue *q;
    uint32_t processed;
    uint32_t tcp_seen;
};

static void queue_push(struct work_queue *q, sly_packet_t *pkt)
{
    pthread_mutex_lock(&q->mu);
    while (q->size == QUEUE_CAP) {
        pthread_cond_wait(&q->not_full, &q->mu);
    }
    q->items[q->tail] = pkt;
    q->tail = (q->tail + 1u) % QUEUE_CAP;
    q->size++;
    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->mu);
}

static bool queue_pop(struct work_queue *q, sly_packet_t **out)
{
    pthread_mutex_lock(&q->mu);
    while (q->size == 0u && !q->done) {
        pthread_cond_wait(&q->not_empty, &q->mu);
    }
    if (q->size == 0u && q->done) {
        pthread_mutex_unlock(&q->mu);
        return false;
    }
    *out = q->items[q->head];
    q->head = (q->head + 1u) % QUEUE_CAP;
    q->size--;
    pthread_cond_signal(&q->not_full);
    pthread_mutex_unlock(&q->mu);
    return true;
}

static void queue_finish(struct work_queue *q)
{
    pthread_mutex_lock(&q->mu);
    q->done = true;
    pthread_cond_broadcast(&q->not_empty);
    pthread_mutex_unlock(&q->mu);
}

static void *producer_main(void *arg)
{
    struct producer_args *pa = (struct producer_args *)arg;
    sly_error_info_t err;
    sly_packet_burst_t burst;
    sly_packet_t *slots[8];
    int32_t n;

    sly_error_info_init(&err);
    if (sly_packet_burst_init(&burst, slots, 8u, &err) != SLY_OK) {
        fprintf(stderr, "burst_init failed: %s\n", err.message);
        queue_finish(pa->q);
        return NULL;
    }

    while ((n = sly_netpcap_next_burst(pa->np, &burst, 8u, &err)) > 0) {
        sly_packet_t *handed[8];
        uint32_t n_handed = 0u;
        uint32_t i;
        const uint32_t cnt = sly_packet_burst_count(&burst);
        for (i = 0u; i < cnt; ++i) {
            sly_packet_t *pkt = sly_packet_burst_at(&burst, i);
            sly_packet_t *kept = sly_packet_persist(pkt, &err);
            if (kept == NULL) {
                break;
            }
            handed[n_handed++] = kept;
        }
        /* Release the burst's reference before handing exclusive ownership to workers. */
        sly_packet_burst_recycle(&burst, &err);
        for (i = 0u; i < n_handed; ++i) {
            queue_push(pa->q, handed[i]);
            pa->produced++;
        }
    }

    sly_packet_burst_destroy(&burst);
    queue_finish(pa->q);
    return NULL;
}

static void *worker_main(void *arg)
{
    struct worker_args *wa = (struct worker_args *)arg;
    sly_packet_t *pkt = NULL;
    sly_error_info_t err;

    sly_error_info_init(&err);
    while (queue_pop(wa->q, &pkt)) {
        wa->processed++;
        if (sly_packet_is_present_id(pkt, SLY_PROTO_TCP)) {
            wa->tcp_seen++;
        }
        sly_packet_recycle(pkt, &err);
    }
    return NULL;
}

int main(void)
{
    char path[256];
    sly_error_info_t err;
    sly_pool_config_t pcfg;
    sly_memory_pool_t *pool;
    sly_netpcap_settings_t settings;
    sly_netpcap_t *np;
    struct work_queue q;
    struct producer_args pa;
    struct worker_args wa[WORKER_COUNT];
    pthread_t prod_tid;
    pthread_t work_tids[WORKER_COUNT];
    uint32_t total_processed = 0u;
    uint32_t total_tcp = 0u;
    uint32_t i;

    sly_error_info_init(&err);
    snprintf(path, sizeof(path), "/tmp/sly_c_ex812_%ld.pcap", (long)getpid());
    if (example_write_sample_pcap(path, 4u) != 0) {
        fprintf(stderr, "failed to write fixture %s\n", path);
        return 1;
    }

    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.struct_size = (uint32_t)sizeof(pcfg);
    pcfg.capacity = 128u;
    pcfg.object_size = 2048u;
    pcfg.view_capacity = 128u;
    pcfg.view_size = (uint32_t)sizeof(sly_packet_t);
    pcfg.threading = SLY_POOL_THREAD_SAFE;

    pool = sly_memory_pool_create(&pcfg, &err);
    if (pool == NULL) {
        fprintf(stderr, "pool_create failed: %s\n", err.message);
        unlink(path);
        return 1;
    }

    sly_netpcap_settings_init(&settings);
    settings.packet_pool = pool;
    settings.burst_size = 8u;

    np = sly_netpcap_open_offline(path, &settings, &err);
    if (np == NULL) {
        fprintf(stderr, "open_offline failed: %s\n", err.message);
        sly_memory_pool_destroy(pool);
        unlink(path);
        return 1;
    }

    memset(&q, 0, sizeof(q));
    pthread_mutex_init(&q.mu, NULL);
    pthread_cond_init(&q.not_empty, NULL);
    pthread_cond_init(&q.not_full, NULL);

    memset(&pa, 0, sizeof(pa));
    pa.np = np;
    pa.q = &q;
    memset(wa, 0, sizeof(wa));
    for (i = 0u; i < WORKER_COUNT; ++i) {
        wa[i].q = &q;
        pthread_create(&work_tids[i], NULL, worker_main, &wa[i]);
    }
    pthread_create(&prod_tid, NULL, producer_main, &pa);

    pthread_join(prod_tid, NULL);
    for (i = 0u; i < WORKER_COUNT; ++i) {
        pthread_join(work_tids[i], NULL);
        total_processed += wa[i].processed;
        total_tcp += wa[i].tcp_seen;
    }

    pthread_cond_destroy(&q.not_full);
    pthread_cond_destroy(&q.not_empty);
    pthread_mutex_destroy(&q.mu);

    sly_netpcap_close(np, &err);
    printf("producer=%u workers=%u tcp=%u\n",
        (unsigned)pa.produced, (unsigned)total_processed, (unsigned)total_tcp);
    printf("packet pool after recycle: %u of %u buffers free\n",
        (unsigned)sly_memory_pool_remaining(pool),
        (unsigned)sly_memory_pool_capacity(pool));
    sly_memory_pool_destroy(pool);
    unlink(path);
    return 0;
}
