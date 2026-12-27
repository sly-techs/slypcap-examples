/*
 * Sly Technologies SDK - example ex815: raw pcap_t* interop via wrap() and handle() (C)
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
 * Demonstrates adopting an existing libpcap pcap_t* handle with
 * sly_netpcap_wrap() in both SLY_NETPCAP_BORROW and
 * SLY_NETPCAP_OWN ownership modes, querying who owns the underlying
 * pcap_t* with sly_netpcap_handle_ownership(), and invoking raw
 * libpcap functions on sly_netpcap_handle().
 *
 * Start here
 * ----------
 * main()   wraps raw pcap_t* handles in BORROW and OWN modes
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * cpp/ex815_libpcap_interop.cpp
 */

#include <pcap/pcap.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/netpcap.h>

#include "pcap_fixture.h"

static const char *ownership_name(sly_netpcap_ownership_t ownership)
{
    return ownership == SLY_NETPCAP_OWN ? "OWN" : "BORROW";
}

int main(void)
{
    char path[256];
    char errbuf[PCAP_ERRBUF_SIZE];
    sly_error_info_t err;
    pcap_t *raw;
    sly_netpcap_t *np;
    sly_packet_t *pkt = NULL;
    uint32_t count;

    sly_error_info_init(&err);
    snprintf(path, sizeof(path), "/tmp/sly_c_ex815_%ld.pcap", (long)getpid());
    if (example_write_sample_pcap(path, 1u) != 0) {
        fprintf(stderr, "failed to write fixture %s\n", path);
        return 1;
    }

    /* 1. BORROW: the caller keeps ownership of the pcap_t* and closes it with pcap_close(). */
    raw = pcap_open_offline(path, errbuf);
    if (raw == NULL) {
        fprintf(stderr, "pcap_open_offline failed: %s\n", errbuf);
        unlink(path);
        return 1;
    }
    np = sly_netpcap_wrap(raw, SLY_NETPCAP_BORROW, NULL, &err);
    if (np == NULL) {
        fprintf(stderr, "wrap(BORROW) failed: %s\n", err.message);
        pcap_close(raw);
        unlink(path);
        return 1;
    }

    printf("borrowed handle: ownership=%s, libpcap datalink=%d\n",
        ownership_name(sly_netpcap_handle_ownership(np)),
        pcap_datalink(sly_netpcap_handle(np)));
    count = 0u;
    while (sly_netpcap_next(np, &pkt, &err) == SLY_NETPCAP_PACKET) {
        count++;
    }
    printf("  read %u packets through the borrowed handle\n", (unsigned)count);

    sly_netpcap_close(np, &err);
    pcap_close(raw);

    /* 2. OWN: sly_netpcap_close() also closes the underlying pcap_t*. */
    raw = pcap_open_offline(path, errbuf);
    if (raw == NULL) {
        fprintf(stderr, "second pcap_open_offline failed: %s\n", errbuf);
        unlink(path);
        return 1;
    }
    np = sly_netpcap_wrap(raw, SLY_NETPCAP_OWN, NULL, &err);
    if (np == NULL) {
        fprintf(stderr, "wrap(OWN) failed: %s\n", err.message);
        pcap_close(raw);
        unlink(path);
        return 1;
    }

    printf("owned handle: ownership=%s\n",
        ownership_name(sly_netpcap_handle_ownership(np)));
    count = 0u;
    while (sly_netpcap_next(np, &pkt, &err) == SLY_NETPCAP_PACKET) {
        count++;
    }
    printf("  read %u packets through the owned handle\n", (unsigned)count);

    sly_netpcap_close(np, &err);
    unlink(path);
    return 0;
}
