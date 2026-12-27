/*
 * Sly Technologies SDK - example ex805: offline .pcap file reading and EOF handling (C)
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
 * Opens an offline .pcap capture file with sly_netpcap_open_offline(),
 * inspects sly_netpcap_datalink() and sly_netpcap_snapshot(), and
 * reads packets with sly_netpcap_next() until clean EOF.
 *
 * Start here
 * ----------
 * main()   reads an offline .pcap file to EOF and prints file metadata
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * cpp/ex805_offline_file_reading.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/netpcap.h>

#include "pcap_fixture.h"

int main(void)
{
    char path[256];
    sly_error_info_t err;
    sly_netpcap_t *np;
    sly_packet_t *pkt = NULL;
    int dlt;
    int snap;
    int32_t rc;
    uint32_t count = 0u;
    uint64_t total_bytes = 0u;

    sly_error_info_init(&err);
    snprintf(path, sizeof(path), "/tmp/sly_c_ex805_%ld.pcap", (long)getpid());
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

    dlt = sly_netpcap_datalink(np);
    snap = sly_netpcap_snapshot(np);
    printf("offline file: datalink=%d snapshot=%d is_offline=%d\n",
        dlt, snap, sly_netpcap_is_offline(np) ? 1 : 0);

    for (;;) {
        rc = sly_netpcap_next(np, &pkt, &err);
        if (rc == SLY_NETPCAP_PACKET) {
            count++;
            total_bytes += sly_packet_length(pkt);
        } else if (rc == SLY_NETPCAP_TIMEOUT || rc == -(int32_t)SLY_ERR_END_OF_STREAM) {
            /* Offline handles signal EOF with -SLY_ERR_END_OF_STREAM (or timeout 0) and NULL packet. */
            break;
        } else {
            fprintf(stderr, "next failed: rc=%d msg=%s\n", (int)rc, err.message);
            sly_netpcap_close(np, &err);
            unlink(path);
            return 1;
        }
    }

    sly_netpcap_close(np, &err);
    unlink(path);

    printf("read %u packets (%llu bytes) to clean EOF\n",
        (unsigned)count, (unsigned long long)total_bytes);
    return 0;
}
