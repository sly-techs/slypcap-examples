/*
 * Sly Technologies SDK - example ex813: writing filtered packets with PcapDumper and read-back (C)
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
 * Reads an offline .pcap file, writes only TCP packets to a second .pcap
 * file via sly_netpcap_dump_open() and sly_netpcap_dump_write(),
 * flushes and closes the dumper, and reads the written file back.
 *
 * Start here
 * ----------
 * main()   writes filtered TCP packets to a .pcap file and reads them back
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * cpp/ex813_pcap_dumper.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/netpcap.h>
#include <sly/protocol/core/protocol_ids.h>

#include "pcap_fixture.h"

int main(void)
{
    char in_path[256];
    char out_path[256];
    sly_error_info_t err;
    sly_netpcap_t *src;
    sly_netpcap_t *reader;
    sly_netpcap_dumper_t *dumper;
    sly_packet_t *pkt = NULL;
    uint64_t written = 0u;
    uint32_t readback = 0u;

    sly_error_info_init(&err);
    snprintf(in_path, sizeof(in_path), "/tmp/sly_c_ex813_in_%ld.pcap", (long)getpid());
    snprintf(out_path, sizeof(out_path), "/tmp/sly_c_ex813_out_%ld.pcap", (long)getpid());

    if (example_write_sample_pcap(in_path, 3u) != 0) {
        fprintf(stderr, "failed to write fixture %s\n", in_path);
        return 1;
    }

    src = sly_netpcap_open_offline(in_path, NULL, &err);
    if (src == NULL) {
        fprintf(stderr, "open_offline failed: %s\n", err.message);
        unlink(in_path);
        return 1;
    }

    dumper = sly_netpcap_dump_open(src, out_path, &err);
    if (dumper == NULL) {
        fprintf(stderr, "dump_open failed: %s\n", err.message);
        sly_netpcap_close(src, &err);
        unlink(in_path);
        return 1;
    }

    while (sly_netpcap_next(src, &pkt, &err) == SLY_NETPCAP_PACKET) {
        if (sly_packet_is_present_id(pkt, SLY_PROTO_TCP)) {
            if (sly_netpcap_dump_write(dumper, pkt, &err) != SLY_OK) {
                fprintf(stderr, "dump_write failed: %s\n", err.message);
                break;
                break;
            }
        }
    }

    if (sly_netpcap_dump_flush(dumper, &err) != SLY_OK) {
        fprintf(stderr, "dump_flush failed: %s\n", err.message);
    }
    written = sly_netpcap_dump_packet_count(dumper);
    sly_netpcap_dump_close(dumper);
    sly_netpcap_close(src, &err);

    reader = sly_netpcap_open_offline(out_path, NULL, &err);
    if (reader == NULL) {
        fprintf(stderr, "readback open_offline failed: %s\n", err.message);
        unlink(in_path);
        unlink(out_path);
        return 1;
    }

    while (sly_netpcap_next(reader, &pkt, &err) == SLY_NETPCAP_PACKET) {
        readback++;
    }
    sly_netpcap_close(reader, &err);

    unlink(in_path);
    unlink(out_path);

    printf("dumped %llu TCP packets; reopened %s and read back %u packets\n",
        (unsigned long long)written, out_path, (unsigned)readback);
    return 0;
}
