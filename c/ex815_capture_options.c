/*
 * Sly Technologies SDK - example ex815: capture options (C)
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
 * Shows NetPcap capture options: timestamp sources and monitor mode
 * support before activation, link-layer types, capture direction,
 * nonblocking reads with wait(), timestamp precision, and a standalone
 * packet filter that tests packets one by one.
 *
 * Without arguments the example reads a sample capture file. With a
 * device name it captures live on that device, selected with
 * match_if_present.
 *
 * Start here
 * ----------
 * main()   opens the capture and prints its options
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * cpp/ex815_capture_options.cpp
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/netpcap.h>

#include "pcap_fixture.h"

/* Returns the named device when it exists, selected with match_if_present. */
static bool select_device(const char *device, char out_name[256], sly_error_info_t *err)
{
    sly_netpcap_device_filter_t filter;
    sly_netpcap_device_filter_init(&filter);
    sly_netpcap_device_filter_set_match_if_present(&filter, device);
    sly_netpcap_devices_t *devs = sly_netpcap_find_devs(&filter, err);
    if (devs == NULL) {
        return false;
    }
    sly_netpcap_device_t dev;
    bool found = false;
    for (uint32_t i = 0; i < sly_netpcap_devices_count(devs); ++i) {
        if (sly_netpcap_devices_at(devs, i, &dev, err) == SLY_OK && strcmp(dev.name, device) == 0) {
            snprintf(out_name, 256u, "%s", dev.name);
            found = true;
            break;
        }
    }
    sly_netpcap_devices_free(devs);
    return found;
}

static void print_list(const char *label, const int32_t *values, int32_t count)
{
    printf("%s:", label);
    for (int32_t i = 0; i < count; ++i) {
        printf(" %d", values[i]);
    }
    printf("%s\n", count == 0 ? " (none)" : "");
}

int main(int argc, char **argv)
{
    const bool live = argc > 1;
    char device[256];
    char path[256];
    sly_error_info_t err;
    sly_netpcap_t *np;

    sly_error_info_init(&err);

    if (live) {
        if (!select_device(argv[1], device, &err)) {
            fprintf(stderr, "capture device %s not found\n", argv[1]);
            return 1;
        }

        /* Options chosen before activation. */
        np = sly_netpcap_create(device, NULL, &err);
        if (np == NULL) {
            fprintf(stderr, "create(%s) failed: %s\n", device, err.message);
            return 1;
        }
        int32_t types[16];
        int32_t type_count = sly_netpcap_list_timestamp_types(np, types, 16u, &err);
        print_list("timestamp sources", types, type_count > 0 ? type_count : 0);
        printf("monitor mode supported: %s\n",
            sly_netpcap_can_set_rfmon(np, &err) == 1 ? "yes" : "no");

        if (sly_netpcap_activate(np, &err) != SLY_OK) {
            fprintf(stderr, "activate(%s) failed: %s\n", device, err.message);
            sly_netpcap_close(np, &err);
            return 1;
        }
        printf("live capture on %s\n", device);

        /* Options that apply to an activated live handle. */
        if (sly_netpcap_set_direction(np, SLY_NETPCAP_DIR_INOUT, &err) != SLY_OK) {
            printf("capture direction not supported: %s\n", err.message);
        }
        if (sly_netpcap_set_nonblocking(np, true, &err) != SLY_OK) {
            fprintf(stderr, "nonblocking mode failed: %s\n", err.message);
        }
    } else {
        snprintf(path, sizeof(path), "/tmp/sly_c_ex815_%ld.pcap", (long)getpid());
        if (example_write_sample_pcap(path, 4u) != 0) {
            fprintf(stderr, "failed to write fixture %s\n", path);
            return 1;
        }
        np = sly_netpcap_open_offline(path, NULL, &err);
        if (np == NULL) {
            fprintf(stderr, "open_offline failed: %s\n", err.message);
            unlink(path);
            return 1;
        }
        printf("offline capture from sample file\n");
    }

    int32_t links[16];
    int32_t link_count = sly_netpcap_list_datalinks(np, links, 16u, &err);
    print_list("link-layer types", links, link_count > 0 ? link_count : 0);
    printf("current link-layer type: %d\n", sly_netpcap_datalink(np));
    printf("timestamp precision: %s\n",
        sly_netpcap_timestamp_precision(np) == SLY_NETPCAP_TSTAMP_PRECISION_NANO
            ? "nanoseconds" : "microseconds");
    printf("nonblocking: %s\n", sly_netpcap_is_nonblocking(np) ? "yes" : "no");

    /* A standalone filter tests packets without changing the capture filter. */
    sly_netpcap_filter_t *udp = sly_netpcap_filter_compile(np, "udp", &err);
    if (udp == NULL) {
        fprintf(stderr, "filter compile failed: %s\n", err.message);
    }

    uint32_t packets = 0u;
    uint32_t udp_packets = 0u;
    for (uint32_t polls = 0u; packets < 4u && polls < 50u; ++polls) {
        int32_t ready = sly_netpcap_wait(np, 100, &err);
        if (ready < 0) {
            fprintf(stderr, "wait failed: %s\n", err.message);
            break;
        }
        if (ready == SLY_NETPCAP_WAIT_TIMEOUT) {
            continue;
        }
        sly_packet_t *pkt = NULL;
        int32_t rc = sly_netpcap_next(np, &pkt, &err);
        if (rc == SLY_NETPCAP_TIMEOUT) {
            continue;
        }
        if (rc != SLY_NETPCAP_PACKET) {
            break; /* end of the capture file */
        }
        ++packets;
        if (udp != NULL && sly_netpcap_filter_match(udp, pkt, &err) == 1) {
            ++udp_packets;
        }
    }
    printf("read %u packets, %u matched \"udp\"\n", (unsigned)packets, (unsigned)udp_packets);

    sly_netpcap_filter_free(udp);
    sly_netpcap_close(np, &err);
    if (!live) {
        unlink(path);
    }
    return 0;
}
