/*
 * Sly Technologies SDK - example ex804: capture settings, BPF filter, dispatch and stats (C)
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
 * Configures sly_netpcap_settings_t (snaplen, immediate mode, timeout),
 * applies a BPF filter with sly_netpcap_set_filter(), dispatches
 * matching packets with sly_netpcap_dispatch(), and reads
 * sly_netpcap_stats() in --live mode. Runs offline by default.
 *
 * Start here
 * ----------
 * main()   filters HTTP/TCP packets with BPF and dispatches them
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * cpp/ex804_live_capture_filter.cpp
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/netpcap.h>
#include <sly/protocol/tcpip/tcp/tcp.h>

#include "pcap_fixture.h"

struct filter_ctx {
    uint32_t matched;
};

static void on_http(void *user, sly_packet_t *pkt)
{
    struct filter_ctx *ctx = (struct filter_ctx *)user;
    sly_tcp_t tcp;

    sly_tcp_init(&tcp);
    if (sly_packet_has_header(pkt, &tcp.hdr)
        && sly_tcp_dst_port(&tcp) == 80u) {
        ctx->matched++;
    }
}

int main(int argc, char **argv)
{
    bool live = false;
    const char *iface = NULL;
    char dev_buf[256];
    char path[256];
    sly_error_info_t err;
    sly_netpcap_settings_t settings;
    sly_netpcap_t *np = NULL;
    struct filter_ctx ctx = {0u};
    int i;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--live") == 0) {
            live = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                iface = argv[++i];
            }
        } else if (i == 1 && argv[i][0] != '-') {
            /* A device name as the first argument selects live capture on it. */
            live = true;
            iface = argv[i];
        }
    }

    sly_error_info_init(&err);
    sly_netpcap_settings_init(&settings);
    settings.snaplen = 2048u;
    settings.promiscuous = 1u;
    settings.immediate_mode = 1u;
    settings.timeout_ms = 50;

    if (live) {
        sly_netpcap_stats_t st;
        /*
         * A device name given on the command line selects that device when it
         * exists, through match_if_present; otherwise the default live device is used.
         */
        bool named = false;
        if (iface != NULL) {
            sly_netpcap_device_filter_t filter;
            sly_netpcap_device_filter_init(&filter);
            sly_netpcap_device_filter_set_match_if_present(&filter, iface);
            sly_netpcap_devices_t *devs = sly_netpcap_find_devs(&filter, &err);
            if (devs != NULL) {
                sly_netpcap_device_t dev;
                named = sly_netpcap_devices_count(devs) > 0u &&
                        sly_netpcap_devices_at(devs, 0u, &dev, &err) == SLY_OK &&
                        strcmp(dev.name, iface) == 0;
                sly_netpcap_devices_free(devs);
            }
        }
        if (!named) {
            sly_netpcap_device_t dev;
            if (sly_netpcap_default_dev(&dev, &err) == SLY_OK) {
                snprintf(dev_buf, sizeof(dev_buf), "%s", dev.name);
                iface = dev_buf;
            } else {
                iface = "lo";
            }
        }
        np = sly_netpcap_open_live(iface, &settings, &err);
        if (np == NULL) {
            fprintf(stderr, "open_live(%s) failed: %s\n", iface, err.message);
            return 1;
        }
        if (sly_netpcap_set_filter(np, "tcp port 80", &err) != SLY_OK) {
            fprintf(stderr, "set_filter failed: %s\n", err.message);
            sly_netpcap_close(np, &err);
            return 1;
        }
        if (sly_netpcap_dispatch(np, 10, on_http, &ctx, &err) < 0) {
            fprintf(stderr, "dispatch failed: %s\n", err.message);
            sly_netpcap_close(np, &err);
            return 1;
        }
        if (sly_netpcap_stats(np, &st, &err) == SLY_OK) {
            printf("live stats on %s: received=%u dropped=%u ifdrop=%u matched=%u\n",
                iface, (unsigned)st.received, (unsigned)st.dropped,
                (unsigned)st.interface_dropped, (unsigned)ctx.matched);
        }
        sly_netpcap_close(np, &err);
        return 0;
    }

    snprintf(path, sizeof(path), "/tmp/sly_c_ex804_%ld.pcap", (long)getpid());
    if (example_write_sample_pcap(path, 3u) != 0) {
        fprintf(stderr, "failed to write fixture %s\n", path);
        return 1;
    }

    np = sly_netpcap_open_offline(path, &settings, &err);
    if (np == NULL) {
        fprintf(stderr, "open_offline failed: %s\n", err.message);
        unlink(path);
        return 1;
    }

    if (sly_netpcap_set_filter(np, "tcp port 80", &err) != SLY_OK) {
        fprintf(stderr, "set_filter failed: %s\n", err.message);
        sly_netpcap_close(np, &err);
        unlink(path);
        return 1;
    }

    if (sly_netpcap_dispatch(np, 0, on_http, &ctx, &err) < 0) {
        fprintf(stderr, "dispatch failed: %s\n", err.message);
        sly_netpcap_close(np, &err);
        unlink(path);
        return 1;
    }
    sly_netpcap_close(np, &err);
    unlink(path);

    printf("BPF filter 'tcp port 80' matched %u packets\n", (unsigned)ctx.matched);
    return 0;
}
