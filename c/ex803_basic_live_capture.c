/*
 * Sly Technologies SDK - example ex803: basic live capture with create/activate and loop (C)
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
 * Selects the first up non-loopback device (when --live is given) and
 * captures packets with sly_netpcap_create(), pre-activation setters,
 * sly_netpcap_activate(), and sly_netpcap_loop(). Without --live,
 * runs deterministically against a temporary offline .pcap fixture.
 *
 * Start here
 * ----------
 * main()   captures packets via loop() in offline mode or --live mode
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * cpp/ex803_basic_live_capture.cpp
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/netpcap.h>

#include "pcap_fixture.h"

struct capture_ctx {
    uint32_t packets;
    uint64_t bytes;
};

static void on_packet(void *user, sly_packet_t *pkt)
{
    struct capture_ctx *ctx = (struct capture_ctx *)user;
    ctx->packets++;
    ctx->bytes += sly_packet_length(pkt);
}

static bool pick_live_device(char out_name[256], sly_error_info_t *err)
{
    sly_netpcap_device_t dev;

    if (sly_netpcap_default_dev(&dev, err) == SLY_OK) {
        snprintf(out_name, 256u, "%s", dev.name);
        return true;
    }
    return false;
}

/*
 * A device name given on the command line selects that device when it
 * exists, through match_if_present; otherwise the default live device is used.
 */
static bool select_live_device(const char *device, char out_name[256], sly_error_info_t *err)
{
    if (device != NULL) {
        sly_netpcap_device_filter_t filter;
        sly_netpcap_device_filter_init(&filter);
        sly_netpcap_device_filter_set_match_if_present(&filter, device);
        sly_netpcap_devices_t *devs = sly_netpcap_find_devs(&filter, err);
        if (devs != NULL) {
            sly_netpcap_device_t dev;
            bool found = sly_netpcap_devices_count(devs) > 0u &&
                         sly_netpcap_devices_at(devs, 0u, &dev, err) == SLY_OK &&
                         strcmp(dev.name, device) == 0;
            sly_netpcap_devices_free(devs);
            if (found) {
                snprintf(out_name, 256u, "%s", dev.name);
                return true;
            }
        }
    }
    return pick_live_device(out_name, err);
}

int main(int argc, char **argv)
{
    bool live = false;
    const char *iface_arg = NULL;
    char dev_name[256];
    char path[256];
    sly_error_info_t err;
    sly_netpcap_t *np = NULL;
    struct capture_ctx ctx = {0u, 0u};
    int32_t rc;
    int i;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--live") == 0) {
            live = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                iface_arg = argv[++i];
            }
        } else if (i == 1 && argv[i][0] != '-') {
            /* A device name as the first argument selects live capture on it. */
            live = true;
            iface_arg = argv[i];
        }
    }

    sly_error_info_init(&err);

    if (live) {
        if (!select_live_device(iface_arg, dev_name, &err)) {
            fprintf(stderr, "no up non-loopback capture device found\n");
            return 1;
        }

        np = sly_netpcap_create(dev_name, NULL, &err);
        if (np == NULL) {
            fprintf(stderr, "create(%s) failed: %s\n", dev_name, err.message);
            return 1;
        }
        if (sly_netpcap_set_snaplen(np, 2048u, &err) != SLY_OK
            || sly_netpcap_set_promiscuous(np, true, &err) != SLY_OK
            || sly_netpcap_set_timeout(np, 100, &err) != SLY_OK
            || sly_netpcap_activate(np, &err) != SLY_OK) {
            fprintf(stderr, "activate(%s) failed: %s\n", dev_name, err.message);
            sly_netpcap_close(np, &err);
            return 1;
        }

        printf("live capture on %s (up to 5 packets)...\n", dev_name);
        rc = sly_netpcap_loop(np, 5, on_packet, &ctx, &err);
        sly_netpcap_close(np, &err);
        if (rc < 0) {
            fprintf(stderr, "loop failed: %s\n", err.message);
            return 1;
        }
        printf("captured %u live packets (%llu bytes)\n",
            (unsigned)ctx.packets, (unsigned long long)ctx.bytes);
        return 0;
    }

    snprintf(path, sizeof(path), "/tmp/sly_c_ex803_%ld.pcap", (long)getpid());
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

    rc = sly_netpcap_loop(np, 0, on_packet, &ctx, &err);
    sly_netpcap_close(np, &err);
    unlink(path);

    if (rc < 0) {
        fprintf(stderr, "loop failed: %s\n", err.message);
        return 1;
    }
    printf("offline loop captured %u packets (%llu bytes)\n",
        (unsigned)ctx.packets, (unsigned long long)ctx.bytes);
    return 0;
}
