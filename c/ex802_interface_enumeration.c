/*
 * Sly Technologies SDK - example ex802: network interface enumeration (C)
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
 * Enumerates host capture devices with sly_netpcap_find_all_devs() and
 * prints each device's name, flags, description, and attached addresses.
 *
 * Start here
 * ----------
 * main()   lists capture interfaces and their addresses
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * cpp/ex802_interface_enumeration.cpp
 */

#include <stdint.h>
#include <stdio.h>

#include <sly/common/error.h>
#include <sly/netpcap.h>

int main(void)
{
    sly_error_info_t err;
    sly_netpcap_devices_t *devs;
    uint32_t count;
    uint32_t i;

    sly_error_info_init(&err);
    printf("slypcap %s (%s)\n",
        sly_netpcap_version(),
        sly_netpcap_lib_version());

    devs = sly_netpcap_find_all_devs(&err);
    if (devs == NULL) {
        fprintf(stderr, "find_all_devs failed: %s\n", err.message);
        return 1;
    }

    count = sly_netpcap_devices_count(devs);
    printf("found %u capture device(s)\n", (unsigned)count);

    for (i = 0u; i < count; ++i) {
        sly_netpcap_device_t dev;
        uint32_t a;
        if (sly_netpcap_devices_at(devs, i, &dev, &err) != SLY_OK) {
            fprintf(stderr, "devices_at(%u) failed: %s\n", (unsigned)i, err.message);
            sly_netpcap_devices_free(devs);
            return 1;
        }
        char flags_str[96];
        printf("  [%u] %-16s flags=0x%08x (%s)%s%s\n",
            (unsigned)i,
            dev.name,
            (unsigned)dev.flags,
            sly_netpcap_device_flags_to_string(dev.flags, flags_str, sizeof(flags_str)),
            dev.description[0] != '\0' ? " - " : "",
            dev.description);

        for (a = 0u; a < dev.address_count; ++a) {
            sly_netpcap_address_t addr;
            if (sly_netpcap_devices_address_at(devs, i, a, &addr, &err) != SLY_OK) {
                fprintf(stderr, "devices_address_at(%u, %u) failed: %s\n",
                    (unsigned)i, (unsigned)a, err.message);
                sly_netpcap_devices_free(devs);
                return 1;
            }
            if (addr.addr[0] != '\0') {
                printf("       family=%u addr=%s", (unsigned)addr.family, addr.addr);
                if (addr.netmask[0] != '\0') {
                    printf(" netmask=%s", addr.netmask);
                }
                printf("\n");
            }
        }
    }

    sly_netpcap_devices_free(devs);

    /* Filtered enumeration with sly_netpcap_device_filter_t. */
    {
        sly_netpcap_device_filter_t filter;
        sly_netpcap_devices_t *active;
        sly_netpcap_device_t first;

        sly_netpcap_device_filter_active(&filter);
        filter.has_ipv4 = SLY_NETPCAP_FILTER_REQUIRE;

        active = sly_netpcap_find_devs(&filter, &err);
        if (active == NULL) {
            fprintf(stderr, "find_devs failed: %s\n", err.message);
            return 1;
        }
        count = sly_netpcap_devices_count(active);
        printf("filtered (up, running, non-loopback, IPv4): %u device(s)", (unsigned)count);
        if (count > 0u && sly_netpcap_devices_at(active, 0u, &first, &err) == SLY_OK) {
            printf(", first: %s", first.name);
        }
        printf("\n");
        sly_netpcap_devices_free(active);

        if (sly_netpcap_default_dev(&first, &err) == SLY_OK) {
            printf("default capture device: %s\n", first.name);
        } else {
            printf("default capture device: (none)\n");
        }
    }
    return 0;
}
