/*
 * Sly Technologies SDK - example ex802: network interface enumeration (C++)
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
 * Enumerates host capture devices with NetPcap::find_all_devs() and prints
 * each device's name, flags, description, and attached addresses.
 *
 * Start here
 * ----------
 * main()   lists capture interfaces and their addresses
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * c/ex802_interface_enumeration.c
 */

#include <cstdint>
#include <iomanip>
#include <iostream>
#include <exception>
#include <vector>

#include <sly/netpcap.hpp>

using namespace sly::netpcap;

int main()
{
    try {
        std::cout << "libpcap: " << NetPcap::lib_version() << '\n';

        std::vector<PcapDevice> devs = NetPcap::find_all_devs();
        std::cout << "found " << devs.size() << " capture device(s)\n";

        for (std::size_t i = 0u; i < devs.size(); ++i) {
            const PcapDevice &dev = devs[i];
            const std::string flags_str = dev.flags_to_string();
            std::cout << "  [" << i << "] " << std::left << std::setw(16) << dev.name() << std::right
                      << " flags=0x" << std::hex << std::setw(8) << std::setfill('0') << dev.flags()
                      << std::dec << std::setfill(' ') << " (" << flags_str << ')'
                      << (dev.description().empty() ? "" : " - ") << dev.description() << '\n';

            for (const PcapAddress &addr : dev.addresses()) {
                if (!addr.addr().empty()) {
                    std::cout << "       family=" << addr.family() << " addr=" << addr.addr();
                    if (!addr.netmask().empty()) {
                        std::cout << " netmask=" << addr.netmask();
                    }
                    std::cout << '\n';
                }
            }
        }
        const DeviceFilter active_filter = DeviceFilter::active().has_ipv4();
        const std::vector<PcapDevice> active = NetPcap::find_all_devs(active_filter);
        std::cout << "filtered (up, running, non-loopback, IPv4): " << active.size() << " device(s)";
        if (!active.empty()) {
            std::cout << ", first: " << active.front().name();
        }
        std::cout << '\n';

        if (const auto def = NetPcap::default_device(); def.has_value()) {
            std::cout << "default capture device: " << def->name() << '\n';
        } else {
            std::cout << "default capture device: (none)\n";
        }
        return 0;
    } catch (const std::exception &ex) {
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
