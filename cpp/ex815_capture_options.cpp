/*
 * Sly Technologies SDK - example ex815: capture options (C++)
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
 * <sly/netpcap.hpp>
 * c/ex815_capture_options.c
 */

#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>
#include <unistd.h>

#include <sly/netpcap.hpp>

#include "sample_pcap.hpp"

using namespace sly::netpcap;
using sly::protocol::Packet;

namespace {

/* Returns the named device when it exists, selected with match_if_present. */
std::string select_device(const std::string &device)
{
    for (const PcapDevice &dev : NetPcap::find_all_devs(DeviceFilter::all().match_if_present(device))) {
        if (dev.name() == device) {
            return std::string(dev.name());
        }
    }
    return {};
}

void print_list(const char *label, const std::vector<int> &values)
{
    std::cout << label << ':';
    for (int value : values) {
        std::cout << ' ' << value;
    }
    std::cout << (values.empty() ? " (none)" : "") << '\n';
}

} /* namespace */

int main(int argc, char **argv)
{
    const bool live = argc > 1;
    const std::string path =
        "/tmp/sly_cpp_ex815_" + std::to_string(::getpid()) + ".pcap";

    try {
        NetPcap cap;
        if (live) {
            const std::string device = select_device(argv[1]);
            if (device.empty()) {
                std::cerr << "capture device " << argv[1] << " not found\n";
                return 1;
            }

            /* Options chosen before activation. */
            cap = NetPcap::create(device);
            print_list("timestamp sources", cap.list_timestamp_types());
            std::cout << "monitor mode supported: " << (cap.can_set_rfmon() ? "yes" : "no") << '\n';
            cap.activate();
            std::cout << "live capture on " << device << '\n';

            /* Options that apply to an activated live handle. */
            try {
                cap.set_direction(Direction::InOut);
            } catch (const NotSupportedError &ex) {
                std::cout << "capture direction not supported: " << ex.what() << '\n';
            }
            cap.set_nonblocking();
        } else {
            if (!example::write_sample_pcap(path, 4u)) {
                std::cerr << "failed to write sample pcap " << path << '\n';
                return 1;
            }
            cap = NetPcap::open_offline(path);
            std::cout << "offline capture from sample file\n";
        }

        print_list("link-layer types", cap.list_datalinks());
        std::cout << "current link-layer type: " << cap.datalink() << '\n';
        std::cout << "timestamp precision: "
                  << (cap.timestamp_precision() == TimestampPrecision::Nanoseconds
                          ? "nanoseconds" : "microseconds")
                  << '\n';
        std::cout << "nonblocking: " << (cap.is_nonblocking() ? "yes" : "no") << '\n';

        /* A standalone filter tests packets without changing the capture filter. */
        PcapFilter udp = cap.compile_filter("udp");

        std::uint32_t packets = 0u;
        std::uint32_t udp_packets = 0u;
        for (std::uint32_t polls = 0u; packets < 4u && polls < 50u; ++polls) {
            if (cap.wait(std::chrono::milliseconds(100)) == WaitResult::Timeout) {
                continue;
            }
            Packet *pkt = cap.next();
            if (pkt == nullptr) {
                if (cap.is_offline()) {
                    break; /* end of the capture file */
                }
                continue;
            }
            ++packets;
            if (udp.matches(*pkt)) {
                ++udp_packets;
            }
        }
        std::cout << "read " << packets << " packets, " << udp_packets << " matched \"udp\"\n";

        cap.close();
        if (!live) {
            std::filesystem::remove(path);
        }
        return 0;
    } catch (const std::exception &ex) {
        if (!live) {
            std::filesystem::remove(path);
        }
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
