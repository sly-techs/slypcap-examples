/*
 * Sly Technologies SDK - example ex803: basic live capture with create/activate and loop (C++)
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
 * captures packets with NetPcap::create(), pre-activation setters,
 * activate(), and loop(). Without --live, runs deterministically against a
 * temporary offline .pcap fixture.
 *
 * Start here
 * ----------
 * main()   captures packets via loop() in offline mode or --live mode
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * c/ex803_basic_live_capture.c
 */

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <cstring>
#include <exception>
#include <string>
#include <unistd.h>
#include <vector>

#include <sly/netpcap.hpp>

#include "sample_pcap.hpp"

using namespace sly::netpcap;
using sly::protocol::Packet;

namespace {

std::string pick_live_device()
{
    if (auto dev = NetPcap::default_device(); dev.has_value()) {
        return std::string(dev->name());
    }
    return {};
}

} /* namespace */

int main(int argc, char **argv)
{
    bool live = false;
    std::string iface;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--live") == 0) {
            live = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                iface = argv[++i];
            }
        }
    }

    const std::string path =
        "/tmp/sly_cpp_ex803_" + std::to_string(::getpid()) + ".pcap";

    try {
        std::uint32_t packets = 0u;
        std::uint64_t bytes = 0u;

        if (live) {
            if (iface.empty()) {
                iface = pick_live_device();
            }
            if (iface.empty()) {
                std::cerr << "no up non-loopback capture device found\n";
                return 1;
            }

            NetPcap cap = NetPcap::create(iface);
            cap.snaplen(2048u)
               .promiscuous(true)
               .timeout(std::chrono::milliseconds(100))
               .activate();

            std::cout << "live capture on " << iface << " (up to 5 packets)...\n";
            cap.loop(5, [&](Packet &pkt) {
                ++packets;
                bytes += pkt.length();
            });
            cap.close();
            std::cout << "captured " << packets << " live packets (" << bytes << " bytes)\n";
            return 0;
        }

        if (!example::write_sample_pcap(path, 2u)) {
            std::cerr << "failed to write sample pcap " << path << '\n';
            return 1;
        }

        NetPcap cap = NetPcap::open_offline(path);
        cap.loop(0, [&](Packet &pkt) {
            ++packets;
            bytes += pkt.length();
        });
        cap.close();
        std::filesystem::remove(path);
        std::cout << "offline loop captured " << packets << " packets (" << bytes << " bytes)\n";
        return 0;
    } catch (const std::exception &ex) {
        std::filesystem::remove(path);
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
