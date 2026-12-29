/*
 * Sly Technologies SDK - example ex804: capture settings, BPF filter, dispatch and stats (C++)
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
 * Configures fluent NetPcapSettings (snaplen, immediate mode, timeout),
 * applies a BPF filter with set_filter(), dispatches matching packets with
 * dispatch(), and queries stats() in --live mode. Runs offline by default.
 *
 * Start here
 * ----------
 * main()   filters HTTP/TCP packets with BPF and dispatches them
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * c/ex804_live_capture_filter.c
 */

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <cstring>
#include <exception>
#include <string>
#include <unistd.h>

#include <sly/netpcap.hpp>
#include <sly/protocol/tcpip/tcp/tcp.hpp>

#include "sample_pcap.hpp"

using namespace sly::netpcap;
using sly::protocol::Packet;
using sly::protocol::tcpip::Tcp;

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
        } else if (i == 1 && argv[i][0] != '-') {
            /* A device name as the first argument selects live capture on it. */
            live = true;
            iface = argv[i];
        }
    }

    const std::string path =
        "/tmp/sly_cpp_ex804_" + std::to_string(::getpid()) + ".pcap";

    try {
        NetPcapSettings settings;
        settings.snaplen(2048u)
                .promiscuous(true)
                .immediate_mode(true)
                .timeout(std::chrono::milliseconds(50));

        std::uint32_t matched = 0u;

        if (live) {
            /*
             * A device name given on the command line selects that device when
             * it exists, through match_if_present; otherwise the default live device is used.
             */
            const std::vector<PcapDevice> named =
                NetPcap::find_all_devs(DeviceFilter::all().match_if_present(iface));
            if (iface.empty() || named.empty() || named.front().name() != iface) {
                const auto dev = NetPcap::default_device();
                iface = dev.has_value() ? std::string(dev->name()) : std::string("lo");
            }
            NetPcap cap = NetPcap::open_live(iface, settings);
            cap.set_filter("tcp port 80");
            cap.dispatch(10, [&](Packet &pkt) {
                Tcp tcp;
                if (pkt.has_header(tcp) && tcp.dst_port() == 80u) {
                    ++matched;
                }
            });
            PcapStats st = cap.stats();
            std::cout << "live stats on " << iface << ": received=" << st.received()
                      << " dropped=" << st.dropped() << " ifdrop=" << st.interface_dropped()
                      << " matched=" << matched << '\n';
            cap.close();
            return 0;
        }

        if (!example::write_sample_pcap(path, 3u)) {
            std::cerr << "failed to write sample pcap " << path << '\n';
            return 1;
        }

        NetPcap cap = NetPcap::open_offline(path, settings);
        cap.set_filter("tcp port 80");
        cap.dispatch(0, [&](Packet &pkt) {
            Tcp tcp;
            if (pkt.has_header(tcp) && tcp.dst_port() == 80u) {
                ++matched;
            }
        });
        cap.close();
        std::filesystem::remove(path);
        std::cout << "BPF filter 'tcp port 80' matched " << matched << " packets\n";
        return 0;
    } catch (const std::exception &ex) {
        std::filesystem::remove(path);
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
