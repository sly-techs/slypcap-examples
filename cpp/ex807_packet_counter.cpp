/*
 * Sly Technologies SDK - example ex807: protocol and byte counter with capture statistics (C++)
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
 * Counts packets and bytes per protocol (TCP, UDP, ARP, other) using
 * NetPcap::loop() and demonstrates querying NetPcap::stats() on live
 * handles.
 *
 * Start here
 * ----------
 * main()   tallies per-protocol packet and byte counters
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * c/ex807_packet_counter.c
 */

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <exception>
#include <string>
#include <unistd.h>

#include <sly/netpcap.hpp>
#include <sly/protocol/core/protocol_ids.hpp>

#include "sample_pcap.hpp"

using namespace sly::netpcap;
using sly::protocol::Packet;

int main()
{
    const std::string path =
        "/tmp/sly_cpp_ex807_" + std::to_string(::getpid()) + ".pcap";
    if (!example::write_sample_pcap(path, 3u)) {
        std::cerr << "failed to write sample pcap " << path << '\n';
        return 1;
    }

    try {
        NetPcap cap = NetPcap::open_offline(path);
        std::uint64_t total_packets = 0u;
        std::uint64_t total_bytes = 0u;
        std::uint64_t tcp_packets = 0u;
        std::uint64_t udp_packets = 0u;
        std::uint64_t arp_packets = 0u;
        std::uint64_t other_packets = 0u;

        cap.loop(0, [&](Packet &pkt) {
            ++total_packets;
            total_bytes += pkt.length();
            if (pkt.is_present(SLY_PROTO_TCP)) {
                ++tcp_packets;
            } else if (pkt.is_present(SLY_PROTO_UDP)) {
                ++udp_packets;
            } else if (pkt.is_present(SLY_PROTO_ARP)) {
                ++arp_packets;
            } else {
                ++other_packets;
            }
        });

        if (!cap.is_offline()) {
            PcapStats st = cap.stats();
            std::cout << "kernel stats: recv=" << st.received() << " drop=" << st.dropped()
                      << " ifdrop=" << st.interface_dropped() << '\n';
        }

        cap.close();
        std::filesystem::remove(path);

        std::cout << "packets=" << total_packets << " bytes=" << total_bytes
                  << " (tcp=" << tcp_packets << " udp=" << udp_packets
                  << " arp=" << arp_packets << " other=" << other_packets << ")\n";

        return 0;
    } catch (const std::exception &ex) {
        std::filesystem::remove(path);
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
