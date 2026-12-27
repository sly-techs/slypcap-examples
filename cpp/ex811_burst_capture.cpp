/*
 * Sly Technologies SDK - example ex811: pool-backed burst capture with next_burst() and dispatch_burst() (C++)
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
 * Demonstrates pool-backed burst capture with NetPcap::next_burst() and
 * NetPcap::dispatch_burst() using PacketBurst. Persists DNS/UDP packets via
 * Packet::persist(), recycles the burst so non-persisted packets return
 * immediately, inspects the persisted packets, and recycles them cleanly.
 *
 * Start here
 * ----------
 * main()   captures bursts with next_burst() and dispatch_burst()
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * <sly/protocol/core/packet_burst.hpp>
 * c/ex811_burst_capture.c
 */

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <exception>
#include <string>
#include <unistd.h>
#include <vector>

#include <sly/netpcap.hpp>
#include <sly/protocol/tcpip/udp/udp.hpp>

#include "sample_pcap.hpp"

using namespace sly::netpcap;
using sly::protocol::Packet;
using sly::protocol::tcpip::Udp;

int main()
{
    const std::string path =
        "/tmp/sly_cpp_ex811_" + std::to_string(::getpid()) + ".pcap";
    if (!example::write_sample_pcap(path, 4u)) {
        std::cerr << "failed to write sample pcap " << path << '\n';
        return 1;
    }

    try {
        NetPcapSettings settings;
        settings.burst_size(8u);

        /* Pass 1: next_burst() fills a burst; persist() keeps selected packets. */
        std::uint32_t total_next = 0u;
        std::vector<Packet> persisted;
        {
            NetPcap cap = NetPcap::open_offline(path, settings);
            MemoryPool pool = cap.packet_pool();
            PacketBurst burst(8u);

            while (cap.next_burst(burst, 8u) > 0u) {
                total_next += burst.count();
                for (Packet &packet : burst) {
                    Udp udp;
                    if (packet.has_header(udp) && udp.dst_port() == 53u) {
                        persisted.push_back(packet.persist());
                    }
                }
                /* Returns every packet to the pool; persisted packets stay alive. */
                burst.recycle();
            }
            std::cout << "next_burst: " << total_next << " packets, persisted "
                      << persisted.size() << " DNS packets\n";

            for (Packet &kept : persisted) {
                kept.recycle();
            }
            std::cout << "packet pool after recycle: " << pool.remaining() << " of "
                      << pool.capacity() << " buffers free\n";
            cap.close();
        }

        /* Pass 2: dispatch_burst() delivers each burst to a callback and recycles it. */
        std::uint32_t cb_bursts = 0u;
        std::uint32_t cb_packets = 0u;
        {
            NetPcap cap = NetPcap::open_offline(path, settings);
            std::cout << "dispatch_burst:\n";
            while (cap.dispatch_burst(8u, [&](PacketBurst &burst) {
                ++cb_bursts;
                cb_packets += burst.count();
                std::cout << "  burst " << cb_bursts << ": " << burst.count() << " packets\n";
            }) > 0) {
            }
            cap.close();
        }
        std::filesystem::remove(path);

        std::cout << "dispatch_burst: " << cb_packets << " packets in " << cb_bursts
                  << " bursts\n";
        return 0;
    } catch (const std::exception &ex) {
        std::filesystem::remove(path);
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
