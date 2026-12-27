/*
 * Sly Technologies SDK - example ex810: zero-copy dispatch with selective persist() and recycle() (C++)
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
 * Captures packets zero-copy via NetPcap::dispatch(), selectively persists
 * only TCP packets into the handle's packet pool using Packet::persist(),
 * inspects them after dispatch() returns, and recycles each packet.
 *
 * Start here
 * ----------
 * main()   persists matching packets from a zero-copy dispatch callback
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * <sly/protocol/core/packet.hpp>
 * c/ex810_selective_persistence.c
 */

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <exception>
#include <string>
#include <unistd.h>
#include <vector>

#include <sly/netpcap.hpp>
#include <sly/protocol/tcpip/tcp/tcp.hpp>

#include "sample_pcap.hpp"

using namespace sly::netpcap;
using sly::protocol::Packet;
using sly::protocol::tcpip::Tcp;

int main()
{
    const std::string path =
        "/tmp/sly_cpp_ex810_" + std::to_string(::getpid()) + ".pcap";
    if (!example::write_sample_pcap(path, 2u)) {
        std::cerr << "failed to write sample pcap " << path << '\n';
        return 1;
    }

    try {
        NetPcap cap = NetPcap::open_offline(path);
        MemoryPool pool = cap.packet_pool();
        std::cout << "packet pool: " << pool.remaining() << " of " << pool.capacity()
                  << " buffers free\n";

        /* Keep a copy of every TCP packet; copies stay valid after dispatch() returns. */
        std::vector<Packet> saved;
        cap.dispatch(0, [&](Packet &pkt) {
            Tcp tcp;
            if (pkt.has_header(tcp)) {
                saved.push_back(pkt.persist());
            }
        });
        std::cout << "persisted " << saved.size() << " TCP packets; packet pool: "
                  << pool.remaining() << " of " << pool.capacity() << " buffers free\n";

        for (std::size_t i = 0u; i < saved.size(); ++i) {
            Packet &kept = saved[i];
            Tcp tcp;
            if (kept.has_header(tcp)) {
                std::cout << "  persisted[" << i << "]: frame #" << kept.frame_number()
                          << " tcp " << tcp.src_port() << " -> " << tcp.dst_port()
                          << " (" << kept.length() << " bytes)\n";
            }
            kept.recycle();
        }
        std::cout << "after recycle: packet pool: " << pool.remaining() << " of "
                  << pool.capacity() << " buffers free\n";

        cap.close();
        std::filesystem::remove(path);
        return 0;
    } catch (const std::exception &ex) {
        std::filesystem::remove(path);
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
