/*
 * Sly Technologies SDK - example ex814: pooled TxBuffer, send/inject, and Packet::compact() (C++)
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
 * Allocates a pooled TxBuffer with NetPcap::tx_alloc(), writes an
 * Ethernet/IPv4/UDP frame, and recycles it cleanly. Also constructs a
 * two-segment chained Packet and makes its bytes
 * contiguous with Packet::compact(). Pass --live <iface> to
 * transmit on the wire.
 *
 * Start here
 * ----------
 * main()   exercises TxBuffer lifecycle, compact(), and optional --live TX
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * <sly/protocol/core/packet.hpp>
 * c/ex814_tx_send_inject.c
 */

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <cstring>
#include <exception>
#include <string>
#include <unistd.h>

#include <sly/netpcap.hpp>

#include "sample_pcap.hpp"

using namespace sly::netpcap;
using sly::common::Memory;
using sly::protocol::Packet;

int main(int argc, char **argv)
{
    bool live = false;
    std::string iface = "lo";
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--live") == 0) {
            live = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                iface = argv[++i];
            }
        }
    }

    const std::vector<std::uint8_t> frame_buf =
        WireFrames::udp(40000u, 5000u, 0u, 64u, 60u, 50u);
    const std::uint8_t *frame = frame_buf.data();
    const std::size_t frame_len = frame_buf.size();

    const std::string path =
        "/tmp/sly_cpp_ex814_" + std::to_string(::getpid()) + ".pcap";

    try {
        if (!live && !example::write_sample_pcap(path, 1u)) {
            std::cerr << "failed to write sample pcap " << path << '\n';
            return 1;
        }

        NetPcap cap = live ? NetPcap::open_live(iface) : NetPcap::open_offline(path);
        auto pool = cap.packet_pool();

        /* 1. Allocate a pooled TxBuffer, fill it, and send it when live. */
        {
            TxBuffer tx = cap.tx_alloc();
            std::memcpy(tx.data(), frame, frame_len);
            tx.length(static_cast<std::uint32_t>(frame_len));
            std::cout << "TxBuffer: " << frame_len << "-byte frame in a " << tx.capacity()
                      << "-byte buffer\n";
            if (live) {
                cap.send(tx);
                std::cout << "inject() sent " << cap.inject(tx) << " bytes on " << iface << '\n';
            }
            tx.recycle();
        }

        /* 2. Build one frame from two linked segments, then compact() it into one segment. */
        {
            Memory seg1 = pool.alloc();
            Memory seg2 = pool.alloc();

            seg1.set_window(0u, 34u);
            std::memcpy(seg1.data(), frame, 34u);
            seg2.set_window(0u, static_cast<std::uint32_t>(frame_len - 34u));
            std::memcpy(seg2.data(), frame + 34u, frame_len - 34u);
            seg1.link(seg2);

            Packet pkt;
            pkt.bind(std::move(seg1), 0u, 34u);
            /*
             * bind() covers bytes inside the first segment only. compact()
             * copies the packet length, so extend it over the whole chain.
             */
            pkt.get()->view.len = static_cast<std::uint32_t>(frame_len);
            std::cout << "chained packet: " << pkt.length() << " bytes bound, "
                      << pkt.memory().chain_length() << " bytes in the segment chain\n";

            /* Transmit sends one contiguous buffer, so compact the chain first. */
            pkt.compact();
            std::cout << "after compact(): " << pkt.length() << " contiguous bytes\n";
            if (live) {
                cap.send(pkt);
            }
        }

        std::cout << "packet pool: " << pool.remaining() << " of " << pool.capacity()
                  << " buffers free\n";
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
