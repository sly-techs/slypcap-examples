/*
 * Sly Technologies SDK - example ex805: offline .pcap file reading and EOF handling (C++)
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
 * Opens an offline .pcap capture file with NetPcap::open_offline(),
 * inspects l2_type() and snapshot(), and reads packets with next() until
 * it returns nullptr at EOF.
 *
 * Start here
 * ----------
 * main()   reads an offline .pcap file to EOF and prints file metadata
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * c/ex805_offline_file_reading.c
 */

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <exception>
#include <string>
#include <unistd.h>

#include <sly/netpcap.hpp>

#include "sample_pcap.hpp"

using namespace sly::netpcap;
using sly::protocol::Packet;

int main()
{
    const std::string path =
        "/tmp/sly_cpp_ex805_" + std::to_string(::getpid()) + ".pcap";
    if (!example::write_sample_pcap(path, 2u)) {
        std::cerr << "failed to write sample pcap " << path << '\n';
        return 1;
    }

    try {
        NetPcap cap = NetPcap::open_offline(path);
        const L2FrameType l2 = cap.l2_type();
        const std::string_view l2_name = sly::protocol::to_string_view(l2);
        const int snap = cap.snapshot();
        std::cout << "offline file: l2_type=" << l2_name << " snapshot=" << snap
                  << " is_offline=" << (cap.is_offline() ? 1 : 0) << '\n';

        std::uint32_t count = 0u;
        std::uint64_t total_bytes = 0u;
        while (Packet *pkt = cap.next()) {
            ++count;
            total_bytes += pkt->length();
        }

        cap.close();
        std::filesystem::remove(path);

        std::cout << "read " << count << " packets (" << total_bytes << " bytes) to clean EOF\n";
        return 0;
    } catch (const std::exception &ex) {
        std::filesystem::remove(path);
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
