/*
 * Sly Technologies SDK - example ex801: minimal offline capture and IPv4/TCP print (C++)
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
 * Writes a deterministic temporary .pcap file, opens it with
 * NetPcap::open_offline(), iterates packets with next(), and prints
 * dissected IPv4 and TCP fields.
 *
 * Start here
 * ----------
 * main()   opens an offline .pcap file and prints IPv4/TCP packet summaries
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * c/ex801_hello_world.c
 */

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <exception>
#include <string>
#include <unistd.h>

#include <sly/netpcap.hpp>
#include <sly/protocol/tcpip/ip4/ip4.hpp>
#include <sly/protocol/tcpip/tcp/tcp.hpp>

#include "sample_pcap.hpp"

using namespace sly::netpcap;
using sly::protocol::Packet;
using sly::protocol::tcpip::Ip4;
using sly::protocol::tcpip::Tcp;

int main()
{
    const std::string path =
        "/tmp/sly_cpp_ex801_" + std::to_string(::getpid()) + ".pcap";
    if (!example::write_sample_pcap(path, 1u)) {
        std::cerr << "failed to write sample pcap " << path << '\n';
        return 1;
    }

    try {
        NetPcap cap = NetPcap::open_offline(path);

        while (Packet *pkt = cap.next()) {
            Ip4 ip4;
            Tcp tcp;
            if (pkt->has_header(ip4) && pkt->has_header(tcp)) {
                std::cout << "frame #" << pkt->frame_number() << ": "
                          << ip4.src_ip().to_string() << ':' << tcp.src_port() << " -> "
                          << ip4.dst_ip().to_string() << ':' << tcp.dst_port()
                          << " (" << pkt->length() << " bytes)\n";
            }
        }

        cap.close();
        std::filesystem::remove(path);
        return 0;
    } catch (const std::exception &ex) {
        std::filesystem::remove(path);
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
