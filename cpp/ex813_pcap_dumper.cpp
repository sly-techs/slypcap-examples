/*
 * Sly Technologies SDK - example ex813: writing filtered packets with PcapDumper and read-back (C++)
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
 * Reads an offline .pcap file, writes only TCP packets to a second .pcap
 * file via NetPcap::dump_open() and PcapDumper::write(), flushes and closes
 * the dumper, and reads the written file back.
 *
 * Start here
 * ----------
 * main()   writes filtered TCP packets to a .pcap file and reads them back
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * c/ex813_pcap_dumper.c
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
    const std::string in_path =
        "/tmp/sly_cpp_ex813_in_" + std::to_string(::getpid()) + ".pcap";
    const std::string out_path =
        "/tmp/sly_cpp_ex813_out_" + std::to_string(::getpid()) + ".pcap";

    if (!example::write_sample_pcap(in_path, 3u)) {
        std::cerr << "failed to write sample pcap " << in_path << '\n';
        return 1;
    }

    try {
        std::uint64_t written = 0u;
        {
            NetPcap src = NetPcap::open_offline(in_path);
            PcapDumper dumper = PcapDumper::open(out_path, src.l2_type());
            while (Packet *pkt = src.next()) {
                if (pkt->is_present(SLY_PROTO_TCP)) {
                    dumper.write(*pkt);
                }
            }
            dumper.flush();
            written = dumper.packet_count();
            dumper.close();
            src.close();
        }

        std::uint32_t readback = 0u;
        {
            NetPcap reader = NetPcap::open_offline(out_path);
            while (reader.next() != nullptr) {
                ++readback;
            }
            reader.close();
        }

        std::filesystem::remove(in_path);
        std::filesystem::remove(out_path);

        std::cout << "dumped " << written << " TCP packets; reopened " << out_path
                  << " and read back " << readback << " packets\n";
        return 0;
    } catch (const std::exception &ex) {
        std::filesystem::remove(in_path);
        std::filesystem::remove(out_path);
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
