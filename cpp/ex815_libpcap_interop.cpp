/*
 * Sly Technologies SDK - example ex815: raw pcap_t* interop via wrap() and handle() (C++)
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
 * Demonstrates adopting an existing libpcap pcap_t* handle with
 * NetPcap::wrap() in both Ownership::Borrow and Ownership::Own modes,
 * querying who owns the underlying pcap_t* with
 * NetPcap::handle_ownership(), and invoking raw libpcap functions on
 * NetPcap::handle().
 *
 * Start here
 * ----------
 * main()   wraps raw pcap_t* handles in Borrow and Own modes
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * c/ex815_libpcap_interop.c
 */

#include <pcap/pcap.h>

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <exception>
#include <string>
#include <unistd.h>

#include <sly/netpcap.hpp>

#include "sample_pcap.hpp"

using namespace sly::netpcap;

namespace {

const char *ownership_name(Ownership ownership)
{
    return ownership == Ownership::Own ? "Own" : "Borrow";
}

} /* namespace */

int main()
{
    const std::string path =
        "/tmp/sly_cpp_ex815_" + std::to_string(::getpid()) + ".pcap";
    if (!example::write_sample_pcap(path, 1u)) {
        std::cerr << "failed to write sample pcap " << path << '\n';
        return 1;
    }

    try {
        char errbuf[PCAP_ERRBUF_SIZE];

        /* 1. Borrow: the caller keeps ownership of the pcap_t* and closes it with pcap_close(). */
        pcap_t *raw_borrow = pcap_open_offline(path.c_str(), errbuf);
        if (raw_borrow == nullptr) {
            std::cerr << "pcap_open_offline failed: " << errbuf << '\n';
            std::filesystem::remove(path);
            return 1;
        }
        {
            NetPcap cap = NetPcap::wrap(raw_borrow, Ownership::Borrow);
            std::cout << "borrowed handle: ownership=" << ownership_name(cap.handle_ownership())
                      << ", libpcap datalink=" << pcap_datalink(cap.handle()) << '\n';
            std::uint32_t count = 0u;
            while (cap.next() != nullptr) {
                ++count;
            }
            std::cout << "  read " << count << " packets through the borrowed handle\n";
            cap.close();
        }
        pcap_close(raw_borrow);

        /* 2. Own: destroying the NetPcap also closes the underlying pcap_t*. */
        pcap_t *raw_own = pcap_open_offline(path.c_str(), errbuf);
        if (raw_own == nullptr) {
            std::cerr << "second pcap_open_offline failed: " << errbuf << '\n';
            std::filesystem::remove(path);
            return 1;
        }
        {
            NetPcap cap = NetPcap::wrap(raw_own, Ownership::Own);
            std::cout << "owned handle: ownership=" << ownership_name(cap.handle_ownership())
                      << '\n';
            std::uint32_t count = 0u;
            while (cap.next() != nullptr) {
                ++count;
            }
            std::cout << "  read " << count << " packets through the owned handle\n";
        }

        /* 3. A handle opened by NetPcap itself is owned until close(). */
        {
            NetPcap cap = NetPcap::open_offline(path);
            std::cout << "open_offline handle: ownership=" << ownership_name(cap.handle_ownership());
            cap.close();
            std::cout << ", after close(): ownership=" << ownership_name(cap.handle_ownership())
                      << '\n';
        }

        std::filesystem::remove(path);
        return 0;
    } catch (const std::exception &ex) {
        std::filesystem::remove(path);
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
