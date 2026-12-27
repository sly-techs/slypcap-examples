/*
 * Sly Technologies SDK - example ex806: protocol dissection across tcpip, infra and web packs (C++)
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
 * Reads an offline .pcap file through NetPcap's default packet_dissector
 * and inspects Ethernet, IPv4, TCP, UDP, ARP, and (when linked) DNS and
 * HTTP headers using C++20 header views.
 *
 * Start here
 * ----------
 * main()   dissects mixed traffic and prints per-layer header fields
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * c/ex806_protocol_dissection.c
 */

#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <exception>
#include <string>
#include <unistd.h>

#include <sly/netpcap.hpp>
#include <sly/protocol/tcpip/arp/arp.hpp>
#include <sly/protocol/tcpip/ethernet/ethernet.hpp>
#include <sly/protocol/tcpip/ip4/ip4.hpp>
#include <sly/protocol/tcpip/tcp/tcp.hpp>
#include <sly/protocol/tcpip/udp/udp.hpp>
#ifdef SLY_HAVE_PROTOCOL_INFRA
#include <sly/protocol/infra/dns/dns.hpp>
#endif
#ifdef SLY_HAVE_PROTOCOL_WEB
#include <sly/protocol/web/http/http.hpp>
#endif

#include "sample_pcap.hpp"

using namespace sly::netpcap;
using sly::protocol::Packet;
using sly::protocol::tcpip::Arp;
using sly::protocol::tcpip::Ethernet;
using sly::protocol::tcpip::Ip4;
using sly::protocol::tcpip::Tcp;
using sly::protocol::tcpip::Udp;

int main()
{
    const std::string path =
        "/tmp/sly_cpp_ex806_" + std::to_string(::getpid()) + ".pcap";
    if (!example::write_sample_pcap(path, 1u)) {
        std::cerr << "failed to write sample pcap " << path << '\n';
        return 1;
    }

    try {
        NetPcap cap = NetPcap::open_offline(path);
        std::uint32_t eth_n = 0u;
        std::uint32_t ip4_n = 0u;
        std::uint32_t tcp_n = 0u;
        std::uint32_t udp_n = 0u;
        std::uint32_t arp_n = 0u;
        std::uint32_t dns_n = 0u;
        std::uint32_t http_n = 0u;

        while (Packet *pkt = cap.next()) {
            Ethernet eth;
            Ip4 ip4;
            Tcp tcp;
            Udp udp;
            Arp arp;

            std::cout << "frame #" << pkt->frame_number() << " (" << pkt->header_count() << " headers):";

            if (pkt->has_header(eth)) {
                ++eth_n;
                std::cout << " Eth(0x" << std::hex << std::setw(4) << std::setfill('0')
                          << static_cast<unsigned>(eth.type()) << std::dec << std::setfill(' ') << ')';
            }
            if (pkt->has_header(ip4)) {
                ++ip4_n;
                std::cout << " IPv4(proto=" << static_cast<unsigned>(ip4.protocol())
                          << ",ttl=" << static_cast<unsigned>(ip4.ttl()) << ')';
            }
            if (pkt->has_header(tcp)) {
                ++tcp_n;
                std::cout << " TCP(" << tcp.src_port() << "->" << tcp.dst_port() << ')';
            }
            if (pkt->has_header(udp)) {
                ++udp_n;
                std::cout << " UDP(" << udp.src_port() << "->" << udp.dst_port() << ')';
            }
            if (pkt->has_header(arp)) {
                ++arp_n;
                std::cout << " ARP(op=" << static_cast<unsigned>(arp.operation()) << ')';
            }
#ifdef SLY_HAVE_PROTOCOL_INFRA
            {
                sly::protocol::infra::Dns dns;
                if (pkt->has_header(dns)) {
                    ++dns_n;
                    std::cout << " DNS(qd=" << static_cast<unsigned>(dns.question_count()) << ')';
                }
            }
#endif
#ifdef SLY_HAVE_PROTOCOL_WEB
            {
                sly::protocol::web::Http http;
                if (pkt->has_header(http)) {
                    ++http_n;
                    auto m = http.method();
                    std::cout << " HTTP(" << m << ')';
                }
            }
#endif
            std::cout << '\n';
        }

        cap.close();
        std::filesystem::remove(path);

        std::cout << "dissected: eth=" << eth_n << " ip4=" << ip4_n << " tcp=" << tcp_n
                  << " udp=" << udp_n << " arp=" << arp_n << " dns=" << dns_n
                  << " http=" << http_n << '\n';

        return 0;
    } catch (const std::exception &ex) {
        std::filesystem::remove(path);
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
