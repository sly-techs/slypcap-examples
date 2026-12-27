/*
 * Sly Technologies SDK - deterministic offline sample pcap builder for C++ netpcap examples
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
 * Generates a small, self-contained libpcap (.pcap, Ethernet link type) file
 * on disk with pure C++20 streams and the stateless
 * sly::netpcap::WireFrames builders, producing the same frame sequence
 * as the C helper example_write_sample_pcap() in the C examples c/ directory so every
 * C++ example runs deterministically without root privileges or live
 * network traffic.
 *
 * Start here
 * ----------
 * example::write_sample_pcap()  write repeat_count * 5 diverse frames to path
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * <sly/protocol/core/wire_frames.hpp>
 * c/ex801_hello_world.c (C counterpart sample pcap helper)
 */

#ifndef SLY_NETPCAP_EXAMPLES_SAMPLE_PCAP_HPP
#define SLY_NETPCAP_EXAMPLES_SAMPLE_PCAP_HPP

#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

#include <sly/netpcap.hpp>
#include <sly/protocol/core/wire_frames.h>

namespace example {

/** Number of frames emitted per repeat cycle by write_sample_pcap(). */
inline constexpr std::uint32_t kSamplePcapFramesPerCycle = 5u;

namespace detail {

/** Appends a 16-bit value in little-endian byte order to out. */
inline void put_le16(std::vector<std::uint8_t> &out, std::uint16_t v)
{
    out.push_back(static_cast<std::uint8_t>(v & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
}

/** Appends a 32-bit value in little-endian byte order to out. */
inline void put_le32(std::vector<std::uint8_t> &out, std::uint32_t v)
{
    out.push_back(static_cast<std::uint8_t>(v & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFFu));
}

/** Appends one pcap record header followed by the frame bytes to out. */
inline void append_record(std::vector<std::uint8_t> &out,
                          std::uint32_t ts_sec,
                          std::uint32_t ts_usec,
                          const std::vector<std::uint8_t> &frame)
{
    const auto len = static_cast<std::uint32_t>(frame.size());
    put_le32(out, ts_sec);
    put_le32(out, ts_usec);
    put_le32(out, len);
    put_le32(out, len);
    out.insert(out.end(), frame.begin(), frame.end());
}

} /* namespace detail */

/**
 * Writes a valid libpcap file (Ethernet link type) at path containing
 * repeat_count * kSamplePcapFramesPerCycle frames: an HTTP GET over TCP,
 * a TCP frame on port 443, a DNS query over UDP, a UDP datagram on port
 * 5000, and an ARP request with a valid 28-byte ARP payload.
 *
 * Returns true on success, false when path is empty, repeat_count is 0,
 * a frame builder fails, or the file cannot be written.
 */
inline bool write_sample_pcap(const std::string &path, std::uint32_t repeat_count)
{
    static constexpr std::array<std::uint8_t, 28> arp_payload = {
        0x00u, 0x01u,             /* HTYPE: Ethernet */
        0x08u, 0x00u,             /* PTYPE: IPv4 */
        0x06u, 0x04u,             /* HLEN=6, PLEN=4 */
        0x00u, 0x01u,             /* OPER: request */
        0x66u, 0x77u, 0x88u, 0x99u, 0xAAu, 0xBBu, /* SHA */
        192u, 0u, 2u, 10u,        /* SPA: 192.0.2.10 */
        0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, /* THA */
        192u, 0u, 2u, 1u          /* TPA: 192.0.2.1 */
    };
    using sly::netpcap::WireFrames;

    if (path.empty() || repeat_count == 0u) {
        return false;
    }

    std::vector<std::uint8_t> out;
    detail::put_le32(out, 0xA1B2C3D4u); /* magic */
    detail::put_le16(out, 2u);          /* version major */
    detail::put_le16(out, 4u);          /* version minor */
    detail::put_le32(out, 0u);          /* thiszone */
    detail::put_le32(out, 0u);          /* sigfigs */
    detail::put_le32(out, 65535u);      /* snaplen */
    detail::put_le32(out, 1u);          /* LINKTYPE_ETHERNET */

    std::uint32_t ts_sec = 1700000000u;
    std::uint32_t ts_usec = 0u;
    for (std::uint32_t cycle = 0u; cycle < repeat_count; ++cycle) {
        const auto c = static_cast<std::uint16_t>(cycle);

        /* 1. TCP HTTP GET on port 80 */
        std::vector<std::uint8_t> frame = WireFrames::http_get(
            nullptr, nullptr, static_cast<std::uint16_t>(54321u + c),
            "example.com", "/index.html");
        if (frame.empty()) {
            return false;
        }
        detail::append_record(out, ts_sec, ts_usec, frame);
        ts_usec += 1000u;

        /* 2. TCP frame on port 443 */
        frame = WireFrames::tcp(static_cast<std::uint16_t>(54400u + c), 443u,
                                16u, 44u, 64u, static_cast<std::uint8_t>(cycle));
        if (frame.empty()) {
            return false;
        }
        detail::append_record(out, ts_sec, ts_usec, frame);
        ts_usec += 1000u;

        /* 3. UDP DNS query on port 53 (untagged) */
        frame = WireFrames::dns(nullptr, nullptr, static_cast<std::uint16_t>(53001u + c), 53u,
                                "example.com", SLY_WIRE_FRAMES_NO_VLAN);
        if (frame.empty()) {
            return false;
        }
        detail::append_record(out, ts_sec, ts_usec, frame);
        ts_usec += 1000u;

        /* 4. UDP datagram on port 5000 */
        frame = WireFrames::udp(static_cast<std::uint16_t>(40000u + c), 5000u,
                                static_cast<std::uint8_t>(cycle), 64u, 60u, 50u);
        if (frame.empty()) {
            return false;
        }
        detail::append_record(out, ts_sec, ts_usec, frame);
        ts_usec += 1000u;

        /* 5. ARP request (Ethernet II EtherType 0x0806) with a real ARP payload */
        frame = WireFrames::eth(0x0806u, static_cast<std::uint16_t>(arp_payload.size()), 0u);
        if (frame.size() != 14u + arp_payload.size()) {
            return false;
        }
        std::copy(arp_payload.begin(), arp_payload.end(), frame.begin() + 14);
        detail::append_record(out, ts_sec, ts_usec, frame);
        ts_usec += 1000u;
    }

    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        return false;
    }
    file.write(reinterpret_cast<const char *>(out.data()),
               static_cast<std::streamsize>(out.size()));
    file.close();
    return static_cast<bool>(file);
}

} /* namespace example */

#endif /* SLY_NETPCAP_EXAMPLES_SAMPLE_PCAP_HPP */
