/*
 * Sly Technologies SDK - example ex812: producer-consumer burst handoff across worker threads (C++)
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
 * Uses a thread-safe memory pool with NetPcap burst capture so a capture
 * producer thread persists packets from PacketBurst and hands them through a
 * mutex + condition_variable queue to two std::thread workers that inspect
 * headers and call Packet::recycle().
 *
 * Start here
 * ----------
 * main()   runs a capture thread and two worker threads with shared pool
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * <sly/common/memory_pool.hpp>
 * c/ex812_producer_consumer.c
 */

#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <deque>
#include <exception>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include <sly/netpcap.hpp>
#include <sly/protocol/core/protocol_ids.hpp>

#include "sample_pcap.hpp"

using namespace sly::netpcap;
using sly::common::MemoryPool;
using sly::common::MemoryPoolConfig;
using sly::protocol::Packet;

namespace {

class PacketQueue {
public:
    void push(Packet &&pkt)
    {
        std::lock_guard<std::mutex> lock(mu_);
        items_.push_back(std::move(pkt));
        cv_.notify_one();
    }

    /** Moves the next packet into out; returns false once the queue is finished and empty. */
    bool pop(Packet &out)
    {
        std::unique_lock<std::mutex> lock(mu_);
        cv_.wait(lock, [&] { return !items_.empty() || done_; });
        if (items_.empty()) {
            return false;
        }
        out = std::move(items_.front());
        items_.pop_front();
        return true;
    }

    void finish()
    {
        std::lock_guard<std::mutex> lock(mu_);
        done_ = true;
        cv_.notify_all();
    }

private:
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<Packet> items_;
    bool done_ = false;
};

} /* namespace */

int main()
{
    const std::string path =
        "/tmp/sly_cpp_ex812_" + std::to_string(::getpid()) + ".pcap";
    if (!example::write_sample_pcap(path, 4u)) {
        std::cerr << "failed to write sample pcap " << path << '\n';
        return 1;
    }

    try {
        MemoryPoolConfig cfg;
        cfg.capacity(128u)
            .object_size(2048u)
            .view_capacity(128u)
            .view_size(static_cast<std::uint32_t>(sizeof(*Packet().get())))
            .thread_safe(true);
        MemoryPool pool(cfg);
        NetPcapSettings settings;
        settings.packet_pool(pool).burst_size(8u);

        NetPcap cap = NetPcap::open_offline(path, settings);
        PacketQueue queue;
        std::uint32_t produced = 0u;
        std::uint32_t processed[2] = {0u, 0u};
        std::uint32_t tcp_seen[2] = {0u, 0u};

        std::thread producer([&] {
            PacketBurst burst(8u);
            while (cap.next_burst(burst, 8u) > 0u) {
                std::vector<Packet> handed;
                handed.reserve(burst.count());
                for (Packet &packet : burst) {
                    handed.push_back(packet.persist_to(pool));
                }
                /* Release the burst's reference before handing exclusive ownership to workers. */
                burst.recycle();
                for (Packet &kept : handed) {
                    queue.push(std::move(kept));
                    ++produced;
                }
            }
            queue.finish();
        });

        std::vector<std::thread> workers;
        for (int w = 0; w < 2; ++w) {
            workers.emplace_back([&, w] {
                Packet pkt;
                while (queue.pop(pkt)) {
                    ++processed[w];
                    if (pkt.is_present(SLY_PROTO_TCP)) {
                        ++tcp_seen[w];
                    }
                    pkt.recycle();
                }
            });
        }

        producer.join();
        for (auto &t : workers) {
            t.join();
        }
        cap.close();

        const std::uint32_t total_processed = processed[0] + processed[1];
        const std::uint32_t total_tcp = tcp_seen[0] + tcp_seen[1];
        std::cout << "producer=" << produced << " workers=" << total_processed
                  << " tcp=" << total_tcp << '\n';

        std::cout << "packet pool after recycle: " << pool.remaining() << " of "
                  << pool.capacity() << " buffers free\n";
        std::filesystem::remove(path);
        return 0;
    } catch (const std::exception &ex) {
        std::filesystem::remove(path);
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
