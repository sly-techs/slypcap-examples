/*
 * Sly Technologies SDK - Ex812ProducerConsumer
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
 * example ex812: producer and consumer threads (Java)
 */
package com.slytechs.slypcap.examples;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import com.slytechs.slypack.common.memory.MemoryPool;
import com.slytechs.slypack.common.memory.PoolConfig;
import com.slytechs.slypack.common.memory.PoolThreading;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.NetPcapSettings;
import com.slytechs.slypcap.PacketBurst;

/**
 * A capture producer thread hands persisted burst packets, through a
 * thread-safe pool, to two worker threads that process and recycle them.
 * An ExecutorService runs the producer and both workers.
 */
public final class Ex812ProducerConsumer {

    /** A thread-safe queue of packets handed from the producer to the workers. */
    static final class PacketQueue {
        private final Deque<Packet> items = new ArrayDeque<>();
        private boolean done;

        synchronized void push(Packet pkt) {
            items.addLast(pkt);
            notifyAll();
        }

        /** Returns the next packet, or null once the queue is finished and empty. */
        synchronized Packet pop() throws InterruptedException {
            while (items.isEmpty() && !done) {
                wait();
            }
            return items.isEmpty() ? null : items.removeFirst();
        }

        synchronized void finish() {
            done = true;
            notifyAll();
        }
    }

    public static void main(String[] args) throws Exception {
        Path path = SamplePcap.write("sly_java_ex812_", 4);

        try (MemoryPool pool = MemoryPool.create(new PoolConfig(128, 2048)
                    .viewCapacity(128)
                    .viewSize((int) Packet.SIZE)
                    .threading(PoolThreading.THREAD_SAFE))) {
            NetPcapSettings settings = new NetPcapSettings().packetPool(pool).burstSize(8);

            try (NetPcap cap = NetPcap.openOffline(path.toString(), settings);
                 ExecutorService executor = Executors.newFixedThreadPool(3)) {

                PacketQueue queue = new PacketQueue();
                int[] produced = new int[1];
                int[] processed = new int[2];
                int[] tcpSeen = new int[2];
                int tcpId = new Tcp().protocolId();

                Future<Integer> producer = executor.submit(() -> {
                    try (PacketBurst burst = PacketBurst.create(8)) {
                        while (cap.nextBurst(burst, 8) > 0) {
                            List<Packet> handed = new ArrayList<>(burst.count());
                            for (int i = 0; i < burst.count(); i++) {
                                handed.add(burst.packet(i).persistTo(pool));
                            }
                            // Release the burst's reference before handing exclusive ownership to workers.
                            burst.recycle();
                            for (Packet kept : handed) {
                                queue.push(kept);
                                produced[0]++;
                            }
                        }
                    } finally {
                        queue.finish();
                    }
                    return produced[0];
                });

                List<Future<Integer>> workers = new ArrayList<>();
                for (int w = 0; w < processed.length; w++) {
                    final int worker = w;
                    Callable<Integer> consume = () -> {
                        Packet pkt;
                        while ((pkt = queue.pop()) != null) {
                            processed[worker]++;
                            if (pkt.isPresent(tcpId)) {
                                tcpSeen[worker]++;
                            }
                            pkt.recycle();
                        }
                        return processed[worker];
                    };
                    workers.add(executor.submit(consume));
                }

                producer.get();
                for (Future<Integer> worker : workers) {
                    worker.get();
                }

                System.out.println("producer=" + produced[0] + " workers=" + (processed[0] + processed[1])
                        + " tcp=" + (tcpSeen[0] + tcpSeen[1]));
                System.out.println("packet pool after recycle: " + pool.remaining() + " of "
                        + pool.capacity() + " buffers free");
            }
        } finally {
            Files.deleteIfExists(path);
        }
    }
}
