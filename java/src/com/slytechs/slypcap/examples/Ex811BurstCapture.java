/*
 * Sly Technologies SDK - Ex811BurstCapture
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
 * example ex811: burst capture (Java)
 */
package com.slytechs.slypcap.examples;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.common.memory.MemoryPool;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.NetPcapSettings;
import com.slytechs.slypcap.PacketBurst;

/**
 * Reads a sample capture file in bursts. The first pass fills a PacketBurst
 * with nextBurst() and persists the DNS packets; the second pass delivers each
 * burst to a handler with dispatchBurst().
 */
public final class Ex811BurstCapture {

    public static void main(String[] args) throws Exception {
        Path path = SamplePcap.write("sly_java_ex811_", 4);

        NetPcapSettings settings = new NetPcapSettings().burstSize(8);

        try {

            // Pass 1: nextBurst() fills a burst; persist() keeps selected packets.
            int totalNext = 0;
            List<Packet> persisted = new ArrayList<>();
            try (NetPcap cap = NetPcap.openOffline(path.toString(), settings);
                    PacketBurst burst = PacketBurst.create(8)) {
                MemoryPool pool = cap.packetPool();
                Udp udp = new Udp();

                while (cap.nextBurst(burst, 8) > 0) {
                    totalNext += burst.count();
                    for (int i = 0; i < burst.count(); i++) {
                        Packet packet = burst.packet(i);
                        if (packet.hasHeader(udp) && udp.dstPort() == 53) {
                            persisted.add(packet.persist());
                        }
                    }
                    // Returns every packet to the pool; persisted packets stay alive.
                    burst.recycle();
                }
                System.out.println("next_burst: " + totalNext + " packets, persisted "
                        + persisted.size() + " DNS packets");

                for (Packet kept : persisted) {
                    kept.recycle();
                }
                System.out.println("packet pool after recycle: " + pool.remaining() + " of "
                        + pool.capacity() + " buffers free");
            }

            // Pass 2: dispatchBurst() delivers each burst to a callback and recycles it.
            int[] cb = new int[2]; // bursts, packets
            try (NetPcap cap = NetPcap.openOffline(path.toString(), settings)) {
                System.out.println("dispatch_burst:");
                while (cap.dispatchBurst(8, burst -> {
                    cb[0]++;
                    cb[1] += burst.count();
                    System.out.println("  burst " + cb[0] + ": " + burst.count() + " packets");
                }) > 0) {
                    // next burst
                }
            }

            System.out.println("dispatch_burst: " + cb[1] + " packets in " + cb[0] + " bursts");
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        } finally {
            Files.deleteIfExists(path);
        }
    }
}
