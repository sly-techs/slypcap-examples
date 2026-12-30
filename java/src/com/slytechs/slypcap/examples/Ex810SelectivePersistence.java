/*
 * Sly Technologies SDK - Ex810SelectivePersistence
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
 * example ex810: selective packet persistence (Java)
 */
package com.slytechs.slypcap.examples;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.common.memory.MemoryPool;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slypcap.NetPcap;

/**
 * Reads a sample capture file with dispatch() and keeps a persisted copy of
 * every TCP packet. The copies stay valid after dispatch() returns, and are
 * returned to the packet pool with recycle().
 */
public final class Ex810SelectivePersistence {

    public static void main(String[] args) throws Exception {
        Path path = SamplePcap.write("sly_java_ex810_", 2);

        try (NetPcap cap = NetPcap.openOffline(path.toString())) {
            MemoryPool pool = cap.packetPool();
            System.out.println("packet pool: " + pool.remaining() + " of " + pool.capacity() + " buffers free");

            // Keep a copy of every TCP packet; copies stay valid after dispatch() returns.
            List<Packet> saved = new ArrayList<>();
            Tcp tcp = new Tcp();
            cap.dispatch(0, pkt -> {
                if (pkt.hasHeader(tcp)) {
                    saved.add(pkt.persist());
                }
            });
            System.out.println("persisted " + saved.size() + " TCP packets; packet pool: "
                    + pool.remaining() + " of " + pool.capacity() + " buffers free");

            for (int i = 0; i < saved.size(); i++) {
                Packet kept = saved.get(i);
                if (kept.hasHeader(tcp)) {
                    System.out.printf("  persisted[%d]: frame #%d tcp %d -> %d (%d bytes)%n",
                            i, kept.frameNumber(), tcp.srcPort(), tcp.dstPort(), kept.length());
                }
                kept.recycle();
            }
            System.out.println("after recycle: packet pool: " + pool.remaining() + " of "
                    + pool.capacity() + " buffers free");
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        } finally {
            Files.deleteIfExists(path);
        }
    }
}
