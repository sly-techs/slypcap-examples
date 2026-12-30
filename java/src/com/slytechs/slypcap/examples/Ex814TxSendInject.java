/*
 * Sly Technologies SDK - example ex814: pooled TxBuffer, send/inject, and Packet.compact() (Java)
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
 * Allocates a pooled TxBuffer with NetPcap.txAlloc(), writes an
 * Ethernet/IPv4/UDP frame, and recycles it cleanly. Also constructs a
 * two-segment chained Packet and makes its bytes contiguous with
 * Packet.compact(). Pass --live <iface> to transmit on the wire.
 */

package com.slytechs.slypcap.examples;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.file.Files;
import java.nio.file.Path;

import com.slytechs.slypack.common.memory.Memory;
import com.slytechs.slypack.common.memory.MemoryPool;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.TxBuffer;

/**
 * Pooled TxBuffer allocation, send/inject, and chained Packet.compact().
 */
public final class Ex814TxSendInject {

    private static byte[] buildUdpFrame(int srcPort, int dstPort, int totalLen) {
        byte[] f = new byte[Math.max(totalLen, 60)];
        // Ethernet header (14 bytes)
        f[0] = 0x02; f[5] = 0x02;
        f[6] = 0x02; f[11] = 0x01;
        f[12] = 0x08; f[13] = 0x00;
        // IPv4 header (20 bytes)
        int ipLen = f.length - 14;
        f[14] = 0x45;
        f[16] = (byte) (ipLen >>> 8); f[17] = (byte) ipLen;
        f[22] = 64; f[23] = 17; // UDP
        f[26] = 10; f[29] = 1;
        f[30] = 10; f[33] = 2;
        // UDP header (8 bytes)
        int udpLen = f.length - 34;
        f[34] = (byte) (srcPort >>> 8); f[35] = (byte) srcPort;
        f[36] = (byte) (dstPort >>> 8); f[37] = (byte) dstPort;
        f[38] = (byte) (udpLen >>> 8); f[39] = (byte) udpLen;
        return f;
    }

    public static void main(String[] args) throws Exception {
        boolean live = false;
        String iface = "lo";
        for (int i = 0; i < args.length; i++) {
            if ("--live".equals(args[i])) {
                live = true;
                if (i + 1 < args.length && !args[i + 1].startsWith("-")) {
                    iface = args[++i];
                }
            }
        }

        byte[] frame = buildUdpFrame(40000, 5000, 60);
        Path path = live ? null : SamplePcap.write("sly_java_ex814_", 1);
        try {

            try (NetPcap cap = live ? NetPcap.openLive(iface) : NetPcap.openOffline(path.toString())) {
                MemoryPool pool = cap.packetPool();

                /* 1. Allocate a pooled TxBuffer, fill it, and send it when live. */
                try (TxBuffer tx = cap.txAlloc()) {
                    MemorySegment.copy(frame, 0, tx.data(), ValueLayout.JAVA_BYTE, 0, frame.length);
                    tx.length(frame.length);
                    System.out.println("TxBuffer: " + frame.length + "-byte frame in a " + tx.capacity()
                            + "-byte buffer");
                    if (live) {
                        cap.send(tx);
                        System.out.println("inject() sent " + cap.inject(tx) + " bytes on " + iface);
                    }
                }

                /* 2. Build one frame from two linked segments, then compact() it into one segment. */
                Memory seg1 = pool.allocate();
                Memory seg2 = pool.allocate();
                seg1.setWindow(0, 34);
                MemorySegment.copy(frame, 0, seg1.data(), ValueLayout.JAVA_BYTE, 0, 34);
                seg2.setWindow(0, frame.length - 34);
                MemorySegment.copy(frame, 34, seg2.data(), ValueLayout.JAVA_BYTE, 0, frame.length - 34);
                seg1.link(seg2);
                seg2.release();

                try (Packet pkt = new Packet()) {
                    pkt.bind(seg1, 0, 34);
                    pkt.descriptor().setLength(frame.length);
                    System.out.println("chained packet: " + pkt.length() + " bytes bound, "
                            + seg1.chainLength() + " bytes in the segment chain");

                    /* Transmit sends one contiguous buffer, so compact the chain first. */
                    pkt.compact();
                    System.out.println("after compact(): " + pkt.length() + " contiguous bytes");
                    if (live) {
                        cap.send(pkt);
                    }
                } finally {
                    seg1.release();
                }

                System.out.println("packet pool: " + pool.remaining() + " of " + pool.capacity()
                        + " buffers free");
            }
        } finally {
            if (path != null) {
                Files.deleteIfExists(path);
            }
        }
    }
}
