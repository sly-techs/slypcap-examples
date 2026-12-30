/*
 * Sly Technologies SDK - Ex807PacketCounter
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
 * example ex807: packet counter (Java)
 */
package com.slytechs.slypcap.examples;

import java.nio.file.Files;
import java.nio.file.Path;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.protocol.tcpip.arp.Arp;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.PcapStats;

/**
 * Tallies per-protocol packet and byte counts of a sample capture file with
 * loop(), and shows the capture statistics of a live handle.
 */
public final class Ex807PacketCounter {

    public static void main(String[] args) throws Exception {
        Path path = SamplePcap.write("sly_java_ex807_", 3);

        try (NetPcap cap = NetPcap.openOffline(path.toString())) {
            long[] counts = new long[6]; // total packets, total bytes, tcp, udp, arp, other
            int tcpId = new Tcp().protocolId();
            int udpId = new Udp().protocolId();
            int arpId = new Arp().protocolId();

            cap.loop(0, pkt -> {
                counts[0]++;
                counts[1] += pkt.length();
                if (pkt.isPresent(tcpId)) {
                    counts[2]++;
                } else if (pkt.isPresent(udpId)) {
                    counts[3]++;
                } else if (pkt.isPresent(arpId)) {
                    counts[4]++;
                } else {
                    counts[5]++;
                }
            });

            if (!cap.isOffline()) {
                PcapStats st = cap.stats();
                System.out.printf("kernel stats: recv=%d drop=%d ifdrop=%d%n",
                        st.received(), st.dropped(), st.interfaceDropped());
            }

            System.out.printf("packets=%d bytes=%d (tcp=%d udp=%d arp=%d other=%d)%n",
                    counts[0], counts[1], counts[2], counts[3], counts[4], counts[5]);
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        } finally {
            Files.deleteIfExists(path);
        }
    }
}
