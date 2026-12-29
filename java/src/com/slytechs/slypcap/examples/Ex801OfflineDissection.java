/*
 * Sly Technologies SDK - Ex801OfflineDissection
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
 * example ex801: offline capture file reading and dissection (Java)
 */
package com.slytechs.slypcap.examples;

import java.nio.file.Path;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.protocol.HeaderEntry;
import com.slytechs.slypack.protocol.Packet;
import com.slytechs.slypack.protocol.tcpip.Ethernet;
import com.slytechs.slypack.protocol.tcpip.Ip4;
import com.slytechs.slypack.protocol.tcpip.Tcp;
import com.slytechs.slypack.protocol.tcpip.Udp;
import com.slytechs.slypcap.NetPcap;

/**
 * Opens an offline capture file, reads every packet with next(), and prints
 * the Ethernet, IPv4 and TCP or UDP header fields of each dissected packet.
 *
 * Usage: Ex801OfflineDissection [file.pcap]
 */
public final class Ex801OfflineDissection {

    public static void main(String[] args) throws Exception {
        Path file = args.length > 0 ? Path.of(args[0]) : SamplePcap.write();

        try (NetPcap pcap = NetPcap.openOffline(file.toString());
                Ethernet ethernet = new Ethernet();
                Ip4 ip4 = new Ip4();
                Tcp tcp = new Tcp();
                Udp udp = new Udp()) {

            System.out.printf("reading %s (datalink %d, snaplen %d)%n",
                    file.getFileName(), pcap.datalink(), pcap.snapshot());

            Packet packet;
            int frame = 0;
            while ((packet = pcap.next()) != null) {
                frame++;
                StringBuilder line = new StringBuilder("frame #" + frame + ": " + packet.length() + " bytes");

                if (hasHeader(packet, "eth")) {
                    ethernet.bind(packet);
                    line.append(", ethernet type 0x").append(Integer.toHexString(ethernet.type()));
                }
                if (hasHeader(packet, "ip")) {
                    ip4.bind(packet);
                    line.append(", ip ").append(ipv4(ip4.src())).append(" -> ").append(ipv4(ip4.dst()));
                }
                if (hasHeader(packet, "tcp")) {
                    tcp.bind(packet);
                    line.append(", tcp ").append(tcp.srcPort()).append(" -> ").append(tcp.dstPort());
                } else if (hasHeader(packet, "udp")) {
                    udp.bind(packet);
                    line.append(", udp ").append(udp.srcPort()).append(" -> ").append(udp.dstPort());
                }

                line.append(" [");
                for (HeaderEntry header : packet.headers()) {
                    line.append(header.protocolName()).append(' ');
                }
                System.out.println(line.toString().trim() + "]");
            }
            System.out.println(frame + " packets read");
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
        }
    }

    /** True if the dissected packet has a recorded header with this protocol name. */
    static boolean hasHeader(Packet packet, String protocolName) {
        for (HeaderEntry header : packet.headers()) {
            if (header.protocolName().equals(protocolName)) {
                return true;
            }
        }
        return false;
    }

    static String ipv4(long address) {
        return ((address >> 24) & 0xff) + "." + ((address >> 16) & 0xff) + "."
                + ((address >> 8) & 0xff) + "." + (address & 0xff);
    }
}
