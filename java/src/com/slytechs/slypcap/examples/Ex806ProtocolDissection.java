/*
 * Sly Technologies SDK - Ex806ProtocolDissection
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
 * example ex806: protocol dissection (Java)
 */
package com.slytechs.slypcap.examples;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.file.Files;
import java.nio.file.Path;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.infra.dns.Dns;
import com.slytechs.slypack.protocol.tcpip.arp.Arp;
import com.slytechs.slypack.protocol.tcpip.ethernet.Ethernet;
import com.slytechs.slypack.protocol.tcpip.ip.Ip4;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slypack.protocol.web.http.Http;
import com.slytechs.slypcap.NetPcap;

/**
 * Reads a sample capture file and prints the Ethernet, IPv4, TCP, UDP, ARP,
 * DNS and HTTP headers of every packet, as dissected by the default packet
 * dissector.
 */
public final class Ex806ProtocolDissection {

    public static void main(String[] args) throws Exception {
        Path path = SamplePcap.write("sly_java_ex806_", 1);

        try (NetPcap cap = NetPcap.openOffline(path.toString())) {
            int ethN = 0;
            int ip4N = 0;
            int tcpN = 0;
            int udpN = 0;
            int arpN = 0;
            int dnsN = 0;
            int httpN = 0;

            Ethernet eth = new Ethernet();
            Ip4 ip4 = new Ip4();
            Tcp tcp = new Tcp();
            Udp udp = new Udp();
            Arp arp = new Arp();
            Dns dns = new Dns();
            Http http = new Http();

            Packet pkt;
            try (Arena methodLength = Arena.ofConfined()) {
                MemorySegment lengthOut = methodLength.allocate(ValueLayout.JAVA_LONG);
                while ((pkt = cap.next()) != null) {

                    StringBuilder line = new StringBuilder(
                            "frame #" + pkt.frameNumber() + " (" + pkt.headerCount() + " headers):");

                    if (pkt.hasHeader(eth)) {
                        ethN++;
                        line.append(String.format(" Eth(0x%04x)", eth.type()));
                    }
                    if (pkt.hasHeader(ip4)) {
                        ip4N++;
                        line.append(" IPv4(proto=").append(ip4.protocol()).append(",ttl=").append(ip4.ttl()).append(')');
                    }
                    if (pkt.hasHeader(tcp)) {
                        tcpN++;
                        line.append(" TCP(").append(tcp.srcPort()).append("->").append(tcp.dstPort()).append(')');
                    }
                    if (pkt.hasHeader(udp)) {
                        udpN++;
                        line.append(" UDP(").append(udp.srcPort()).append("->").append(udp.dstPort()).append(')');
                    }
                    if (pkt.hasHeader(arp)) {
                        arpN++;
                        line.append(" ARP(op=").append(arp.operation()).append(')');
                    }
                    if (pkt.hasHeader(dns)) {
                        dnsN++;
                        line.append(" DNS(qd=").append(dns.questionCount()).append(')');
                    }
                    if (pkt.hasHeader(http)) {
                        httpN++;
                        String method = http.method(lengthOut);
                        line.append(" HTTP(").append(method).append(')');
                    }
                    System.out.println(line);
                }
            }

            System.out.println("dissected: eth=" + ethN + " ip4=" + ip4N + " tcp=" + tcpN
                    + " udp=" + udpN + " arp=" + arpN + " dns=" + dnsN + " http=" + httpN);
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        } finally {
            Files.deleteIfExists(path);
        }
    }
}
