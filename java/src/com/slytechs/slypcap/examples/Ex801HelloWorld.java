/*
 * Sly Technologies SDK - Ex801HelloWorld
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
 * example ex801: hello world offline capture (Java)
 */
package com.slytechs.slypcap.examples;

import java.nio.file.Files;
import java.nio.file.Path;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.tcpip.ip.Ip4;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slypcap.NetPcap;

/**
 * Opens a sample capture file and prints the IPv4 addresses and TCP ports of
 * every TCP packet read with next().
 */
public final class Ex801HelloWorld {

    public static void main(String[] args) throws Exception {
        Path path = SamplePcap.write("sly_java_ex801_", 1);

        try (NetPcap cap = NetPcap.openOffline(path.toString())) {
            Packet pkt;
            Ip4 ip4 = new Ip4();
            Tcp tcp = new Tcp();
            while ((pkt = cap.next()) != null) {
                if (pkt.hasHeader(ip4) && pkt.hasHeader(tcp)) {
                    System.out.printf("frame #%d: %s:%d -> %s:%d (%d bytes)%n", pkt.frameNumber(),
                            ip4.src(), tcp.srcPort(), ip4.dst(), tcp.dstPort(), pkt.length());
                }
            }
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        } finally {
            Files.deleteIfExists(path);
        }
    }
}
