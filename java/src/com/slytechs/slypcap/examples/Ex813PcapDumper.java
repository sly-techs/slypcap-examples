/*
 * Sly Technologies SDK - Ex813PcapDumper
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
 * example ex813: writing packets with PcapDumper (Java)
 */
package com.slytechs.slypcap.examples;

import java.nio.file.Files;
import java.nio.file.Path;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.PcapDumper;

/**
 * Reads a sample capture file, writes its TCP packets to a new capture file
 * with PcapDumper, and reads the written file back.
 */
public final class Ex813PcapDumper {

    public static void main(String[] args) throws Exception {
        Path inPath = SamplePcap.write("sly_java_ex813_in_", 3);
        Path outPath = Files.createTempFile("sly_java_ex813_out_", ".pcap");

        try {
            long written;
            try (NetPcap src = NetPcap.openOffline(inPath.toString());
                    PcapDumper dumper = PcapDumper.open(outPath.toString(), src.l2FrameType(), 65535)) {
                int tcpId = new Tcp().protocolId();
                Packet pkt;
                while ((pkt = src.next()) != null) {
                    if (pkt.isPresent(tcpId)) {
                        dumper.write(pkt);
                    }
                }
                dumper.flush();
                written = dumper.packetCount();
            }

            int readback = 0;
            try (NetPcap reader = NetPcap.openOffline(outPath.toString())) {
                while (reader.next() != null) {
                    readback++;
                }
            }

            System.out.println("dumped " + written + " TCP packets; reopened " + outPath
                    + " and read back " + readback + " packets");
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        } finally {
            Files.deleteIfExists(inPath);
            Files.deleteIfExists(outPath);
        }
    }
}
