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
 * example ex813: writing packets to a capture file (Java)
 */
package com.slytechs.slypcap.examples;

import java.nio.file.Files;
import java.nio.file.Path;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.PcapDumper;

/**
 * Reads an offline capture file and writes its TCP packets to a new capture
 * file with a PcapDumper, then reads the new file back.
 *
 * Usage: Ex813PcapDumper [file.pcap]
 */
public final class Ex813PcapDumper {

    public static void main(String[] args) throws Exception {
        Path input = args.length > 0 ? Path.of(args[0]) : SamplePcap.write();
        Path output = Files.createTempFile("slypcap-java-dump-", ".pcap");

        try (NetPcap pcap = NetPcap.openOffline(input.toString());
                PcapDumper dumper = pcap.dumpOpen(output.toString())) {

            pcap.filter("tcp");
            Packet packet;
            while ((packet = pcap.next()) != null) {
                dumper.write(packet);
            }
            System.out.println("wrote " + dumper.packetCount() + " TCP packets to " + output.getFileName());
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
        }

        try (NetPcap pcap = NetPcap.openOffline(output.toString())) {
            int count = 0;
            while (pcap.next() != null) {
                count++;
            }
            System.out.println("read back " + count + " packets");
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
        }
        Files.deleteIfExists(output);
    }
}
