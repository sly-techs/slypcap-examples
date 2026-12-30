/*
 * Sly Technologies SDK - example Ex815: capture options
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
 * Overview
 * --------
 * Shows NetPcap capture options: timestamp sources and monitor mode
 * support before activation, link-layer types, capture direction,
 * timestamp precision, and a standalone packet filter that tests
 * packets one by one.
 *
 * Without arguments the example reads a sample capture file. With a
 * device name it captures live on that device.
 *
 * Start here
 * ----------
 * main()   opens the capture and prints its options
 *
 * See also
 * --------
 * cpp/ex815_capture_options.cpp
 */
package com.slytechs.slypcap.examples;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypcap.Direction;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.PcapDevice;
import com.slytechs.slypcap.PcapFilter;
import com.slytechs.slypcap.SlyPcap;
import com.slytechs.slypcap.TimestampPrecision;
import com.slytechs.slypcap.TimestampType;

public final class Ex815CaptureOptions {

    public static void main(String[] args) throws Exception {
        boolean live = args.length > 0;
        Path path = null;
        NetPcap cap;

        if (live) {
            String device = selectDevice(args[0]);
            if (device.isEmpty()) {
                System.err.println("capture device " + args[0] + " not found");
                System.exit(1);
            }

            /* Options chosen before activation. */
            cap = NetPcap.create(device, null);
            printTimestampTypes("timestamp sources", cap.listTimestampTypes());
            System.out.println("monitor mode supported: " + (cap.canSetRfmon() ? "yes" : "no"));
            /* Stop after a read with no packet within one second. */
            cap.timeout(1000).activate();
            System.out.println("live capture on " + device);

            /* Options that apply to an activated live handle. */
            cap.setDirection(Direction.IN_OUT);
        } else {
            path = SamplePcap.write("sly_java_ex815_", 4);
            cap = NetPcap.openOffline(path.toString());
            System.out.println("offline capture from sample file");
        }

        try (cap) {
            printList("link-layer types", cap.listDatalinks());
            System.out.println("current link-layer type: " + cap.datalink());
            System.out.println("timestamp precision: "
                    + (cap.timestampPrecision() == TimestampPrecision.NANOSECONDS ? "nanoseconds" : "microseconds"));

            /* A standalone filter tests packets without changing the capture filter. */
            try (PcapFilter udp = cap.compileFilter("udp")) {
                int packets = 0;
                int udpPackets = 0;
                /* Read up to four packets. Stop at the end of a file or when a live read times out. */
                while (packets < 4) {
                    Packet pkt = cap.next();
                    if (pkt == null) {
                        break;
                    }
                    packets++;
                    if (udp.matches(pkt)) {
                        udpPackets++;
                    }
                }
                System.out.println("read " + packets + " packets, " + udpPackets + " matched \"udp\"");
            }
        } finally {
            if (path != null) {
                Files.deleteIfExists(path);
            }
        }
    }

    /** The named device if it exists, otherwise an empty name. */
    private static String selectDevice(String device) {
        for (PcapDevice dev : SlyPcap.findDevices(null)) {
            if (dev.name().equals(device)) {
                return dev.name();
            }
        }
        return "";
    }

    private static void printList(String label, List<Integer> values) {
        StringBuilder line = new StringBuilder(label).append(':');
        for (int value : values) {
            line.append(' ').append(value);
        }
        System.out.println(values.isEmpty() ? line.append(" (none)") : line);
    }

    private static void printTimestampTypes(String label, List<TimestampType> types) {
        StringBuilder line = new StringBuilder(label).append(':');
        for (TimestampType type : types) {
            line.append(' ').append(type.value());
        }
        System.out.println(types.isEmpty() ? line.append(" (none)") : line);
    }
}
