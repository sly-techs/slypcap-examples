/*
 * Sly Technologies SDK - Ex804LiveCaptureFilter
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
 * example ex804: live capture with a BPF filter (Java)
 */
package com.slytechs.slypcap.examples;

import java.nio.file.Files;
import java.nio.file.Path;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.NetPcapSettings;
import com.slytechs.slypcap.PcapStats;
import com.slytechs.slypcap.SlyPcap;

/**
 * Applies the BPF filter "tcp port 80" and counts the matching packets with
 * dispatch(). By default it reads a sample capture file; with --live [device],
 * or a device name as the first argument, it captures live and prints the
 * capture statistics.
 *
 * A device name selects the device with that name, through
 * SlyPcap.findDevice(); otherwise the default live device is used. Lab runs
 * should always pass a device, for example lo.
 *
 * Live capture needs root, or the capability to open capture sockets.
 *
 * Usage: Ex804LiveCaptureFilter [--live [device] | device]
 */
public final class Ex804LiveCaptureFilter {

    public static void main(String[] args) throws Exception {
        boolean live = false;
        String iface = "";
        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--live")) {
                live = true;
                if (i + 1 < args.length && !args[i + 1].startsWith("-")) {
                    iface = args[++i];
                }
            } else if (i == 0 && !args[i].startsWith("-")) {
                // A device name as the first argument selects live capture on it.
                live = true;
                iface = args[i];
            }
        }

        Path path = null;
        int[] matched = new int[1];
        Tcp tcp = new Tcp();
        NetPcapSettings settings = new NetPcapSettings()
                .snaplen(2048)
                .promiscuous(true)
                .immediateMode(true)
                .timeout(50);

        try {

            if (live) {
                iface = Ex803BasicLiveCapture.selectLiveDevice(iface);
                if (iface.isEmpty()) {
                    iface = "lo";
                }
                try (NetPcap cap = NetPcap.openLive(iface, settings)) {
                    cap.filter("tcp port 80");
                    cap.dispatch(10, pkt -> {
                        if (pkt.hasHeader(tcp) && tcp.dstPort() == 80) {
                            matched[0]++;
                        }
                    });
                    PcapStats st = cap.stats();
                    System.out.printf("live stats on %s: received=%d dropped=%d ifdrop=%d matched=%d%n",
                            iface, st.received(), st.dropped(), st.interfaceDropped(), matched[0]);
                }
                return;
            }

            path = SamplePcap.write("sly_java_ex804_", 3);
            try (NetPcap cap = NetPcap.openOffline(path.toString(), settings)) {
                cap.filter("tcp port 80");
                cap.dispatch(0, pkt -> {
                    if (pkt.hasHeader(tcp) && tcp.dstPort() == 80) {
                        matched[0]++;
                    }
                });
            }
            System.out.println("BPF filter 'tcp port 80' matched " + matched[0] + " packets");
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        } finally {
            if (path != null) {
                Files.deleteIfExists(path);
            }
        }
    }
}
