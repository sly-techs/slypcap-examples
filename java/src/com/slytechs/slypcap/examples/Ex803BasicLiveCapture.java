/*
 * Sly Technologies SDK - Ex803BasicLiveCapture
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
 * example ex803: basic live capture (Java)
 */
package com.slytechs.slypcap.examples;

import java.nio.file.Files;
import java.nio.file.Path;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.NetPcapSettings;
import com.slytechs.slypcap.SlyPcap;

/**
 * Reads a sample capture file with loop() by default. With --live [device], or
 * a device name as the first argument, it captures live on that device with
 * create() and activate().
 *
 * A device name selects the device with that name, through
 * SlyPcap.findDevice(); otherwise the default live device is used. Lab runs
 * should always pass a device, for example lo.
 *
 * Live capture needs root, or the capability to open capture sockets.
 *
 * Usage: Ex803BasicLiveCapture [--live [device] | device]
 */
public final class Ex803BasicLiveCapture {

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
        long[] totals = new long[2]; // packets, bytes
        try {
            if (live) {
                iface = selectLiveDevice(iface);
                if (iface.isEmpty()) {
                    System.err.println("no up non-loopback capture device found");
                    System.exit(1);
                }

                try (NetPcapSettings settings = new NetPcapSettings();
                        NetPcap cap = NetPcap.create(iface, settings)) {
                    cap.snaplen(2048).promiscuous(true).timeout(100).activate();

                    System.out.println("live capture on " + iface + " (up to 5 packets)...");
                    cap.loop(5, pkt -> {
                        totals[0]++;
                        totals[1] += pkt.length();
                    });
                }
                System.out.println("captured " + totals[0] + " live packets (" + totals[1] + " bytes)");
                return;
            }

            path = SamplePcap.write("sly_java_ex803_", 2);
            try (NetPcap cap = NetPcap.openOffline(path.toString())) {
                cap.loop(0, pkt -> {
                    totals[0]++;
                    totals[1] += pkt.length();
                });
            }
            System.out.println("offline loop captured " + totals[0] + " packets (" + totals[1] + " bytes)");
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        } finally {
            if (path != null) {
                Files.deleteIfExists(path);
            }
        }
    }

    /** The named device if it exists, otherwise the default live device, or an empty name if there is none. */
    static String selectLiveDevice(String device) {
        if (!device.isEmpty()) {
            var named = SlyPcap.findDevice(device);
            if (named.isPresent()) {
                return named.get().name();
            }
        }
        try {
            return SlyPcap.defaultDevice().name();
        } catch (ForeignException e) {
            return "";
        }
    }
}
