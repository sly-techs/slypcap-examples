/*
 * Sly Technologies SDK - Ex811LiveBurstStats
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
 * example ex811: live burst capture with statistics (Java)
 */
package com.slytechs.slypcap.examples;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.NetPcapSettings;
import com.slytechs.slypcap.PacketBurst;
import com.slytechs.slypcap.PcapStats;
import com.slytechs.slypcap.SlyPcap;

/**
 * Captures live packets in bursts with nextBurst(), counts them, and prints
 * the capture statistics at the end.
 *
 * A device name given as the first argument selects that device when it
 * exists; otherwise the default live device is used. Lab runs should always
 * pass a device, for example lo.
 *
 * Live capture needs root, or the capability to open capture sockets.
 *
 * Usage: Ex811LiveBurstStats [device]
 */
public final class Ex811LiveBurstStats {

    public static void main(String[] args) {
        String device = (args.length > 0
                ? SlyPcap.findDevice(args[0]).orElseGet(SlyPcap::defaultDevice)
                : SlyPcap.defaultDevice()).name();

        try (NetPcapSettings settings = new NetPcapSettings().burstSize(8).timeout(100);
                NetPcap pcap = NetPcap.openLive(device, settings);
                PacketBurst burst = PacketBurst.create(8)) {

            System.out.println("capturing bursts on " + device);

            int packets = 0;
            int bursts = 0;
            int bytes = 0;
            while (packets < 20 && bursts < 50) {
                int n = pcap.nextBurst(burst, 8);
                if (n == 0) {
                    continue; // read timeout, no packets this time
                }
                bursts++;
                for (int i = 0; i < burst.count(); i++) {
                    bytes += burst.packet(i).length();
                }
                packets += n;
                System.out.printf("burst %d: %d packets%n", bursts, n);
            }

            PcapStats stats = pcap.stats();
            System.out.printf("%d packets, %d bytes in %d bursts%n", packets, bytes, bursts);
            System.out.printf("stats on %s: received=%d dropped=%d interface dropped=%d%n",
                    device, stats.received(), stats.dropped(), stats.interfaceDropped());
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
        }
    }
}
