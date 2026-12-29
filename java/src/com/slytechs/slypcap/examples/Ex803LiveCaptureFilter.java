/*
 * Sly Technologies SDK - Ex803LiveCaptureFilter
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
 * example ex803: live capture on a named device with a BPF filter (Java)
 */
package com.slytechs.slypcap.examples;

import java.util.List;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.protocol.Packet;
import com.slytechs.slypack.protocol.tcpip.Ip4;
import com.slytechs.slypcap.DeviceFilter;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.NetPcapSettings;
import com.slytechs.slypcap.PcapDevice;
import com.slytechs.slypcap.SlyPcap;

/**
 * Captures live packets on a device with a BPF filter and prints each packet
 * from a packet handler.
 *
 * A device name given as the first argument selects that device when it
 * exists, through DeviceFilter.matchIfPresent(); otherwise the default live
 * device is used.
 *
 * Usage: Ex803LiveCaptureFilter [device]
 */
public final class Ex803LiveCaptureFilter {

    public static void main(String[] args) {
        String device = selectDevice(args.length > 0 ? args[0] : null);

        try (NetPcapSettings settings = new NetPcapSettings()
                        .promiscuous(false)
                        .immediateMode(true)
                        .timeout(100);
                NetPcap pcap = NetPcap.openLive(device, settings);
                Ip4 ip4 = new Ip4()) {

            pcap.filter("icmp or udp or tcp");
            System.out.println("capturing on " + device + " with filter 'icmp or udp or tcp'");

            int[] count = { 0 };
            pcap.loop(10, packet -> {
                count[0]++;
                printPacket(count[0], packet, ip4);
            });
            System.out.println(count[0] + " packets captured on " + device);
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
        }
    }

    /** The named device if it exists, otherwise the default live device. */
    static String selectDevice(String name) {
        if (name != null) {
            try (DeviceFilter filter = new DeviceFilter().matchIfPresent(name)) {
                List<PcapDevice> devices = SlyPcap.findDevices(filter);
                if (!devices.isEmpty() && devices.get(0).name().equals(name)) {
                    return name;
                }
            }
        }
        return SlyPcap.defaultDevice().name();
    }

    static void printPacket(int index, Packet packet, Ip4 ip4) {
        if (Ex801OfflineDissection.hasHeader(packet, "ip")) {
            ip4.bind(packet);
            System.out.printf("packet %d: %d bytes, ip %s -> %s%n", index, packet.length(),
                    Ex801OfflineDissection.ipv4(ip4.src()), Ex801OfflineDissection.ipv4(ip4.dst()));
        } else {
            System.out.printf("packet %d: %d bytes%n", index, packet.length());
        }
    }
}
