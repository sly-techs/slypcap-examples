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
 * device is used. Lab runs should always pass a device, for example lo.
 *
 * Live capture needs root, or the capability to open capture sockets.
 *
 * Usage: Ex803LiveCaptureFilter [device]
 */
public final class Ex803LiveCaptureFilter {

    public static void main(String[] args) {
        String device = selectDevice(args.length > 0 ? args[0] : null);

        Ip4 ip4 = new Ip4();
        try (NetPcapSettings settings = new NetPcapSettings()
                        .promiscuous(false)
                        .immediateMode(true)
                        .timeout(100);
                NetPcap pcap = NetPcap.openLive(device, settings)) {

            pcap.filter("icmp or udp or tcp");
            System.out.println("capturing on " + device + " with filter 'icmp or udp or tcp'");

            int captured = pcap.loop(10, packet -> printPacket(packet, ip4));
            System.out.println(captured + " packets captured on " + device);
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
        }
    }

    /**
     * The named device if it exists, otherwise the default live device.
     * matchIfPresent() returns only the named device when it exists, and
     * otherwise falls through to the rest of the filter, here every device.
     */
    static String selectDevice(String name) {
        if (name != null) {
            try (DeviceFilter filter = new DeviceFilter().matchIfPresent(name)) {
                List<PcapDevice> devices = SlyPcap.findDevices(filter);
                if (devices.size() == 1) {
                    return devices.get(0).name();
                }
            }
        }
        return SlyPcap.defaultDevice().name();
    }

    static void printPacket(Packet packet, Ip4 ip4) {
        if (packet.hasHeader(ip4)) {
            System.out.printf("%d bytes, ip %s -> %s%n", packet.length(), ip4.src(), ip4.dst());
        } else {
            System.out.printf("%d bytes%n", packet.length());
        }
    }
}
