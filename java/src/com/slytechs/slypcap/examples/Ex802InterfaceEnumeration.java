/*
 * Sly Technologies SDK - Ex802InterfaceEnumeration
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
 * example ex802: capture interface enumeration (Java)
 */
package com.slytechs.slypcap.examples;

import java.util.List;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypcap.DeviceFilter;
import com.slytechs.slypcap.PcapAddress;
import com.slytechs.slypcap.PcapDevice;
import com.slytechs.slypcap.SlyPcap;

/**
 * Lists the host capture interfaces with their flags, descriptions and
 * addresses, lists the active non-loopback devices with an IPv4 address, and
 * shows the default capture device.
 */
public final class Ex802InterfaceEnumeration {

    public static void main(String[] args) {
        try {
            System.out.println("libpcap: " + SlyPcap.libpcapVersion());

            List<PcapDevice> devs = SlyPcap.findAllDevices();
            System.out.println("found " + devs.size() + " capture device(s)");

            for (int i = 0; i < devs.size(); i++) {
                PcapDevice dev = devs.get(i);
                System.out.printf("  [%d] %-16s flags=0x%08x (%s)%s%s%n", i, dev.name(), dev.flags(),
                        dev.flagsToString(), dev.description().isEmpty() ? "" : " - ", dev.description());

                for (PcapAddress addr : dev.addresses()) {
                    if (!addr.address().isEmpty()) {
                        StringBuilder line = new StringBuilder(
                                "       family=" + addr.family() + " addr=" + addr.address());
                        if (!addr.netmask().isEmpty()) {
                            line.append(" netmask=").append(addr.netmask());
                        }
                        System.out.println(line);
                    }
                }
            }

            try (DeviceFilter activeFilter = DeviceFilter.active().hasIpv4(DeviceFilter.REQUIRE)) {
                List<PcapDevice> active = SlyPcap.findDevices(activeFilter);
                StringBuilder line = new StringBuilder(
                        "filtered (up, running, non-loopback, IPv4): " + active.size() + " device(s)");
                if (!active.isEmpty()) {
                    line.append(", first: ").append(active.get(0).name());
                }
                System.out.println(line);
            }

            try {
                System.out.println("default capture device: " + SlyPcap.defaultDevice().name());
            } catch (ForeignException e) {
                System.out.println("default capture device: (none)");
            }
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        }
    }
}
