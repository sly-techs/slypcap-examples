/*
 * Sly Technologies SDK - Ex815LibpcapInterop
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
 * example ex815: libpcap handle interop (Java)
 */
package com.slytechs.slypcap.examples;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.file.Files;
import java.nio.file.Path;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.Ownership;

/**
 * Adopts raw libpcap pcap_t handles with NetPcap.wrap() in borrow and own
 * mode, reports each handle's ownership with handleOwnership(), and calls raw
 * libpcap functions through pcapHandle(). The raw libpcap calls are made
 * directly with the Java FFM API.
 */
public final class Ex815LibpcapInterop {

    private static final int PCAP_ERRBUF_SIZE = 256;

    private static final Linker LINKER = Linker.nativeLinker();
    private static final SymbolLookup LIBPCAP = SymbolLookup.libraryLookup("libpcap.so.1", Arena.global());

    private static final MethodHandle PCAP_OPEN_OFFLINE = LINKER.downcallHandle(
            LIBPCAP.find("pcap_open_offline").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
    private static final MethodHandle PCAP_CLOSE = LINKER.downcallHandle(
            LIBPCAP.find("pcap_close").orElseThrow(),
            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
    private static final MethodHandle PCAP_DATALINK = LINKER.downcallHandle(
            LIBPCAP.find("pcap_datalink").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));

    public static void main(String[] args) throws Throwable {
        Path path = SamplePcap.write("sly_java_ex815_", 1);

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment file = arena.allocateFrom(path.toString());
            MemorySegment errbuf = arena.allocate(PCAP_ERRBUF_SIZE);

            // 1. Borrow: the caller keeps ownership of the pcap_t and closes it with pcap_close().
            MemorySegment rawBorrow = (MemorySegment) PCAP_OPEN_OFFLINE.invokeExact(file, errbuf);
            if (rawBorrow.address() == 0) {
                System.err.println("pcap_open_offline failed: " + errbuf.getString(0));
                System.exit(1);
            }
            try (NetPcap cap = NetPcap.wrap(rawBorrow, Ownership.BORROW, null)) {
                System.out.println("borrowed handle: ownership=" + ownershipName(cap.handleOwnership())
                        + ", libpcap datalink=" + (int) PCAP_DATALINK.invokeExact(cap.pcapHandle()));
                int count = 0;
                while (cap.next() != null) {
                    count++;
                }
                System.out.println("  read " + count + " packets through the borrowed handle");
            }
            PCAP_CLOSE.invokeExact(rawBorrow);

            // 2. Own: closing the NetPcap also closes the underlying pcap_t.
            MemorySegment rawOwn = (MemorySegment) PCAP_OPEN_OFFLINE.invokeExact(file, errbuf);
            if (rawOwn.address() == 0) {
                System.err.println("second pcap_open_offline failed: " + errbuf.getString(0));
                System.exit(1);
            }
            try (NetPcap cap = NetPcap.wrap(rawOwn, Ownership.OWN, null)) {
                System.out.println("owned handle: ownership=" + ownershipName(cap.handleOwnership()));
                int count = 0;
                while (cap.next() != null) {
                    count++;
                }
                System.out.println("  read " + count + " packets through the owned handle");
            }

            // 3. A handle opened by NetPcap itself is owned until close().
            try (NetPcap cap = NetPcap.openOffline(path.toString())) {
                System.out.println("open_offline handle: ownership=" + ownershipName(cap.handleOwnership()));
            }
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        } finally {
            Files.deleteIfExists(path);
        }
    }

    private static String ownershipName(Ownership ownership) {
        return ownership == Ownership.OWN ? "Own" : "Borrow";
    }
}
