/*
 * Sly Technologies SDK - Ex805OfflineFileReading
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
 * example ex805: offline capture file reading (Java)
 */
package com.slytechs.slypcap.examples;

import java.nio.file.Files;
import java.nio.file.Path;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypcap.NetPcap;
import com.slytechs.slypcap.SlyPcap;

/**
 * Opens a sample capture file, inspects its link-layer type and snapshot
 * length, and reads every packet with next() to the end of the file.
 */
public final class Ex805OfflineFileReading {

    public static void main(String[] args) throws Exception {
        Path path = SamplePcap.write("sly_java_ex805_", 2);

        try (NetPcap cap = NetPcap.openOffline(path.toString())) {
            System.out.printf("offline file: l2_type=%s snapshot=%d is_offline=%d%n",
                    l2TypeName(cap.l2FrameType()), cap.snapshot(), cap.isOffline() ? 1 : 0);

            int count = 0;
            long totalBytes = 0;
            Packet pkt;
            while ((pkt = cap.next()) != null) {
                count++;
                totalBytes += pkt.length();
            }

            System.out.println("read " + count + " packets (" + totalBytes + " bytes) to clean EOF");
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        } finally {
            Files.deleteIfExists(path);
        }
    }

    /** The name of a canonical L2 frame type, as the C++ to_string_view() prints it. */
    static String l2TypeName(int l2FrameType) {
        return switch (l2FrameType) {
            case SlyPcap.L2_FRAME_ETHERNET -> "ethernet";
            case SlyPcap.L2_FRAME_LOOPBACK -> "loopback";
            case SlyPcap.L2_FRAME_LINUX_SLL -> "linux_sll";
            case SlyPcap.L2_FRAME_LINUX_SLL2 -> "linux_sll2";
            case SlyPcap.L2_FRAME_RAW_IP -> "raw_ip";
            default -> "unknown";
        };
    }
}
