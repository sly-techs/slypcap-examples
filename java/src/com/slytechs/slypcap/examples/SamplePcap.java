/*
 * Sly Technologies SDK - SamplePcap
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
 * sample capture file for the Java examples
 */
package com.slytechs.slypcap.examples;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * Writes a small deterministic capture file with UDP and TCP frames, so the
 * offline examples run without a capture file of their own.
 */
final class SamplePcap {

    private SamplePcap() {
    }

    /** Writes the sample capture file and returns its path. */
    static Path write() throws IOException {
        byte[][] frames = {
            udpFrame(40000, 53),
            tcpFrame(50001, 80),
            udpFrame(40002, 53),
            tcpFrame(50003, 443),
        };
        ByteBuffer b = ByteBuffer.allocate(24 + frames.length * (16 + 64)).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xa1b2c3d4).putShort((short) 2).putShort((short) 4).putInt(0).putInt(0).putInt(65535).putInt(1);
        int seconds = 1_700_000_000;
        for (byte[] frame : frames) {
            b.putInt(seconds++).putInt(0).putInt(frame.length).putInt(frame.length).put(frame);
        }
        Path file = Files.createTempFile("slypcap-java-example-", ".pcap");
        file.toFile().deleteOnExit();
        Files.write(file, Arrays.copyOf(b.array(), b.position()));
        return file;
    }

    private static byte[] udpFrame(int srcPort, int dstPort) {
        ByteBuffer b = ByteBuffer.allocate(42).order(ByteOrder.BIG_ENDIAN);
        ethernetAndIp4(b, 28, 17);
        b.putShort((short) srcPort).putShort((short) dstPort).putShort((short) 8).putShort((short) 0);
        return b.array();
    }

    private static byte[] tcpFrame(int srcPort, int dstPort) {
        ByteBuffer b = ByteBuffer.allocate(54).order(ByteOrder.BIG_ENDIAN);
        ethernetAndIp4(b, 40, 6);
        b.putShort((short) srcPort).putShort((short) dstPort);
        b.putInt(1).putInt(0).putShort((short) 0x5002).putShort((short) 8192).putShort((short) 0).putShort((short) 0);
        return b.array();
    }

    private static void ethernetAndIp4(ByteBuffer b, int ipLength, int protocol) {
        b.put(new byte[] { 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 });
        b.put(new byte[] { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 });
        b.putShort((short) 0x0800);
        b.put(new byte[] { 0x45, 0x00 }).putShort((short) ipLength);
        b.put(new byte[] { 0x00, 0x01, 0x00, 0x00, 0x40, (byte) protocol, 0x00, 0x00 });
        b.put(new byte[] { (byte) 192, 0x00, 0x02, 0x01 });
        b.put(new byte[] { (byte) 192, 0x00, 0x02, 0x02 });
    }
}
