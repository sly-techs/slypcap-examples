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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Writes a small deterministic capture file, the same frames as the C and C++
 * sample_pcap helper, so the offline examples run without a capture file of
 * their own. Each cycle holds five frames: an HTTP GET over TCP port 80, a TCP
 * frame on port 443, a DNS query over UDP port 53, a UDP datagram on port 5000
 * and an ARP request.
 */
final class SamplePcap {

    /** Number of frames in one cycle of the sample capture. */
    static final int FRAMES_PER_CYCLE = 5;

    /** Length of the UDP datagram frame on port 5000, including padding. */
    static final int UDP_FRAME_LENGTH = 60;

    private static final byte[] DESTINATION_MAC = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    private static final byte[] SOURCE_MAC = { 0x66, 0x77, (byte) 0x88, (byte) 0x99, (byte) 0xaa, (byte) 0xbb };

    private static final byte[] ARP_PAYLOAD = {
        0x00, 0x01,             // HTYPE: Ethernet
        0x08, 0x00,             // PTYPE: IPv4
        0x06, 0x04,             // HLEN=6, PLEN=4
        0x00, 0x01,             // OPER: request
        0x66, 0x77, (byte) 0x88, (byte) 0x99, (byte) 0xaa, (byte) 0xbb, // SHA
        (byte) 192, 0, 2, 10,   // SPA: 192.0.2.10
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // THA
        (byte) 192, 0, 2, 1     // TPA: 192.0.2.1
    };

    private SamplePcap() {
    }

    /** Writes a sample capture file with repeatCount cycles and returns its path. */
    static Path write(String prefix, int repeatCount) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeHeader(out);

        int seconds = 1_700_000_000;
        int micros = 0;
        for (int cycle = 0; cycle < repeatCount; cycle++) {
            for (byte[] frame : cycleFrames(cycle)) {
                writeRecord(out, seconds, micros, frame);
                micros += 1000;
            }
        }
        Path file = Files.createTempFile(prefix, ".pcap");
        Files.write(file, out.toByteArray());
        return file;
    }

    /** Builds a UDP frame, as the transmit example sends it. */
    static byte[] udpFrame(int srcPort, int dstPort, int payloadLength, int dstLastOctet, int ttl, int sequenceByte) {
        byte[] payload = new byte[payloadLength];
        for (int i = 0; i < payloadLength; i++) {
            payload[i] = (byte) (sequenceByte + i);
        }
        ByteArrayOutputStream udp = new ByteArrayOutputStream();
        putShort(udp, srcPort);
        putShort(udp, dstPort);
        putShort(udp, 8 + payloadLength);
        putShort(udp, 0);
        udp.writeBytes(payload);
        return ethernetIp4(17, new byte[] { (byte) 192, 0, 2, 1 },
                new byte[] { (byte) 198, 51, 100, (byte) dstLastOctet }, ttl, udp.toByteArray());
    }

    private static byte[][] cycleFrames(int cycle) {
        // 1. TCP HTTP GET on port 80
        String request = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
        byte[] http = tcpSegment(54321 + cycle, 80, 1, 0, request.getBytes(StandardCharsets.US_ASCII));
        byte[] httpFrame = ethernetIp4(6, new byte[] { (byte) 192, (byte) 168, 1, 10 },
                new byte[] { (byte) 192, (byte) 168, 1, 20 }, 64, http);

        // 2. TCP frame on port 443
        byte[] payload = new byte[16];
        for (int i = 0; i < payload.length; i++) {
            payload[i] = (byte) (cycle + i);
        }
        byte[] tcp = tcpSegment(54400 + cycle, 443, cycle + 1, 1, payload);
        byte[] tcpFrame = ethernetIp4(6, new byte[] { (byte) 192, 0, 2, 1 },
                new byte[] { (byte) 198, 51, 100, 44 }, 64, tcp);

        // 3. UDP DNS query on port 53
        ByteArrayOutputStream dns = new ByteArrayOutputStream();
        putShort(dns, 53001 + cycle);
        putShort(dns, 53);
        byte[] query = dnsQuery();
        putShort(dns, 8 + query.length);
        putShort(dns, 0);
        dns.writeBytes(query);
        byte[] dnsFrame = ethernetIp4(17, new byte[] { 10, 0, 0, 1 }, new byte[] { 8, 8, 8, 8 }, 64,
                dns.toByteArray());

        // 4. UDP datagram on port 5000, padded to a 60-byte frame
        byte[] udpFrame = udpFrame(40000 + cycle, 5000, UDP_FRAME_LENGTH - 42, 50, 64, cycle);

        // 5. ARP request
        ByteArrayOutputStream arp = new ByteArrayOutputStream();
        arp.writeBytes(ethernet(0x0806));
        arp.writeBytes(ARP_PAYLOAD);

        return new byte[][] { httpFrame, tcpFrame, dnsFrame, udpFrame, arp.toByteArray() };
    }

    private static byte[] dnsQuery() {
        ByteArrayOutputStream dns = new ByteArrayOutputStream();
        putShort(dns, 0x1234);
        putShort(dns, 0x0100);
        putShort(dns, 1);
        putShort(dns, 0);
        putShort(dns, 0);
        putShort(dns, 0);
        dns.write(7);
        dns.writeBytes("example".getBytes(StandardCharsets.US_ASCII));
        dns.write(3);
        dns.writeBytes("com".getBytes(StandardCharsets.US_ASCII));
        dns.write(0);
        putShort(dns, 1);
        putShort(dns, 1);
        return dns.toByteArray();
    }

    private static byte[] tcpSegment(int srcPort, int dstPort, long sequence, long acknowledgement, byte[] payload) {
        ByteArrayOutputStream tcp = new ByteArrayOutputStream();
        putShort(tcp, srcPort);
        putShort(tcp, dstPort);
        putInt(tcp, sequence);
        putInt(tcp, acknowledgement);
        tcp.write(0x50);
        tcp.write(0x18);
        putShort(tcp, 0xffff);
        putShort(tcp, 0);
        putShort(tcp, 0);
        tcp.writeBytes(payload);
        return tcp.toByteArray();
    }

    private static byte[] ethernet(int etherType) {
        ByteArrayOutputStream eth = new ByteArrayOutputStream();
        eth.writeBytes(DESTINATION_MAC);
        eth.writeBytes(SOURCE_MAC);
        putShort(eth, etherType);
        return eth.toByteArray();
    }

    private static byte[] ethernetIp4(int protocol, byte[] src, byte[] dst, int ttl, byte[] payload) {
        ByteArrayOutputStream ip = new ByteArrayOutputStream();
        ip.write(0x45);
        ip.write(0);
        putShort(ip, 20 + payload.length);
        putShort(ip, 1);
        putShort(ip, 0x4000);
        ip.write(ttl);
        ip.write(protocol);
        putShort(ip, 0);
        ip.writeBytes(src);
        ip.writeBytes(dst);
        byte[] header = ip.toByteArray();
        int checksum = checksum(header);
        header[10] = (byte) (checksum >>> 8);
        header[11] = (byte) checksum;

        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        frame.writeBytes(ethernet(0x0800));
        frame.writeBytes(header);
        frame.writeBytes(payload);
        return frame.toByteArray();
    }

    private static int checksum(byte[] header) {
        int sum = 0;
        for (int i = 0; i < header.length; i += 2) {
            sum += ((header[i] & 0xff) << 8) | (header[i + 1] & 0xff);
        }
        while ((sum >>> 16) != 0) {
            sum = (sum & 0xffff) + (sum >>> 16);
        }
        return ~sum & 0xffff;
    }

    private static void writeHeader(ByteArrayOutputStream out) {
        ByteBuffer b = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xa1b2c3d4).putShort((short) 2).putShort((short) 4).putInt(0).putInt(0).putInt(65535).putInt(1);
        out.writeBytes(b.array());
    }

    private static void writeRecord(ByteArrayOutputStream out, int seconds, int micros, byte[] frame) {
        ByteBuffer b = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(seconds).putInt(micros).putInt(frame.length).putInt(frame.length);
        out.writeBytes(b.array());
        out.writeBytes(frame);
    }

    private static void putShort(ByteArrayOutputStream out, int value) {
        out.write((value >>> 8) & 0xff);
        out.write(value & 0xff);
    }

    private static void putInt(ByteArrayOutputStream out, long value) {
        out.write((int) ((value >>> 24) & 0xff));
        out.write((int) ((value >>> 16) & 0xff));
        out.write((int) ((value >>> 8) & 0xff));
        out.write((int) (value & 0xff));
    }
}
