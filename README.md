# slypcap-examples

Self-contained C11 and C++20 example programs for **slypcap** — the standalone
packet capture, protocol dissection, burst capture, and transmit library built directly on
`libpcap` / Npcap, `slypack-common`, and `slypack-protocol-core`.

Each of the 14 examples is provided as a paired C11 program (`c/ex8xx_*.c`) and C++20
program (`cpp/ex8xx_*.cpp`), producing 28 executables in total. Every example runs
deterministically offline under CTest using generated temporary `.pcap` fixtures (no root
privileges or live traffic required). Examples that support live interfaces (`ex803`,
`ex804`, `ex814`) accept `--live [iface]` to operate on a real network device.

## Status

This repository is part of the Sly Techs native SDK release **0.5.0**. All SDK
libraries share this lockstep version. The examples are written in C11 and C++20 and build
with CMake 3.25 or newer. The API is in alpha and may still change before 1.0.0.

## Examples

### Core Capture and Dissection (`ex801`–`ex807`)

| Example | Targets | Description |
| --- | --- | --- |
| `ex801_hello_world` | `c_ex801_hello_world`, `cpp_ex801_hello_world` | Minimal offline `.pcap` capture with `next()` and IPv4/TCP summary output. |
| `ex802_interface_enumeration` | `c_ex802_interface_enumeration`, `cpp_ex802_interface_enumeration` | Lists host capture interfaces with `find_all_devs()`, their flags, descriptions and addresses, lists the active non-loopback devices with an IPv4 address using `DeviceFilter`, and shows `default_device()`. |
| `ex803_basic_live_capture` | `c_ex803_basic_live_capture`, `cpp_ex803_basic_live_capture` | Selects the default capture device with `default_device()` (`--live`) and captures with `create()` / `activate()` and `loop()`; reads an offline `.pcap` file by default. |
| `ex804_live_capture_filter` | `c_ex804_live_capture_filter`, `cpp_ex804_live_capture_filter` | Configures `NetPcapSettings` (immediate mode, snaplen, timeout), applies a BPF `set_filter()`, dispatches packets, and queries `stats()`; `--live` without an interface uses `default_device()`. |
| `ex805_offline_file_reading` | `c_ex805_offline_file_reading`, `cpp_ex805_offline_file_reading` | Opens an offline `.pcap` file, inspects `datalink()` and `snapshot()`, and reads with `next()` to clean EOF. |
| `ex806_protocol_dissection` | `c_ex806_protocol_dissection`, `cpp_ex806_protocol_dissection` | Dissects Ethernet, IPv4, TCP, UDP, ARP, and (when linked) DNS and HTTP headers via the default `packet_dissector`. |
| `ex807_packet_counter` | `c_ex807_packet_counter`, `cpp_ex807_packet_counter` | Tallies per-protocol packet and byte counts using `loop()` and demonstrates `stats()`. |

### Persistence, Bursts, Transmit and Interop (`ex810`–`ex816`)

| Example | Targets | Description |
| --- | --- | --- |
| `ex810_selective_persistence` | `c_ex810_selective_persistence`, `cpp_ex810_selective_persistence` | Zero-copy `dispatch()` with selective `persist_to(pool)` on matching TCP packets and clean `recycle()`. |
| `ex811_burst_capture` | `c_ex811_burst_capture`, `cpp_ex811_burst_capture` | Pool-backed `next_burst()` and `dispatch_burst()` with `PacketBurst`, per-packet `persist()`, and `PacketBurst::recycle()`. |
| `ex812_producer_consumer` | `c_ex812_producer_consumer`, `cpp_ex812_producer_consumer` | Capture producer thread handing persisted burst packets across a thread-safe pool to worker threads that call `recycle()`. |
| `ex813_pcap_dumper` | `c_ex813_pcap_dumper`, `cpp_ex813_pcap_dumper` | Writes filtered TCP packets to a `.pcap` file with `PcapDumper` and reads them back. |
| `ex814_tx_send_inject` | `c_ex814_tx_send_inject`, `cpp_ex814_tx_send_inject` | Pooled `TxBuffer` allocation and recycle, a two-segment chained packet made contiguous with `Packet::compact()`, and optional `--live [iface]` `send()` / `inject()`. |
| `ex815_libpcap_interop` | `c_ex815_libpcap_interop`, `cpp_ex815_libpcap_interop` | Adopts raw `pcap_t*` handles via `wrap()` in `Borrow` and `Own` modes, reports each handle's ownership with `handle_ownership()`, and calls raw `pcap_*` APIs through `handle()`. |
| `ex816_platform_extensions` | `c_ex816_platform_extensions`, `cpp_ex816_platform_extensions` | Runtime `is_win_supported()` / `sly_netpcap_has_win()` checks and cross-platform `NOT_SUPPORTED` handling for Windows / Npcap extensions (`SendQueue`, `stats_ex`). |

## Build

### Standalone CMake

Requires CMake 3.25 or newer, `libpcap` development files, and an installed SDK prefix
containing `slypack-common`, `slypack-protocol-core`, `slypack-protocol-tcpip`, and
`slypcap` (plus optional `slypack-protocol-infra` and `slypack-protocol-web`):

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=/path/to/install/prefix
cmake --build build
ctest --test-dir build --output-on-failure
```

### Using `sly-dev`

From a workspace containing the sibling SDK repositories:

```sh
../slytechs-builds/bin/sly-dev -m plain build slypcap-examples
../slytechs-builds/bin/sly-dev -m plain test slypcap-examples
../slytechs-builds/bin/sly-dev -m plain run cpp_ex801_hello_world
../slytechs-builds/bin/sly-dev -m plain run cpp_ex803_basic_live_capture -- --live
```

## Java Examples

The `java/` directory is one Maven project with four Java examples for the
slypcap-java bindings. It builds against the installed slypcap-java and
slypack-java 0.5.0-SNAPSHOT artifacts and needs Java 22 or newer.

| Example | Description |
| --- | --- |
| `Ex801OfflineDissection` | Reads an offline capture file and prints Ethernet, IPv4 and TCP or UDP header fields. |
| `Ex803LiveCaptureFilter` | Captures live on a device with a BPF filter and prints packets from a packet handler. |
| `Ex811LiveBurstStats` | Captures live in bursts and prints the capture statistics at the end. |
| `Ex813PcapDumper` | Reads an offline capture file and writes its TCP packets to a new capture file. |

```sh
cd java
mvn compile
java --enable-native-access=ALL-UNNAMED -cp "target/classes:$(mvn -q dependency:build-classpath -Dmdep.outputFile=/dev/stdout)" \
    com.slytechs.slypcap.examples.Ex801OfflineDissection
```

The live examples take an optional device name as their first argument. The
name selects that device when it exists, through
`DeviceFilter.matchIfPresent()`; otherwise the default live device is used.
Lab runs should always pass a device, for example `lo`, so the capture does
not land on the default device.

Live capture needs root, or the capability to open capture sockets:

```sh
sudo java --enable-native-access=ALL-UNNAMED -cp ... com.slytechs.slypcap.examples.Ex803LiveCaptureFilter lo
```

## Ready for DPDK, Napatech, or Protocol Artifacts? -> SlyWorks

`slypcap` is designed as a lightweight, zero-ceremony entry point on top of
`libpcap` / Npcap. When your application grows to need multi-queue hardware capture
(DPDK, Napatech NTAPI), multi-port `NetScope` pipelines, `PacketChannel` /
`ProtocolChannel` / `TokenChannel` concurrency, or stateful `ProtocolArtifact` streams,
move up to **SlyWorks** (`slyworks-core` and `slyworks-examples`) —
the same `Packet`, `PacketBurst`, memory pools, and protocol packs carry over directly.

## Trademarks

Napatech and NTAPI are trademarks of Napatech A/S. Sly Technologies is not affiliated
with or endorsed by Napatech. The Napatech backend requires the NTAPI SDK and drivers,
obtained from Napatech.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

Copyright (c) 2026 Sly Technologies Inc
Author: Mark Bednarczyk
