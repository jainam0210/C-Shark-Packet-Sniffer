# C-Shark — Network Packet Sniffer

C-Shark is a terminal-based network packet sniffer written in C on top of libpcap. It lists the machine's network interfaces, captures live traffic from the one you choose, decodes the Ethernet, IPv4/IPv6, ARP, TCP and UDP headers of each packet, and prints a hex and ASCII dump of the first 64 bytes of TCP and UDP payloads. Captured packets from the most recent session can be re-inspected from a menu.

> **Authorized use only.** Capture only on networks and interfaces you own or are explicitly authorized to monitor. Packets often contain credentials, personal data and other sensitive content. Capturing traffic you are not permitted to observe may be illegal in many jurisdictions.

---

## Table of Contents

1. [Overview](#overview)
2. [Motivation and Learning Objectives](#motivation-and-learning-objectives)
3. [Existing Features](#existing-features)
4. [System Architecture](#system-architecture)
5. [Capture and Analysis Workflow](#capture-and-analysis-workflow)
6. [Supported Protocols](#supported-protocols)
7. [Protocol Identification and Header Parsing](#protocol-identification-and-header-parsing)
8. [Packet Filtering](#packet-filtering)
9. [Packet Inspection and Payload Representation](#packet-inspection-and-payload-representation)
10. [Capture Session Management](#capture-session-management)
11. [Networking and Systems Programming Concepts](#networking-and-systems-programming-concepts)
12. [Technology Stack](#technology-stack)
13. [Repository Structure](#repository-structure)
14. [Prerequisites and Dependencies](#prerequisites-and-dependencies)
15. [Compilation](#compilation)
16. [Execution](#execution)
17. [Example Usage](#example-usage)
18. [Known Limitations](#known-limitations)
19. [Academic Context](#academic-context)

---

## Overview

C-Shark runs as an interactive console program. At startup it enumerates interfaces with `pcap_findalldevs()`, asks the user to select one, and then shows a menu:

1. Start sniffing (all packets)
2. Start sniffing (with one of six preset filters)
3. Inspect the last sniffing session
4. Exit

While sniffing, each captured packet is decoded and printed immediately. The packet bytes are also copied into memory so that the last session can be inspected afterwards.

## Motivation and Learning Objectives

The project was built to understand how packets are actually captured and interpreted, rather than only using tools that hide those steps. It was intended to demonstrate:

- How a user-space program obtains raw link-layer frames from a network interface through libpcap.
- How the layered headers of a frame (Ethernet, IP, transport) are laid out in memory and decoded from raw bytes in C.
- How byte order (network versus host), struct-based header overlays and length fields are handled safely.
- How signals, non-blocking polling and dynamic memory are combined in a long-running command-line program.

## Existing Features

All features below were verified against the source code (`core.c`, `main.c`, `parser.c`, `cshark.h`).

| Area | Implemented behaviour |
|---|---|
| Interface discovery | Lists all interfaces returned by `pcap_findalldevs()`, with the libpcap description when one exists. |
| Interface selection | User picks an interface by number; the chosen name is stored in `dev_name`. |
| Live capture | Opens the interface with `pcap_open_live()` in promiscuous mode, 1000 ms read timeout, and a snap length of `BUFSIZ`. |
| Preset filters | Six fixed choices: `tcp`, `udp`, `arp`, `port 53`, `port 80`, `port 443`, compiled by libpcap as BPF programs. |
| Layer decoding | Ethernet II; IPv4; IPv6 (fixed header only); ARP (operation only); TCP; UDP. |
| Payload view | Hex and ASCII dump of up to the first 64 bytes of TCP and UDP payloads. |
| Session storage | Up to `MAX_PACKETS` (1000) packets copied into heap buffers for the most recent session. |
| Session inspection | Lists stored packets (ID and length) and re-decodes one selected by ID. |
| Stop and exit | Ctrl+C stops the current capture and returns to the menu; Ctrl+D exits the program. |

**Not implemented:** custom BPF expressions entered by the user, writing or reading `pcap` savefiles, IP-fragment reassembly, TCP stream reconstruction, ICMP decoding, DNS/HTTP/HTTPS parsing, decryption of any kind, and automatic protocol labelling by port number.

## System Architecture

The program is split into four source files plus one header:

```
                      +-------------------+
                      |      main.c       |  Interface selection, menu loop
                      +---------+---------+
                                |
                                v
+--------------------+   +-------------------+   +---------------------+
|     core.c         |-->|   libpcap (user   |<--| Kernel capture path |
| Capture control,   |   |   space API)      |   | (NIC driver, BPF)   |
| session buffers,   |   +-------------------+   +---------------------+
| device listing     |
+---------+----------+
          | packet_handler() called per packet by pcap_dispatch()
          v
+--------------------+
|    parser.c        |  Ethernet -> IPv4/IPv6/ARP -> TCP/UDP -> payload dump
+--------------------+

cshark.h  : shared structs (CapturedPacket), global state, prototypes, includes
```

| File | Responsibility |
|---|---|
| `main.c` | Startup banner, interface selection, main menu, filter-choice mapping. |
| `core.c` | Opens and configures the capture handle, runs the capture loop, copies packets into the session buffer, handles Ctrl+C and Ctrl+D, device listing, session inspection. |
| `parser.c` | Defines the global state, the hex/ASCII payload dumper and all protocol decoders. |
| `cshark.h` | Includes, `MAX_PACKETS`, the `CapturedPacket` struct, `extern` globals and function prototypes. |
| `Makefile` | Compiles every `*.c` file and links with `-lpcap`. |

## Capture and Analysis Workflow

Capture and analysis are separate steps, and the program keeps them apart:

1. **Capture.** `pcap_open_live()` opens the interface. The kernel delivers raw link-layer frames to libpcap, which buffers them and hands them to the application.
2. **Filtering (optional).** If a preset was selected, `pcap_compile()` turns the string (for example `port 53`) into a BPF program and `pcap_setfilter()` installs it on the handle. Packets that do not match are never delivered to the program.
3. **Dispatch.** The capture loop calls `pcap_dispatch(handle, 10, packet_handler, NULL)`, which delivers up to 10 packets per iteration to `packet_handler()`.
4. **Analysis.** `packet_handler()` increments the packet ID, calls `parse_packet()` to decode and print the frame, and then copies the frame bytes (`caplen` bytes) and the `pcap_pkthdr` into the session buffer.
5. **Inspection.** Later, option 3 re-runs `parse_packet()` on the stored bytes for the selected ID. No new capture is performed.

```
NIC ──> kernel ──(BPF filter)──> libpcap buffer ──> pcap_dispatch()
                                                        │
                                                        v
                                              packet_handler()
                                               ├─ parse_packet()  → stdout
                                               └─ copy to captured_packets[]
```

## Supported Protocols

| Layer | Protocol | Identified by | Decoded fields |
|---|---|---|---|
| Link (L2) | Ethernet II | Always assumed | Destination and source MAC, EtherType |
| Network (L3) | IPv4 | EtherType `0x0800` | Source and destination address, protocol number, TTL, ID, total length, header length |
| Network (L3) | IPv6 | EtherType `0x86DD` | Source and destination address, next header, hop limit, traffic class, flow label, payload length |
| Network (L3) | ARP | EtherType `0x0806` | Operation (`Request` or `Reply`) and numeric operation code |
| Transport (L4) | TCP | IPv4 protocol 6, or IPv6 next header 6 | Ports, sequence and acknowledgement numbers, flags, window, checksum, header length |
| Transport (L4) | UDP | IPv4 protocol 17, or IPv6 next header 17 | Ports, length, checksum |

Anything else is printed with its raw numeric identifier and no further decoding. For example, an unknown EtherType prints `Unknown (0x....)`, and an IPv4 packet carrying ICMP prints its IPv4 header and stops there.

## Protocol Identification and Header Parsing

Headers are read by casting the raw buffer to a C struct from the system headers (`struct ether_header`, `struct ip`, `struct ip6_hdr`, `struct arphdr`, `struct tcphdr`, `struct udphdr`). The decoding steps are:

- **Ethernet.** `ether_type` is read in network byte order and converted with `ntohs()`. The header is a fixed 14 bytes, and the decoder rejects frames shorter than that.
- **IPv4.** The header length comes from the low nibble of the first byte (`ip_hl`), multiplied by 4, because options can make the header longer than 20 bytes. The next-protocol field `ip_p` selects TCP or UDP.
- **IPv6.** The fixed 40-byte header is decoded. Traffic class and flow label are extracted from the 32-bit `ip6_flow` word after `ntohl()`. Extension headers are not walked, so a packet whose `ip6_nxt` is an extension header is not decoded past the IPv6 fixed header.
- **ARP.** Only the operation field is read. Any operation other than request is printed as `Reply`.
- **TCP.** The data offset (`th_off`) gives the header length. Flags are shown as `FIN SYN RST PSH ACK URG`.
- **UDP.** The header is always 8 bytes.

**Protocol identification is by numeric field only.** The program does not inspect port numbers to label traffic. HTTP, HTTPS and DNS appear in the program only as preset capture filters (`port 80`, `port 443`, `port 53`). Their payloads are shown as raw bytes; no HTTP, TLS or DNS message is parsed.

## Packet Filtering

There are two layers of filtering in the project, and they are different:

| Kind | Where | Implemented? | Details |
|---|---|---|---|
| Capture filter (BPF) | `core.c`, `start_sniffing()` | Yes, six fixed presets | `pcap_compile()` and `pcap_setfilter()` are called with the preset string. Non-matching packets are not delivered to the program. |
| Application-level filter | — | No | There is no filtering of decoded packets after capture. |
| User-defined BPF expression | — | No | The user cannot type an arbitrary expression; `main.c` maps the menu choice to one of six strings. |

The presets are:

| Menu choice | BPF string | Matches |
|---|---|---|
| 1 | `tcp` | All TCP packets over IPv4 and IPv6 |
| 2 | `udp` | All UDP packets over IPv4 and IPv6 |
| 3 | `arp` | ARP packets |
| 4 | `port 53` | TCP or UDP with source or destination port 53 |
| 5 | `port 80` | TCP or UDP with source or destination port 80 |
| 6 | `port 443` | TCP or UDP with source or destination port 443 |

## Packet Inspection and Payload Representation

**Live output.** For each packet the program prints a header line, one line per decoded layer, and the payload dump. Timestamps come from `pcap_pkthdr.ts` and are printed as `seconds.microseconds`. The fields are printed exactly as the `printf` calls in `parser.c` define them, for example:

```
Packet #<id> | Timestamp: <sec>.<usec> | Length: <wire length> bytes
  L2 (Ethernet): Dst MAC: xx:xx:xx:xx:xx:xx | Src MAC: xx:xx:xx:xx:xx:xx | EtherType: IPv4 (0x0800)
    L3 (IPv4): Src IP: <addr> | Dst IP: <addr> | Protocol: <n> | TTL: <n>
               ID: 0x<hex> | Total Length: <n> | Header Length: <n> bytes
      L4 (TCP): Src Port: <n> | Dst Port: <n> | Seq: <n> | Ack: <n>
                Flags: [<flags>] | Window: <n> | Checksum: 0x<hex> | Header Length: <n> bytes
        L7 (Payload): Data (<n> bytes, showing first 64):
          48 54 54 50 2f 31 2e 31 20 32 30 30 20 4f 4b 0d | HTTP/1.1 200 OK.
```

The example above shows the output format only; the values are placeholders.

**Payload dump.** `print_payload()` prints up to the first 64 bytes of the payload, 16 bytes per line. Each line has hex bytes on the left and printable ASCII on the right, with non-printable bytes shown as `.`. It is called only for TCP and UDP. ARP and other payloads are not dumped.

## Capture Session Management

- A **session** starts when option 1 or 2 is chosen. `start_sniffing()` calls `free_session()` first, which frees the previous session's buffers and resets the counters.
- Packet IDs restart at 1 for each session (`packet_id_counter` is reset).
- The session buffer holds at most `MAX_PACKETS` (1000) packets. Packets beyond that are still decoded and printed live, but they are not stored, so they cannot be inspected later.
- Each stored packet is a `malloc()`'d copy of `caplen` bytes plus its `pcap_pkthdr`. If `malloc()` fails the packet is skipped without a crash.
- **Ctrl+C** sets `stop_capture_flag` through a `SIGINT` handler. The capture loop exits, the handle is closed, and the menu returns. The stored session remains available for inspection.
- **Ctrl+D** (end of input on standard input) is detected by a non-blocking `select()` on `STDIN_FILENO` during capture. The program frees the session and device name, closes the handle and exits. At the menu, a failed integer read also exits the program.
- Inspection (option 3) lists stored IDs and lengths, prompts for an ID, and re-decodes that packet. An ID of `0` returns to the menu.

## Networking and Systems Programming Concepts

**Networking**

- **Encapsulation.** An Ethernet frame carries an IP packet as its payload. An IP packet carries a TCP segment or UDP datagram. A TCP or UDP payload carries application data such as HTTP or DNS messages. C-Shark decodes these layers in order and stops at the first one it does not understand.
- **Identifiers at each layer.** EtherType (`0x0800`, `0x86DD`, `0x0806`) selects the network protocol. The IP protocol number (6 for TCP, 17 for UDP) selects the transport protocol. Ports identify endpoints within TCP or UDP; here they are only printed and used by the preset filters.
- **Promiscuous mode.** Setting `pcap_open_live()`'s promiscuous flag asks the NIC to deliver frames not addressed to this host, so traffic between other machines on the same segment can be seen.
- **Byte order.** Multi-byte fields on the wire are big-endian. `ntohs()` and `ntohl()` convert them to host order before use.
- **TCP flags, sequence and acknowledgement numbers** are decoded from the TCP header, which is useful for understanding connection setup (SYN, SYN-ACK, ACK) and teardown (FIN, RST).

**Systems programming**

- **libpcap** provides a portable user-space interface to packet capture. Its handle hides the platform-specific capture mechanism (on Linux, typically `AF_PACKET` sockets).
- **BPF.** libpcap compiles the filter string into a Berkeley Packet Filter program that the capture path evaluates before delivering packets.
- **Signals.** `SIGINT` is caught with `signal()`, and the handler only sets a `volatile sig_atomic_t` flag, which is the safe pattern for signal handlers.
- **Non-blocking polling.** Standard input is checked with `select()` and a zero timeout so that Ctrl+D can be noticed while capture continues.
- **Manual memory management.** Packet buffers are allocated and freed explicitly, and session cleanup happens at session start, on exit and on Ctrl+D.
- **Struct overlays.** Headers are read directly from the packet buffer by casting it to system header structs. This is efficient, but it relies on correct length checks, which are incomplete (see Known Limitations).

## Technology Stack

- **Language:** C (C99-style declarations in `for` loops and `//` comments).
- **Capture library:** libpcap (`pcap_open_live`, `pcap_dispatch`, `pcap_compile`, `pcap_setfilter`, `pcap_findalldevs`).
- **Platform APIs:** POSIX `select()`, `unistd.h`, POSIX/ANSI signal handling, and the Linux/glibc network headers (`netinet/*`, `net/ethernet.h`, `net/if_arp.h`, `arpa/inet.h`).
- **Build:** GNU Make with GCC, flags `-Wall -Wextra`, link flag `-lpcap`.

## Repository Structure

```
C-Shark-Packet-Sniffer/
├── cshark.h     # Shared includes, globals, struct and prototypes
├── main.c       # Entry point, interface selection, menu
├── core.c       # Capture control, session buffers, signals, device listing
├── parser.c     # Global state, payload dump, protocol decoders
├── Makefile     # Build rules
├── README.md    # This file
└── .gitignore   # Ignores .specstory/
```

The repository contains no packet capture files, configuration files or test suites.

## Prerequisites and Dependencies

- A Linux system. The code uses POSIX and Linux/glibc network headers. The README previously stated the program was tested on an Ubuntu-like system; that claim has not been re-verified for this documentation.
- GCC and GNU Make.
- libpcap development files: `libpcap-dev` on Debian/Ubuntu, `libpcap-devel` on Fedora/RHEL.
- Root privileges or equivalent capabilities to open capture devices (see *Privileges* below).

No other libraries are required.

### Privileges

Opening a live capture on an interface normally requires root or the `CAP_NET_RAW` capability, and promiscuous mode may require additional rights. Listing interfaces may succeed without them, but `pcap_open_live()` will fail with a permission error. The program's own message when no interfaces are found says "Run with sudo", which is a useful hint.

## Compilation

```bash
make            # builds ./cshark
make clean      # removes cshark and the object files
```

The Makefile compiles every `*.c` file with `gcc -Wall -Wextra` and links them with `-lpcap`. Header dependencies are tracked through `cshark.h`.

## Execution

```bash
sudo ./cshark
```

1. Choose an interface from the printed list.
2. Choose option 1 to capture everything, or option 2 to capture with a preset filter.
3. Press **Ctrl+C** to stop capture and return to the menu.
4. Choose option 3 to inspect stored packets by ID.
5. Choose option 4, or press **Ctrl+D**, to exit.

## Example Usage

```text
[C-Shark] Searching for available interfaces...
1. eth0 (Ethernet)
2. lo (Loopback)
Select an interface to sniff (1-2): 1

[C-Shark] Interface 'eth0' selected. What's next?
1. Start Sniffing (All Packets)
2. Start Sniffing (With Filters)
3. Inspect Last Session
4. Exit C-Shark
Enter your choice: 2

--- Filter Options ---
1. TCP
2. UDP
3. ARP
4. DNS (port 53)
5. HTTP (port 80)
6. HTTPS (port 443)
Select a filter: 4
```

The interface names above are illustrative. Run `./cshark` on your own system to see the actual list.

## Known Limitations

**Capture and filtering**

- Only six fixed BPF presets are available; custom expressions cannot be entered.
- There is no savefile support: packets cannot be written to or read from a `.pcap` file.
- Only the most recent session is kept, and at most `MAX_PACKETS` (1000) packets are stored. Later packets are printed but cannot be inspected.
- Ctrl+C is noticed only between `pcap_dispatch()` calls. Because the handle has a 1000 ms read timeout, a quiet interface can delay the stop by up to about a second. This is a reading of the code and has not been measured.
- The capture loop runs `pcap_dispatch()` and a `select()` in a tight loop. It is not designed for high packet rates, and no throughput figures have been measured.
- Typed characters during capture are read and discarded by `getchar()`.

**Protocol coverage**

- No VLAN (802.1Q) tag handling: tagged frames are reported as `Unknown`.
- ICMP, ICMPv6, DNS, HTTP, TLS and other application protocols are not decoded.
- Ports are printed as numbers only; traffic is not labelled as HTTP, HTTPS or DNS.
- IPv6 extension headers are not walked.
- ARP operations other than request are all printed as `Reply`.
- No IP fragment reassembly and no TCP stream reconstruction.
- The HTTPS preset captures encrypted TLS traffic and displays it as raw bytes. C-Shark does not decrypt TLS.

**Robustness (observed in the source; not fixed in this documentation pass)**

- Length checks are incomplete. Only the Ethernet header length is checked before decoding. The IPv4, IPv6, ARP, TCP and UDP decoders read their fixed headers without first confirming that the captured length covers them. A truncated packet (for example one cut short by the snap length) can cause reads past the end of the captured data.
- The IPv4 header length (`ip_hl`) is not validated. Values below 5 produce a nonsensical header length.
- The TCP data offset (`th_off`) is not validated against the captured length.
- In `main.c`, the filter-choice `scanf()` result is not checked, so `f_choice` may be used uninitialised if the input is not an integer.
- `inspect_session()` does not check the result of its `scanf()` call.
- After a failed `pcap_compile()` or `pcap_setfilter()`, the `handle` global is closed but not reset to `NULL`.
- `print_payload()` prints "showing first 64" even when the payload is shorter than 64 bytes.

**Build and verification**

- No automated tests, benchmarks or fuzzing exist in the repository.
- Compiler warnings under `-Wall -Wextra` were not recorded for this documentation pass.

## Academic Context

C-Shark is a course project from a computer science programme at IIIT Hyderabad. It was developed to demonstrate understanding of packet capture, protocol analysis, packet parsing and low-level network programming in C. 
