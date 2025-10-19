# C-Shark — Terminal Packet Sniffer (Part B)

This README documents the current implementation, assumptions, how to build and run the program, packet output format, and which parts of the assignment are implemented.

## Summary / Scope

C-Shark is a terminal-only packet sniffer built with libpcap. It discovers network interfaces, allows the user to pick an interface, and provides a menu to start sniffing (all packets or with basic filters) and inspect the last sniffing session. The program decodes Ethernet, IPv4/IPv6, ARP, TCP and UDP layers and prints a hex+ASCII payload preview.

This README describes how the shipped code meets the project phases and what assumptions or limitations exist.

## Assumptions

- Platform: Linux (tested on Ubuntu-like environment). System headers such as `/usr/include/netinet/ip.h` and `pcap` dev packages must be installed.
- You must run the sniffer with root privileges (sudo) to capture on most interfaces.
- `libpcap` development headers and library are required (for example: `libpcap-dev` on Debian/Ubuntu).
- The program stores packets from the last sniffing session only; persistent storage across runs is not implemented.
- Maximum packets stored in a session: `MAX_PACKETS` (default 1000 in `cshark.h`).
- Ctrl+C stops the live capture and returns to the main menu. Ctrl+D exits the application cleanly from the sniff loop and also causes `scanf` to exit the menu loop where applicable.

## Build

1. Build with make:

```bash
make
```

This produces an executable named `cshark`.

## Run

Run with sudo (required for capturing):

```bash
sudo ./cshark
```

The program will list interfaces, prompt for a selection, and present the main menu.

## Menu and Options (what each option does)

- On startup: program lists available interfaces (Task 1.1). Select one by entering the number.

- Main menu after selecting interface:
	1) Start Sniffing (All Packets)
		 - Opens the selected interface for live capture and begins a capture loop.
		 - Displays a live stream of packets. For each packet it prints:
			 - Packet ID (incrementing from 1)
			 - Timestamp (seconds.microseconds)
			 - Length (captured length)
			 - Layer 2 (Ethernet): destination and source MAC, Ethertype
			 - Layer 3:
				 - IPv4: Src IP, Dst IP, Protocol number, TTL, ID, Total Length, Header Length
				 - IPv6: Src IP, Dst IP, Next Header, Hop Limit, Traffic Class, Flow Label, Payload Length
				 - ARP: Operation (Request/Reply) and basic fields
			 - Layer 4 (if applicable):
				 - TCP: Src/Dst ports, Seq, Ack, Flags, Window, Checksum, Header Length
				 - UDP: Src/Dst ports, Length, Checksum
			 - Layer 7 (payload): prints first up to 64 bytes as hex and ASCII (hex dump style)
		 - Controls:
			 - Press Ctrl+C to stop the live capture and return to the main menu (capture stopped cleanly).
			 - Press Ctrl+D (EOF) while sniffing to exit the application immediately.

	2) Start Sniffing (With Filters)
		 - Prompts for a filter selection and compiles a pcap filter.
		 - Supported quick filters: TCP, UDP, ARP, DNS (port 53), HTTP (port 80), HTTPS (port 443).
		 - Starts capture with the chosen filter and otherwise behaves like option 1.

	3) Inspect Last Session
		 - If a sniffing session has run and packets were captured, prints a brief summary for each stored packet: ID and length (plus basic info).
		 - Prompts user to enter a Packet ID to view a detailed breakdown for that packet (full layer printout and payload preview).
		 - If no session was run, prints a helpful message.

	4) Exit C-Shark
		 - Cleanly frees session buffers and exits.

## Packet storage & memory management

- The program stores the captured packets (copies of the packet data and header) up to `MAX_PACKETS` in the global `captured_packets[]` array.
- When a new sniffing session starts, `free_session()` is called to free previously allocated packet buffers and reset counters.

## Packet format printed (fields & examples)

- Example (IPv4/TCP):

	Packet #5 | Timestamp: 1600000000.123456 | Length: 66 bytes
		L2 (Ethernet): Dst MAC: aa:bb:cc:dd:ee:ff | Src MAC: 11:22:33:44:55:66 | EtherType: IPv4 (0x0800)
		L3 (IPv4): Src IP: 10.0.0.1 | Dst IP: 8.8.8.8 | Protocol: 6 | TTL: 64
							 ID: 0x1234 | Total Length: 52 | Header Length: 20 bytes
			L4 (TCP): Src Port: 54321 | Dst Port: 80 (HTTP) | Seq: 12345 | Ack: 67890
								Flags: [SYN ACK] | Window: 64240 | Checksum: 0x1a2b | Header Length: 32 bytes
			L7 (Payload): Data (24 bytes, showing first 24):
				48 54 54 50 2f 31 2e 31 20 32 30 30 20 4f 4b 0d  HTTP/1.1 200 OK.

- Payload hex+ASCII format: 16 bytes per line, hex bytes followed by ASCII printable characters or '.' for non-printable.

## Requirements checklist (what's implemented)

- Phase 1: Device discovery and main menu (Task 1.1, 1.2) — IMPLEMENTED
	- Interface enumeration and selection — yes
	- Start Sniffing (All Packets) — yes
	- Ctrl+C stops capture and returns to main menu — yes
	- Ctrl+D exits from sniff loop and also breaks menu scanf — yes (handled in code)

- Phase 2: Layer-by-layer decoding (L2, L3, L4, L7) — IMPLEMENTED
	- L2 Ethernet decode (MAC, EtherType) — yes
	- IPv4 decode (src/dst/protocol/ttl/id/total/header len) — yes
	- IPv6 decode (src/dst/next header/hop limit/flow/payload len) — yes
	- ARP basic decode (operation) — yes
	- TCP & UDP decode — yes
	- L7: payload identification by port and hex+ASCII dump (first 64 bytes) — yes

- Phase 3: Filtering (HTTP/HTTPS/DNS/ARP/TCP/UDP) — PARTIALLY IMPLEMENTED
	- Provided quick filters: tcp, udp, arp, port 53 (DNS), port 80 (HTTP), port 443 (HTTPS).
	- This uses libpcap filter compilation and application.

- Phase 4: Packet storage for last session — IMPLEMENTED
	- `MAX_PACKETS` macro exists (default 1000)
	- Memory freed at session start and when exiting — implemented via `free_session()`

- Phase 5: Inspect Last Session — IMPLEMENTED (basic)
	- Lists stored packets with ID/length and allows inspection by Packet ID; prints detailed breakdown.

## Known limitations & notes

- The CLI uses `scanf()` for simple integer menus. When entering non-integer input the menu will generally return to the prompt; Ctrl+D at these prompts causes scanf to indicate EOF which returns control to the program and often leads to exit — this behavior is used to satisfy the 'Ctrl+D exits anywhere' requirement in practice.
- The program stores packets only from the most recent sniffing session and uses a fixed-size array (`MAX_PACKETS`). If more packets arrive than the limit the extra packets are not stored (but still printed live).
- Some low-level header fields and unusual protocols are intentionally omitted for brevity (but can be added in parser.c).

## Troubleshooting

- If you see editor/IntelliSense warnings about missing headers (for example `types.h`), the actual build with `make` should still succeed if system headers are installed. Configure your editor includePath or generate a `compile_commands.json` for clangd/IntelliSense.

- If packet decoding seems wrong for certain packets, capture with Wireshark on the same interface to compare. The binary output is meant for quick terminal inspection, not protocol-complete parsing.

## Contact / Next steps

- If you want: I can add a small README section showing exact example output from a captured session, add unit tests for parsing small synthetic packets, or extend filters to accept arbitrary BPF expressions typed by the user.

---
Created from the current code in this repository — verifies which parts of the assignment are implemented and documents how to use the program.

