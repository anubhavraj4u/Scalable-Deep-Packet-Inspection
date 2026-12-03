# Scalable Deep Packet Inspection (DPI) Engine

[![CI](https://github.com/anubhavraj4u/Scalable-Deep-Packet-Inspection/actions/workflows/ci.yml/badge.svg)](https://github.com/anubhavraj4u/Scalable-Deep-Packet-Inspection/actions/workflows/ci.yml)

A multi-threaded **Deep Packet Inspection** engine in modern **C++17** with no external dependencies. It reads a
network capture (PCAP), decodes every packet from Ethernet up to the application layer, identifies the
application behind each connection, even for encrypted HTTPS, using the **TLS SNI**, applies
**block / log / allow** policy rules, and writes the filtered traffic to a new PCAP.

```
input.pcap ──► [ Reader ] ──► [ Load balancers ] ──► [ Fast paths: DPI + rules ] ──► [ Writer ] ──► output.pcap
                                                                  │
                                                                  └──► events.csv (BLOCK / LOG)
```

**Highlights**

- Bounds-checked parsers for **Ethernet (incl. 802.1Q VLAN), IPv4, TCP and UDP**; no unchecked offsets anywhere.
- **Application identification** for 17 applications (YouTube, Netflix, TikTok, ...) from the **TLS SNI**, the **HTTP Host**
  header and **DNS** query names, plus **QUIC** detection, all without decrypting anything.
- **Bidirectional five-tuple flow tracking** with a TCP state machine (SYN → ESTABLISHED → FIN/RST), idle-flow
  expiry and in-order reassembly of a **Client Hello split across TCP segments**.
- **Pipeline of reader → load-balancer → fast-path → writer threads** connected by bounded, closable
  thread-safe queues, with **symmetric flow hashing** so both directions of a connection reach the same thread.
- **Order-preserving output**: the multi-threaded output is byte-identical to the single-threaded run.
- **3 rule actions**: `BLOCK` (drop the flow in both directions), `LOG` (forward and record to CSV) and
  `ALLOW` (explicit exception), matching on IP, application or domain.
- **Tested**: 270+ unit checks, a 200,000-input fuzz loop, an end-to-end suite, and CI under
  AddressSanitizer, UndefinedBehaviorSanitizer and ThreadSanitizer on Linux and macOS.

---

## Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking background](#2-networking-background)
3. [Architecture](#3-architecture)
4. [Project structure](#4-project-structure)
5. [The journey of a packet](#5-the-journey-of-a-packet)
6. [How SNI extraction works](#6-how-sni-extraction-works)
7. [Rules and blocking](#7-rules-and-blocking)
8. [Building and running](#8-building-and-running)
9. [Understanding the output](#9-understanding-the-output)
10. [Testing](#10-testing)
11. [Performance](#11-performance)
12. [Limitations and future work](#12-limitations-and-future-work)
13. [Changelog: what v3 fixed](#13-changelog-what-v3-fixed)

---

## 1. What is DPI?

A simple firewall decides using packet **headers** only (IP addresses, ports). **Deep Packet Inspection** also
looks **inside the payload** to find out *what* the traffic is. ISPs use it to shape or block applications,
companies to enforce acceptable-use policies, parental-control products to filter sites, and intrusion detection
systems to spot attacks.

This engine works on captures (offline), which makes it easy to test and reason about. The same pipeline design is
used by inline systems that sit on a live network link.

---

## 2. Networking background

### Layers and headers

```
┌──────────────────────────────────────────────────────────────┐
│ Ethernet header (14 B, +4 B per VLAN tag)   MAC addresses     │
│ ┌──────────────────────────────────────────────────────────┐ │
│ │ IPv4 header (20-60 B, length in the IHL field)  IPs      │ │
│ │ ┌──────────────────────────────────────────────────────┐ │ │
│ │ │ TCP header (20-60 B, "data offset") / UDP (8 B) ports│ │ │
│ │ │ ┌──────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload: TLS Client Hello, HTTP request, DNS ... │ │ │ │
│ │ │ └──────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────┘
```

Header lengths are **variable**: IPv4 and TCP options and VLAN tags all shift the payload. The parser always reads
the length fields instead of assuming fixed offsets. It also takes the payload length from the IPv4 *total length*
field, so Ethernet padding on small frames is never treated as payload.

### The five-tuple and flows

A connection is identified by **(source IP, destination IP, source port, destination port, protocol)**. Packets
going the other way (server → client) have source and destination swapped. The engine **normalizes** the tuple
(orders the two endpoints) so both directions map to **one flow**, and uses a **symmetric hash** so both
directions are processed by the same thread.

### What is SNI?

HTTPS encrypts the content, but the very first message of a TLS connection, the **Client Hello**, is sent in
plaintext and carries the **Server Name Indication** (`www.youtube.com`). The server needs it to pick the right
certificate. That single field is enough to identify the application without decrypting anything.

---

## 3. Architecture

```
                      ┌──────────────────────┐
                      │    Reader thread     │  reads PCAP, parses L2-L4,
                      │                      │  computes symmetric flow hash h
                      └──────────┬───────────┘
                    h % num_lbs  │  (batches of 64 packets)
                ┌────────────────┴────────────────┐
                ▼                                 ▼
        ┌───────────────┐                 ┌───────────────┐
        │  LB0 thread   │                 │  LB1 thread   │
        └──────┬────────┘                 └───────┬───────┘
  (h / num_lbs) % fps_per_lb        (h / num_lbs) % fps_per_lb
         ┌─────┴─────┐                     ┌──────┴─────┐
         ▼           ▼                     ▼            ▼
     ┌───────┐   ┌───────┐             ┌───────┐   ┌───────┐
     │  FP0  │   │  FP1  │             │  FP2  │   │  FP3  │   each FP owns a private flow table:
     └───┬───┘   └───┬───┘             └───┬───┘   └───┬───┘   tracking, DPI, rules (no locks)
         └───────────┴──────────┬──────────┴───────────┘
                                ▼
                    ┌───────────────────────┐
                    │     Writer thread     │  restores the original packet order
                    │   (re-order buffer)   │  using sequence numbers, writes PCAP
                    └───────────────────────┘
```

Design decisions:

| Decision | Why |
|---|---|
| Symmetric hash of the normalized five-tuple | Both directions of a connection reach the same FP, so blocking applies to server replies too and no flow state is shared between threads. |
| LB uses `(h / num_lbs) % fps`, not `h % fps` | The reader already consumed `h % num_lbs`. Reusing the same bits would send every packet of an LB to one FP (the v2 bug, where two FPs processed 0 packets). |
| Per-FP flow tables | Lock-free flow lookup; a connection only ever touches one table. |
| Bounded queues with back-pressure | Memory stays bounded when the reader is faster than the workers. |
| `close()` on queues, `pop()` returns `std::optional` | Clean, deadlock-free shutdown: each stage drains and exits in turn. |
| Batches of 64 packets per queue operation | Amortizes mutex and condition-variable cost. |
| Atomic counters, published once per batch | Accurate global statistics without cache-line contention on every packet. |
| Re-order buffer in the writer | Output order equals input order, regardless of which FP finishes first. |

The `--single-thread` mode runs the same `ConnectionTracker` code inline and is used as the correctness baseline
and the performance baseline.

---

## 4. Project structure

```
Scalable-Deep-Packet-Inspection/
├── include/
│   ├── types.h               FiveTuple, AppType, symmetric hash, domain matching
│   ├── pcap_reader.h         PCAP reader/writer (all classic pcap variants)
│   ├── packet_parser.h       Ethernet / VLAN / IPv4 / TCP / UDP decoder
│   ├── sni_extractor.h       TLS SNI, HTTP Host, DNS query, QUIC detection
│   ├── rule_manager.h        BLOCK / LOG / ALLOW rules
│   ├── connection_tracker.h  per-thread flow table, TCP state, classification
│   ├── event_logger.h        thread-safe CSV event log
│   ├── thread_safe_queue.h   bounded, closable MPMC queue
│   └── dpi_engine.h          pipeline orchestration + statistics
├── src/                      implementations + main.cpp (command line)
├── tests/
│   ├── unit_tests.cpp        parsers, fuzzing, rules, hashing, queue
│   └── e2e_test.py           runs the engine and verifies the output pcap
├── generate_test_pcap.py     realistic, reproducible test traffic
├── benchmark.py              throughput benchmark
├── rules.example.txt         sample rules file
├── test_dpi.pcap             sample capture (239 packets)
└── CMakeLists.txt
```

---

## 5. The journey of a packet

**1. Read.** `PcapReader` validates the 24-byte global header. It accepts microsecond and nanosecond captures in
either byte order and rejects pcapng with a hint to convert it. It then reads each 16-byte record header plus data,
rejecting impossible lengths.

**2. Parse.** `PacketParser::parse` decodes Ethernet, skips up to two VLAN tags, then IPv4 (using IHL, total length
and the fragment offset), then TCP (using the data offset) or UDP. Every read is preceded by a length check, and a
truncated packet is reported as `Malformed` instead of being read past its end.

**3. Route.** The reader computes `flowHash(tuple)` (symmetric) and sends the packet to load balancer
`h % num_lbs`, which forwards it to fast path `(h / num_lbs) % fps_per_lb`.

**4. Track.** The fast path looks up the flow by its **normalized** tuple. The first packet decides which side is
the client: the sender, unless that packet is a SYN-ACK. TCP flags drive the state machine
`SYN_SENT → SYN_RECEIVED → ESTABLISHED → CLOSING → CLOSED`. Idle and closed flows are expired using capture time.

**5. Inspect.** Until a flow is classified, the client's payload is appended to a small reassembly buffer, in
sequence-number order, with retransmissions de-duplicated and capped at 16 KiB or 8 segments. The engine then tries,
in order: **TLS SNI**, **HTTP Host**, **DNS query name** (UDP/53) and **QUIC Initial** (UDP/443). The hostname is
mapped to an application by **domain-suffix matching** (`rr3.googlevideo.com` → YouTube). If nothing matches, a port
fallback is used (443 → HTTPS, 80 → HTTP).

**6. Decide.** `RuleManager::evaluate` returns `ALLOW`, `BLOCK`, `LOG` or the default `FORWARD`. IP rules apply from
the very first packet, and app or domain rules as soon as the flow is classified. A `BLOCK` verdict is final for the
flow and applies to **both directions**.

**7. Write.** The writer puts packets back into their original order and writes the forwarded ones. `BLOCK` and
`LOG` events are written once per flow to the CSV log.

---

## 6. How SNI extraction works

```
TLS record      content_type = 0x16 (handshake), version = 0x03xx, length
Handshake       type = 0x01 (Client Hello), 3-byte length
Client Hello    version(2) random(32) session_id(1+n) cipher_suites(2+n) compression(1+n)
Extensions      total_length(2), then repeated { type(2) length(2) data }
server_name     type 0x0000 → list_length(2) → name_type(1)=0 (host_name) → name_length(2) → "www.youtube.com"
```

`extractTlsSni()` walks this structure with a `ByteReader` that refuses to move past the end of the buffer. It:

- concatenates the handshake across **multiple TLS records**, and returns `Incomplete` when the Client Hello
  continues in the next TCP segment (the connection tracker then waits for more bytes);
- validates every length field against the bytes actually available;
- checks `name_type == host_name` and that the name contains only hostname characters.

The same `Found / NoHost / Incomplete / NotMatched` contract is used by the HTTP and DNS extractors.

---

## 7. Rules and blocking

| Flag | Rules file | Matches |
|---|---|---|
| `--block-app YouTube` | `block app YouTube` | flows classified as that application |
| `--block-domain tiktok.com` | `block domain tiktok.com` | `tiktok.com` and `*.tiktok.com`, but **not** `nottiktok.com` |
| `--block-domain facebook` | `block domain facebook` | any whole label: `www.facebook.com`, `facebook.net` |
| `--block-ip 192.168.1.50` | `block ip 192.168.1.50` | traffic **to or from** that address (TCP, UDP, ICMP) |
| `--log-app/--log-domain/--log-ip` | `log ...` | forward, and record the flow in the CSV log |
| `--allow-app/--allow-domain/--allow-ip` | `allow ...` | always forward (exception to a block rule) |

**Precedence:** `ALLOW` > `BLOCK` > `LOG` > default forward.

Domain rules match the TLS SNI, the HTTP Host **and DNS query names**, so `--block-domain facebook.com` also drops
DNS lookups for Facebook.

### Flow-based blocking

```
Connection to www.youtube.com (--block-app YouTube)
  SYN, SYN-ACK, ACK        no payload yet       → forwarded
  Client Hello             SNI = www.youtube.com → app = YouTube → BLOCK → dropped
  ServerHello (reply)      same flow (both directions) → dropped
  ...every later packet    → dropped
```

An application can't be identified before its first payload, so the handshake is forwarded and everything from the
Client Hello onwards is dropped. Real clients then time out.

---

## 8. Building and running

**Requirements:** a C++17 compiler (GCC 8+, Clang 7+, MSVC 2019+), CMake 3.16+, and Python 3 (only for the test
generator and end-to-end tests). No third-party libraries.

```bash
cmake -S . -B build              # Release build by default
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Without CMake:

```bash
g++ -std=c++17 -O2 -pthread -Iinclude -o dpi_engine src/*.cpp
```

On Windows, see [WINDOWS_SETUP.md](WINDOWS_SETUP.md).

### Running

```bash
# classify only
./build/dpi_engine test_dpi.pcap output.pcap

# with rules
./build/dpi_engine test_dpi.pcap output.pcap \
    --block-app YouTube --block-app TikTok \
    --block-ip 192.168.1.50 --block-domain facebook.com \
    --log-domain github.com --log-file events.csv

# rules from a file, custom thread layout
./build/dpi_engine capture.pcap filtered.pcap --rules rules.example.txt --lbs 2 --fps 4

# single-threaded baseline
./build/dpi_engine capture.pcap filtered.pcap --single-thread
```

`--lbs 2 --fps 4` starts 2 load-balancer threads and 8 fast-path threads, plus the reader and the writer.

### Test data

```bash
python3 generate_test_pcap.py                         # test_dpi.pcap (239 packets)
python3 generate_test_pcap.py -o big.pcap --scale 5000  # ~1.1 M packets for benchmarking
```

To use a real capture, save it in Wireshark as *Wireshark/tcpdump - pcap*, or convert it with
`editcap -F pcap in.pcapng out.pcap`.

---

## 9. Understanding the output

Output for the command above, on `test_dpi.pcap` (abridged):

```
================= PROCESSING REPORT =================
  Total packets:                      239
  TCP packets:                        228
  UDP packets:                          9
  Other packets:                        2        (ARP + ICMP)
-----------------------------------------------------
  Forwarded:                          193
  Dropped:                             46
  Flows tracked:                       26
  TCP handshakes completed:            21
  Flows blocked:                        6
  Flows logged:                         2
-----------------------------------------------------
  THREAD STATISTICS
  LB0 dispatched:                     173
  LB1 dispatched:                      66
  FP0 processed:                      112
  FP1 processed:                       61
  FP2 processed:                       44
  FP3 processed:                       22
-----------------------------------------------------
  APPLICATION BREAKDOWN (by flow, both directions)
  App            Flows   Packets       %   Dropped
  YouTube            2        22    9.2%        16  (BLOCKED)
  GitHub             2        22    9.2%         0
  HTTP               2        18    7.5%         0
  Discord            1        12    5.0%         0
  TikTok             1        11    4.6%         8  (BLOCKED)
  Facebook           1        11    4.6%         8  (BLOCKED)
  HTTPS              1        11    4.6%        11  (BLOCKED)   <- 192.168.1.50, blocked from the SYN
  DNS                4         8    3.3%         2  (BLOCKED)   <- DNS lookup of www.facebook.com
  QUIC               1         1    0.4%         0
  ...
[Detected domains]
  - rr3---sn-a5mekn6s.googlevideo.com -> YouTube
  - www.youtube.com              -> YouTube
  ...
```

The application breakdown counts **whole flows (both directions)**, so a blocked YouTube connection shows all its
packets, of which the ones from the Client Hello onwards were dropped.

`events.csv`:

```
timestamp,action,rule,src_ip,src_port,dst_ip,dst_port,protocol,app,host
1700000000.011031,BLOCK,"block domain facebook.com",192.168.1.100,50021,8.8.8.8,53,UDP,DNS,www.facebook.com
1700000000.045098,BLOCK,"block app YouTube",192.168.1.100,54136,142.250.185.110,443,TCP,YouTube,www.youtube.com
1700000000.480925,BLOCK,"block ip 192.168.1.50",192.168.1.50,56617,172.217.0.100,443,TCP,Unknown,
1700000000.193938,LOG,"log domain github.com",192.168.1.100,64496,140.82.114.4,443,TCP,GitHub,github.com
```

With several fast-path threads, events appear in the order the threads decide them. Sort by `timestamp` if needed.
The IP-blocked flow is logged at its first packet (the SYN), before any application is known.

---

## 10. Testing

```bash
ctest --test-dir build --output-on-failure
```

- **`unit_tests`** (271 checks): TLS SNI including multi-record and every possible truncation, HTTP Host, DNS,
  VLAN/IPv4-options/padding parsing, domain matching (`x.com` must not match `netflix.com`), five-tuple symmetry,
  load-balancer spread (every FP gets 25 % ± 2.5 %), rule precedence, queue shutdown, and a **200,000-input fuzz loop**
  over all parsers.
- **`end_to_end`**: generates traffic, runs the engine single-threaded and as 1×1, 2×2 and 3×3, and checks that
  the outputs are **byte-identical**, packet order is preserved, blocked flows are dropped in both directions,
  `facebook.com` doesn't block Instagram, the split Client Hello is reassembled, the CSV log is correct, and corrupt or
  pcapng input fails cleanly.

Sanitizer builds (also run in CI):

```bash
cmake -S . -B build-asan -DDPI_SANITIZE=ON -DCMAKE_BUILD_TYPE=Debug   # ASan + UBSan
cmake -S . -B build-tsan -DDPI_TSAN=ON     -DCMAKE_BUILD_TYPE=Debug   # ThreadSanitizer
```

---

## 11. Performance

```bash
python3 benchmark.py --scale 5000      # ~1.1 M packets, ~224 MB capture
```

Measured on a 2-vCPU cloud VM (GCC 13, `-O2`), 1.13 M packets / 224 MB, YouTube and TikTok blocking enabled:

| Configuration | Throughput |
|---|---|
| single-thread | ~1.3 M packets/s (~1.9 Gbps) |
| 1 LB × 2 FP | ~1.3 M packets/s (~1.9 Gbps) |
| 2 LB × 2 FP | ~1.25 M packets/s (~1.8 Gbps) |

With only 2 cores the pipeline's 4–6 threads compete for CPU, so this machine cannot show a multi-thread speedup.
Run `benchmark.py` on a machine with more cores to measure scaling. Note that file I/O and the single reader thread
bound the maximum speed of an offline PCAP pipeline.

---

## 12. Limitations and future work

- **IPv6** is forwarded but not inspected.
- **QUIC / HTTP3**: Initial packets are detected and classified as `QUIC`, but the SNI inside is encrypted with keys
  derived from the connection ID. Decrypting it (HKDF + AES-GCM) is future work.
- **Encrypted Client Hello (ECH)** hides the real SNI. Only the outer (public) name is visible.
- Reassembly is limited to the client's in-order first 16 KiB. On a gap, the flow falls back to port-based
  classification. The first segment of a split Client Hello is forwarded before the flow can be blocked.
- Non-first IPv4 fragments carry no ports and only match IP rules.
- Offline only: a live capture mode (libpcap / AF_PACKET) would reuse the same pipeline.

---

## 13. Changelog: what v3 fixed

| # | Problem in v2 | Fix |
|---|---|---|
| 1 | C++ sources and headers were missing from the repository; only a macOS-ARM binary was committed | Full source in `src/` and `include/`, binary removed, `.gitignore` added |
| 2 | `CMakeLists.txt` referenced only 3 files and no thread library | Library + executable + tests targets, `Threads::Threads`, sanitizer options |
| 3 | LB and FP used the same `hash % 2`: FP1 and FP2 processed 0 packets | FP index uses `(h / num_lbs) % fps`; unit test checks the spread |
| 4 | Five-tuple not normalized: server replies were a separate flow, never blocked | Normalized tuple + symmetric hash; blocking applies to both directions |
| 5 | Multi-threaded output was out of order (4 inversions in `output.pcap`) | Sequence numbers + re-order buffer; output identical to single-threaded |
| 6 | `pop()` blocked forever, so threads could hang at shutdown | `close()` + `std::optional` return |
| 7 | Unbounded queue (`not_full_` declared but unused), items copied | Bounded queue with back-pressure, move semantics, batching |
| 8 | Stats counters incremented from several threads without synchronization | `std::atomic` counters, published per batch |
| 9 | SNI parser read payload offsets without bounds checks | `ByteReader` with checked reads; fuzzed under ASan |
| 10 | Client Hello split across TCP segments was missed | In-order client reassembly (16 KiB / 8 segments) |
| 11 | Only port 443 inspected for TLS | Protocol detected from payload on any port |
| 12 | Substring matching: `x.com` matched `netflix.com` | Suffix match on label boundaries |
| 13 | IP rules checked the source only | Source **or** destination, including ICMP |
| 14 | `*(uint16_t*)` casts (unaligned / strict-aliasing undefined behaviour) | Byte-wise big-endian readers |
| 15 | README `PcapGlobalHeader` missing `thiszone`/`sigfigs`; only one pcap magic accepted | Correct 24-byte struct, 4 pcap variants, pcapng detected |
| 16 | Ethernet padding counted as payload; VLAN frames not parsed | Payload length from IPv4 total length; 802.1Q/802.1ad support |
| 17 | Test generator: zero checksums, no server traffic, SYN-only flows | Valid checksums, full bidirectional sessions, VLAN, QUIC, ARP, DNS replies |
| 18 | Logging action advertised but not implemented | `LOG` rules + thread-safe CSV event log |
