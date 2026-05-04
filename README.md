# 🔍 Deep Packet Inspection Engine

> **A multi-threaded C++ DPI engine that parses raw network captures, extracts TLS SNI from HTTPS traffic, classifies applications, and enforces blocking rules — with zero external library dependencies.**

[![C++](https://img.shields.io/badge/C++-17-blue?style=flat-square&logo=cplusplus)](https://isocpp.org/)
[![Python](https://img.shields.io/badge/Python-3.x-yellow?style=flat-square&logo=python)](https://python.org/)
[![Build](https://img.shields.io/badge/Build-CMake-red?style=flat-square&logo=cmake)](https://cmake.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS-lightgrey?style=flat-square)]()
[![License](https://img.shields.io/badge/License-Open%20Demo-lightgrey?style=flat-square)]()

---

## 🧠 What Does This Do?

This engine reads `.pcap` network captures (the same format Wireshark produces), peels apart every packet layer by layer down to the application payload, and does what ISPs and enterprise firewalls do in production — identify which app or domain a connection belongs to, even over HTTPS — then enforces rules to block or forward traffic.

The critical insight the whole system exploits: **HTTPS encrypts your data, but not your destination.** The domain name `www.youtube.com` travels in plaintext in the TLS Client Hello — visible to any network checkpoint before encryption kicks in. This project captures exactly that.

```
input.pcap  ──►  [DPI Engine]  ──►  output.pcap (filtered)
                     │
                     ├─ Parses Ethernet → IP → TCP/UDP → Payload
                     ├─ Extracts TLS SNI from HTTPS handshakes
                     ├─ Classifies: YouTube, Facebook, DNS, Google...
                     ├─ Enforces block rules (by IP / app / domain)
                     └─ Reports per-thread stats + app breakdown
```

---

## ✨ Key Technical Highlights

| What Was Built | Why It's Non-Trivial |
|---|---|
| Raw binary PCAP parser (no libpcap) | Manual byte-offset parsing of PCAP global/packet headers |
| TLS Client Hello parser | Navigate variable-length TLS extensions to extract SNI |
| Five-tuple flow tracker | `unordered_map<FiveTuple, Flow>` with custom hasher — stateful per-connection tracking |
| Multi-threaded pipeline | Reader → Load Balancers → Fast Path workers → Output Writer |
| Consistent hash routing | Same flow always lands on same FP thread — no lock contention on flow tables |
| Thread-safe queue | `mutex` + `condition_variable` based producer-consumer, no busy-wait |
| Flow-level blocking | Blocks all future packets of a connection once the app is identified |

---

## 🏗️ Architecture

### Single-Threaded Version (`main_working.cpp`)
Simple sequential pipeline — ideal for understanding the core logic:

```
PCAP File
   │
   ▼
PcapReader          → reads raw bytes, validates magic number
   │
   ▼
PacketParser        → peels Ethernet → IPv4 → TCP/UDP headers
   │
   ▼
SNIExtractor        → dives into TLS payload, extracts domain name
   │
   ▼
Flow Table          → hash map: FiveTuple → Flow (tracks per-connection state)
   │
   ▼
RuleManager         → checks IP / AppType / domain blocklists
   │
   ▼
FORWARD or DROP     → write to output.pcap or discard
```

### Multi-Threaded Version (`dpi_mt.cpp`)
Production-grade pipeline with parallel workers:

```
                  ┌──────────────┐
                  │ Reader Thread │  reads PCAP, dispatches packets
                  └──────┬───────┘
                         │ hash(5-tuple) % N
           ┌─────────────┴─────────────┐
           ▼                           ▼
    ┌─────────────┐             ┌─────────────┐
    │ LoadBalancer│             │ LoadBalancer│   (LB threads)
    │     LB0     │             │     LB1     │
    └──────┬──────┘             └──────┬──────┘
           │ hash % M                  │ hash % M
      ┌────┴────┐                 ┌────┴────┐
      ▼         ▼                 ▼         ▼
  ┌──────┐  ┌──────┐         ┌──────┐  ┌──────┐
  │ FP0  │  │ FP1  │         │ FP2  │  │ FP3  │   (Fast Path workers)
  │(DPI) │  │(DPI) │         │(DPI) │  │(DPI) │   each owns its flow table
  └──┬───┘  └──┬───┘         └──┬───┘  └──┬───┘
     └─────────┴────────┬────────┴─────────┘
                        ▼
              ┌──────────────────┐
              │  Output Queue    │
              └────────┬─────────┘
                       ▼
              ┌──────────────────┐
              │  Writer Thread   │  writes filtered packets to output.pcap
              └──────────────────┘
```

**Why consistent hashing across threads?** All packets of a single TCP connection (SYN → Client Hello → Data) must be processed by the **same Fast Path thread** so that flow state (including the SNI extracted from packet #4) is available when evaluating packet #5. With consistent hashing on the five-tuple, this is guaranteed without any shared locks on flow tables.

---

## 🔐 TLS SNI Extraction — The Core of DPI

When your browser opens `https://www.youtube.com`, the very first packet it sends contains the domain name in **plaintext** — before any encryption begins. This is the TLS Client Hello, and extracting the SNI (Server Name Indication) field from it is what makes application-layer visibility possible over HTTPS.

```
TLS Record (Byte 0 = 0x16 → Handshake)
└── Client Hello (Byte 5 = 0x01)
    ├── Version
    ├── Random (32 bytes)
    ├── Session ID
    ├── Cipher Suites
    ├── Compression Methods
    └── Extensions
        └── SNI Extension (Type = 0x0000)  ← TARGET
            └── "www.youtube.com"           ← EXTRACTED
```

The parser manually navigates variable-length fields using byte offsets — no regex, no string search, just binary protocol parsing as specified in RFC 6066.

```cpp
// Simplified extraction logic
if (payload[0] != 0x16) return nullopt;  // Not a TLS handshake record
if (payload[5] != 0x01) return nullopt;  // Not a Client Hello

// Skip Session ID, Cipher Suites, Compression to reach Extensions
// Scan extensions for type 0x0000 (SNI)
// Read hostname string → "www.youtube.com"
```

---

## ⚙️ Flow-Level Blocking

Packets are blocked at the **connection level**, not the packet level. Here's why that matters:

```
Connection to YouTube (port 443):

  Packet 1  SYN            → SNI unknown → FORWARD
  Packet 2  SYN-ACK        → SNI unknown → FORWARD
  Packet 3  ACK            → SNI unknown → FORWARD
  Packet 4  TLS Client Hello → SNI = "www.youtube.com"
                            → App = YOUTUBE (blocked!)
                            → Mark flow as BLOCKED → DROP
  Packet 5+ Data           → Flow already BLOCKED → DROP
```

Once identified, every subsequent packet in the same flow is dropped immediately — no repeated lookups. The connection will timeout/reset on the client side.

---

## 🚀 Getting Started

### Prerequisites
- **C++17** compiler — `g++` or `clang++`
- **CMake** (optional — can also build with raw `g++`)
- **Python 3** (for test PCAP generation only)
- No external libraries required

### Build — Simple Version
```bash
g++ -std=c++17 -O2 -I include -o dpi_simple \
    src/main_working.cpp \
    src/pcap_reader.cpp \
    src/packet_parser.cpp \
    src/sni_extractor.cpp \
    src/types.cpp
```

### Build — Multi-Threaded Version
```bash
g++ -std=c++17 -pthread -O2 -I include -o dpi_engine \
    src/dpi_mt.cpp \
    src/pcap_reader.cpp \
    src/packet_parser.cpp \
    src/sni_extractor.cpp \
    src/types.cpp
```

### Build via CMake
```bash
mkdir build && cd build
cmake ..
make
```

### Windows Setup
See [`WINDOWS_SETUP.md`](WINDOWS_SETUP.md) for MSVC / MinGW instructions.

---

## 📖 Usage

### Basic — inspect and filter traffic
```bash
./dpi_engine input.pcap output.pcap
```

### With blocking rules
```bash
./dpi_engine input.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

### Configure thread count (multi-threaded only)
```bash
./dpi_engine input.pcap output.pcap --lbs 4 --fps 4
# 4 LB threads × 4 FP threads = 16 processing threads
```

### Generate test traffic
```bash
python3 generate_test_pcap.py
# Creates test_dpi.pcap with varied simulated traffic
./dpi_engine test_dpi.pcap output.pcap
```

---

## 📊 Sample Output

```
╔══════════════════════════════════════════════════════════════╗
║           DPI ENGINE v2.0 (Multi-threaded)                   ║
║  Load Balancers: 2   FPs per LB: 2   Total FPs: 4           ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:       77     TCP: 73    UDP: 4                ║
║ Forwarded:           69     Dropped:    8                    ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATS                                                  ║
║   LB0 dispatched: 53   LB1 dispatched: 24                   ║
║   FP0 processed:  53   FP3 processed:  24                   ║
╠══════════════════════════════════════════════════════════════╣
║ APPLICATION BREAKDOWN                                         ║
║   HTTPS      39  50.6%  ##########                           ║
║   Unknown    16  20.8%  ####                                 ║
║   YouTube     4   5.2%  # (BLOCKED)                          ║
║   DNS         4   5.2%  #                                    ║
║   Facebook    3   3.9%                                       ║
╠══════════════════════════════════════════════════════════════╣
║ DETECTED SNIs                                                 ║
║   www.youtube.com  → YouTube   [BLOCKED]                     ║
║   www.facebook.com → Facebook                                ║
║   www.google.com   → Google                                  ║
║   github.com       → GitHub                                  ║
╚══════════════════════════════════════════════════════════════╝
```

---

## 📁 Project Structure

```
deep-packets-analyzer/
│
├── include/
│   ├── types.h                  # FiveTuple, AppType, Flow — core data structures
│   ├── pcap_reader.h            # PCAP file read API
│   ├── packet_parser.h          # Ethernet/IP/TCP/UDP header parsing
│   ├── sni_extractor.h          # TLS Client Hello + HTTP Host extraction
│   ├── connection_tracker.h     # Flow state management
│   ├── rule_manager.h           # IP / app / domain blocklists
│   ├── load_balancer.h          # LB thread — hash-routes to Fast Path workers
│   ├── fast_path.h              # FP thread — owns flow table, does DPI + blocking
│   ├── thread_safe_queue.h      # mutex + condvar producer-consumer queue
│   └── dpi_engine.h             # Top-level orchestrator
│
├── src/
│   ├── main_working.cpp         # ★ Single-threaded version (start here)
│   ├── dpi_mt.cpp               # ★ Multi-threaded version (production)
│   ├── pcap_reader.cpp          # PCAP binary format parser
│   ├── packet_parser.cpp        # Protocol header dissection
│   ├── sni_extractor.cpp        # TLS SNI + HTTP Host extraction
│   └── types.cpp                # sniToAppType mapping + FiveTuple hasher
│
├── generate_test_pcap.py        # Python script to synthesize test captures
├── test_dpi.pcap                # Sample PCAP with mixed traffic types
├── CMakeLists.txt               # CMake build config
└── WINDOWS_SETUP.md             # Windows-specific build guide
```

---

## 🔧 Supported Blocking Rules

| Rule Type | Flag | Example | Effect |
|---|---|---|---|
| Source IP | `--block-ip` | `192.168.1.50` | Drops all packets from this source |
| Application | `--block-app` | `YouTube` | Drops all connections classified as YouTube |
| Domain substring | `--block-domain` | `tiktok` | Drops any connection whose SNI contains "tiktok" |

### Application Classification

Flows are classified by matching the extracted SNI against known patterns:

| SNI Pattern | Classified As |
|---|---|
| `youtube.com` | YouTube |
| `facebook.com` | Facebook |
| `google.com` | Google |
| `github.com` | GitHub |
| *(port 80)* | HTTP |
| *(port 443, no SNI yet)* | HTTPS |
| *(anything else)* | Unknown |

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Language | C++17 |
| Concurrency | `std::thread`, `std::mutex`, `std::condition_variable` |
| Data Structures | `unordered_map` with custom `FiveTuple` hasher |
| Networking | Raw binary PCAP parsing (no libpcap dependency) |
| Protocol | Ethernet II, IPv4, TCP, UDP, TLS 1.0–1.3 |
| Test data | Python 3 + Scapy (`generate_test_pcap.py`) |
| Build | CMake + g++/clang++ |

---

## 🔭 Production Upgrade Path

This project is designed as a learning demo. Here's what would change at scale:

| Demo | Production Equivalent |
|---|---|
| PCAP file input | Live capture via `libpcap` / `AF_PACKET` socket |
| In-process flow tables | Distributed flow state (Redis / shared memory) |
| Substring SNI matching | Aho-Corasick multi-pattern matching for thousands of rules |
| Software thread pipeline | DPDK / kernel bypass for line-rate processing |
| Stdout reporting | Prometheus metrics + Grafana dashboard |
| Manual byte parsing | Validated against Wireshark dissectors |
| No QUIC support | QUIC (HTTP/3) Initial packet parsing for modern traffic |

The **core algorithms** — binary protocol parsing, consistent-hash routing, flow-level blocking — are the same ones used in real ISP-grade DPI appliances. The infrastructure around them is what scales.

---

## 💡 Concepts Demonstrated

This project is a hands-on implementation of several undergraduate networking and systems concepts:

- **OSI Model in practice** — physically peeling each layer from raw bytes
- **TCP flow tracking** — stateful connection management via five-tuple
- **TLS internals** — understanding the handshake before encryption begins (RFC 6066)
- **Producer-consumer concurrency** — thread-safe queues with condition variables
- **Load balancing strategy** — consistent hashing to avoid shared state
- **Network byte order** — `ntohs()` / `ntohl()` and why endianness matters

---

## 📬 Contact

Built by **Anurag** — open to feedback, discussions, and opportunities!

- GitHub: [@anurag-00008](https://github.com/anurag-00008)
- Project: [deep-packets-analyzer](https://github.com/anurag-00008/deep-packets-analyzer)

---

> *"Even HTTPS traffic leaks the destination domain in the TLS handshake. This is how network operators — ISPs, enterprises, firewalls — identify and control application usage at scale. This project builds that from scratch, in C++, with no dependencies."*
