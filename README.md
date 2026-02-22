# DPI Engine - Deep Packet Inspection System

This document explains **everything** about this project — from basic networking concepts to the complete code architecture, including the newly added **Deep HTTP Inspection** feature.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet (Simple Version)](#5-the-journey-of-a-packet-simple-version)
6. [The Journey of a Packet (Multi-threaded Version)](#6-the-journey-of-a-packet-multi-threaded-version)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI Extraction Works](#8-how-sni-extraction-works)
9. [How Deep HTTP Inspection Works](#9-how-deep-http-inspection-works)
10. [How Blocking Works](#10-how-blocking-works)
11. [Building and Running](#11-building-and-running)
12. [Understanding the Output](#12-understanding-the-output)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP), DPI looks *inside* the packet payload.

### Real-World Uses:
- **ISPs**: Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises**: Block social media on office networks
- **Parental Controls**: Block inappropriate websites
- **Security**: Detect malware or intrusion attempts

### What Our DPI Engine Does:
```
User Traffic (PCAP) → [DPI Engine] → Filtered Traffic (PCAP)
                           ↓
                     - Identifies apps (YouTube, Facebook, etc.)
                     - Inspects HTTP methods, paths, headers, body
                     - Blocks based on IP / app / domain / path / User-Agent
                     - Generates detailed reports
```

---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple "layers":

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** — headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI  /  HTTP Request    │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or "flow") is uniquely identified by 5 values:

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | 192.168.1.100 | Who is sending |
| Destination IP | 172.217.14.206 | Where it's going |
| Source Port | 54321 | Sender's application identifier |
| Destination Port | 443 | Service being accessed (443 = HTTPS) |
| Protocol | TCP (6) | TCP or UDP |

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a "Client Hello" message
2. This message includes the domain name in **plaintext** (not encrypted yet!)
3. The server uses this to know which certificate to send

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension:
        └── Server Name: "www.youtube.com"  ← We extract THIS!
```

**This is the key to DPI for HTTPS**: Even though HTTPS is encrypted, the domain name is visible in the first packet!

---

## 3. Project Overview

### What This Project Does

```
┌─────────────┐     ┌─────────────────────┐     ┌─────────────┐
│ Wireshark   │     │     DPI Engine      │     │ Output      │
│ Capture     │ ──► │                     │ ──► │ PCAP        │
│ (input.pcap)│     │ - Parse             │     │ (filtered)  │
└─────────────┘     │ - Classify (SNI)    │     └─────────────┘
                    │ - HTTP Inspection   │
                    │ - Block on rules    │
                    │ - Generate report   │
                    └─────────────────────┘
```

### Two Versions

| Version | Entry Point | Use Case |
|---------|-------------|----------|
| Simple (Single-threaded) | `src/main_working.cpp` | Learning, small captures |
| Multi-threaded | `src/dpi_mt.cpp` | Production, large captures |

---

## 4. File Structure

```
packet_analyzer/
├── include/                       # Header files (declarations)
│   ├── pcap_reader.h             # PCAP file reading
│   ├── packet_parser.h           # Network protocol parsing
│   ├── sni_extractor.h           # TLS/HTTP/DNS inspection
│   ├── http_inspector.h          # ★ NEW: Deep HTTP Inspection
│   ├── types.h                   # Data structures (FiveTuple, AppType, HTTPInspection, etc.)
│   ├── rule_manager.h            # Blocking rules (multi-threaded version)
│   ├── connection_tracker.h      # Flow tracking (multi-threaded version)
│   ├── load_balancer.h           # LB thread (multi-threaded version)
│   ├── fast_path.h               # FP thread (multi-threaded version)
│   ├── thread_safe_queue.h       # Thread-safe queue
│   ├── platform.h                # Platform compatibility (byte order)
│   └── dpi_engine.h              # Main orchestrator
│
├── src/                           # Implementation files
│   ├── pcap_reader.cpp           # PCAP file handling
│   ├── packet_parser.cpp         # Protocol parsing (Ethernet/IP/TCP/UDP)
│   ├── sni_extractor.cpp         # SNI/Host/DNS extraction
│   ├── http_inspector.cpp        # ★ NEW: Full HTTP/1.x parser
│   ├── types.cpp                 # AppType helpers, sniToAppType()
│   ├── main_working.cpp          # ★ SIMPLE VERSION (with Deep HTTP Inspection)
│   ├── dpi_mt.cpp                # ★ MULTI-THREADED VERSION
│   ├── dpi_engine.cpp            # Multi-threaded engine orchestrator
│   ├── fast_path.cpp             # Per-FP DPI processing thread
│   ├── load_balancer.cpp         # Load balancer thread
│   ├── rule_manager.cpp          # Blocking rules + persistence
│   └── connection_tracker.cpp    # Per-flow state machine
│
├── CMakeLists.txt                 # CMake build (C++17)
├── generate_test_pcap.py          # Creates test .pcap data
├── test_dpi.pcap                  # Sample network capture
└── output.pcap                    # Filtered output (generated)
```

---

## 5. The Journey of a Packet (Simple Version)

Let's trace a single packet through `main_working.cpp`:

### Step 1: Read PCAP File

```cpp
PcapReader reader;
reader.open("capture.pcap");
```

**PCAP File Format:**
```
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ← Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ← Timestamp, length
│ Packet Data (variable)     │  ← Actual network bytes
├────────────────────────────┤
│ ... more packets ...       │
└────────────────────────────┘
```

### Step 2: Parse Protocol Headers

```cpp
PacketParser::parse(raw, parsed);
```

```
raw.data bytes:
[0-13]   Ethernet Header → src_mac, dest_mac, ether_type
[14-33]  IP Header       → src_ip, dest_ip, protocol, ttl
[34-53]  TCP Header      → src_port, dest_port, flags, seq
[54+]    Payload         → TLS / HTTP / DNS data
```

### Step 3: Flow Lookup

```cpp
FiveTuple tuple = { src_ip, dst_ip, src_port, dst_port, protocol };
Flow& flow = flows[tuple];  // Get or create
```

### Step 4: TLS SNI Extraction (for port 443)

```cpp
auto sni = SNIExtractor::extract(payload, payload_len);
if (sni) {
    flow.sni      = *sni;             // "www.youtube.com"
    flow.app_type = sniToAppType(*sni); // AppType::YOUTUBE
}
```

### Step 5: Deep HTTP Inspection (for port 80)

```cpp
// Outbound requests →
auto req = HTTPInspector::extractRequest(payload, len);
if (req) {
    flow.http.method     = req->method;      // "GET"
    flow.http.path       = req->path;        // "/api/v1/users"
    flow.http.user_agent = req->user_agent;  // "Mozilla/5.0 ..."
    flow.http.cookie     = req->cookie;
    // ... all headers stored in req->headers map
}

// Inbound responses ←
auto res = HTTPInspector::extractResponse(payload, len);
if (res) {
    flow.http.status_code = res->status_code; // 200
    flow.http.server      = res->server;      // "nginx"
    flow.http.res_content_type = res->content_type;
}
```

### Step 6: Check Blocking Rules

```cpp
if (rules.isBlocked(src_ip, app_type, sni, http)) {
    flow.blocked = true;
}
```

Blocking can now match on:
- Source IP (`--block-ip`)
- Application type (`--block-app YouTube`)
- Domain/SNI substring (`--block-domain`)
- **NEW: URL path substring** (`--block-path /admin`)
- **NEW: User-Agent substring** (`--block-useragent curl`)

### Step 7: Forward or Drop

```cpp
if (flow.blocked) {
    dropped++;
} else {
    forwarded++;
    output.write(packet_header + packet_data);
}
```

### Step 8: Generate Report

After processing, a detailed report is printed including:
- Total / forwarded / dropped packet counts
- HTTP request + response counts
- Per-application breakdown with bar chart
- List of all detected hosts/domains
- **NEW: Per-flow Deep HTTP Inspection table** (method, path, UA, status, server)

---

## 6. The Journey of a Packet (Multi-threaded Version)

The multi-threaded version (`dpi_mt.cpp`) adds **parallelism** for high performance:

### Architecture Overview

```
                    ┌─────────────────┐
                    │  Reader Thread  │
                    │  (reads PCAP)   │
                    └────────┬────────┘
                             │
              ┌──────────────┴──────────────┐
              │      hash(5-tuple) % 2      │
              ▼                             ▼
    ┌─────────────────┐           ┌─────────────────┐
    │  LB0 Thread     │           │  LB1 Thread     │
    │  (Load Balancer)│           │  (Load Balancer)│
    └────────┬────────┘           └────────┬────────┘
             │                             │
      ┌──────┴──────┐               ┌──────┴──────┐
      ▼             ▼               ▼             ▼
┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
│FP0 Thread│ │FP1 Thread│   │FP2 Thread│ │FP3 Thread│
│(Fast Path)│ │(Fast Path)│  │(Fast Path)│ │(Fast Path)│
└─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
      └────────────┴──────────────┴────────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │   Output Queue        │
              └───────────┬───────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │  Output Writer Thread │
              └───────────────────────┘
```

**Why consistent hashing matters:**
```
All packets of a connection always hash to the same FP thread.
FP thread can track the flow state correctly without locks.
```

### Thread-Safe Queue

```cpp
template<typename T>
class TSQueue {
    std::queue<T>            queue_;
    std::mutex               mutex_;
    std::condition_variable  not_empty_;

    void push(T item) {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push(item);
        not_empty_.notify_one();
    }

    T pop() {
        std::unique_lock<std::mutex> lock(mutex_);
        not_empty_.wait(lock, [&]{ return !queue_.empty(); });
        T item = queue_.front();
        queue_.pop();
        return item;
    }
};
```

---

## 7. Deep Dive: Each Component

### pcap_reader.h / pcap_reader.cpp

**Purpose:** Read network captures saved by Wireshark

**Key structures:**
```cpp
struct PcapGlobalHeader {
    uint32_t magic_number;   // 0xa1b2c3d4 identifies PCAP
    uint16_t version_major;  // Usually 2
    uint16_t version_minor;  // Usually 4
    uint32_t snaplen;        // Max packet size captured
    uint32_t network;        // 1 = Ethernet
};
```

### packet_parser.h / packet_parser.cpp

**Purpose:** Extract protocol fields from raw bytes.

Parses Ethernet → IPv4 → TCP/UDP headers and exposes them in a `ParsedPacket` struct.
Uses portable byte-order helpers from `platform.h` (safe on both big- and little-endian machines).

### sni_extractor.h / sni_extractor.cpp

**Purpose:** Extract domain names from TLS, HTTP (Host header), and DNS queries.

| Class | Extracts |
|-------|----------|
| `SNIExtractor` | TLS Client Hello SNI (port 443) |
| `HTTPHostExtractor` | HTTP Host header (port 80) |
| `DNSExtractor` | DNS A/AAAA query name (port 53) |
| `QUICSNIExtractor` | QUIC Initial packets (UDP, heuristic) |

### http_inspector.h / http_inspector.cpp ★ NEW

**Purpose:** Full HTTP/1.x request and response inspection.

```cpp
// Request inspection
auto req = HTTPInspector::extractRequest(payload, len);
req->method        // "POST"
req->path          // "/api/v1/login"
req->user_agent    // "python-requests/2.28"
req->content_type  // "application/json"
req->cookie        // "session=abc123"
req->headers       // all headers as lowercase map
req->body_preview  // first 256 bytes of text body

// Response inspection
auto res = HTTPInspector::extractResponse(payload, len);
res->status_code   // 200
res->status_text   // "OK"
res->server        // "nginx/1.18.0"
res->content_type  // "application/json"
res->location      // redirect URL (if any)
res->body_preview  // first 256 bytes of text body
```

### types.h / types.cpp

**Purpose:** Define data structures used throughout.

Key additions:

```cpp
struct HTTPInspection {
    // Request side
    std::string method;          // GET, POST, PUT, DELETE, ...
    std::string path;            // /api/v1/resource
    std::string user_agent;
    std::string referer;
    std::string cookie;
    std::string req_content_type;
    std::string authorization;
    int         content_length = -1;

    // Response side
    int         status_code = 0;  // 200, 404, 500, ...
    std::string status_text;
    std::string server;
    std::string res_content_type;
    std::string location;

    // Body previews (text content only, first 256 bytes)
    std::string req_body_preview;
    std::string res_body_preview;

    bool has_request  = false;
    bool has_response = false;
};
```

### rule_manager.h / rule_manager.cpp

**Purpose:** Thread-safe blocking rules with read/write locking. Supports:
- IP blacklists
- App type blacklists
- Exact domain + wildcard pattern (`*.example.com`) matching
- Port blocking
- Rule persistence (save/load from file)

---

## 8. How SNI Extraction Works

When you visit `https://www.youtube.com`:

```
Browser ──── Client Hello (SNI: "www.youtube.com") ────► Server
              ↑ This first packet is NOT encrypted yet!
              ← DPI Engine reads the SNI from here
```

**TLS Client Hello Structure (simplified):**
```
Byte 0:      Content Type = 0x16 (Handshake)
Bytes 1-2:   TLS Version
Bytes 3-4:   Record Length
Byte 5:      Handshake Type = 0x01 (Client Hello)
...
Extensions:
  Type 0x0000 (SNI):
    └── SNI Value: "www.youtube.com"  ← EXTRACTED
```

---

## 9. How Deep HTTP Inspection Works

For plain HTTP traffic (port 80), every TCP payload is checked for HTTP content.

### Request Parsing

```
GET /search?q=hello HTTP/1.1\r\n
Host: www.google.com\r\n
User-Agent: Mozilla/5.0 ...\r\n
Accept: text/html\r\n
Cookie: NID=abc123\r\n
\r\n
<body>
```

Steps:
1. **Detect HTTP method** — check first 4 bytes against `GET `, `POST`, `PUT `, etc.
2. **Parse request line** — tokenise `METHOD PATH VERSION`
3. **Parse headers** — split on `:`, lowercase keys, store in `unordered_map`
4. **Populate known fields** — Host, User-Agent, Cookie, Referer, Content-Type
5. **Body preview** — capture first 256 bytes after `\r\n\r\n` (text content only)

### Response Parsing

```
HTTP/1.1 200 OK\r\n
Server: nginx/1.18.0\r\n
Content-Type: application/json\r\n
Content-Length: 348\r\n
\r\n
{"result": "..."}
```

Steps:
1. **Detect HTTP response** — check first 5 bytes for `HTTP/`
2. **Parse status line** — tokenise `VERSION STATUS_CODE REASON`
3. **Parse headers** — same as request
4. **Body preview** — capture if Content-Type is text-based

---

## 10. How Blocking Works

### Block Decision Logic

```cpp
bool isBlocked(src_ip, app_type, sni, http_inspection) {
    if (blocked_ips.contains(src_ip))          → DROP
    if (blocked_apps.contains(app_type))        → DROP
    if (sni.contains(any blocked_domain))       → DROP
    if (http.path.contains(any blocked_path))   → DROP  ★ NEW
    if (http.user_agent.contains(any blocked_ua)) → DROP ★ NEW
    return FORWARD
}
```

Once a flow is blocked, all subsequent packets in that flow are dropped without re-inspection.

### Blocking Rules File Format

Rules can be persisted to / loaded from a text file:
```
[BLOCKED_IPS]
192.168.1.50

[BLOCKED_APPS]
YouTube
Facebook

[BLOCKED_DOMAINS]
*.ads.example.com
tracker.example.net

[BLOCKED_PORTS]
6881
```

---

## 11. Building and Running

### Requirements

- C++17 compiler (`clang++` or `g++`)
- macOS or Linux (Windows: see `WINDOWS_SETUP.md`)
- Optional: CMake 3.16+

### Build with clang++ (direct)

```bash
cd "Deep Packet Inspector"
clang++ -std=c++17 -Wall -Wextra -Iinclude \
  src/main_working.cpp \
  src/pcap_reader.cpp \
  src/packet_parser.cpp \
  src/sni_extractor.cpp \
  src/types.cpp \
  src/http_inspector.cpp \
  -o dpi_engine
```

### Build with CMake

```bash
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j4
```

### Run

```bash
# Basic run
./dpi_engine input.pcap output.pcap

# Block by application (SNI-based)
./dpi_engine input.pcap output.pcap --block-app YouTube

# Block by IP
./dpi_engine input.pcap output.pcap --block-ip 192.168.1.50

# Block by domain (substring match on SNI or HTTP Host)
./dpi_engine input.pcap output.pcap --block-domain ads.example.com

# Block by URL path (substring match on HTTP request path)  ★ NEW
./dpi_engine input.pcap output.pcap --block-path /api/admin

# Block by User-Agent (substring match)  ★ NEW
./dpi_engine input.pcap output.pcap --block-useragent curl

# Combine rules
./dpi_engine capture.pcap filtered.pcap \
  --block-app YouTube \
  --block-path /login \
  --block-useragent python-requests \
  --block-ip 10.0.0.99
```

### Generate Test Data

```bash
python3 generate_test_pcap.py
# Creates test_dpi.pcap with sample HTTPS + HTTP + DNS traffic
```

---

## 12. Understanding the Output

### Processing Banner

```
╔══════════════════════════════════════════════════════════════╗
║           DPI ENGINE v2.0 - Deep HTTP Inspection             ║
╚══════════════════════════════════════════════════════════════╝
```

### Summary Report

```
╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                       ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:              77                             ║
║ Forwarded:                  75                             ║
║ Dropped:                     2                             ║
║ Active Flows:               43                             ║
║ HTTP Requests:               2                             ║  ← NEW
║ HTTP Responses:              0                             ║  ← NEW
╠══════════════════════════════════════════════════════════════╣
║                    APPLICATION BREAKDOWN                     ║
╠══════════════════════════════════════════════════════════════╣
║ HTTPS                39  50.6% ##########            ║
║ Unknown              16  20.8% ####                  ║
║ DNS                   4   5.2% #                     ║
║ YouTube               1   1.3%                       ║
...
```

### Detected Hosts Report

```
[Detected Hosts / Domains]
  www.youtube.com                          → YouTube
  open.spotify.com                         → Spotify
  example.com                              → HTTPS
```

### Deep HTTP Inspection Report ★ NEW

```
[Deep HTTP Inspection Report]
  Flow: 192.168.1.100:58936 -> 93.184.216.34:80 (TCP)
    Host       : example.com
    Method     : GET
    Path       : /api/v1/users
    User-Agent : Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)
    Referer    : https://example.com/
    Status     : 200 OK [Success]
    Server     : nginx/1.18.0
    Res C-Type : application/json
    Res Body   : {"users":[...]}
    Blocked    : No
```

### Block Event Lines

```
[BLOCKED] 192.168.1.100 -> 93.184.216.34 | App: HTTPS | Host: example.com | GET /admin | UA: curl/7.79
```
