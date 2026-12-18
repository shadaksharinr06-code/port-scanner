# TCP Port Scanner (Computer Networks Course Project)

An educational, modular **TCP Connect Port Scanner** implemented in Python using only the **Python standard library** (`asyncio`, `socket`, `ipaddress`, `argparse`, `json`, `csv`, and `http.server`). It provides a clean CLI, ethical target guardrails, optional truncated banner grabbing, JSON/CSV reporting, mocked unit tests, and an optional localhost-only web dashboard.

---

## Ethics & Authorization Notice

> **AUTHORIZED USE ONLY:** This TCP port scanner is built strictly for Computer Networks coursework and authorized local/lab diagnostics. **Only scan systems you own or have explicit written permission to test.** Unauthorized port scanning may violate institutional policies, terms of service, or applicable laws.

Built-in safety guardrails:
- **Safe default target:** Defaults to `127.0.0.1` (`localhost`).
- **Scope classification:** Resolves targets and classifies them as `loopback`, `private` (RFC 1918 / link-local lab networks), or `external` (public internet).
- **External scan block by default:** Scanning external/public IP addresses is **blocked** unless you explicitly pass `--allow-external` to acknowledge owner authorization.
- **Startup disclaimer:** Every CLI invocation and the web dashboard display the authorization notice upfront.

---

## Project Structure

```text
.
├── main.py                  # Top-level CLI entry point
├── pyproject.toml           # Project metadata (Python >= 3.10, zero external deps)
├── README.md                # Documentation, usage, and Computer Networks report
├── src/
│   ├── __init__.py
│   ├── cli.py               # Argument parsing, terminal table, and workflow
│   ├── dashboard.py         # Optional lightweight local web UI (127.0.0.1 only)
│   ├── exporters.py         # JSON and CSV report serialization
│   ├── guardrails.py        # DNS resolution, IP scope classification, ethical checks
│   ├── models.py            # Dataclasses & enums (PortState, ScanConfig, ScanReport)
│   ├── scanner.py           # Asyncio TCP connect scanner, rate limiter, banner grabber
│   └── services.py          # Port spec parser, service mapping, ANSI-safe sanitizer
└── tests/
    ├── __init__.py
    ├── test_cli.py          # Mocked CLI tests (exports, guardrails, exit codes)
    ├── test_dashboard.py    # Web dashboard HTML & API state tests
    ├── test_exporters.py    # JSON and CSV serialization/escaping tests
    ├── test_guardrails.py   # IP scope & mocked DNS resolution tests
    ├── test_scanner.py      # Mocked asyncio socket tests (open/closed/filtered/delays)
    └── test_services.py     # Port parser, service lookup, and banner sanitizer tests
```

---

## Setup & Running

### Prerequisites
- **Python 3.10+** (zero third-party runtime dependencies required).

### Run the Unit Tests (Mocked Sockets, No Network Needed)
```bash
python -m unittest discover -s tests -v
```

### Example Local Scan Commands

1. **Scan default common ports on `127.0.0.1`:**
   ```bash
   python main.py
   ```

2. **Scan a single port, a comma-separated list, or a range:**
   ```bash
   python main.py -t 127.0.0.1 -p 80
   python main.py -t localhost -p 22,80,443,8000,8080
   python main.py -t 127.0.0.1 -p 1-1024
   python main.py -t 127.0.0.1 -p 22,80,8000-8010 --show-all
   ```

3. **Control timeout, concurrency, and polite rate-limiting:**
   ```bash
   python main.py -t 127.0.0.1 -p 1-1024 --timeout 0.5 -c 50 --delay 0.02
   ```

4. **Enable lightweight banner grabbing with safe truncation:**
   ```bash
   python main.py -t 127.0.0.1 -p 22,80,8000,8080 --banner --banner-max-len 100
   ```

5. **Export scan results to JSON and CSV:**
   ```bash
   python main.py -t 127.0.0.1 -p 21,22,80,443,8000 --banner --json reports/local.json --csv reports/local.csv
   ```

6. **Launch the optional lightweight local web dashboard (`http://127.0.0.1:8765`):**
   ```bash
   # Run a scan first and open the results in the local dashboard
   python main.py -t 127.0.0.1 -p 22,80,443,8000-8010 --banner --web

   # Or start the dashboard directly to trigger and inspect localhost scans interactively
   python main.py --web-only --web-port 8765
   ```

7. **Authorized external scan (blocked unless explicitly permitted):**
   ```bash
   # Blocked by default:
   python main.py -t example.com -p 80,443

   # Permitted ONLY with explicit written owner authorization:
   python main.py -t example.com -p 80,443 --allow-external
   ```

---

## Computer Networks Report

### 1. The TCP 3-Way Handshake
Transmission Control Protocol (TCP) is a connection-oriented transport protocol (RFC 9293) that establishes reliable bidirectional state before application data flows:
1. **SYN:** The client sends a TCP segment with the `SYN` flag set and an initial sequence number (`ISN_c`).
2. **SYN-ACK:** If a process is listening on the destination port, the server's kernel responds with `SYN` + `ACK` (`ACK = ISN_c + 1`) and its own sequence number (`ISN_s`).
3. **ACK:** The client acknowledges the server's sequence number (`ACK = ISN_s + 1`), transitioning the connection to the `ESTABLISHED` state.

Once established, the client may read an immediate server greeting banner (common in SSH, FTP, or SMTP) or send a minimal protocol probe (such as HTTP `HEAD / HTTP/1.0`), then tear down the socket cleanly.

### 2. SYN Scan vs. TCP Connect Scan
| Dimension | TCP Connect Scan (`connect()`) — *Used Here* | TCP SYN Scan ("Half-Open") |
| :--- | :--- | :--- |
| **Mechanism** | Uses standard OS socket API (`asyncio.open_connection` / `connect()`) to complete the full 3-way handshake (`SYN → SYN-ACK → ACK`). | Crafts raw IP/TCP `SYN` packets and inspects the raw reply (`SYN-ACK` or `RST`) without sending the final `ACK` (sending `RST` instead). |
| **Privileges** | Runs in **unprivileged user space** across Windows, macOS, and Linux. | Requires **root / Administrator / `CAP_NET_RAW`** privileges to craft raw packets. |
| **Visibility & Logging** | Application services accept the socket (`accept()`), so the connection is often logged by the target service. | Does not complete the handshake at the application layer, though modern IDS/firewalls still detect SYN floods. |
| **Portability** | High portability and safe integration with `asyncio` event loops. | OS- and driver-dependent (e.g., Npcap on Windows). |

Because this project uses `asyncio.open_connection()`, it operates cleanly without elevated privileges while accurately demonstrating transport-layer connection state transitions.

### 3. Timeouts, Retransmissions, and Concurrency
- **Why explicit timeouts matter:** When a `SYN` packet receives no reply, an OS kernel retries sending `SYN` using exponential backoff (often taking 20–120+ seconds before returning `ETIMEDOUT`). Wrapping each probe in `asyncio.wait_for(..., timeout=T)` bounds worst-case wait time per port. *(Note: On Windows loopback `127.0.0.1`, the TCP/IP stack retries `SYN` for ~2 seconds before surfacing `ConnectionRefusedError`, so passing `--timeout 2.5` on Windows distinguishes `closed` ports from `filtered` ones.)*
- **Concurrency & Rate-Limiting:** Scanning ports sequentially with a `1.0s` timeout across `1024` filtered ports would take over 17 minutes. Using `asyncio.Semaphore(concurrency)` runs probes concurrently in a single thread without thread-stack overhead, while `--delay` paces probe starts to avoid overwhelming local socket tables, congested links, or intrusion-detection thresholds.

### 4. Port Classification & Why Firewalls Cause "Filtered" States
A TCP Connect scanner infers each port's state from the network's transport/ICMP response:
- **`open` (`syn-ack`):** The 3-way handshake completed; a server application is actively listening on that port.
- **`closed` (`rst`):** The target host is reachable and has no firewall blocking the port, but no process is bound to it. The target OS kernel immediately replies with a TCP `RST` (Reset) segment, raising `ConnectionRefusedError` almost instantly.
- **`filtered` (`timeout` or `unreachable`):** The scanner cannot determine whether the port is open or closed because an intermediary or host firewall prevented the handshake from completing or being rejected normally:
  1. **Silent Drop (`timeout`):** Stateful firewalls (such as `iptables -j DROP`, Windows Defender Firewall, or cloud security groups) commonly **drop** unsolicited `SYN` packets without sending a `RST` or ICMP error. The scanner waits until `timeout` expires (`asyncio.TimeoutError`).
  2. **Explicit Administrative Block (`unreachable`):** A router or firewall configured with `REJECT` may return an ICMP Type 3 Destination Unreachable message (e.g., Code 1 Host Unreachable, Code 13 Communication Administratively Prohibited), surfacing as `EHOSTUNREACH` / `ENETUNREACH`.
