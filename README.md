# Jackfruit Mini Project – Link Failure Detection and Recovery
**Socket Programming · Task 14**

---

## Problem Statement

Design and implement a secure, software-defined network (SDN) system that **monitors topology changes, detects link/node failures, automatically updates forwarding rules (flow rules), and restores network connectivity** — all over low-level TCP sockets with SSL/TLS encryption.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     SDN CONTROLLER (port 9000)                  │
│  • Topology Manager (Dijkstra routing)                          │
│  • Heartbeat Watchdog (failure detection)                       │
│  • Flow Rule Engine (automatic recovery)                        │
│  • Route Request Handler (client API)                           │
└──────────┬──────────────────────────────────────────────────────┘
           │  SSL/TLS Control Plane  (TCP port 9000)
     ┌─────┴──────────────────────────────────────────┐
     │                                                │
  [sw1:9001]──[sw2:9002]──[sw3:9003]              [sw4:9004]
     │          (fails)   (dest)                      │
     └────────────────────────────────────────────────┘
              Data Plane (SSL/TLS, per-switch ports)

Primary path:  sw1 → sw2 → sw3   (cost 2)
Backup  path:  sw1 → sw4 → sw3   (cost 2)
```

### Components

| File | Role |
|------|------|
| `controller.py` | SDN controller: accepts registrations, runs watchdog, pushes flow rules |
| `switch_agent.py` | Switch: sends heartbeats, forwards packets via flow rules, SSL data plane |
| `client.py` | Network client: requests routes, injects data packets, measures latency |
| `topology_manager.py` | Thread-safe graph with Dijkstra shortest-path routing |
| `ssl_utils.py` | PKI generation (CA + server cert + client cert), SSLContext factories |
| `protocol.py` | Length-prefixed JSON framing; all message type constants |
| `performance_eval.py` | Records events; computes detection/recovery/latency metrics |
| `config.py` | Central configuration (ports, timeouts, topology) |
| `run_demo.py` | **One-command full automated demo** |

---

## Message Protocol

All communication uses **length-prefixed JSON over TCP/SSL**:

```
[ 4-byte big-endian length ] [ UTF-8 JSON body ]

Body: { "type": "<MSG_TYPE>", "payload": { ... } }
```

| Message | Direction | Purpose |
|---------|-----------|---------|
| `REGISTER` | Switch/Client → Controller | Join the network |
| `REGISTER_ACK` | Controller → Switch/Client | Confirm + send current topology |
| `HEARTBEAT` | Switch → Controller | Liveness probe (every 2s) |
| `HEARTBEAT_ACK` | Controller → Switch | Acknowledgement |
| `LINK_DOWN` | Switch → Controller | Report explicit link failure |
| `LINK_UP` | Switch → Controller | Report link recovery |
| `FLOW_RULE` | Controller → Switch | Push forwarding table |
| `FLOW_RULE_ACK` | Switch → Controller | Acknowledge flow rules |
| `ROUTE_REQUEST` | Client → Controller | Ask for path to destination |
| `ROUTE_RESPONSE` | Controller → Client | Path + hop data ports |
| `DATA` | Client/Switch → Switch | Carry application payload |
| `DATA_ACK` | Switch → Sender | Delivery confirmation (chained) |
| `FAILURE_ALERT` | Controller → All Switches | Broadcast node failure |
| `RECOVERY_ALERT` | Controller → All Switches | Broadcast route recovery |
| `TOPOLOGY_UPDATE` | Controller → All Switches | Broadcast topology change |

---

## Failure Detection & Recovery Flow

```
Time 0     Switch registers; controller adds node to topology
Time 2s    Switch sends HEARTBEAT
Time 4s    Switch sends HEARTBEAT
Time 6s    Switch stops (failure injected)
Time 6+    Watchdog fires every 1s; detects last_heartbeat > 6s
           → FAILURE DETECTED
           → Remove node from topology graph
           → Broadcast FAILURE_ALERT to survivors
           → Rerun Dijkstra for all (switch, destination) pairs
           → Push new flow tables to all surviving switches
           → Broadcast RECOVERY_ALERT
           → Traffic rerouted via backup path
```

---

## SSL/TLS Security

- **Mutual TLS (mTLS)** enforced on every connection
- Self-signed PKI generated automatically with OpenSSL
  - CA signs both server cert (controller/data-plane) and client cert (switches)
- `ssl.CERT_REQUIRED` on both sides
- All data **in transit is encrypted** (TLS 1.2+)

---

## Quick Start

### Prerequisites
```bash
python3 --version   # 3.8+
openssl version     # any modern version
```

### Run the full demo
```bash
cd jackfruit-link-failure
python run_demo.py
```

The demo:
1. Generates SSL certificates automatically
2. Starts the controller
3. Registers 4 switches
4. Sends 4 packets on the primary path (sw1→sw2→sw3)
5. Kills sw2
6. Waits for automatic failure detection
7. Sends 4 more packets on the backup path (sw1→sw4→sw3)
8. Prints performance report + event log

### Run components individually
```bash
# Terminal 1 – Controller
python controller.py

# Terminal 2 – Switches
python switch_agent.py sw1 9001 sw2,sw4
python switch_agent.py sw2 9002 sw1,sw3
python switch_agent.py sw3 9003 sw2,sw4
python switch_agent.py sw4 9004 sw1,sw3

# Terminal 3 – Client
python client.py
```

### Run unit tests
```bash
python -m pytest tests/ -v
# or
python tests/test_topology.py
```

---

## Performance Metrics (sample output)

```
════════════════════════════════════════════════════════════════
              PERFORMANCE EVALUATION REPORT
              Socket Programming – Jackfruit (Task 14)
════════════════════════════════════════════════════════════════
  Failure Detection Time (s)             :
    n=1   mean=6.01   min=6.01   max=6.01   stdev=0
  Recovery Time (s)                      :
    n=1   mean=0.05   min=0.05   max=0.05   stdev=0
  Total Convergence Time (s)             :
    n=1   mean=6.06   min=6.06   max=6.06   stdev=0

  Pre-Failure Latency (ms)               :
    n=4   mean=3.2    min=2.8    max=4.1    stdev=0.5
  Post-Recovery Latency (ms)             :
    n=4   mean=3.5    min=3.1    max=4.2    stdev=0.4

  Packet Delivery Ratio (%)              : 100.0
  Total Sends                            : 8
  Successful Sends                       : 8
  Failures Injected                      : 1
  Control Throughput (msg/s)             : 12.4
════════════════════════════════════════════════════════════════
```

---

## Design Decisions

| Decision | Rationale |
|----------|-----------|
| **Pure stdlib** | No pip dependencies; runs anywhere with Python 3.8+ |
| **Mutual TLS** | Both controller and switches authenticate each other |
| **Heartbeat-based detection** | Passive; no polling needed; configurable timeout |
| **Dijkstra in controller** | Centralised routing mirrors real SDN architecture |
| **Flow-rule push model** | Switches are dumb forwarders; controller has full view |
| **Length-prefixed JSON** | Simple, human-readable, easily debuggable protocol |
| **Threaded concurrency** | One thread per switch session; no async complexity |

---

## Evaluation Alignment

| Component | Marks | Covered by |
|-----------|-------|-----------|
| Problem Definition & Architecture | 6 | This README + topology diagram |
| Core Implementation (sockets, SSL) | 8 | `protocol.py`, `ssl_utils.py`, all `socket`/`ssl` calls |
| Feature Implementation – Deliverable 1 | 8 | Failure detection, recovery, mTLS, multi-client |
| Performance Evaluation | 7 | `performance_eval.py`, latency/PDR metrics |
| Optimization & Fixes | 5 | Watchdog dedup, mTLS, error handling, graceful stop |
| Final Demo + GitHub | 6 | `run_demo.py` + this repo |
| **Total** | **40** | |

---

## File Structure

```
jackfruit-link-failure/
├── README.md               ← this file
├── requirements.txt        ← stdlib only
├── config.py               ← all constants
├── protocol.py             ← message framing
├── topology_manager.py     ← graph + Dijkstra
├── ssl_utils.py            ← PKI generation + SSL contexts
├── controller.py           ← SDN controller
├── switch_agent.py         ← switch (control + data plane)
├── client.py               ← network client
├── performance_eval.py     ← metrics collection
├── run_demo.py             ← one-command demo
├── certs/                  ← generated SSL certificates
│   ├── ca.crt / ca.key
│   ├── server.crt / server.key
│   └── client.crt / client.key
└── tests/
    └── test_topology.py    ← unit tests
```

---

*Jackfruit Mini Project – Socket Programming, Task 14*
*Language: Python 3 | Protocol: TCP/SSL | Algorithm: Dijkstra | Security: mTLS*
