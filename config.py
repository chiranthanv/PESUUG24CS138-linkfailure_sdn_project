"""
config.py – Jackfruit Link Failure Detection & Recovery
Central configuration for all components.
"""

# ── Controller (SDN Control Plane) ──────────────────────────────────────────
CONTROLLER_HOST = '127.0.0.1'
CONTROLLER_PORT = 9000

# ── Heartbeat settings ───────────────────────────────────────────────────────
HEARTBEAT_INTERVAL = 2    # seconds between switch heartbeats
HEARTBEAT_TIMEOUT  = 6    # seconds before declaring a switch dead (3 missed beats)

# ── Networking ───────────────────────────────────────────────────────────────
BUFFER_SIZE      = 65536
MAX_CONNECTIONS  = 50

# ── SSL Certificate paths ────────────────────────────────────────────────────
CERT_DIR    = 'certs'
CA_CERT     = f'{CERT_DIR}/ca.crt'
CA_KEY      = f'{CERT_DIR}/ca.key'
SERVER_CERT = f'{CERT_DIR}/server.crt'
SERVER_KEY  = f'{CERT_DIR}/server.key'
CLIENT_CERT = f'{CERT_DIR}/client.crt'
CLIENT_KEY  = f'{CERT_DIR}/client.key'

# ── Demo Network Topology ────────────────────────────────────────────────────
#
#   sw1 ──── sw2 ──── sw3  (destination)
#    │                 │
#    └──── sw4 ────────┘
#
#   Primary path  : sw1 -> sw2 -> sw3  (cost 2)
#   Backup  path  : sw1 -> sw4 -> sw3  (cost 2)
#   Demo: sw2 fails → traffic reroutes automatically via sw4
#
SWITCH_PORTS = {
    'sw1': 9001,
    'sw2': 9002,
    'sw3': 9003,
    'sw4': 9004,
}

SWITCH_NEIGHBORS = {
    'sw1': ['sw2', 'sw4'],
    'sw2': ['sw1', 'sw3'],
    'sw3': ['sw2', 'sw4'],
    'sw4': ['sw1', 'sw3'],
}

DESTINATION_NODE = 'sw3'
SOURCE_NODE      = 'sw1'
