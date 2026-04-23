"""
protocol.py – Jackfruit Link Failure Detection & Recovery

Defines all message types and length-prefixed JSON framing over TCP/SSL.

Wire format:
    [ 4 bytes big-endian length ] [ UTF-8 JSON body ]

Message envelope:
    { "type": "<MSG_TYPE>", "payload": { ... } }
"""

import json
import struct
import logging

logger = logging.getLogger(__name__)

# ── Message type constants ───────────────────────────────────────────────────
MSG_REGISTER       = "REGISTER"        # Switch/client registers with controller
MSG_REGISTER_ACK   = "REGISTER_ACK"    # Controller acknowledges registration
MSG_HEARTBEAT      = "HEARTBEAT"       # Switch periodic liveness probe
MSG_HEARTBEAT_ACK  = "HEARTBEAT_ACK"   # Controller heartbeat acknowledgement
MSG_LINK_UP        = "LINK_UP"         # Switch reports link recovery
MSG_LINK_DOWN      = "LINK_DOWN"       # Switch reports link failure
MSG_FLOW_RULE      = "FLOW_RULE"       # Controller pushes forwarding table
MSG_FLOW_RULE_ACK  = "FLOW_RULE_ACK"   # Switch acknowledges flow rules
MSG_ROUTE_REQUEST  = "ROUTE_REQUEST"   # Client requests path to destination
MSG_ROUTE_RESPONSE = "ROUTE_RESPONSE"  # Controller returns path + hop info
MSG_DATA           = "DATA"            # Data packet (client → switch chain)
MSG_DATA_ACK       = "DATA_ACK"        # Delivery acknowledgement
MSG_TOPOLOGY_UPDATE= "TOPOLOGY_UPDATE" # Controller broadcasts topology change
MSG_FAILURE_ALERT  = "FAILURE_ALERT"   # Controller broadcasts node failure
MSG_RECOVERY_ALERT = "RECOVERY_ALERT"  # Controller broadcasts route recovery
MSG_ERROR          = "ERROR"           # Generic error


# ── Framing helpers ──────────────────────────────────────────────────────────

def encode_message(msg_type: str, payload: dict = None) -> bytes:
    """Serialise a message to length-prefixed JSON bytes."""
    body = json.dumps({"type": msg_type, "payload": payload or {}}).encode('utf-8')
    return struct.pack('>I', len(body)) + body


def send_message(sock, msg_type: str, payload: dict = None) -> bool:
    """Send one message over *sock*.  Returns True on success."""
    try:
        sock.sendall(encode_message(msg_type, payload))
        return True
    except OSError as exc:
        logger.debug(f"send_message({msg_type}) failed: {exc}")
        return False


def recv_message(sock):
    """
    Receive one message from *sock*.
    Returns (msg_type, payload) or (None, None) on close / error.
    """
    raw_len = _recv_exact(sock, 4)
    if raw_len is None:
        return None, None

    msg_len = struct.unpack('>I', raw_len)[0]
    if msg_len == 0 or msg_len > 10 * 1024 * 1024:   # 10 MB safety cap
        logger.error(f"Implausible message length {msg_len}, dropping connection")
        return None, None

    raw_body = _recv_exact(sock, msg_len)
    if raw_body is None:
        return None, None

    try:
        obj = json.loads(raw_body.decode('utf-8'))
        return obj['type'], obj['payload']
    except (json.JSONDecodeError, KeyError) as exc:
        logger.error(f"Message decode error: {exc}")
        return None, None


def _recv_exact(sock, n: int):
    """Read exactly *n* bytes from *sock*; returns None on EOF / error."""
    buf = b''
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except OSError:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf
