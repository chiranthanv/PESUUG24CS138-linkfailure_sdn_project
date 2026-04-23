"""
client.py – Jackfruit Network Client (Link Failure Detection & Recovery)

The network client:
  1. Connects to the SDN controller over SSL/TLS and registers
  2. Requests a route from a source node to a destination node
  3. Injects data packets into the network via the first switch's data port
  4. Measures per-packet round-trip latency
  5. Can be called repeatedly to probe connectivity before and after failure

Usage (standalone):
    python client.py
"""

import socket
import ssl
import time
import logging
import sys

from config   import *
from protocol import *
from ssl_utils import generate_certificates, get_client_context

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s \033[1;32m[CLIENT]\033[0m %(levelname)-8s %(message)s',
    datefmt='%H:%M:%S',
)
logger = logging.getLogger(__name__)


class NetworkClient:
    """
    Requests routes from the SDN controller and sends data into the network.
    All communication is secured with mutual TLS.
    """

    def __init__(self,
                 client_id: str,
                 ctrl_host: str = CONTROLLER_HOST,
                 ctrl_port: int = CONTROLLER_PORT):
        self.client_id = client_id
        self.ctrl_host = ctrl_host
        self.ctrl_port = ctrl_port
        self._ctrl_sock = None
        self._send_log  = []    # [ { status, latency_ms, path, post_failure } ]

    # ════════════════════════════════════════════════════════════
    # Controller connection
    # ════════════════════════════════════════════════════════════

    def connect(self) -> None:
        generate_certificates()
        ctx = get_client_context()
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._ctrl_sock = ctx.wrap_socket(raw, server_hostname=self.ctrl_host)
        self._ctrl_sock.connect((self.ctrl_host, self.ctrl_port))

        send_message(self._ctrl_sock, MSG_REGISTER, {
            'node_id':   self.client_id,
            'node_type': 'client',
        })
        msg_type, payload = recv_message(self._ctrl_sock)
        if msg_type != MSG_REGISTER_ACK:
            raise RuntimeError(f"Registration failed: {msg_type!r}")
        logger.info(
            f"Connected to controller as {self.client_id!r}  "
            f"(topology nodes: {payload.get('topology', {}).get('nodes', [])})"
        )

    def disconnect(self) -> None:
        if self._ctrl_sock:
            try:
                self._ctrl_sock.close()
            except Exception:
                pass

    # ════════════════════════════════════════════════════════════
    # Route management
    # ════════════════════════════════════════════════════════════

    def request_route(self, src: str, dst: str) -> dict:
        """
        Ask the controller for the current best path from *src* to *dst*.
        Returns the ROUTE_RESPONSE payload dict.
        """
        send_message(self._ctrl_sock, MSG_ROUTE_REQUEST, {'src': src, 'dst': dst})
        msg_type, payload = recv_message(self._ctrl_sock)
        if msg_type != MSG_ROUTE_RESPONSE:
            raise RuntimeError(f"Expected ROUTE_RESPONSE, got {msg_type!r}")
        return payload

    # ════════════════════════════════════════════════════════════
    # Data injection
    # ════════════════════════════════════════════════════════════

    def send_data(self,
                  route_info: dict,
                  data: str,
                  post_failure: bool = False) -> dict:
        """
        Send *data* along the path described by *route_info*.

        Connects to the first switch's data port, injects a DATA message,
        waits for the final DATA_ACK propagated back through the chain,
        and records round-trip latency.

        Returns result dict with keys: status, latency_ms, at, hop_count.
        """
        path  = route_info.get('path') or []
        hops  = route_info.get('hops') or []
        src   = route_info.get('src', self.client_id)
        dst   = route_info.get('dst', '')

        if not hops or not hops[0].get('data_port'):
            result = {'status': 'no_route', 'latency_ms': -1.0}
            self._send_log.append({**result, 'path': path, 'post_failure': post_failure})
            return result

        first_port = hops[0]['data_port']
        t_start    = time.perf_counter()

        try:
            ctx = get_client_context()
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw.settimeout(10)
            sock = ctx.wrap_socket(raw, server_hostname='127.0.0.1')
            sock.connect(('127.0.0.1', first_port))

            send_message(sock, MSG_DATA, {
                'src': src, 'dst': dst,
                'data': data, 'hop_count': 0,
            })
            ack_type, ack_pay = recv_message(sock)
            sock.close()

            latency_ms = round((time.perf_counter() - t_start) * 1000, 3)
            result = {**(ack_pay or {}), 'latency_ms': latency_ms}

        except Exception as exc:
            latency_ms = round((time.perf_counter() - t_start) * 1000, 3)
            logger.error(f"send_data failed: {exc}")
            result = {'status': 'error', 'reason': str(exc), 'latency_ms': latency_ms}

        self._send_log.append({
            **result,
            'path':         path,
            'post_failure': post_failure,
        })
        logger.info(
            f"  DATA  {src}→{dst}  "
            f"path={'→'.join(path)}  "
            f"status={result.get('status')}  "
            f"latency={result['latency_ms']}ms"
        )
        return result

    # ════════════════════════════════════════════════════════════
    # Metrics summary
    # ════════════════════════════════════════════════════════════

    def get_summary(self) -> dict:
        """Return aggregated statistics over all send_data() calls."""
        if not self._send_log:
            return {}
        lats = [e['latency_ms'] for e in self._send_log if e.get('latency_ms', -1) > 0]
        ok   = sum(1 for e in self._send_log
                   if e.get('status') not in ('error', 'dropped', 'no_route'))
        return {
            'total_sends'   : len(self._send_log),
            'successful'    : ok,
            'delivery_ratio': round(ok / len(self._send_log) * 100, 2),
            'avg_latency_ms': round(sum(lats) / len(lats), 3) if lats else 0,
            'min_latency_ms': round(min(lats), 3) if lats else 0,
            'max_latency_ms': round(max(lats), 3) if lats else 0,
        }

    def get_log(self):
        return list(self._send_log)


# ── Standalone entry ─────────────────────────────────────────────────────────
if __name__ == '__main__':
    client = NetworkClient('client1')
    client.connect()

    route = client.request_route(SOURCE_NODE, DESTINATION_NODE)
    print(f"Route: {route.get('path')}  cost={route.get('cost')}")

    result = client.send_data(route, "Hello, Jackfruit network!")
    print(f"Result: {result}")

    client.disconnect()
    print(f"Summary: {client.get_summary()}")
