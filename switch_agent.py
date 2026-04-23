"""
switch_agent.py – Jackfruit Switch Agent (Link Failure Detection & Recovery)

Each switch agent runs two planes:

Control plane (connects OUT to controller on TCP/SSL port 9000)
────────────────────────────────────────────────────────────────
• Registers with controller on startup
• Sends periodic heartbeats so the controller tracks liveness
• Receives and installs flow-rule tables pushed by the controller
• Handles FAILURE_ALERT / RECOVERY_ALERT / TOPOLOGY_UPDATE messages

Data plane (listens IN on its own TCP/SSL data port)
─────────────────────────────────────────────────────
• Accepts DATA packets from the upstream client or previous switch
• If this switch is the destination → sends DATA_ACK "delivered"
• Otherwise looks up the flow rule for the packet's destination,
  opens an SSL connection to the next-hop switch, forwards the packet,
  waits for the next-hop ACK, and passes it back to the sender

Usage (standalone):
    python switch_agent.py sw1 9001 sw2,sw4
"""

import socket
import ssl
import threading
import time
import logging
import sys
from typing import Dict

from config   import *
from protocol import *
from ssl_utils import generate_certificates, get_client_context, get_server_context

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s \033[1;33m[SW:%(name)s]\033[0m %(levelname)-8s %(message)s',
    datefmt='%H:%M:%S',
)


class SwitchAgent:
    """
    A software switch that registers with the SDN controller,
    exchanges heartbeats, installs flow rules, and forwards packets.
    """

    def __init__(self,
                 switch_id: str,
                 data_port: int,
                 neighbors: list,
                 ctrl_host: str = CONTROLLER_HOST,
                 ctrl_port: int = CONTROLLER_PORT):
        self.switch_id  = switch_id
        self.data_port  = data_port
        self.neighbors  = neighbors
        self.ctrl_host  = ctrl_host
        self.ctrl_port  = ctrl_port

        # Flow rules installed by the controller
        # { destination_node_id → { next_hop, data_port, cost } }
        self.flow_rules: Dict[str, dict] = {}

        self._running    = False
        self._ctrl_sock  = None
        self._lock       = threading.Lock()
        self.logger      = logging.getLogger(switch_id)

        # Statistics
        self.stats = {
            'heartbeats_sent' : 0,
            'rules_installed' : 0,
            'packets_received': 0,
            'packets_forwarded': 0,
            'packets_dropped' : 0,
        }

    # ════════════════════════════════════════════════════════════
    # Lifecycle
    # ════════════════════════════════════════════════════════════

    def start(self) -> None:
        generate_certificates()
        self._running = True

        self._connect_to_controller()

        # Data-plane listener (background)
        threading.Thread(
            target=self._data_plane_listener,
            daemon=True,
            name=f'{self.switch_id}-data',
        ).start()

        # Heartbeat sender (background)
        threading.Thread(
            target=self._heartbeat_loop,
            daemon=True,
            name=f'{self.switch_id}-hb',
        ).start()

        # Control-plane receive loop (blocks this thread)
        self._control_loop()

    def stop(self) -> None:
        """Gracefully stop the switch (stops heartbeats → controller detects failure)."""
        self._running = False
        if self._ctrl_sock:
            try:
                self._ctrl_sock.close()
            except Exception:
                pass

    # ════════════════════════════════════════════════════════════
    # Control plane
    # ════════════════════════════════════════════════════════════

    def _connect_to_controller(self) -> None:
        ctx = get_client_context()
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._ctrl_sock = ctx.wrap_socket(raw, server_hostname=self.ctrl_host)
        self._ctrl_sock.connect((self.ctrl_host, self.ctrl_port))

        send_message(self._ctrl_sock, MSG_REGISTER, {
            'node_id':   self.switch_id,
            'node_type': 'switch',
            'neighbors': self.neighbors,
            'data_port': self.data_port,
        })

        msg_type, payload = recv_message(self._ctrl_sock)
        if msg_type != MSG_REGISTER_ACK:
            raise RuntimeError(
                f"{self.switch_id}: registration failed – {msg_type!r}"
            )
        self.logger.info(
            f"Registered with controller  "
            f"neighbors={self.neighbors}  data_port={self.data_port}"
        )

    def _control_loop(self) -> None:
        while self._running:
            msg_type, payload = recv_message(self._ctrl_sock)
            if msg_type is None:
                self.logger.warning("Control connection to controller lost")
                break

            if msg_type == MSG_HEARTBEAT_ACK:
                pass   # nothing to do

            elif msg_type == MSG_FLOW_RULE:
                rules = payload.get('rules', {})
                with self._lock:
                    self.flow_rules = rules
                self.stats['rules_installed'] += len(rules)
                self.logger.info(
                    f"Flow rules installed ({len(rules)} entries):"
                )
                for dst, rule in rules.items():
                    self.logger.info(
                        f"  dst={dst:6s} → next_hop={rule['next_hop']:6s} "
                        f"port={rule['data_port']}  cost={rule['cost']:.1f}"
                    )
                send_message(self._ctrl_sock, MSG_FLOW_RULE_ACK, {})

            elif msg_type == MSG_TOPOLOGY_UPDATE:
                nodes = payload.get('nodes', [])
                self.logger.info(f"Topology update – active nodes: {nodes}")

            elif msg_type == MSG_FAILURE_ALERT:
                failed = payload.get('failed_node', '?')
                self.logger.warning(
                    f"⚠  FAILURE ALERT: node {failed!r} went down"
                )

            elif msg_type == MSG_RECOVERY_ALERT:
                src = payload.get('recovered_from', '?')
                self.logger.info(
                    f"✔  RECOVERY: routing restored after {src!r} failure"
                )

            else:
                self.logger.debug(f"Unhandled control message: {msg_type!r}")

    def _heartbeat_loop(self) -> None:
        while self._running:
            time.sleep(HEARTBEAT_INTERVAL)
            ok = send_message(
                self._ctrl_sock,
                MSG_HEARTBEAT,
                {'switch_id': self.switch_id, 'ts': time.time()},
            )
            if ok:
                self.stats['heartbeats_sent'] += 1
            else:
                self.logger.warning("Heartbeat send failed – controller unreachable?")
                break

    # ════════════════════════════════════════════════════════════
    # Data plane – listener
    # ════════════════════════════════════════════════════════════

    def _data_plane_listener(self) -> None:
        ctx = get_server_context()
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.bind(('127.0.0.1', self.data_port))
        raw.listen(MAX_CONNECTIONS)
        srv = ctx.wrap_socket(raw, server_side=True)
        self.logger.info(f"Data plane listening on 127.0.0.1:{self.data_port}  [SSL]")

        while self._running:
            try:
                conn, addr = srv.accept()
            except OSError:
                break
            threading.Thread(
                target=self._handle_packet,
                args=(conn,),
                daemon=True,
            ).start()

    # ════════════════════════════════════════════════════════════
    # Data plane – packet handler
    # ════════════════════════════════════════════════════════════

    def _handle_packet(self, conn) -> None:
        try:
            msg_type, payload = recv_message(conn)
            if msg_type != MSG_DATA:
                conn.close()
                return

            src       = payload.get('src', '')
            dst       = payload.get('dst', '')
            data      = payload.get('data', '')
            hop_count = int(payload.get('hop_count', 0))

            self.stats['packets_received'] += 1
            self.logger.info(
                f"PKT  {src}→{dst}  hop={hop_count}  "
                f"payload='{data[:50]}'"
            )

            # ── Are we the destination? ──────────────────────────────────
            if dst == self.switch_id:
                self.logger.info(
                    f"✔  DELIVERED at {self.switch_id}  "
                    f"(total hops={hop_count})"
                )
                send_message(conn, MSG_DATA_ACK, {
                    'status':   'delivered',
                    'at':       self.switch_id,
                    'hop_count': hop_count,
                })
                self.stats['packets_forwarded'] += 1
                return

            # ── Look up forwarding rule ──────────────────────────────────
            with self._lock:
                rule = self.flow_rules.get(dst)

            if not rule:
                self.logger.error(
                    f"No flow rule for dst={dst!r} – dropping packet"
                )
                send_message(conn, MSG_DATA_ACK, {
                    'status': 'dropped',
                    'reason': f'no_flow_rule_for_{dst}',
                })
                self.stats['packets_dropped'] += 1
                return

            # ── Forward to next hop ──────────────────────────────────────
            next_hop  = rule['next_hop']
            next_port = rule['data_port']
            self.logger.info(
                f"  ↳ Forwarding to {next_hop} (port {next_port})"
            )

            ack_payload = self._forward(next_port, src, dst, data, hop_count + 1)
            send_message(conn, MSG_DATA_ACK, ack_payload)

            if ack_payload.get('status') in ('delivered', 'forwarded'):
                self.stats['packets_forwarded'] += 1
            else:
                self.stats['packets_dropped'] += 1

        except Exception as exc:
            self.logger.error(f"Packet handler error: {exc}", exc_info=True)
        finally:
            conn.close()

    def _forward(self, next_port: int, src: str, dst: str,
                 data: str, hop_count: int) -> dict:
        """Open an SSL connection to the next-hop switch and forward the packet."""
        try:
            ctx = get_client_context()
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw.settimeout(5)
            fwd = ctx.wrap_socket(raw, server_hostname='127.0.0.1')
            fwd.connect(('127.0.0.1', next_port))

            send_message(fwd, MSG_DATA, {
                'src': src, 'dst': dst,
                'data': data, 'hop_count': hop_count,
            })
            ack_type, ack_pay = recv_message(fwd)
            fwd.close()
            return ack_pay or {'status': 'forwarded'}

        except Exception as exc:
            self.logger.error(
                f"Forward to port {next_port} failed: {exc}"
            )
            return {'status': 'dropped', 'reason': str(exc)}


# ── Standalone entry ─────────────────────────────────────────────────────────
if __name__ == '__main__':
    if len(sys.argv) != 4:
        print("Usage: python switch_agent.py <switch_id> <data_port> <nbr1,nbr2,...>")
        sys.exit(1)

    sw_id, dp_port, nbrs_raw = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    nbrs = [n.strip() for n in nbrs_raw.split(',') if n.strip()]

    agent = SwitchAgent(sw_id, dp_port, nbrs)
    try:
        agent.start()
    except KeyboardInterrupt:
        agent.stop()
