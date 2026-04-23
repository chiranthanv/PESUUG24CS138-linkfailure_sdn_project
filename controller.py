"""
controller.py – Jackfruit SDN Controller (Link Failure Detection & Recovery)

Responsibilities
────────────────
• Accept SSL/TLS connections from switch agents and network clients
• Track switch liveness via periodic heartbeats
• Detect failures when heartbeat timeout elapses (no restart needed)
• Maintain a live network topology (TopologyManager)
• Recompute shortest paths on every topology change
• Push updated flow-rule tables to all surviving switches
• Serve route requests from network clients
• Broadcast FAILURE_ALERT and RECOVERY_ALERT to all connected nodes
• Expose metrics for performance evaluation

Threading model
───────────────
  main thread          – accept loop
  per-connection thread – one per switch (control-plane messages)
  per-connection thread – one per client request
  watchdog thread       – periodic heartbeat check
"""

import socket
import ssl
import threading
import time
import logging
import sys
from typing import Dict, List, Optional

from config           import *
from protocol         import *
from topology_manager import TopologyManager
from ssl_utils        import generate_certificates, get_server_context

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s \033[1;36m[CTRL]\033[0m %(levelname)-8s %(message)s',
    datefmt='%H:%M:%S',
)
logger = logging.getLogger(__name__)
# ─────────────────────────────────────────────────────────────────────────────


class _SwitchSession:
    """State held for one connected switch."""
    __slots__ = ('switch_id', 'sock', 'addr', 'last_heartbeat',
                 'neighbors', 'data_port', 'lock')

    def __init__(self, switch_id: str, sock, addr,
                 neighbors: list, data_port: int):
        self.switch_id      = switch_id
        self.sock           = sock
        self.addr           = addr
        self.last_heartbeat = time.time()
        self.neighbors      = neighbors
        self.data_port      = data_port
        self.lock           = threading.Lock()


class Controller:
    """
    Software-defined-networking controller.

    Usage:
        ctrl = Controller()
        ctrl.start()          # blocks; runs until KeyboardInterrupt
    """

    def __init__(self,
                 host: str = CONTROLLER_HOST,
                 port: int = CONTROLLER_PORT):
        self.host     = host
        self.port     = port
        self.topology = TopologyManager()

        # Active switch sessions  { switch_id → _SwitchSession }
        self._switches: Dict[str, _SwitchSession] = {}
        # Computed flow rules     { switch_id → { dst_id → rule_dict } }
        self._flow_rules: Dict[str, Dict] = {}

        self._lock    = threading.RLock()
        self._running = False

        # Performance counters
        self.stats = {
            'failures_detected' : 0,
            'recoveries'        : 0,
            'routes_computed'   : 0,
            'messages_in'       : 0,
            'flow_pushes'       : 0,
        }
        # Timing markers for external measurement
        self.failure_times:  Dict[str, float] = {}
        self.recovery_times: Dict[str, float] = {}

    # ════════════════════════════════════════════════════════════
    # Public interface
    # ════════════════════════════════════════════════════════════

    def start(self) -> None:
        """Generate certs, bind, and run the accept loop (blocking)."""
        generate_certificates()
        ssl_ctx = get_server_context()

        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.bind((self.host, self.port))
        raw.listen(MAX_CONNECTIONS)
        self._server_sock = ssl_ctx.wrap_socket(raw, server_side=True)

        self._running = True
        logger.info(f"Controller listening on {self.host}:{self.port}  "
                    f"[SSL/TLS – mutual auth]")

        # Heartbeat watchdog in background
        threading.Thread(
            target=self._watchdog, daemon=True, name='watchdog'
        ).start()

        # Accept loop
        try:
            while self._running:
                try:
                    conn, addr = self._server_sock.accept()
                except ssl.SSLError as exc:
                    logger.warning(f"TLS handshake rejected from {addr}: {exc}")
                    continue
                except OSError:
                    break
                threading.Thread(
                    target=self._handle_connection,
                    args=(conn, addr),
                    daemon=True,
                ).start()
        finally:
            self._server_sock.close()

    def stop(self) -> None:
        self._running = False
        try:
            self._server_sock.close()
        except Exception:
            pass

    def get_metrics(self) -> dict:
        with self._lock:
            return {
                **self.stats,
                'connected_switches': list(self._switches.keys()),
                'topology':           self.topology.get_snapshot(),
                'flow_rules':         dict(self._flow_rules),
            }

    # ════════════════════════════════════════════════════════════
    # Connection dispatch
    # ════════════════════════════════════════════════════════════

    def _handle_connection(self, conn, addr) -> None:
        logger.info(f"Incoming connection from {addr}")
        try:
            msg_type, payload = recv_message(conn)
            if msg_type != MSG_REGISTER:
                logger.warning(f"Expected REGISTER from {addr}, got {msg_type!r}")
                conn.close()
                return

            node_id   = payload.get('node_id', '').strip()
            node_type = payload.get('node_type', 'switch')
            neighbors = payload.get('neighbors', [])
            data_port = int(payload.get('data_port', 0))

            if not node_id:
                send_message(conn, MSG_ERROR, {'reason': 'Empty node_id'})
                conn.close()
                return

            # Acknowledge with current topology so the peer can bootstrap
            send_message(conn, MSG_REGISTER_ACK, {
                'status':   'ok',
                'node_id':  node_id,
                'topology': self.topology.get_snapshot(),
            })

            if node_type == 'switch':
                self._register_switch(node_id, conn, addr, neighbors, data_port)
                self._switch_loop(node_id, conn)
            else:
                self._client_loop(node_id, conn)

        except Exception as exc:
            logger.error(f"Connection handler error: {exc}", exc_info=True)
        finally:
            try:
                conn.close()
            except Exception:
                pass

    # ════════════════════════════════════════════════════════════
    # Switch registration & control-plane message loop
    # ════════════════════════════════════════════════════════════

    def _register_switch(self, sw_id, conn, addr,
                         neighbors, data_port) -> None:
        sess = _SwitchSession(sw_id, conn, addr, neighbors, data_port)
        with self._lock:
            self._switches[sw_id] = sess
            self.topology.add_node(sw_id)
            for nbr in neighbors:
                self.topology.add_link(sw_id, nbr)

        logger.info(f"Switch REGISTERED: {sw_id}  "
                    f"neighbors={neighbors}  data_port={data_port}")
        self._recompute_and_push()
        self._broadcast(MSG_TOPOLOGY_UPDATE, self.topology.get_snapshot())

    def _switch_loop(self, sw_id: str, conn) -> None:
        sess = self._switches.get(sw_id)
        if not sess:
            return

        while self._running:
            msg_type, payload = recv_message(conn)
            if msg_type is None:
                logger.warning(f"Switch {sw_id}: connection closed (EOF)")
                self._handle_failure(sw_id)
                return

            self.stats['messages_in'] += 1

            if msg_type == MSG_HEARTBEAT:
                sess.last_heartbeat = time.time()
                send_message(conn, MSG_HEARTBEAT_ACK,
                             {'ts': time.time(), 'node': sw_id})

            elif msg_type == MSG_LINK_DOWN:
                nbr = payload.get('neighbor')
                if nbr:
                    self.topology.remove_link(sw_id, nbr)
                    self._recompute_and_push()

            elif msg_type == MSG_LINK_UP:
                nbr    = payload.get('neighbor')
                weight = float(payload.get('weight', 1.0))
                if nbr:
                    self.topology.add_link(sw_id, nbr, weight)
                    self._recompute_and_push()

            elif msg_type == MSG_FLOW_RULE_ACK:
                logger.debug(f"Switch {sw_id} ACKed flow rules")

            else:
                logger.debug(f"Unhandled switch message: {msg_type!r}")

    # ════════════════════════════════════════════════════════════
    # Client message loop
    # ════════════════════════════════════════════════════════════

    def _client_loop(self, client_id: str, conn) -> None:
        while self._running:
            msg_type, payload = recv_message(conn)
            if msg_type is None:
                break

            self.stats['messages_in'] += 1

            if msg_type == MSG_ROUTE_REQUEST:
                src = payload.get('src', client_id)
                dst = payload.get('dst', '')
                self._serve_route(conn, src, dst)
            else:
                logger.debug(f"Unhandled client message: {msg_type!r}")

    def _serve_route(self, conn, src: str, dst: str) -> None:
        path, cost = self.topology.shortest_path(src, dst)
        self.stats['routes_computed'] += 1

        if path:
            hops = []
            for node in path:
                with self._lock:
                    sess = self._switches.get(node)
                hops.append({
                    'node':      node,
                    'data_port': sess.data_port if sess else 0,
                })
            send_message(conn, MSG_ROUTE_RESPONSE, {
                'src': src, 'dst': dst,
                'path': path, 'cost': cost, 'hops': hops,
            })
            logger.info(f"Route {src}→{dst}: {' → '.join(path)}  cost={cost}")
        else:
            send_message(conn, MSG_ROUTE_RESPONSE, {
                'src': src, 'dst': dst,
                'path': None, 'cost': -1, 'hops': [],
            })
            logger.warning(f"No route from {src} to {dst}")

    # ════════════════════════════════════════════════════════════
    # Heartbeat watchdog (failure detection)
    # ════════════════════════════════════════════════════════════

    def _watchdog(self) -> None:
        logger.info("Heartbeat watchdog active "
                    f"(timeout={HEARTBEAT_TIMEOUT}s)")
        while self._running:
            time.sleep(1)
            now = time.time()
            with self._lock:
                timed_out = [
                    sw_id
                    for sw_id, sess in self._switches.items()
                    if now - sess.last_heartbeat > HEARTBEAT_TIMEOUT
                ]
            for sw_id in timed_out:
                logger.error(
                    f"╔══ FAILURE DETECTED ══════════════════════════════╗\n"
                    f"║  Switch {sw_id} – heartbeat timed out after "
                    f"{HEARTBEAT_TIMEOUT}s  ║\n"
                    f"╚══════════════════════════════════════════════════╝"
                )
                self._handle_failure(sw_id)

    # ════════════════════════════════════════════════════════════
    # Failure handling & recovery
    # ════════════════════════════════════════════════════════════

    def _handle_failure(self, sw_id: str) -> None:
        with self._lock:
            if sw_id not in self._switches:
                return        # already handled (e.g. both EOF + watchdog fire)
            sess = self._switches.pop(sw_id)

        # Record timing for performance evaluation
        self.failure_times[sw_id] = time.time()

        try:
            sess.sock.close()
        except Exception:
            pass

        removed_links = self.topology.remove_node(sw_id)
        self.stats['failures_detected'] += 1

        # Alert remaining switches
        self._broadcast(MSG_FAILURE_ALERT, {
            'failed_node':   sw_id,
            'removed_links': [list(e) for e in removed_links],
        })

        # Recompute routes and push new flow tables
        self._recompute_and_push()

        # Record recovery timing
        self.recovery_times[sw_id] = time.time()
        self.stats['recoveries'] += 1

        self._broadcast(MSG_RECOVERY_ALERT,
                        {'recovered_from': sw_id})
        logger.info(
            f"╔══ RECOVERY COMPLETE ══════════════════════════════╗\n"
            f"║  Flow rules updated – {sw_id} traffic rerouted      ║\n"
            f"╚══════════════════════════════════════════════════╝"
        )

    # ════════════════════════════════════════════════════════════
    # Flow rule computation & distribution
    # ════════════════════════════════════════════════════════════

    def _recompute_and_push(self) -> None:
        """
        For every (switch, destination) pair compute the best next hop
        and push the resulting forwarding table to that switch.
        """
        with self._lock:
            sw_ids = list(self._switches.keys())
            snap   = self.topology.get_snapshot()

        all_nodes = snap['nodes']
        new_rules: Dict[str, Dict] = {sw: {} for sw in sw_ids}

        for sw in sw_ids:
            for dst in all_nodes:
                if dst == sw:
                    continue
                path, cost = self.topology.shortest_path(sw, dst)
                if path and len(path) > 1:
                    next_hop = path[1]
                    with self._lock:
                        nbr_sess = self._switches.get(next_hop)
                    new_rules[sw][dst] = {
                        'next_hop':  next_hop,
                        'data_port': nbr_sess.data_port if nbr_sess else 0,
                        'cost':      cost,
                    }

        with self._lock:
            self._flow_rules = new_rules

        for sw_id, rules in new_rules.items():
            self._push_rules(sw_id, rules)

        logger.info(f"Flow rules pushed to {len(new_rules)} switch(es)")

    def _push_rules(self, sw_id: str, rules: dict) -> None:
        with self._lock:
            sess = self._switches.get(sw_id)
        if not sess:
            return
        ok = send_message(sess.sock, MSG_FLOW_RULE, {'rules': rules})
        if ok:
            self.stats['flow_pushes'] += 1
            logger.info(f"  ↳ Pushed {len(rules)} rules → {sw_id}")
        else:
            logger.warning(f"  ↳ Failed to push rules → {sw_id}")

    # ════════════════════════════════════════════════════════════
    # Broadcast helpers
    # ════════════════════════════════════════════════════════════

    def _broadcast(self, msg_type: str, payload: dict) -> None:
        with self._lock:
            sessions = list(self._switches.values())
        for sess in sessions:
            try:
                send_message(sess.sock, msg_type, payload)
            except Exception:
                pass


# ── Standalone entry point ───────────────────────────────────────────────────
if __name__ == '__main__':
    ctrl = Controller()
    try:
        ctrl.start()
    except KeyboardInterrupt:
        logger.info("Shutting down controller …")
        ctrl.stop()
