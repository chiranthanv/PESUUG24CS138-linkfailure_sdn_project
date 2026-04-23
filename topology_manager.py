"""
topology_manager.py – Jackfruit Link Failure Detection & Recovery

Thread-safe network topology graph.

Uses Dijkstra's algorithm (min-heap) for shortest-path computation.
All mutating operations are protected by a single reentrant lock so the
controller can read/write the topology from multiple threads safely.
"""

import heapq
import threading
import time
import logging
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


class TopologyManager:
    """
    Maintains a weighted undirected graph representing the live network.

    Nodes   – switch / destination IDs (strings)
    Edges   – bidirectional links with floating-point weights (default 1.0)
    History – append-only log of topology events for audit / demo output
    """

    def __init__(self):
        self._lock     = threading.RLock()
        self._nodes: set                          = set()
        self._adj:   Dict[str, Dict[str, float]]  = {}   # adjacency list
        self._history: List[dict]                 = []

    # ────────────────────────────────────────────────────────────
    # Node operations
    # ────────────────────────────────────────────────────────────

    def add_node(self, node_id: str) -> None:
        """Register a node (idempotent)."""
        with self._lock:
            if node_id not in self._nodes:
                self._nodes.add(node_id)
                self._adj.setdefault(node_id, {})
                self._record(f"NODE_UP  : {node_id}")
                logger.info(f"[Topo] Node UP  : {node_id}")

    def remove_node(self, node_id: str) -> List[Tuple[str, str]]:
        """
        Remove a node and ALL its incident edges.
        Returns the list of (node_id, neighbor) edges that were removed
        so callers can log which links were lost.
        """
        with self._lock:
            if node_id not in self._nodes:
                return []
            self._nodes.discard(node_id)
            removed_edges: List[Tuple[str, str]] = []
            # Un-wire from every neighbor
            for nbr in list(self._adj.get(node_id, {}).keys()):
                self._adj.get(nbr, {}).pop(node_id, None)
                removed_edges.append((node_id, nbr))
            self._adj.pop(node_id, None)
            self._record(
                f"NODE_DOWN: {node_id}  "
                f"(removed {len(removed_edges)} link(s))"
            )
            logger.warning(f"[Topo] Node DOWN: {node_id}  "
                           f"affected links={[e[1] for e in removed_edges]}")
            return removed_edges

    # ────────────────────────────────────────────────────────────
    # Link operations
    # ────────────────────────────────────────────────────────────

    def add_link(self, u: str, v: str, weight: float = 1.0) -> None:
        """Add (or update) a bidirectional link."""
        with self._lock:
            self._nodes.update([u, v])
            self._adj.setdefault(u, {})[v] = weight
            self._adj.setdefault(v, {})[u] = weight
            self._record(f"LINK_UP  : {u} <-> {v}  w={weight}")
            logger.info(f"[Topo] Link UP  : {u} <-> {v}  w={weight}")

    def remove_link(self, u: str, v: str) -> None:
        """Remove a bidirectional link (if it exists)."""
        with self._lock:
            self._adj.get(u, {}).pop(v, None)
            self._adj.get(v, {}).pop(u, None)
            self._record(f"LINK_DOWN: {u} <-> {v}")
            logger.warning(f"[Topo] Link DOWN: {u} <-> {v}")

    # ────────────────────────────────────────────────────────────
    # Routing – Dijkstra
    # ────────────────────────────────────────────────────────────

    def shortest_path(
        self, src: str, dst: str
    ) -> Tuple[Optional[List[str]], float]:
        """
        Compute the shortest path from *src* to *dst*.

        Returns:
            (path, cost)  where path is an ordered list of node IDs.
            (None, inf)   when no path exists or a node is unknown.
        """
        with self._lock:
            if src not in self._adj or dst not in self._adj:
                return None, float('inf')
            if src == dst:
                return [src], 0.0

            # Dijkstra with a min-heap
            dist: Dict[str, float] = {n: float('inf') for n in self._nodes}
            prev: Dict[str, Optional[str]] = {}
            dist[src] = 0.0
            heap = [(0.0, src)]
            visited: set = set()

            while heap:
                d, u = heapq.heappop(heap)
                if u in visited:
                    continue
                visited.add(u)
                if u == dst:
                    break
                for v, w in self._adj.get(u, {}).items():
                    if v not in visited:
                        nd = d + w
                        if nd < dist.get(v, float('inf')):
                            dist[v] = nd
                            prev[v] = u
                            heapq.heappush(heap, (nd, v))

            if dist.get(dst, float('inf')) == float('inf'):
                return None, float('inf')

            # Reconstruct path
            path, cur = [], dst
            while cur in prev:
                path.append(cur)
                cur = prev[cur]
            path.append(src)
            path.reverse()
            return path, dist[dst]

    # ────────────────────────────────────────────────────────────
    # Queries
    # ────────────────────────────────────────────────────────────

    def get_snapshot(self) -> dict:
        """Return a JSON-serialisable snapshot of nodes + edges."""
        with self._lock:
            edges, seen = [], set()
            for u, nbrs in self._adj.items():
                for v, w in nbrs.items():
                    key = tuple(sorted([u, v]))
                    if key not in seen:
                        seen.add(key)
                        edges.append({"u": u, "v": v, "weight": w})
            return {"nodes": list(self._nodes), "edges": edges}

    def node_count(self) -> int:
        with self._lock:
            return len(self._nodes)

    def link_count(self) -> int:
        with self._lock:
            seen = set()
            for u, nbrs in self._adj.items():
                for v in nbrs:
                    seen.add(tuple(sorted([u, v])))
            return len(seen)

    def get_history(self) -> List[dict]:
        with self._lock:
            return list(self._history)

    # ────────────────────────────────────────────────────────────
    # Internal
    # ────────────────────────────────────────────────────────────

    def _record(self, event: str) -> None:
        self._history.append({
            "timestamp": time.strftime('%H:%M:%S'),
            "epoch":     time.time(),
            "event":     event,
        })
