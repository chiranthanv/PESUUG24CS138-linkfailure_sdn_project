"""
tests/test_topology.py – Unit tests for TopologyManager

Run with:
    python -m pytest tests/ -v
    # or
    python tests/test_topology.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import unittest
from topology_manager import TopologyManager


class TestTopologyManager(unittest.TestCase):
    """Tests for the Dijkstra-based topology graph."""

    def setUp(self):
        """
        Build the demo topology:
          sw1 ─── sw2 ─── sw3
           │               │
           └──── sw4 ───── ┘
        """
        self.topo = TopologyManager()
        self.topo.add_link('sw1', 'sw2')
        self.topo.add_link('sw2', 'sw3')
        self.topo.add_link('sw1', 'sw4')
        self.topo.add_link('sw4', 'sw3')

    # ── Node tests ──────────────────────────────────────────────────────────

    def test_node_count(self):
        self.assertEqual(self.topo.node_count(), 4)

    def test_add_node_idempotent(self):
        self.topo.add_node('sw1')     # already present
        self.assertEqual(self.topo.node_count(), 4)

    def test_link_count(self):
        self.assertEqual(self.topo.link_count(), 4)

    # ── Routing tests ────────────────────────────────────────────────────────

    def test_direct_path(self):
        path, cost = self.topo.shortest_path('sw1', 'sw2')
        self.assertEqual(path, ['sw1', 'sw2'])
        self.assertAlmostEqual(cost, 1.0)

    def test_two_hop_path(self):
        path, cost = self.topo.shortest_path('sw1', 'sw3')
        # Two equal-cost paths exist; either is acceptable
        self.assertIn(path, [['sw1', 'sw2', 'sw3'], ['sw1', 'sw4', 'sw3']])
        self.assertAlmostEqual(cost, 2.0)

    def test_path_to_self(self):
        path, cost = self.topo.shortest_path('sw1', 'sw1')
        self.assertEqual(path, ['sw1'])
        self.assertAlmostEqual(cost, 0.0)

    def test_no_route_to_isolated(self):
        self.topo.add_node('isolated')
        path, cost = self.topo.shortest_path('sw1', 'isolated')
        self.assertIsNone(path)
        self.assertEqual(cost, float('inf'))

    def test_unknown_src(self):
        path, cost = self.topo.shortest_path('ghost', 'sw3')
        self.assertIsNone(path)

    # ── Failure & rerouting ──────────────────────────────────────────────────

    def test_node_failure_reroutes(self):
        """Remove sw2; traffic should reroute through sw4."""
        self.topo.remove_node('sw2')
        path, cost = self.topo.shortest_path('sw1', 'sw3')
        self.assertEqual(path, ['sw1', 'sw4', 'sw3'])
        self.assertAlmostEqual(cost, 2.0)

    def test_remove_node_reduces_count(self):
        self.topo.remove_node('sw2')
        self.assertEqual(self.topo.node_count(), 3)

    def test_remove_node_removes_edges(self):
        self.topo.remove_node('sw2')
        self.assertEqual(self.topo.link_count(), 2)   # sw1-sw4, sw4-sw3

    def test_link_removal(self):
        self.topo.remove_link('sw2', 'sw3')
        path, cost = self.topo.shortest_path('sw2', 'sw3')
        # Now must go sw2→sw1→sw4→sw3
        self.assertEqual(path, ['sw2', 'sw1', 'sw4', 'sw3'])
        self.assertAlmostEqual(cost, 3.0)

    def test_full_isolation(self):
        """Remove all paths to sw3."""
        self.topo.remove_link('sw2', 'sw3')
        self.topo.remove_link('sw4', 'sw3')
        path, cost = self.topo.shortest_path('sw1', 'sw3')
        self.assertIsNone(path)

    # ── Weighted paths ───────────────────────────────────────────────────────

    def test_weighted_shorter_path(self):
        """Give the sw4 path a much higher weight; Dijkstra should prefer sw2."""
        topo = TopologyManager()
        topo.add_link('sw1', 'sw2', weight=1.0)
        topo.add_link('sw2', 'sw3', weight=1.0)
        topo.add_link('sw1', 'sw4', weight=10.0)
        topo.add_link('sw4', 'sw3', weight=10.0)
        path, cost = topo.shortest_path('sw1', 'sw3')
        self.assertEqual(path, ['sw1', 'sw2', 'sw3'])
        self.assertAlmostEqual(cost, 2.0)

    # ── Snapshot & history ───────────────────────────────────────────────────

    def test_snapshot_keys(self):
        snap = self.topo.get_snapshot()
        self.assertIn('nodes', snap)
        self.assertIn('edges', snap)
        self.assertIn('sw1', snap['nodes'])

    def test_history_not_empty(self):
        hist = self.topo.get_history()
        self.assertGreater(len(hist), 0)

    def test_history_records_failure(self):
        self.topo.remove_node('sw2')
        events = [h['event'] for h in self.topo.get_history()]
        self.assertTrue(any('NODE_DOWN' in e for e in events))


class TestProtocolEncoding(unittest.TestCase):
    """Tests for message framing."""

    def test_encode_decode_roundtrip(self):
        from protocol import encode_message, _recv_exact
        import io, struct

        data = encode_message('HEARTBEAT', {'ts': 1234.5})
        # Parse manually
        length  = struct.unpack('>I', data[:4])[0]
        body    = data[4:4 + length]
        import json
        obj = json.loads(body.decode())
        self.assertEqual(obj['type'], 'HEARTBEAT')
        self.assertAlmostEqual(obj['payload']['ts'], 1234.5)

    def test_empty_payload(self):
        from protocol import encode_message
        import json, struct
        data   = encode_message('PING')
        length = struct.unpack('>I', data[:4])[0]
        body   = json.loads(data[4:4 + length])
        self.assertEqual(body['payload'], {})


if __name__ == '__main__':
    unittest.main(verbosity=2)
