"""
performance_eval.py – Jackfruit Link Failure Detection & Recovery

Performance Evaluation Module

Collects timestamped events during a demo run and computes:

  ┌─────────────────────────────────────────────────────────────────┐
  │  Metric                        Description                      │
  ├─────────────────────────────────────────────────────────────────┤
  │  Failure Detection Time (s)    Elapsed from failure injection   │
  │                                to controller declaring node dead │
  │  Recovery Time (s)             Elapsed from detection to flow-  │
  │                                rules being pushed to survivors   │
  │  Total Convergence Time (s)    Detection + Recovery combined    │
  │  Pre-failure Latency (ms)      RTT for packets on primary path  │
  │  Post-recovery Latency (ms)    RTT for packets on backup path   │
  │  Packet Delivery Ratio (%)     Successful delivers / total sent │
  │  Throughput (msg/s)            Control-plane message rate       │
  └─────────────────────────────────────────────────────────────────┘
"""

import time
import threading
import statistics
import logging
from typing import List, Dict, Any

logger = logging.getLogger(__name__)


class PerformanceMonitor:
    """
    Lightweight event recorder + metrics calculator.

    Call record(event_type, data) throughout the demo, then
    call compute() / print_report() at the end.
    """

    # Recognised event types
    EV_FAILURE_INJECT  = 'FAILURE_INJECT'   # failure is deliberately triggered
    EV_FAILURE_DETECT  = 'FAILURE_DETECTED' # controller notices node is dead
    EV_RECOVERY_DONE   = 'RECOVERY_COMPLETE'# flow rules pushed to survivors
    EV_SEND_RESULT     = 'SEND_RESULT'      # result of one send_data() call
    EV_CTRL_MSG        = 'CTRL_MSG'         # a control-plane message processed

    def __init__(self):
        self._lock   = threading.Lock()
        self._events: List[Dict[str, Any]] = []
        self._t0     = time.perf_counter()   # wall-clock reference

    # ── Event ingestion ──────────────────────────────────────────────────────

    def record(self, event_type: str, data: dict = None) -> None:
        with self._lock:
            self._events.append({
                'type'     : event_type,
                'rel_time' : round(time.perf_counter() - self._t0, 4),
                'wall'     : time.time(),
                'data'     : data or {},
            })

    # ── Metrics computation ──────────────────────────────────────────────────

    def compute(self) -> dict:
        with self._lock:
            events = list(self._events)

        def _by_type(t):
            return [e for e in events if e['type'] == t]

        def _stats(values: list) -> dict:
            if not values:
                return {'n': 0, 'mean': 0, 'min': 0, 'max': 0, 'stdev': 0}
            return {
                'n'    : len(values),
                'mean' : round(statistics.mean(values), 4),
                'min'  : round(min(values), 4),
                'max'  : round(max(values), 4),
                'stdev': round(statistics.stdev(values) if len(values) > 1 else 0, 4),
            }

        # ── Detection & recovery times ───────────────────────────────────
        inject_map   = {e['data'].get('node'): e['rel_time']
                        for e in _by_type(self.EV_FAILURE_INJECT)}
        detect_map   = {e['data'].get('node'): e['rel_time']
                        for e in _by_type(self.EV_FAILURE_DETECT)}
        recover_map  = {e['data'].get('node'): e['rel_time']
                        for e in _by_type(self.EV_RECOVERY_DONE)}

        det_deltas  = [detect_map[n]  - inject_map[n]
                       for n in inject_map  if n in detect_map]
        rec_deltas  = [recover_map[n] - detect_map[n]
                       for n in detect_map  if n in recover_map]
        conv_deltas = [detect_map.get(n, 0) + (recover_map.get(n, 0) - detect_map.get(n, 0))
                       - inject_map[n]
                       for n in inject_map if n in recover_map]

        # ── Packet latencies ─────────────────────────────────────────────
        sends     = _by_type(self.EV_SEND_RESULT)
        pre_lats  = [e['data']['latency_ms'] for e in sends
                     if not e['data'].get('post_failure')
                     and e['data'].get('latency_ms', -1) > 0]
        post_lats = [e['data']['latency_ms'] for e in sends
                     if e['data'].get('post_failure')
                     and e['data'].get('latency_ms', -1) > 0]

        # ── Delivery ratio ───────────────────────────────────────────────
        total_sends = len(sends)
        ok_sends    = sum(
            1 for e in sends
            if e['data'].get('status') not in ('error', 'dropped', 'no_route')
        )
        pdr = round(ok_sends / total_sends * 100, 2) if total_sends else 0

        # ── Control-plane throughput ─────────────────────────────────────
        ctrl_msgs  = _by_type(self.EV_CTRL_MSG)
        total_secs = max(
            (events[-1]['rel_time'] - events[0]['rel_time']) if len(events) > 1 else 1,
            0.001,
        )
        throughput = round(len(ctrl_msgs) / total_secs, 2)

        return {
            'failure_detection_time_s': _stats(det_deltas),
            'recovery_time_s':          _stats(rec_deltas),
            'total_convergence_time_s': _stats(conv_deltas),
            'pre_failure_latency_ms':   _stats(pre_lats),
            'post_recovery_latency_ms': _stats(post_lats),
            'packet_delivery_ratio_pct': pdr,
            'total_sends':              total_sends,
            'successful_sends':         ok_sends,
            'failures_injected':        len(inject_map),
            'ctrl_throughput_msg_s':    throughput,
        }

    # ── Report printer ───────────────────────────────────────────────────────

    def print_report(self) -> None:
        m   = self.compute()
        bar = '═' * 64

        def row(label, val):
            if isinstance(val, dict) and 'mean' in val:
                print(f"  {label}:")
                print(
                    f"    n={val['n']}   mean={val['mean']}   "
                    f"min={val['min']}   max={val['max']}   "
                    f"stdev={val['stdev']}"
                )
            else:
                print(f"  {label:<40s}: {val}")

        print(f"\n{bar}")
        print("              PERFORMANCE EVALUATION REPORT")
        print(f"              Socket Programming – Jackfruit (Task 14)")
        print(bar)
        row("Failure Detection Time (s)",      m['failure_detection_time_s'])
        row("Recovery Time (s)",               m['recovery_time_s'])
        row("Total Convergence Time (s)",       m['total_convergence_time_s'])
        print()
        row("Pre-Failure Latency (ms)",         m['pre_failure_latency_ms'])
        row("Post-Recovery Latency (ms)",       m['post_recovery_latency_ms'])
        print()
        row("Packet Delivery Ratio (%)",        m['packet_delivery_ratio_pct'])
        row("Total Sends",                      m['total_sends'])
        row("Successful Sends",                 m['successful_sends'])
        row("Failures Injected",                m['failures_injected'])
        row("Control Throughput (msg/s)",       m['ctrl_throughput_msg_s'])
        print(bar)
