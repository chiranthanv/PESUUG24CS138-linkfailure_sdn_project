"""
run_demo.py – Jackfruit Link Failure Detection & Recovery  (Task 14)
Full automated demonstration.

Topology
────────
   sw1 ──── sw2 ──── sw3  ← destination
    │                 │
    └──── sw4 ────────┘

Primary path  : sw1 → sw2 → sw3  (cost 2, via sw2)
Backup  path  : sw1 → sw4 → sw3  (cost 2, via sw4)

Demo sequence
─────────────
  0. Generate SSL/TLS certificates
  1. Start SDN controller
  2. Register all 4 switches  (sw1, sw2, sw3, sw4)
  3. Normal operation: send 4 packets  sw1 → sw3  via  sw2
  4. Inject failure: kill sw2 (stop heartbeats)
  5. Wait for controller to detect the heartbeat timeout
  6. Controller pushes new flow rules to sw1 and sw4
  7. Post-recovery: send 4 more packets  sw1 → sw3  via  sw4
  8. Print performance report and topology event log

Run with:
    python run_demo.py
"""

import threading
import time
import logging
import sys

from controller      import Controller
from switch_agent    import SwitchAgent
from client          import NetworkClient
from performance_eval import PerformanceMonitor
from ssl_utils       import generate_certificates
from config          import *

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)-8s %(message)s',
    datefmt='%H:%M:%S',
)
logger = logging.getLogger('DEMO')
# ─────────────────────────────────────────────────────────────────────────────

BANNER = r"""
╔══════════════════════════════════════════════════════════════════╗
║        JACKFRUIT – Link Failure Detection & Recovery            ║
║        Socket Programming Mini Project  ·  Task 14             ║
║                                                                  ║
║   Topology:  sw1 ─── sw2 ─── sw3 (dest)                        ║
║               │               │                                  ║
║               └──── sw4 ───── ┘                                  ║
║                                                                  ║
║   Primary: sw1→sw2→sw3   Backup: sw1→sw4→sw3                   ║
╚══════════════════════════════════════════════════════════════════╝
"""

def sep(title: str = '') -> None:
    w   = 66
    bar = '─' * w
    if title:
        pad = (w - len(title) - 2) // 2
        print(f"\n{'─'*pad} {title} {'─'*(w - pad - len(title) - 2)}")
    else:
        print(bar)


def main() -> None:
    print(BANNER)
    perf = PerformanceMonitor()

    # ─────────────────────────────────────────────────────────────
    sep("STEP 0 · SSL/TLS Certificate Setup")
    # ─────────────────────────────────────────────────────────────
    generate_certificates()
    logger.info("Certificates ready  (CA + server + client, mutual TLS)")

    # ─────────────────────────────────────────────────────────────
    sep("STEP 1 · Start SDN Controller")
    # ─────────────────────────────────────────────────────────────
    ctrl = Controller()
    threading.Thread(target=ctrl.start, daemon=True, name='controller').start()
    time.sleep(0.6)     # let the controller bind and start listening
    logger.info(f"Controller running on {CONTROLLER_HOST}:{CONTROLLER_PORT}")

    # ─────────────────────────────────────────────────────────────
    sep("STEP 2 · Register Switches with Controller")
    # ─────────────────────────────────────────────────────────────
    #
    #  sw1 (port 9001): neighbors sw2, sw4
    #  sw2 (port 9002): neighbors sw1, sw3   ← will be killed
    #  sw3 (port 9003): neighbors sw2, sw4   ← destination
    #  sw4 (port 9004): neighbors sw1, sw3   ← backup hop
    #
    switches = {
        'sw1': SwitchAgent('sw1', 9001, ['sw2', 'sw4']),
        'sw2': SwitchAgent('sw2', 9002, ['sw1', 'sw3']),
        'sw3': SwitchAgent('sw3', 9003, ['sw2', 'sw4']),
        'sw4': SwitchAgent('sw4', 9004, ['sw1', 'sw3']),
    }

    for sw_id, sw in switches.items():
        threading.Thread(target=sw.start, daemon=True, name=sw_id).start()
        time.sleep(0.35)    # stagger registrations to avoid port collisions

    time.sleep(1.2)         # let all flow rules propagate
    logger.info("All 4 switches registered and flow rules installed.")

    snap = ctrl.topology.get_snapshot()
    logger.info(f"  Active nodes : {sorted(snap['nodes'])}")
    logger.info(f"  Active links : "
                f"{sorted((e['u'], e['v']) for e in snap['edges'])}")

    # ─────────────────────────────────────────────────────────────
    sep("STEP 3 · Normal Operation  (sw1 → sw3 via sw2)")
    # ─────────────────────────────────────────────────────────────
    client = NetworkClient('client1')
    client.connect()
    time.sleep(0.2)

    for i in range(1, 5):
        route  = client.request_route('sw1', 'sw3')
        logger.info(f"  Route #{i}: {route.get('path')}  cost={route.get('cost')}")
        result = client.send_data(route, f"Packet #{i} [PRE-FAILURE]",
                                  post_failure=False)
        perf.record(PerformanceMonitor.EV_SEND_RESULT,
                    {**result, 'post_failure': False})
        time.sleep(0.4)

    # ─────────────────────────────────────────────────────────────
    sep("STEP 4 · Failure Injection  (killing sw2)")
    # ─────────────────────────────────────────────────────────────
    logger.warning(">>> Stopping sw2 – no more heartbeats <<<")
    perf.record(PerformanceMonitor.EV_FAILURE_INJECT, {'node': 'sw2'})
    t_inject = time.perf_counter()
    switches['sw2'].stop()

    # ─────────────────────────────────────────────────────────────
    sep("STEP 5 · Failure Detection  (heartbeat watchdog)")
    # ─────────────────────────────────────────────────────────────
    logger.info(f"Waiting up to {HEARTBEAT_TIMEOUT + 3}s for detection …")
    detected = False
    for _ in range(HEARTBEAT_TIMEOUT + 4):
        time.sleep(1)
        if 'sw2' not in ctrl._switches:
            t_detect = time.perf_counter()
            elapsed  = round(t_detect - t_inject, 2)
            logger.error(f"FAILURE DETECTED  sw2  (elapsed: {elapsed}s)")
            perf.record(PerformanceMonitor.EV_FAILURE_DETECT,
                        {'node': 'sw2', 'elapsed_s': elapsed})
            detected = True
            break

    if not detected:
        logger.error("Timeout waiting for failure detection – demo continuing anyway")

    # ─────────────────────────────────────────────────────────────
    sep("STEP 6 · Automatic Recovery  (new flow rules)")
    # ─────────────────────────────────────────────────────────────
    time.sleep(1.5)     # let flow-rule push propagate

    perf.record(PerformanceMonitor.EV_RECOVERY_DONE, {'node': 'sw2'})
    t_recover = time.perf_counter()

    logger.info("Flow rules on sw1 after recovery:")
    for dst, rule in switches['sw1'].flow_rules.items():
        logger.info(
            f"  dst={dst:6s} → next_hop={rule['next_hop']:6s} "
            f"port={rule['data_port']}  cost={rule['cost']:.1f}"
        )
    logger.info("Flow rules on sw4 after recovery:")
    for dst, rule in switches['sw4'].flow_rules.items():
        logger.info(
            f"  dst={dst:6s} → next_hop={rule['next_hop']:6s} "
            f"port={rule['data_port']}  cost={rule['cost']:.1f}"
        )

    # ─────────────────────────────────────────────────────────────
    sep("STEP 7 · Post-Recovery  (sw1 → sw3 via sw4)")
    # ─────────────────────────────────────────────────────────────
    for i in range(1, 5):
        route  = client.request_route('sw1', 'sw3')
        logger.info(f"  Route #{i}: {route.get('path')}  cost={route.get('cost')}")
        result = client.send_data(route, f"Packet #{i} [POST-RECOVERY]",
                                  post_failure=True)
        perf.record(PerformanceMonitor.EV_SEND_RESULT,
                    {**result, 'post_failure': True})
        time.sleep(0.4)

    client.disconnect()

    # ─────────────────────────────────────────────────────────────
    sep("STEP 8 · Performance Report")
    # ─────────────────────────────────────────────────────────────
    perf.print_report()

    # ─────────────────────────────────────────────────────────────
    sep("STEP 9 · Topology Event Log")
    # ─────────────────────────────────────────────────────────────
    print()
    for ev in ctrl.topology.get_history():
        print(f"  [{ev['timestamp']}]  {ev['event']}")

    # ─────────────────────────────────────────────────────────────
    sep("Controller Statistics")
    # ─────────────────────────────────────────────────────────────
    m = ctrl.get_metrics()
    print(f"  Failures detected  : {m['failures_detected']}")
    print(f"  Recoveries         : {m['recoveries']}")
    print(f"  Routes computed    : {m['routes_computed']}")
    print(f"  Flow-rule pushes   : {m['flow_pushes']}")
    print(f"  Messages processed : {m['messages_in']}")

    sep("Client Send Summary")
    for k, v in client.get_summary().items():
        print(f"  {k:<30s}: {v}")

    sep("DEMO COMPLETE ✔")
    logger.info("Jackfruit Task 14 demo finished successfully.")


if __name__ == '__main__':
    main()
