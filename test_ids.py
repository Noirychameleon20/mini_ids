"""
test_ids.py
-----------
Unit tests for the Mini IDS components.

Run with:
    python -m pytest test_ids.py -v
    # or
    python -m unittest test_ids -v

Covers:
    - CustomHashMap  (4 tests)
    - CustomLinkedList (3 tests)
    - AlertManager    (2 tests)
    - RuleEngine      (5 tests)
"""

import sys
import os
import time
import unittest

# Allow imports from the project folder when running tests from any directory
sys.path.insert(0, os.path.dirname(__file__))

from custom_hashmap    import CustomHashMap
from custom_linkedlist import CustomLinkedList
from alert_manager     import AlertManager, Severity


# ══════════════════════════════════════════════════════════════════════════════
# 1. CustomHashMap Tests
# ══════════════════════════════════════════════════════════════════════════════
class TestCustomHashMap(unittest.TestCase):
    """Tests for the user-defined HashMap (set, get, delete, collision)."""

    def setUp(self):
        self.hm = CustomHashMap(capacity=8)   # small capacity forces collisions

    def test_set_and_get(self):
        """Values stored with set() are retrievable with get()."""
        self.hm.set("alpha", 1)
        self.hm.set("beta",  2)
        self.assertEqual(self.hm.get("alpha"), 1)
        self.assertEqual(self.hm.get("beta"),  2)

    def test_update_existing_key(self):
        """Setting an existing key updates its value rather than adding a duplicate."""
        self.hm.set("key", 10)
        self.hm.set("key", 99)
        self.assertEqual(self.hm.get("key"), 99)
        self.assertEqual(len(self.hm), 1)

    def test_get_missing_key_returns_default(self):
        """get() returns the supplied default for unknown keys."""
        self.assertIsNone(self.hm.get("missing"))
        self.assertEqual(self.hm.get("missing", "fallback"), "fallback")

    def test_delete_key(self):
        """Deleted keys are no longer accessible."""
        self.hm.set("x", 42)
        self.assertTrue(self.hm.delete("x"))
        self.assertIsNone(self.hm.get("x"))
        self.assertEqual(len(self.hm), 0)

    def test_collision_handling(self):
        """Multiple keys in the same bucket are all stored and retrievable."""
        # Fill with many keys to force collisions in the 8-bucket map
        for i in range(32):
            self.hm.set(f"ip_10.0.0.{i}", i)
        for i in range(32):
            self.assertEqual(self.hm.get(f"ip_10.0.0.{i}"), i)


# ══════════════════════════════════════════════════════════════════════════════
# 2. CustomLinkedList Tests
# ══════════════════════════════════════════════════════════════════════════════
class TestCustomLinkedList(unittest.TestCase):
    """Tests for the user-defined singly linked list."""

    def setUp(self):
        self.ll = CustomLinkedList()

    def test_prepend_order(self):
        """prepend() inserts at the head; newest item is first in to_list()."""
        self.ll.prepend("a")
        self.ll.prepend("b")
        self.ll.prepend("c")
        self.assertEqual(self.ll.to_list(), ["c", "b", "a"])

    def test_append_order(self):
        """append() inserts at the tail; items appear in insertion order."""
        self.ll.append(1)
        self.ll.append(2)
        self.ll.append(3)
        self.assertEqual(self.ll.to_list(), [1, 2, 3])

    def test_len_and_clear(self):
        """len() reflects the number of nodes; clear() resets to zero."""
        for i in range(5):
            self.ll.prepend(i)
        self.assertEqual(len(self.ll), 5)
        self.ll.clear()
        self.assertEqual(len(self.ll), 0)
        self.assertEqual(self.ll.to_list(), [])


# ══════════════════════════════════════════════════════════════════════════════
# 3. AlertManager Tests
# ══════════════════════════════════════════════════════════════════════════════
class TestAlertManager(unittest.TestCase):
    """Tests for the AlertManager (trigger, count, clear, callback)."""

    def setUp(self):
        # Use a temp log file so we don't pollute the real log
        self.log_path = "/tmp/test_alerts.log"
        self.received = []
        self.mgr = AlertManager(
            log_path     = self.log_path,
            gui_callback = self.received.append,
        )

    def test_trigger_creates_alert(self):
        """trigger() stores an alert and increments the count."""
        self.mgr.trigger("PORT_SCAN", "10.0.0.1", "ports=20", Severity.HIGH)
        self.assertEqual(self.mgr.count(), 1)

    def test_callback_is_invoked(self):
        """trigger() calls the gui_callback with the Alert object."""
        self.mgr.trigger("SYN_FLOOD", "10.0.0.2", "count=55", Severity.CRITICAL)
        self.assertEqual(len(self.received), 1)
        self.assertEqual(self.received[0].threat_type, "SYN_FLOOD")
        self.assertEqual(self.received[0].severity,    Severity.CRITICAL)

    def test_clear_resets_count(self):
        """clear() empties the in-memory alert list."""
        self.mgr.trigger("ICMP_SWEEP", "10.0.0.3", "hosts=12", Severity.MEDIUM)
        self.mgr.clear()
        self.assertEqual(self.mgr.count(), 0)


# ══════════════════════════════════════════════════════════════════════════════
# 4. RuleEngine Tests  (no Scapy needed – uses mock packets)
# ══════════════════════════════════════════════════════════════════════════════
class MockPacket:
    """
    Lightweight stand-in for a Scapy packet used in unit tests.
    Avoids the need for Scapy or root privileges during testing.
    """

    def __init__(self, src_ip, dst_ip="192.168.1.1",
                 proto="TCP", dst_port=80, flags=0x02, icmp_type=None):
        self._src_ip    = src_ip
        self._dst_ip    = dst_ip
        self._proto     = proto
        self._dst_port  = dst_port
        self._flags     = flags
        self._icmp_type = icmp_type

    def haslayer(self, layer):
        if layer == "IP":
            return True
        if layer == "TCP":
            return self._proto == "TCP"
        if layer == "UDP":
            return self._proto == "UDP"
        if layer == "ICMP":
            return self._proto == "ICMP"
        return False

    def __getitem__(self, layer):
        class _IP:
            src = self._src_ip
            dst = self._dst_ip

        class _TCP:
            dport = self._dst_port
            flags = self._flags

        class _ICMP:
            type = self._icmp_type

        if layer == "IP":
            obj = _IP(); obj.src = self._src_ip; obj.dst = self._dst_ip
            return obj
        if layer in ("TCP", "UDP"):
            obj = _TCP(); obj.dport = self._dst_port; obj.flags = self._flags
            return obj
        if layer == "ICMP":
            obj = _ICMP(); obj.type = self._icmp_type
            return obj
        raise KeyError(layer)


class TestRuleEngine(unittest.TestCase):
    """
    Tests for RuleEngine detection logic.
    Uses MockPacket so Scapy and admin privileges are NOT required.
    """

    def _make_engine(self, port_thresh=5, syn_thresh=5, icmp_thresh=5, window=10):
        """Helper: build an engine with a generous window for deterministic tests."""
        mgr = AlertManager(log_path="/tmp/engine_test.log")
        from ids_engine import RuleEngine
        return RuleEngine(
            alert_manager     = mgr,
            port_scan_thresh  = port_thresh,
            syn_flood_thresh  = syn_thresh,
            icmp_sweep_thresh = icmp_thresh,
            window            = window,
        )

    def test_no_alert_below_port_threshold(self):
        """Fewer unique ports than the threshold must NOT trigger a PORT_SCAN alert."""
        engine = self._make_engine(port_thresh=5)
        for port in range(4):   # 4 < threshold of 5
            alerts = engine.analyse(MockPacket("10.0.0.1", dst_port=port, flags=0x00))
        self.assertEqual(engine.alert_manager.count(), 0)

    def test_alert_fires_above_port_threshold(self):
        """Reaching the port threshold MUST trigger exactly one PORT_SCAN alert."""
        engine = self._make_engine(port_thresh=5)
        for port in range(6):   # 6 >= threshold of 5
            engine.analyse(MockPacket("10.0.0.10", dst_port=port, flags=0x00))
        self.assertGreaterEqual(engine.alert_manager.count(), 1)
        alert = engine.alert_manager.get_all()[0]
        self.assertEqual(alert.threat_type, "PORT_SCAN")
        self.assertEqual(alert.src_ip,      "10.0.0.10")

    def test_no_duplicate_alerts_same_ip(self):
        """Once a PORT_SCAN fires for an IP, subsequent packets don't spam more alerts."""
        engine = self._make_engine(port_thresh=5)
        for port in range(30):
            engine.analyse(MockPacket("10.0.0.20", dst_port=port, flags=0x00))
        self.assertEqual(engine.alert_manager.count(), 1)

    def test_syn_flood_alert(self):
        """Enough SYN-only packets from one IP triggers a SYN_FLOOD alert."""
        engine = self._make_engine(syn_thresh=5)
        for _ in range(6):   # 6 >= threshold of 5; flags=0x02 = SYN only
            engine.analyse(MockPacket("10.0.0.30", dst_port=80, flags=0x02))
        alerts = engine.alert_manager.get_all()
        self.assertTrue(any(a.threat_type == "SYN_FLOOD" for a in alerts))

    def test_icmp_sweep_alert(self):
        """Pinging enough distinct destination IPs triggers an ICMP_SWEEP alert."""
        engine = self._make_engine(icmp_thresh=5)
        for host_num in range(6):
            pkt = MockPacket(
                src_ip    = "10.0.0.40",
                dst_ip    = f"192.168.1.{host_num}",
                proto     = "ICMP",
                icmp_type = 8,    # Echo Request
            )
            engine.analyse(pkt)
        alerts = engine.alert_manager.get_all()
        self.assertTrue(any(a.threat_type == "ICMP_SWEEP" for a in alerts))


# ── Runner ────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    unittest.main(verbosity=2)