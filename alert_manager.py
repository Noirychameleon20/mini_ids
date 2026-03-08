"""
alert_manager.py
----------------
Manages alert creation, storage (custom linked list), and persistence (log file).
Optionally calls a GUI callback to update the interface in real time.
"""

import logging
import threading
from datetime import datetime

from custom_linkedlist import CustomLinkedList


# ── Severity levels ────────────────────────────────────────────────────────────
class Severity:
    INFO     = "INFO"
    MEDIUM   = "MEDIUM"
    HIGH     = "HIGH"
    CRITICAL = "CRITICAL"


# ── Alert data class ───────────────────────────────────────────────────────────
class Alert:
    """Represents a single detection event."""

    def __init__(self, threat_type, src_ip, detail, severity):
        self.timestamp   = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.threat_type = threat_type
        self.src_ip      = src_ip
        self.detail      = detail
        self.severity    = severity

    def __str__(self):
        return (
            f"[{self.timestamp}] {self.severity:<8} | "
            f"{self.threat_type:<14} | src={self.src_ip} | {self.detail}"
        )


# ── Alert Manager ──────────────────────────────────────────────────────────────
class AlertManager:
    """
    Stores alerts in a custom linked list and writes them to a log file.

    Parameters
    ----------
    log_path     : path to the persistent alert log file
    gui_callback : optional callable(alert) invoked on each new alert
    """

    def __init__(self, log_path="alerts.log", gui_callback=None):
        self._alerts      = CustomLinkedList()
        self._lock        = threading.Lock()
        self.gui_callback = gui_callback

        # File logger
        logging.basicConfig(
            filename=log_path,
            filemode="a",
            level=logging.INFO,
            format="%(message)s",
        )
        self._logger = logging.getLogger("AlertManager")

    # ── Public API ─────────────────────────────────────────────────────────────
    def trigger(self, threat_type, src_ip, detail, severity=Severity.HIGH):
        """
        Create an Alert, store it, log it, and notify the GUI.

        Parameters
        ----------
        threat_type : str  e.g. "PORT_SCAN", "SYN_FLOOD", "ICMP_SWEEP"
        src_ip      : str  source IP that triggered the alert
        detail      : str  human-readable detail string
        severity    : str  one of the Severity constants
        """
        alert = Alert(threat_type, src_ip, detail, severity)

        with self._lock:
            self._alerts.prepend(alert)   # O(1) — newest first
            self._logger.info(str(alert))

        if self.gui_callback:
            self.gui_callback(alert)

        return alert

    def get_all(self):
        """Return all alerts as a Python list (newest first)."""
        with self._lock:
            return self._alerts.to_list()

    def clear(self):
        """Clear the in-memory alert list (does not truncate the log file)."""
        with self._lock:
            self._alerts.clear()

    def count(self):
        """Return the total number of stored alerts."""
        with self._lock:
            return len(self._alerts)