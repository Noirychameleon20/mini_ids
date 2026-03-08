"""
ids_engine.py
-------------
Core detection engine for the Mini IDS.

Detection rules implemented:
    1. Port Scan   – one source IP contacts N+ distinct destination ports
                     within a configurable time window.
    2. SYN Flood   – one source IP sends M+ TCP SYN packets without completing
                     the handshake (no ACK) within the time window.
    3. ICMP Sweep  – one source IP sends ICMP Echo Requests to K+ distinct
                     destination IPs within the time window.

All counters use the custom HashMap; no built-in dict is used.
"""

import time
import threading

from custom_hashmap import CustomHashMap
from alert_manager   import AlertManager, Severity


# ── Rule Engine ────────────────────────────────────────────────────────────────
class RuleEngine:
    """
    Analyses captured packets against configurable detection thresholds.

    Parameters
    ----------
    alert_manager     : AlertManager instance
    port_scan_thresh  : unique ports per src before PORT_SCAN fires
    syn_flood_thresh  : SYN count per src before SYN_FLOOD fires
    icmp_sweep_thresh : unique dst IPs per src before ICMP_SWEEP fires
    window            : rolling time window in seconds
    """

    def __init__(
        self,
        alert_manager,
        port_scan_thresh  = 15,
        syn_flood_thresh  = 50,
        icmp_sweep_thresh = 10,
        window            = 2,
    ):
        self.alert_manager     = alert_manager
        self.port_thresh       = port_scan_thresh
        self.syn_thresh        = syn_flood_thresh
        self.icmp_thresh       = icmp_sweep_thresh
        self.window            = window

        # Custom HashMaps: key=src_ip, value=set/list with timestamps
        self._port_map  = CustomHashMap()   # {src_ip: [(port, ts), ...]}
        self._syn_map   = CustomHashMap()   # {src_ip: [ts, ts, ...]}
        self._icmp_map  = CustomHashMap()   # {src_ip: [(dst_ip, ts), ...]}

        # Track already-fired alerts to avoid spam
        self._fired_port  = CustomHashMap()
        self._fired_syn   = CustomHashMap()
        self._fired_icmp  = CustomHashMap()

        self._lock = threading.Lock()

    # ── Entry point ────────────────────────────────────────────────────────────
    def analyse(self, packet):
        """
        Main callback invoked for every captured packet.
        Returns a list of Alert objects raised (empty list if none).
        """
        alerts = []

        try:
            # Require an IP layer
            if not packet.haslayer("IP"):
                return alerts

            src_ip = packet["IP"].src
            dst_ip = packet["IP"].dst
            now    = time.time()

            # TCP-based checks
            if packet.haslayer("TCP"):
                tcp      = packet["TCP"]
                dst_port = tcp.dport
                flags    = tcp.flags

                alert = self._check_port_scan(src_ip, dst_port, now)
                if alert:
                    alerts.append(alert)

                alert = self._check_syn_flood(src_ip, flags, now)
                if alert:
                    alerts.append(alert)

            # ICMP-based checks
            if packet.haslayer("ICMP"):
                icmp_type = packet["ICMP"].type
                if icmp_type == 8:   # Echo Request
                    alert = self._check_icmp_sweep(src_ip, dst_ip, now)
                    if alert:
                        alerts.append(alert)

        except Exception:
            pass   # silently ignore malformed packets

        return alerts

    # ── Detection methods ──────────────────────────────────────────────────────
    def _check_port_scan(self, src_ip, dst_port, now):
        """
        Detect port scanning: one source hitting too many distinct ports.

        Returns an Alert or None.
        """
        with self._lock:
            entries = self._port_map.get(src_ip, [])
            # Prune entries outside the time window
            entries = [(p, t) for p, t in entries if now - t <= self.window]
            # Add current port
            entries.append((dst_port, now))
            self._port_map.set(src_ip, entries)

            unique_ports = len(set(p for p, _ in entries))

            if unique_ports >= self.port_thresh:
                if not self._fired_port.get(src_ip, False):
                    self._fired_port.set(src_ip, True)
                    return self.alert_manager.trigger(
                        threat_type = "PORT_SCAN",
                        src_ip      = src_ip,
                        detail      = f"ports={unique_ports} in {self.window}s",
                        severity    = Severity.HIGH,
                    )
            else:
                # Reset fire flag once traffic calms down
                self._fired_port.set(src_ip, False)

        return None

    def _check_syn_flood(self, src_ip, flags, now):
        """
        Detect SYN flood: excessive SYN packets from one source.

        Returns an Alert or None.
        """
        # flags is a Scapy FlagValue; check for SYN-only (0x02)
        if not (flags & 0x02 and not flags & 0x10):   # SYN set, ACK not set
            return None

        with self._lock:
            entries = self._syn_map.get(src_ip, [])
            entries = [t for t in entries if now - t <= self.window]
            entries.append(now)
            self._syn_map.set(src_ip, entries)

            if len(entries) >= self.syn_thresh:
                if not self._fired_syn.get(src_ip, False):
                    self._fired_syn.set(src_ip, True)
                    return self.alert_manager.trigger(
                        threat_type = "SYN_FLOOD",
                        src_ip      = src_ip,
                        detail      = f"count={len(entries)} in {self.window}s",
                        severity    = Severity.CRITICAL,
                    )
            else:
                self._fired_syn.set(src_ip, False)

        return None

    def _check_icmp_sweep(self, src_ip, dst_ip, now):
        """
        Detect ICMP ping sweep: pinging many distinct hosts.

        Returns an Alert or None.
        """
        with self._lock:
            entries = self._icmp_map.get(src_ip, [])
            entries = [(ip, t) for ip, t in entries if now - t <= self.window]
            entries.append((dst_ip, now))
            self._icmp_map.set(src_ip, entries)

            unique_hosts = len(set(ip for ip, _ in entries))

            if unique_hosts >= self.icmp_thresh:
                if not self._fired_icmp.get(src_ip, False):
                    self._fired_icmp.set(src_ip, True)
                    return self.alert_manager.trigger(
                        threat_type = "ICMP_SWEEP",
                        src_ip      = src_ip,
                        detail      = f"hosts={unique_hosts} in {self.window}s",
                        severity    = Severity.MEDIUM,
                    )
            else:
                self._fired_icmp.set(src_ip, False)

        return None

    def reset(self):
        """Clear all counters and fired flags."""
        with self._lock:
            self._port_map  = CustomHashMap()
            self._syn_map   = CustomHashMap()
            self._icmp_map  = CustomHashMap()
            self._fired_port  = CustomHashMap()
            self._fired_syn   = CustomHashMap()
            self._fired_icmp  = CustomHashMap()