"""
packet_sniffer.py
-----------------
Wraps Scapy's sniff() in a daemon thread so the GUI stays responsive.

Usage
-----
    sniffer = PacketSniffer(interface="eth0", rule_engine=engine)
    sniffer.start()          # launches daemon thread
    ...
    sniffer.stop()           # signals graceful shutdown
"""

import threading

try:
    from scapy.all import sniff, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class PacketSniffer:
    """
    Captures packets on a network interface and forwards them to the RuleEngine.

    Parameters
    ----------
    interface    : NIC name e.g. "eth0", "Wi-Fi", "\\Device\\NPF_{...}"
    rule_engine  : RuleEngine instance whose .analyse() is called per packet
    packet_count : optional cap (0 = unlimited)
    bpf_filter   : optional BPF filter string e.g. "tcp or udp or icmp"
    """

    def __init__(
        self,
        interface,
        rule_engine,
        packet_count = 0,
        bpf_filter   = "ip",
    ):
        self.interface    = interface
        self.rule_engine  = rule_engine
        self.packet_count = packet_count
        self.bpf_filter   = bpf_filter

        self._stop_event  = threading.Event()
        self._thread      = None
        self.packets_seen = 0

    # ── Public API ─────────────────────────────────────────────────────────────
    def start(self):
        """
        Start packet capture in a background daemon thread.
        Safe to call multiple times (does nothing if already running).
        """
        if self._thread and self._thread.is_alive():
            return

        if not SCAPY_AVAILABLE:
            raise RuntimeError(
                "Scapy is not installed. Run:  pip install scapy"
            )

        self._stop_event.clear()
        self._thread = threading.Thread(
            target  = self._capture_loop,
            daemon  = True,
            name    = "PacketSnifferThread",
        )
        self._thread.start()

    def stop(self):
        """Signal the sniffer thread to stop gracefully."""
        self._stop_event.set()

    def is_running(self):
        """Return True if the sniffer thread is alive."""
        return self._thread is not None and self._thread.is_alive()

    # ── Internal ───────────────────────────────────────────────────────────────
    def _capture_loop(self):
        """
        Runs inside the daemon thread.
        Calls Scapy's sniff(); stop_filter checks the threading Event.
        """
        sniff(
            iface       = self.interface,
            prn         = self._on_packet,
            filter      = self.bpf_filter,
            count       = self.packet_count,
            stop_filter = lambda _: self._stop_event.is_set(),
            store       = False,       # don't accumulate in memory
        )

    def _on_packet(self, packet):
        """
        Callback invoked by Scapy for every captured packet.
        Increments counter and delegates to the RuleEngine.
        """
        self.packets_seen += 1
        self.rule_engine.analyse(packet)

    # ── Utility ────────────────────────────────────────────────────────────────
    @staticmethod
    def list_interfaces():
        """
        Return a list of available interface names (requires Scapy).
        Useful for populating the GUI dropdown.
        """
        if not SCAPY_AVAILABLE:
            return []
        from scapy.arch import get_if_list
        return get_if_list()