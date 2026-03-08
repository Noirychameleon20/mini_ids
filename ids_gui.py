"""
ids_gui.py
----------
Tkinter-based GUI for the Mini Intrusion Detection System.

Layout
------
┌─────────────────────────────────────────────┐
│              Mini IDS  v1.0                 │
├──────────────┬──────────────────────────────┤
│ Config Panel │  Live Alerts Table           │
│  Interface   │                              │
│  Thresholds  │                              │
│  [Start]     │                              │
│  [Stop]      │                              │
│  [Clear]     │                              │
├──────────────┴──────────────────────────────┤
│  Status bar  │  Packet counter              │
└─────────────────────────────────────────────┘

Run with:
    python ids_gui.py
    (requires administrator / root privileges for packet capture)
"""

import tkinter as tk
from tkinter import ttk, messagebox
import threading

from alert_manager  import AlertManager, Severity
from ids_engine     import RuleEngine
from packet_sniffer import PacketSniffer, SCAPY_AVAILABLE

# ── Colour palette ─────────────────────────────────────────────────────────────
BG_DARK    = "#1e1e2e"
BG_PANEL   = "#2a2a3e"
BG_TABLE   = "#12121c"
FG_WHITE   = "#cdd6f4"
FG_MUTED   = "#7f849c"
ACCENT     = "#89b4fa"
BTN_START  = "#a6e3a1"
BTN_STOP   = "#f38ba8"
BTN_CLEAR  = "#fab387"

SEV_COLORS = {
    Severity.INFO:     "#a6e3a1",
    Severity.MEDIUM:   "#f9e2af",
    Severity.HIGH:     "#fab387",
    Severity.CRITICAL: "#f38ba8",
}


class IDSApp(tk.Tk):
    """Main application window."""

    VERSION = "1.0"

    def __init__(self):
        super().__init__()
        self.title(f"Mini Intrusion Detection System  v{self.VERSION}")
        self.geometry("1100x680")
        self.configure(bg=BG_DARK)
        self.resizable(True, True)
        self.minsize(800, 500)

        # ── Core components (wired together after GUI is built) ────────────────
        self._alert_manager = None
        self._rule_engine   = None
        self._sniffer       = None

        self._build_ui()
        self._wire_components()

        # Periodic GUI refresh
        self._refresh_interval_ms = 500
        self._schedule_refresh()

        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ══════════════════════════════════════════════════════════════════════════
    # UI construction
    # ══════════════════════════════════════════════════════════════════════════
    def _build_ui(self):
        # ── Title bar ──────────────────────────────────────────────────────────
        title_frame = tk.Frame(self, bg=BG_DARK, pady=8)
        title_frame.pack(fill="x")
        tk.Label(
            title_frame,
            text   = "🛡  Mini Intrusion Detection System",
            font   = ("Segoe UI", 16, "bold"),
            bg     = BG_DARK,
            fg     = ACCENT,
        ).pack(side="left", padx=20)

        self._lbl_status = tk.Label(
            title_frame,
            text   = "● IDLE",
            font   = ("Segoe UI", 11),
            bg     = BG_DARK,
            fg     = FG_MUTED,
        )
        self._lbl_status.pack(side="right", padx=20)

        ttk.Separator(self, orient="horizontal").pack(fill="x")

        # ── Main body: config panel (left) + alert table (right) ──────────────
        body = tk.Frame(self, bg=BG_DARK)
        body.pack(fill="both", expand=True, padx=10, pady=8)

        self._build_config_panel(body)
        self._build_alert_table(body)

        # ── Status bar ─────────────────────────────────────────────────────────
        self._build_status_bar()

    # ── Config panel ───────────────────────────────────────────────────────────
    def _build_config_panel(self, parent):
        panel = tk.Frame(parent, bg=BG_PANEL, bd=0, relief="flat", width=240)
        panel.pack(side="left", fill="y", padx=(0, 8))
        panel.pack_propagate(False)

        def section(text):
            tk.Label(
                panel, text=text,
                font=("Segoe UI", 10, "bold"),
                bg=BG_PANEL, fg=ACCENT, anchor="w",
            ).pack(fill="x", padx=12, pady=(14, 2))

        def labeled_entry(label_text, default, var_holder, width=8):
            row = tk.Frame(panel, bg=BG_PANEL)
            row.pack(fill="x", padx=12, pady=2)
            tk.Label(
                row, text=label_text, width=20, anchor="w",
                bg=BG_PANEL, fg=FG_WHITE, font=("Segoe UI", 9),
            ).pack(side="left")
            var = tk.StringVar(value=str(default))
            var_holder.append(var)
            tk.Entry(
                row, textvariable=var, width=width,
                bg="#313244", fg=FG_WHITE, insertbackground=FG_WHITE,
                relief="flat", font=("Consolas", 9),
            ).pack(side="left")

        # Interface
        section("Network Interface")
        iface_row = tk.Frame(panel, bg=BG_PANEL)
        iface_row.pack(fill="x", padx=12, pady=2)
        tk.Label(iface_row, text="Interface:", width=12, anchor="w",
                 bg=BG_PANEL, fg=FG_WHITE, font=("Segoe UI", 9)).pack(side="left")

        self._iface_var = tk.StringVar(value="eth0")
        iface_combo = ttk.Combobox(
            iface_row, textvariable=self._iface_var, width=14,
            font=("Consolas", 9),
        )
        if SCAPY_AVAILABLE:
            iface_combo["values"] = PacketSniffer.list_interfaces()
        iface_combo.pack(side="left")

        # Thresholds
        section("Detection Thresholds")
        self._port_thresh_var  = []
        self._syn_thresh_var   = []
        self._icmp_thresh_var  = []
        self._window_var       = []

        labeled_entry("Port Scan (ports):",  15, self._port_thresh_var)
        labeled_entry("SYN Flood (pkts):",   50, self._syn_thresh_var)
        labeled_entry("ICMP Sweep (hosts):", 10, self._icmp_thresh_var)
        labeled_entry("Time Window (sec):",   2, self._window_var)

        # BPF filter
        section("Packet Filter (BPF)")
        self._bpf_var = tk.StringVar(value="ip")
        tk.Entry(
            panel, textvariable=self._bpf_var,
            bg="#313244", fg=FG_WHITE, insertbackground=FG_WHITE,
            relief="flat", font=("Consolas", 9),
        ).pack(fill="x", padx=12, pady=2)

        # Buttons
        section("Controls")
        btn_cfg = dict(bd=0, relief="flat", font=("Segoe UI", 10, "bold"),
                       cursor="hand2", pady=6)

        self._btn_start = tk.Button(
            panel, text="▶  Start Monitoring",
            bg=BTN_START, fg="#1e1e2e",
            command=self._start_monitoring,
            **btn_cfg,
        )
        self._btn_start.pack(fill="x", padx=12, pady=(4, 2))

        self._btn_stop = tk.Button(
            panel, text="■  Stop Monitoring",
            bg=BTN_STOP, fg="#1e1e2e",
            command=self._stop_monitoring,
            state="disabled",
            **btn_cfg,
        )
        self._btn_stop.pack(fill="x", padx=12, pady=2)

        tk.Button(
            panel, text="🗑  Clear Alerts",
            bg=BTN_CLEAR, fg="#1e1e2e",
            command=self._clear_alerts,
            **btn_cfg,
        ).pack(fill="x", padx=12, pady=2)

        tk.Button(
            panel, text="ℹ  About",
            bg="#585b70", fg=FG_WHITE,
            command=self._show_about,
            **btn_cfg,
        ).pack(fill="x", padx=12, pady=(8, 4))

    # ── Alert table ────────────────────────────────────────────────────────────
    def _build_alert_table(self, parent):
        right = tk.Frame(parent, bg=BG_DARK)
        right.pack(side="left", fill="both", expand=True)

        # Summary counters row
        counters = tk.Frame(right, bg=BG_DARK)
        counters.pack(fill="x", pady=(0, 6))

        self._counter_labels = {}
        for sev, color in SEV_COLORS.items():
            f = tk.Frame(counters, bg=BG_PANEL, padx=12, pady=6, bd=0)
            f.pack(side="left", padx=4)
            tk.Label(f, text=sev, bg=BG_PANEL, fg=color,
                     font=("Segoe UI", 9, "bold")).pack()
            lbl = tk.Label(f, text="0", bg=BG_PANEL, fg=FG_WHITE,
                           font=("Segoe UI", 18, "bold"))
            lbl.pack()
            self._counter_labels[sev] = lbl

        # Treeview
        cols = ("Time", "Severity", "Threat", "Source IP", "Detail")
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "IDS.Treeview",
            background    = BG_TABLE,
            foreground    = FG_WHITE,
            fieldbackground = BG_TABLE,
            rowheight     = 26,
            font          = ("Consolas", 9),
        )
        style.configure(
            "IDS.Treeview.Heading",
            background = BG_PANEL,
            foreground = ACCENT,
            font       = ("Segoe UI", 9, "bold"),
        )
        style.map("IDS.Treeview", background=[("selected", "#45475a")])

        frame_tree = tk.Frame(right, bg=BG_DARK)
        frame_tree.pack(fill="both", expand=True)

        scrollbar = ttk.Scrollbar(frame_tree, orient="vertical")
        scrollbar.pack(side="right", fill="y")

        self._tree = ttk.Treeview(
            frame_tree,
            columns      = cols,
            show         = "headings",
            style        = "IDS.Treeview",
            yscrollcommand = scrollbar.set,
        )
        scrollbar.config(command=self._tree.yview)

        widths = [140, 80, 110, 130, 300]
        for col, w in zip(cols, widths):
            self._tree.heading(col, text=col)
            self._tree.column(col, width=w, anchor="w", minwidth=60)

        # Severity row tags
        for sev, color in SEV_COLORS.items():
            self._tree.tag_configure(sev, foreground=color)

        self._tree.pack(fill="both", expand=True)

    # ── Status bar ─────────────────────────────────────────────────────────────
    def _build_status_bar(self):
        bar = tk.Frame(self, bg="#181825", pady=4)
        bar.pack(fill="x", side="bottom")

        self._lbl_pkt_count = tk.Label(
            bar, text="Packets: 0",
            bg="#181825", fg=FG_MUTED,
            font=("Consolas", 9),
        )
        self._lbl_pkt_count.pack(side="left", padx=16)

        self._lbl_alert_count = tk.Label(
            bar, text="Alerts: 0",
            bg="#181825", fg=FG_MUTED,
            font=("Consolas", 9),
        )
        self._lbl_alert_count.pack(side="left", padx=16)

        tk.Label(
            bar,
            text   = "For educational use only — authorised networks only",
            bg     = "#181825",
            fg     = "#45475a",
            font   = ("Segoe UI", 8, "italic"),
        ).pack(side="right", padx=16)

    # ══════════════════════════════════════════════════════════════════════════
    # Wire components
    # ══════════════════════════════════════════════════════════════════════════
    def _wire_components(self):
        """Instantiate backend objects with GUI callback registered."""
        self._alert_manager = AlertManager(
            log_path     = "alerts.log",
            gui_callback = self._on_alert_received,
        )

    def _build_engine_and_sniffer(self):
        """(Re-)create engine and sniffer with current config values."""
        try:
            port_thresh  = int(self._port_thresh_var[0].get())
            syn_thresh   = int(self._syn_thresh_var[0].get())
            icmp_thresh  = int(self._icmp_thresh_var[0].get())
            window       = float(self._window_var[0].get())
        except ValueError:
            messagebox.showerror("Config Error", "Thresholds must be numeric.")
            return False

        self._alert_manager.clear()
        self._rule_engine = RuleEngine(
            alert_manager     = self._alert_manager,
            port_scan_thresh  = port_thresh,
            syn_flood_thresh  = syn_thresh,
            icmp_sweep_thresh = icmp_thresh,
            window            = window,
        )
        self._sniffer = PacketSniffer(
            interface   = self._iface_var.get().strip(),
            rule_engine = self._rule_engine,
            bpf_filter  = self._bpf_var.get().strip() or "ip",
        )
        return True

    # ══════════════════════════════════════════════════════════════════════════
    # Control callbacks
    # ══════════════════════════════════════════════════════════════════════════
    def _start_monitoring(self):
        if not SCAPY_AVAILABLE:
            messagebox.showerror(
                "Scapy Missing",
                "Scapy is not installed.\n\nRun:  pip install scapy",
            )
            return

        if not self._build_engine_and_sniffer():
            return

        try:
            self._sniffer.start()
        except Exception as exc:
            messagebox.showerror("Sniffer Error", str(exc))
            return

        self._set_running_state(True)

    def _stop_monitoring(self):
        if self._sniffer:
            self._sniffer.stop()
        self._set_running_state(False)

    def _clear_alerts(self):
        if self._alert_manager:
            self._alert_manager.clear()
        for item in self._tree.get_children():
            self._tree.delete(item)
        for lbl in self._counter_labels.values():
            lbl.config(text="0")
        self._lbl_alert_count.config(text="Alerts: 0")

    def _set_running_state(self, running: bool):
        self._btn_start.config(state="disabled" if running else "normal")
        self._btn_stop.config(state="normal"    if running else "disabled")
        self._lbl_status.config(
            text = "● MONITORING" if running else "● IDLE",
            fg   = BTN_START      if running else FG_MUTED,
        )

    # ══════════════════════════════════════════════════════════════════════════
    # Alert callback (called from daemon thread — must use after())
    # ══════════════════════════════════════════════════════════════════════════
    def _on_alert_received(self, alert):
        """
        Scheduled via after() so Tkinter widget updates happen on the main thread.
        Direct widget calls from background threads crash Tkinter.
        """
        self.after(0, self._insert_alert_row, alert)

    def _insert_alert_row(self, alert):
        """Insert one alert row into the treeview (main-thread safe)."""
        self._tree.insert(
            "",
            index  = 0,        # newest at top
            values = (
                alert.timestamp,
                alert.severity,
                alert.threat_type,
                alert.src_ip,
                alert.detail,
            ),
            tags = (alert.severity,),
        )
        # Keep at most 500 rows to avoid memory bloat
        children = self._tree.get_children()
        if len(children) > 500:
            self._tree.delete(children[-1])

    # ══════════════════════════════════════════════════════════════════════════
    # Periodic refresh
    # ══════════════════════════════════════════════════════════════════════════
    def _schedule_refresh(self):
        self._refresh()
        self.after(self._refresh_interval_ms, self._schedule_refresh)

    def _refresh(self):
        """Update packet/alert counters in status bar."""
        pkt_count   = self._sniffer.packets_seen   if self._sniffer   else 0
        alert_count = self._alert_manager.count()  if self._alert_manager else 0

        self._lbl_pkt_count.config(text=f"Packets: {pkt_count:,}")
        self._lbl_alert_count.config(text=f"Alerts: {alert_count:,}")

        # Update per-severity counters
        if self._alert_manager:
            counts = {s: 0 for s in SEV_COLORS}
            for alert in self._alert_manager.get_all():
                if alert.severity in counts:
                    counts[alert.severity] += 1
            for sev, lbl in self._counter_labels.items():
                lbl.config(text=str(counts.get(sev, 0)))

    # ══════════════════════════════════════════════════════════════════════════
    # Misc
    # ══════════════════════════════════════════════════════════════════════════
    def _show_about(self):
        messagebox.showinfo(
            "About Mini IDS",
            "Mini Intrusion Detection System\n"
            f"Version {self.VERSION}\n\n"
            "Built for ST5062CEM – Programming and Algorithm 2\n"
            "Softwarica College of IT & E-Commerce\n\n"
            "⚠  For educational use on authorised networks only.",
        )

    def _on_close(self):
        if self._sniffer and self._sniffer.is_running():
            self._sniffer.stop()
        self.destroy()


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app = IDSApp()
    app.mainloop()