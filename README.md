# Mini Intrusion Detection System (Mini IDS)

A Python-based network intrusion detection system that detects common threats in real time.

## Module
ST5062CEM – Programming and Algorithm 2  
Softwarica College of IT & E-Commerce (Coventry University)

## Features
- Real-time packet capture using Scapy
- Detects Port Scanning, SYN Flood, and ICMP Ping Sweep
- Custom HashMap and LinkedList (no built-in data structures)
- Multi-threaded architecture (daemon thread + Tkinter main thread)
- Dark-themed Tkinter GUI with form-based controls
- Persistent alert logging to alerts.log
- 16 unit tests — all passing

## Project Structure
```
mini/
├── custom_hashmap.py       # User-defined HashMap (separate chaining)
├── custom_linkedlist.py    # User-defined singly linked list
├── ids_engine.py           # Rule engine — detection logic
├── alert_manager.py        # Alert storage and logging
├── packet_sniffer.py       # Scapy packet capture (daemon thread)
├── ids_gui.py              # Tkinter GUI
├── test_ids.py             # 16 unit tests
└── requirements.txt        # Dependencies
```

## Requirements
- Python 3.10+
- Scapy 2.5.0+
- Npcap (Windows only) — https://npcap.com

## Installation
```bash
python -m venv ids_env
ids_env\Scripts\activate
pip install scapy
```

## Usage
Run as Administrator (required for packet capture):
```bash
python ids_gui.py
```

## Running Tests
```bash
python -m unittest test_ids -v
```

## Detection Rules
| Threat | Condition | Severity |
|--------|-----------|----------|
| Port Scan | 15+ unique ports from one IP in 2s | HIGH |
| SYN Flood | 50+ SYN packets from one IP in 2s | CRITICAL |
| ICMP Sweep | 10+ distinct hosts pinged in 2s | MEDIUM |

## Author
[Your Name] — [Your Student ID]
