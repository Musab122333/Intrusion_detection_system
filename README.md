# IDS Project (Student-ready)

This project implements a simple Intrusion Detection System (IDS) in Python using Scapy.
It's designed as a learning / lab project and **must only be run on networks you own
or have explicit permission to test**.

## Contents
- sniffers/packet_sniffer.py
- detectors/port_scan_detector.py
- detectors/dos_detector.py
- detectors/arp_spoof_detector.py
- detectors/payload_detector.py
- detectors/tcp_flag_detector.py
- utils/logger.py
- utils/config.py
- main.py
- requirements.txt

## Quick start
1. Create a Python virtualenv:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```
2. Run the IDS (requires sudo/root to sniff):
   ```bash
   sudo python3 main.py
   ```
3. Adjust thresholds in `utils/config.py` to fit your environment.

## Testing (safe lab only)
- Port scan: `nmap -sS -p 1-200 <target-ip>`
- SYN flood (lab-only): `hping3 -S --flood -p 80 <target-ip>`
- ARP spoof: `arpspoof -i <iface> -t <victim> <gateway>`

## Notes
- This is educational code meant for small networks / labs. For production, consider
  high-performance capture libraries and robust rule engines (Snort/Suricata).
