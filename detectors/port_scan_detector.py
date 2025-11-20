from collections import defaultdict, deque
import time
from utils.logger import record_alert
from utils.config import THRESHOLDS

class PortScanDetector:
    def __init__(self):
        w = THRESHOLDS['port_scan']['port_count_window_seconds']
        self.window = w
        self.threshold = THRESHOLDS['port_scan']['distinct_ports_threshold']
        self.history = defaultdict(lambda: deque())  # src_ip -> deque of (port, ts)

    def process_packet(self, src_ip, sport, dport, pkt):
        if not src_ip or not dport:
            return
        ts = time.time()
        dq = self.history[src_ip]
        dq.append((dport, ts))
        # remove old
        while dq and (ts - dq[0][1]) > self.window:
            dq.popleft()
        distinct_ports = {p for p, _ in dq}
        if len(distinct_ports) >= self.threshold:
            record_alert("PORT_SCAN", src_ip=src_ip, details=f"{len(distinct_ports)} distinct ports in {self.window}s")
            dq.clear()  # reset after alert
