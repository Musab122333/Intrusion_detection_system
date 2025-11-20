from collections import defaultdict, deque
import time
from utils.logger import record_alert
from utils.config import THRESHOLDS

class DosDetector:
    def __init__(self):
        self.window = THRESHOLDS['dos']['packets_window_seconds']
        self.threshold = THRESHOLDS['dos']['packets_threshold']
        self.src_counts = defaultdict(deque)

    def process_packet(self, src_ip, dst_ip, pkt):
        if not src_ip:
            return
        ts = time.time()
        dq = self.src_counts[src_ip]
        dq.append(ts)
        # prune
        while dq and (ts - dq[0]) > self.window:
            dq.popleft()
        if len(dq) > self.threshold:
            record_alert("DOS", src_ip=src_ip, dst_ip=dst_ip, details=f"{len(dq)} packets in {self.window}s")
            dq.clear()
