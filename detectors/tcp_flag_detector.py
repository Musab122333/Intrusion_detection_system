from collections import defaultdict, deque
import time
from utils.logger import record_alert
from utils.config import THRESHOLDS

class TcpFlagDetector:
    def __init__(self):
        self.window = THRESHOLDS['syn_flood']['window_seconds']
        self.syn_threshold = THRESHOLDS['syn_flood']['syn_without_ack_threshold']
        # track (src -> deque of timestamps for SYN without ACK)
        self.syn_counts = defaultdict(deque)

    def process_packet(self, src, dst, flags, pkt):
        # flags is a scapy Flags object; convert to string
        sf = str(flags)
        ts = time.time()
        if src is None:
            return
        if 'S' in sf and 'A' not in sf:  # SYN without ACK
            dq = self.syn_counts[src]
            dq.append(ts)
            while dq and (ts - dq[0]) > self.window:
                dq.popleft()
            if len(dq) > self.syn_threshold:
                record_alert("SYN_FLOOD", src_ip=src, dst_ip=dst, details=f"{len(dq)} SYNs in {self.window}s")
                dq.clear()
