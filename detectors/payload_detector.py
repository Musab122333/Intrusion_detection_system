from utils.logger import record_alert
from utils.config import THRESHOLDS

class PayloadDetector:
    def __init__(self):
        self.signatures = [s.lower() for s in THRESHOLDS['payload']['signatures']]

    def process_packet(self, src, dst, payload_bytes):
        if not payload_bytes:
            return
        try:
            text = payload_bytes.decode('utf-8', errors='ignore').lower()
        except:
            text = ""
        for s in self.signatures:
            if s in text:
                record_alert("SUSPICIOUS_PAYLOAD", src_ip=src, dst_ip=dst, details=f"signature={s}")
                break
