from utils.logger import record_alert
from utils.config import THRESHOLDS
import time

class ArpSpoofDetector:
    def __init__(self):
        self.ip_mac = {}  # ip -> mac
        self.last_change = {}  # ip -> timestamp
        self.threshold = THRESHOLDS['arp_spoof']['mac_change_threshold']

    def process_packet(self, pkt):
        # pkt is an ARP packet
        arp = pkt.getlayer('ARP')
        if not arp:
            return
        ip = arp.psrc
        mac = arp.hwsrc
        now = time.time()
        if ip in self.ip_mac:
            if self.ip_mac[ip] != mac:
                # mac changed
                last_change = self.last_change.get(ip, 0)
                # if frequent changes: alert
                if now - last_change < 60:  # within 60s
                    record_alert("ARP_SPOOF", src_ip=ip, details=f"MAC changed {self.ip_mac[ip]} -> {mac}")
                self.last_change[ip] = now
                self.ip_mac[ip] = mac
        else:
            self.ip_mac[ip] = mac
            self.last_change[ip] = now
