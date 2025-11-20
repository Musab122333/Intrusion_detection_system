from scapy.all import sniff, IP, TCP, UDP, ARP, Raw
from detectors.port_scan_detector import PortScanDetector
from detectors.dos_detector import DosDetector
from detectors.arp_spoof_detector import ArpSpoofDetector
from detectors.payload_detector import PayloadDetector
from detectors.tcp_flag_detector import TcpFlagDetector

class IDS_Sniffer:
    def __init__(self, iface=None):
        self.port_detector = PortScanDetector()
        self.dos_detector = DosDetector()
        self.arp_detector = ArpSpoofDetector()
        self.payload_detector = PayloadDetector()
        self.tcp_flag_detector = TcpFlagDetector()
        self.iface = iface

    def _handle_pkt(self, pkt):
        # IP layer
        if IP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst
        else:
            src = None
            dst = None

        # TCP
        if TCP in pkt:
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
            flags = pkt[TCP].flags
            payload = bytes(pkt[TCP].payload) if Raw in pkt else b""
            self.port_detector.process_packet(src, sport, dport, pkt)
            self.dos_detector.process_packet(src, dst, pkt)
            self.payload_detector.process_packet(src, dst, payload)
            self.tcp_flag_detector.process_packet(src, dst, flags, pkt)
        # UDP
        elif UDP in pkt:
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
            payload = bytes(pkt[UDP].payload) if Raw in pkt else b""
            self.port_detector.process_packet(src, sport, dport, pkt)
            self.dos_detector.process_packet(src, dst, pkt)
            self.payload_detector.process_packet(src, dst, payload)
        # ARP
        elif ARP in pkt:
            self.arp_detector.process_packet(pkt)

    def start(self):
        sniff(prn=self._handle_pkt, store=False, iface=self.iface)
