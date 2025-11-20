THRESHOLDS = {
    "port_scan": {
        "port_count_window_seconds": 5,
        "distinct_ports_threshold": 50
    },
    "dos": {
        "packets_window_seconds": 5,
        "packets_threshold": 1000
    },
    "syn_flood": {
        "syn_without_ack_threshold": 200,
        "window_seconds": 5
    },
    "arp_spoof": {
        "mac_change_threshold": 1
    },
    "payload": {
        "signatures": [
            "union select", "cmd.exe", "/bin/sh", "select * from", "wget http"
        ]
    }
}
