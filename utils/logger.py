import json
import time
from pathlib import Path

LOG_FILE = Path("ids_alerts.log")

def record_alert(alert_type, src_ip=None, dst_ip=None, details=None):
    ts = time.time()
    entry = {
        "timestamp": ts,
        "type": alert_type,
        "src": src_ip,
        "dst": dst_ip,
        "details": details
    }
    # Append to file
    with LOG_FILE.open("a") as f:
        f.write(json.dumps(entry) + "\n")
    # Console
    print(f"[ALERT] {time.ctime(ts)} {alert_type} - {src_ip} -> {dst_ip} : {details}")
