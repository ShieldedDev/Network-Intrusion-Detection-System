import time
from collections import defaultdict


class SlowlorisDetector:
    """
    Detects Slowloris-style slow HTTP attacks.

    Detection strategy:
    - Many concurrent TCP connections
    - Same source -> same destination
    - Long-lived connections
    - Extremely low data rate per connection
    """

    def __init__(self, engine):
        self.engine = engine
        self.enabled = True
        self.description = "Detects Slowloris-style slow HTTP attacks via long-lived low-rate TCP connections to web ports"

        # Configuration (conservative)
        self.http_ports = {80, 443, 8080, 8443}
        self.min_duration = 40            # seconds
        self.max_bytes = 300              # total bytes allowed per connection
        self.conn_threshold = 15          # slow connections to same dst
        self.alert_cooldown = 300         # seconds

        # (src_ip, dst_ip, src_port, dst_port) -> state
        self.connections = {}

        # (src_ip, dst_ip) -> last alert time
        self.last_alert = {}

    def analyze(self, packet):
        if not self.enabled:
            return

        if packet.get("protocol") != "TCP":
            return

        dst_port = packet.get("dst_port")
        if dst_port not in self.http_ports:
            return

        src_ip = packet["src_ip"]
        dst_ip = packet["dst_ip"]
        src_port = packet.get("src_port")
        flags = packet.get("flags", "")
        ts = packet["timestamp"]
        length = packet.get("length", 0)

        key = (src_ip, dst_ip, src_port, dst_port)

        # New connection
        if "SYN" in flags and "ACK" not in flags:
            self.connections[key] = {
                "start": ts,
                "bytes": 0,
                "closed": False
            }
            return

        if key not in self.connections:
            return

        # Track data volume
        if "PSH" in flags or length > 0:
            self.connections[key]["bytes"] += length

        # Close connection
        if "FIN" in flags or "RST" in flags:
            self.connections[key]["closed"] = True

        # Periodic evaluation
        self._evaluate(ts)

    # ---------------- INTERNAL ---------------- #

    def _evaluate(self, now):
        offenders = defaultdict(list)

        for key, state in list(self.connections.items()):
            if state["closed"]:
                del self.connections[key]
                continue

            age = now - state["start"]

            if age < self.min_duration:
                continue

            if state["bytes"] <= self.max_bytes:
                src_ip, dst_ip, _, _ = key
                offenders[(src_ip, dst_ip)].append(key)

        for (src_ip, dst_ip), conns in offenders.items():
            if len(conns) >= self.conn_threshold:
                if self._can_alert(src_ip, dst_ip, now):
                    self._alert(src_ip, dst_ip, len(conns))
                    for k in conns:
                        self.connections.pop(k, None)

    def _can_alert(self, src_ip, dst_ip, now):
        last = self.last_alert.get((src_ip, dst_ip))
        if last and now - last < self.alert_cooldown:
            return False
        self.last_alert[(src_ip, dst_ip)] = now
        return True

    def _alert(self, src_ip, dst_ip, count):
        self.engine.generate_alert({
            "severity": "HIGH",
            "attack_type": "Slowloris Attack",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "description": (
                f"Slowloris-style attack detected: {count} slow HTTP connections "
                f"from {src_ip} to {dst_ip}"
            ),
            "details": (
                "Multiple long-lived TCP connections with abnormally low data rates "
                "suggest a Slowloris attack attempting to exhaust server resources."
            )
        })
