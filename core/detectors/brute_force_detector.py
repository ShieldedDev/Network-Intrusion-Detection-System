import time
from collections import defaultdict, deque


class BruteForceDetector:
    """
    Network-level brute force detector.

    Detects repeated connection attempts to authentication services.
    NOTE: This detector does NOT confirm login failures.
    It identifies suspicious connection patterns consistent with brute-force behavior.
    """

    def __init__(self, engine):
        self.engine = engine
        self.enabled = True
        self.description = "Detects repeated connection attempts to authentication services (SSH, FTP, RDP, VNC, Telnet)"

        # Services to monitor
        self.services = {
            22: "SSH",
            21: "FTP",
            23: "Telnet",
            3389: "RDP",
            5900: "VNC",
            5901: "VNC",
            5902: "VNC",
        }

        # Configuration (conservative)
        self.time_window = 120          # seconds
        self.min_attempts = 6
        self.cooldown = 300             # seconds

        # Service-specific attempt rates (attempts/sec)
        self.rate_thresholds = {
            "SSH": 0.15,     # ~1 every 6–7 sec
            "FTP": 0.25,
            "Telnet": 0.25,
            "RDP": 0.08,
            "VNC": 0.08,
        }

        # (src_ip, dst_ip, service) -> deque[timestamps]
        self.attempts = defaultdict(deque)

        # Cooldown tracking
        self.last_alert = {}

    def analyze(self, packet):
        if not self.enabled:
            return

        if packet.get("protocol") != "TCP":
            return

        dst_port = packet.get("dst_port")
        if dst_port not in self.services:
            return

        flags = packet.get("flags", "")
        if "SYN" not in flags or "ACK" in flags:
            return  # only count connection attempts

        src_ip = packet["src_ip"]
        dst_ip = packet["dst_ip"]
        service = self.services[dst_port]
        ts = packet["timestamp"]

        key = (src_ip, dst_ip, service)
        q = self.attempts[key]
        q.append(ts)

        self._cleanup(q, ts)
        self._evaluate(key, q, ts)

    # ---------------- INTERNAL ---------------- #

    def _cleanup(self, queue, now):
        cutoff = now - self.time_window
        while queue and queue[0] < cutoff:
            queue.popleft()

    def _evaluate(self, key, queue, now):
        src_ip, dst_ip, service = key

        if len(queue) < self.min_attempts:
            return

        duration = queue[-1] - queue[0]
        if duration <= 0:
            return

        rate = len(queue) / duration
        threshold = self.rate_thresholds.get(service, 0.15)

        if rate < threshold:
            return

        if not self._can_alert(key, now):
            return

        self.engine.generate_alert({
            "severity": "MEDIUM",
            "attack_type": f"{service} Brute Force (Suspected)",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dst_port": self._service_port(service),
            "description": (
                f"Suspicious repeated connection attempts to {service} service "
                f"from {src_ip} ({len(queue)} attempts in {duration:.1f}s)"
            ),
            "details": (
                "Pattern indicates possible brute-force behavior based on "
                "connection frequency. Authentication failures cannot be "
                "confirmed at network level."
            )
        })

        queue.clear()

    def _can_alert(self, key, now):
        last = self.last_alert.get(key)
        if last and now - last < self.cooldown:
            return False
        self.last_alert[key] = now
        return True

    def _service_port(self, service):
        for port, name in self.services.items():
            if name == service:
                return port
        return None
