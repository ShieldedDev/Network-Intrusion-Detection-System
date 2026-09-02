import time
from collections import defaultdict, deque


class ARPDetector:
    """
    Conservative ARP spoofing / poisoning detector.

    Detects suspicious IP↔MAC instability over time.
    Avoids false positives caused by DHCP, roaming, or failover.
    """

    def __init__(self, engine):
        self.engine = engine
        self.enabled = True
        self.description = "Detects ARP spoofing and gratuitous ARP floods via IP-to-MAC instability tracking"

        # Configuration
        self.time_window = 60            # seconds
        self.conflict_threshold = 3      # repeated conflicts
        self.gratuitous_threshold = 15   # packets per window
        self.cooldown = 300              # seconds

        # ip -> deque[(timestamp, mac)]
        self.ip_history = defaultdict(deque)

        # mac -> deque[timestamps]
        self.gratuitous = defaultdict(deque)

        # Cooldown tracking
        self.last_alert = {}

    def analyze(self, packet):
        if packet.get("protocol") != "ARP":
            return

        src_ip = packet.get("src_ip")
        dst_ip = packet.get("dst_ip")
        src_mac = packet.get("src_mac")
        arp_op = packet.get("arp_op")
        ts = packet["timestamp"]

        if not src_ip or not src_mac:
            return

        # ARP reply or gratuitous ARP
        if arp_op == 2 or (arp_op == 1 and src_ip == dst_ip):
            self._track_ip_mac(src_ip, src_mac, ts)

        # Gratuitous ARP tracking
        if arp_op == 1 and src_ip == dst_ip:
            self._track_gratuitous(src_mac, ts)

    # ---------------- INTERNAL ---------------- #

    def _track_ip_mac(self, ip, mac, ts):
        history = self.ip_history[ip]
        history.append((ts, mac))
        self._cleanup(history, ts)

        macs = {m for _, m in history}

        if len(macs) >= 2 and len(history) >= self.conflict_threshold:
            if self._can_alert(ip, ts):
                self.engine.generate_alert({
                    "severity": "HIGH",
                    "attack_type": "ARP Spoofing (Suspected)",
                    "src_ip": ip,
                    "description": (
                        f"Repeated IP-to-MAC changes detected for {ip}"
                    ),
                    "details": (
                        "The same IP address has been associated with multiple "
                        "MAC addresses in a short time window. This may indicate "
                        "ARP spoofing or unstable network configuration."
                    )
                })
                history.clear()

    def _track_gratuitous(self, mac, ts):
        q = self.gratuitous[mac]
        q.append(ts)
        self._cleanup(q, ts)

        if len(q) >= self.gratuitous_threshold:
            if self._can_alert(mac, ts):
                self.engine.generate_alert({
                    "severity": "MEDIUM",
                    "attack_type": "Gratuitous ARP Flood (Suspected)",
                    "src_ip": mac,
                    "description": (
                        f"Excessive gratuitous ARP traffic from MAC {mac}"
                    ),
                    "details": (
                        "Unusually high number of gratuitous ARP packets observed. "
                        "This can indicate reconnaissance or poisoning attempts, "
                        "but may also occur during network reconfiguration."
                    )
                })
                q.clear()

    def _cleanup(self, queue, now):
        cutoff = now - self.time_window
        while queue and queue[0][0] < cutoff if isinstance(queue[0], tuple) else queue[0] < cutoff:
            queue.popleft()

    def _can_alert(self, key, now):
        last = self.last_alert.get(key)
        if last and now - last < self.cooldown:
            return False
        self.last_alert[key] = now
        return True
