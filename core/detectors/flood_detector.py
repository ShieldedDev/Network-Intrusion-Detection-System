from collections import defaultdict, deque
import time


class FloodDetector:
    """
    Detects network flood attacks using imbalance and sustained behavior,
    not raw traffic volume.
    """

    def __init__(self, engine):
        self.engine = engine
        self.enabled = True
        self.description = "Detects TCP SYN, UDP, and ICMP flood attacks using traffic imbalance and sustained rate analysis"

        self.time_window = 10
        self.syn_threshold = 30
        self.udp_threshold = 50
        self.icmp_threshold = 40

        # dst_ip -> deque[timestamps]
        self.syn_packets = defaultdict(deque)
        self.udp_packets = defaultdict(deque)
        self.icmp_packets = defaultdict(deque)

        self.last_alert = {}
        self.cooldown = 60

    def analyze(self, packet):
        if not self.enabled:
            return

        proto = packet["protocol"]
        now = packet["timestamp"]

        if proto == "TCP":
            self._check_syn_flood(packet, now)
        elif proto == "UDP":
            self._check_udp_flood(packet, now)
        elif proto == "ICMP":
            self._check_icmp_flood(packet, now)

    # ---------------- TCP SYN FLOOD ---------------- #

    def _check_syn_flood(self, packet, now):
        flags = packet.get("flags", "")
        dst = packet["dst_ip"]
        src = packet["src_ip"]
        dport = packet.get("dst_port")

        if flags != "SYN":
            return

        # Ignore established flows
        if self.engine.flow_exists(src, dst, dport):
            return

        q = self.syn_packets[dst]
        q.append(now)
        self._trim(q, now)

        if len(q) >= self.syn_threshold:
            if self._can_alert(("syn", dst), now):
                self._alert(
                    "TCP SYN Flood",
                    src,
                    dst,
                    f"{len(q)} half-open SYNs in {self.time_window}s"
                )
                q.clear()

    # ---------------- UDP FLOOD ---------------- #

    def _check_udp_flood(self, packet, now):
        dst = packet["dst_ip"]
        q = self.udp_packets[dst]

        q.append(now)
        self._trim(q, now)

        if len(q) >= self.udp_threshold:
            if self._can_alert(("udp", dst), now):
                self._alert(
                    "UDP Flood",
                    packet["src_ip"],
                    dst,
                    f"{len(q)} UDP packets in {self.time_window}s"
                )
                q.clear()

    # ---------------- ICMP FLOOD ---------------- #

    def _check_icmp_flood(self, packet, now):
        if packet.get("icmp_type") != 8:
            return

        dst = packet["dst_ip"]
        q = self.icmp_packets[dst]

        q.append(now)
        self._trim(q, now)

        if len(q) >= self.icmp_threshold:
            if self._can_alert(("icmp", dst), now):
                self._alert(
                    "ICMP Flood",
                    packet["src_ip"],
                    dst,
                    f"{len(q)} ICMP echo requests in {self.time_window}s"
                )
                q.clear()

    # ---------------- HELPERS ---------------- #

    def _trim(self, queue, now):
        cutoff = now - self.time_window
        while queue and queue[0] < cutoff:
            queue.popleft()

    def _can_alert(self, key, now):
        last = self.last_alert.get(key)
        if last and now - last < self.cooldown:
            return False
        self.last_alert[key] = now
        return True

    def _alert(self, attack, src, dst, desc):
        alert_data = {
            "attack_type": attack,
            "severity": "HIGH",
            "src_ip": src,
            "dst_ip": dst,
            "description": desc,
            "details": "Sustained traffic imbalance consistent with denial-of-service behavior."
        }
        self.engine.generate_alert(alert_data)

        # Notify DDoS detector so it can correlate flood sources
        ddos = self.engine.detectors.get('ddos')
        if ddos and ddos.enabled:
            ddos.on_flood_alert(alert_data)
