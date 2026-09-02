import time
from collections import defaultdict, deque


class DDoSDetector:
    """
    Correlation-based DDoS detector.

    This detector does NOT analyze raw packets.
    It escalates flood activity into a DDoS classification
    when traffic is distributed across many sources.
    """

    def __init__(self, engine):
        self.engine = engine
        self.enabled = True
        self.description = "Correlates flood alerts from multiple sources to classify Distributed Denial of Service (DDoS) attacks"

        # Configuration
        self.time_window = 60          # seconds
        self.source_threshold = 15     # unique sources
        self.cooldown = 300            # seconds between DDoS alerts

        # dst_ip -> deque[(timestamp, src_ip)]
        self.flood_sources = defaultdict(deque)

        # (dst_ip) -> last_alert_time
        self.last_alert = {}

    def analyze(self, packet):
        """
        DDoSDetector does not analyze raw packets directly.
        It is triggered via on_flood_alert() by the FloodDetector.
        This method exists to satisfy the common detector interface.
        """
        pass

    def on_flood_alert(self, alert):
        """
        Called by DetectionEngine when a flood alert is generated.
        """
        if not self.enabled:
            return

        dst_ip = alert.get("dst_ip")
        src_ip = alert.get("src_ip")
        now = time.time()

        if not dst_ip or not src_ip:
            return

        q = self.flood_sources[dst_ip]
        q.append((now, src_ip))
        self._cleanup(q, now)

        unique_sources = {src for _, src in q}

        if len(unique_sources) >= self.source_threshold:
            if self._can_alert(dst_ip, now):
                self._generate_ddos_alert(dst_ip, unique_sources)
                q.clear()

    # ---------------- INTERNAL ---------------- #

    def _cleanup(self, queue, now):
        cutoff = now - self.time_window
        while queue and queue[0][0] < cutoff:
            queue.popleft()

    def _can_alert(self, dst_ip, now):
        last = self.last_alert.get(dst_ip)
        if last and now - last < self.cooldown:
            return False
        self.last_alert[dst_ip] = now
        return True

    def _generate_ddos_alert(self, dst_ip, sources):
        self.engine.generate_alert({
            "attack_type": "Distributed Denial of Service (DDoS)",
            "severity": "CRITICAL",
            "src_ip": "multiple",
            "dst_ip": dst_ip,
            "description": (
                f"Distributed flood detected against {dst_ip} "
                f"from {len(sources)} unique sources"
            ),
            "details": (
                "Multiple sources generating flood behavior simultaneously. "
                "This is an escalation of a confirmed flood event."
            )
        })
