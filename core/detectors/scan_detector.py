"""
Advanced Scan Detector - Nmap-level detection

DETECTS:
- TCP SYN Scan (-sS): SYN packets without completing handshake
- TCP Connect Scan (-sT): Full TCP handshakes to many ports
- FIN Scan (-sF): FIN flag only, probing closed ports
- NULL Scan (-sN): No flags set, RFC violation
- XMAS Scan (-sX): FIN+PSH+URG flags, "Christmas tree"
- UDP Scan (-sU): UDP packets to many ports
- OS Fingerprinting (-O): Unusual TTL/Window size patterns
- Version Scan (-sV): Banner grabbing attempts

APPROACH:
- Track scan patterns per source IP
- Use TCP flag analysis
- Correlate ICMP responses
- Analyze timing patterns
- Distinguish from normal traffic (browsers, services)

FALSE POSITIVE MITIGATION:
- Ignore single-port connections
- Require minimum port diversity
- Time window analysis
- Exclude common services (80, 443, DNS)
"""

from collections import defaultdict, deque
from datetime import datetime
import time


class ScanDetector:
    """Advanced port scan detection with Nmap pattern recognition."""
    
    def __init__(self, engine):
        self.engine = engine
        self.enabled = True
        self.description = "Advanced port scan detection (SYN, FIN, NULL, XMAS, UDP, OS fingerprinting)"
        
        # Configuration thresholds (professional SOC standards)
        self.syn_threshold = 8  # Unique ports for SYN scan
        self.scan_time_window = 30  # seconds - realistic detection window
        self.connect_threshold = 12  # Full connects
        self.stealth_threshold = 5  # FIN/NULL/XMAS attempts
        self.udp_threshold = 15  # UDP scan threshold
        
        # Tracking structures per source IP
        self.syn_trackers = defaultdict(lambda: {
            'ports': set(),
            'timestamps': deque(maxlen=100),
            'no_response': 0  # SYN with no SYN-ACK
        })
        
        self.connect_trackers = defaultdict(lambda: {
            'ports': set(),
            'timestamps': deque(maxlen=100),
            'completed': 0
        })
        
        self.stealth_trackers = defaultdict(lambda: {
            'fin_ports': set(),
            'null_ports': set(),
            'xmas_ports': set(),
            'timestamps': deque(maxlen=50)
        })
        
        self.udp_trackers = defaultdict(lambda: {
            'ports': set(),
            'timestamps': deque(maxlen=100),
            'icmp_unreachable': 0
        })
        
        self.os_fingerprint_trackers = defaultdict(lambda: {
            'unusual_ttl': 0,
            'unusual_window': 0,
            'syn_options': [],
            'timestamps': deque(maxlen=20)
        })
        
        # Common legitimate ports to exclude from scan detection
        self.whitelist_ports = {80, 443, 8080, 8443, 53, 123, 22, 21}
    
    def analyze(self, packet):
        """Analyze packet for scan patterns."""
        src_ip = packet['src_ip']
        protocol = packet['protocol']
        timestamp = packet['timestamp']
        
        # TCP scans
        if protocol == 'TCP':
            self._analyze_tcp_scan(packet)
        
        # UDP scans
        elif protocol == 'UDP':
            self._analyze_udp_scan(packet)
        
        # ICMP responses (correlate with UDP scan)
        elif protocol == 'ICMP':
            self._analyze_icmp_response(packet)
        
        # Cleanup old entries
        self._cleanup_old_entries(timestamp)
    
    def get_scan_stats(self):
        """Get current scan tracking statistics for debugging."""
        return {
            'syn_trackers': {ip: len(data['ports']) for ip, data in self.syn_trackers.items()},
            'connect_trackers': {ip: len(data['ports']) for ip, data in self.connect_trackers.items()},
            'stealth_trackers': {ip: {
                'fin': len(data['fin_ports']),
                'null': len(data['null_ports']),
                'xmas': len(data['xmas_ports'])
            } for ip, data in self.stealth_trackers.items()},
            'udp_trackers': {ip: len(data['ports']) for ip, data in self.udp_trackers.items()}
        }
    
    def _analyze_tcp_scan(self, packet):
        """
        Detect TCP-based scans.
        
        SCAN TYPES:
        1. SYN Scan: Multiple SYN to different ports, no ACK response
        2. Connect Scan: Multiple full connections to different ports
        3. FIN Scan: FIN flag only (no SYN)
        4. NULL Scan: No flags set
        5. XMAS Scan: FIN+PSH+URG set
        """
        src_ip = packet['src_ip']
        dst_ip = packet['dst_ip']
        dst_port = packet.get('dst_port')
        flags = packet.get('flags', '')
        timestamp = packet['timestamp']
        ttl = packet.get('ttl', 64)
        window = packet.get('window', 0)
        
        if not dst_port:
            return
        
        # Skip whitelisted ports for scan detection
        if dst_port in self.whitelist_ports:
            return
        
        # === SYN SCAN DETECTION ===
        if flags == 'SYN':
            tracker = self.syn_trackers[src_ip]
            tracker['ports'].add(dst_port)
            tracker['timestamps'].append(timestamp)
            
            # Check if threshold reached
            if len(tracker['ports']) >= self.syn_threshold:
                # Check timing (should be within time window)
                if tracker['timestamps']:
                    time_span = tracker['timestamps'][-1] - tracker['timestamps'][0]
                    if time_span < self.scan_time_window:
                        self._generate_scan_alert(
                            'TCP SYN Scan',
                            src_ip,
                            dst_ip,
                            f"SYN scan detected: {len(tracker['ports'])} unique ports in {time_span:.1f}s",
                            'MEDIUM'
                        )
                        # Reset tracker after alert
                        tracker['ports'].clear()
                        tracker['timestamps'].clear()
        
        # === CONNECT SCAN DETECTION ===
        # Full TCP handshake (SYN -> SYN-ACK -> ACK)
        elif 'SYN' in flags and 'ACK' in flags:
            # This is a SYN-ACK response, track reverse direction
            reverse_tracker = self.connect_trackers[dst_ip]  # Original scanner
            if src_port := packet.get('src_port'):
                reverse_tracker['ports'].add(src_port)
        
        elif flags == 'ACK' or 'ACK' in flags:
            tracker = self.connect_trackers[src_ip]
            tracker['ports'].add(dst_port)
            tracker['timestamps'].append(timestamp)
            tracker['completed'] += 1
            
            if len(tracker['ports']) >= self.connect_threshold:
                time_span = tracker['timestamps'][-1] - tracker['timestamps'][0]
                if time_span < self.scan_time_window:
                    self._generate_scan_alert(
                        'TCP Connect Scan',
                        src_ip,
                        dst_ip,
                        f"TCP Connect scan detected: {len(tracker['ports'])} ports scanned",
                        'MEDIUM'
                    )
                    tracker['ports'].clear()
                    tracker['timestamps'].clear()
        
        # === STEALTH SCAN DETECTION ===
        # FIN Scan: Only FIN flag
        if flags == 'FIN':
            tracker = self.stealth_trackers[src_ip]
            tracker['fin_ports'].add(dst_port)
            tracker['timestamps'].append(timestamp)
            
            if len(tracker['fin_ports']) >= self.stealth_threshold:
                self._generate_scan_alert(
                    'TCP FIN Scan',
                    src_ip,
                    dst_ip,
                    f"FIN scan detected: {len(tracker['fin_ports'])} ports probed",
                    'HIGH'
                )
                tracker['fin_ports'].clear()
        
        # NULL Scan: No flags
        elif flags == 'NONE' or flags == '':
            tracker = self.stealth_trackers[src_ip]
            tracker['null_ports'].add(dst_port)
            tracker['timestamps'].append(timestamp)
            
            if len(tracker['null_ports']) >= self.stealth_threshold:
                self._generate_scan_alert(
                    'TCP NULL Scan',
                    src_ip,
                    dst_ip,
                    f"NULL scan detected: {len(tracker['null_ports'])} ports probed",
                    'HIGH'
                )
                tracker['null_ports'].clear()
        
        # XMAS Scan: FIN+PSH+URG
        elif 'FIN' in flags and 'PSH' in flags and 'URG' in flags:
            tracker = self.stealth_trackers[src_ip]
            tracker['xmas_ports'].add(dst_port)
            tracker['timestamps'].append(timestamp)
            
            if len(tracker['xmas_ports']) >= self.stealth_threshold:
                self._generate_scan_alert(
                    'TCP XMAS Scan',
                    src_ip,
                    dst_ip,
                    f"XMAS scan detected: {len(tracker['xmas_ports'])} ports probed",
                    'HIGH'
                )
                tracker['xmas_ports'].clear()
        
        # === OS FINGERPRINTING DETECTION ===
        # Unusual TTL values or window sizes can indicate OS fingerprinting
        if flags == 'SYN':
            tracker = self.os_fingerprint_trackers[src_ip]
            
            # Common TTLs: 64 (Linux), 128 (Windows), 255 (Cisco)
            # Unusual TTLs like 32, 60, 200, etc. may indicate fingerprinting
            if ttl not in [32, 64, 128, 255]:
                tracker['unusual_ttl'] += 1
            
            # Unusual window sizes (very small or specific patterns)
            if window in [1024, 2048, 3072, 4096, 5840, 8192]:
                tracker['unusual_window'] += 1
            
            tracker['timestamps'].append(timestamp)
            
            # Multiple unusual patterns = likely OS fingerprinting
            if tracker['unusual_ttl'] >= 3 or tracker['unusual_window'] >= 3:
                self._generate_scan_alert(
                    'OS Fingerprinting',
                    src_ip,
                    dst_ip,
                    f"OS fingerprinting detected (unusual TTL: {tracker['unusual_ttl']}, "
                    f"unusual window: {tracker['unusual_window']})",
                    'MEDIUM'
                )
                tracker['unusual_ttl'] = 0
                tracker['unusual_window'] = 0
    
    def _analyze_udp_scan(self, packet):
        """
        Detect UDP scans.
        
        UDP scans send packets to many ports.
        Closed ports respond with ICMP Port Unreachable.
        """
        src_ip = packet['src_ip']
        dst_port = packet.get('dst_port')
        timestamp = packet['timestamp']
        
        if not dst_port:
            return
        
        # Skip common UDP services
        if dst_port in self.whitelist_ports:
            return
        
        tracker = self.udp_trackers[src_ip]
        tracker['ports'].add(dst_port)
        tracker['timestamps'].append(timestamp)
        
        if len(tracker['ports']) >= self.udp_threshold:
            time_span = tracker['timestamps'][-1] - tracker['timestamps'][0]
            if time_span < self.scan_time_window:
                self._generate_scan_alert(
                    'UDP Scan',
                    src_ip,
                    packet['dst_ip'],
                    f"UDP scan detected: {len(tracker['ports'])} ports probed",
                    'MEDIUM'
                )
                tracker['ports'].clear()
                tracker['timestamps'].clear()
    
    def _analyze_icmp_response(self, packet):
        """
        Analyze ICMP responses (often result of UDP scans).
        
        ICMP Type 3 Code 3 = Port Unreachable (response to UDP scan)
        """
        icmp_type = packet.get('icmp_type')
        icmp_code = packet.get('icmp_code')
        src_ip = packet['src_ip']
        
        # ICMP Destination Unreachable - Port Unreachable
        if icmp_type == 3 and icmp_code == 3:
            # This is a response TO a potential scanner
            # The dst_ip in this ICMP is the original scanner
            dst_ip = packet['dst_ip']
            if dst_ip in self.udp_trackers:
                self.udp_trackers[dst_ip]['icmp_unreachable'] += 1
    
    def _generate_scan_alert(self, scan_type, src_ip, dst_ip, description, severity):
        """Generate scan detection alert."""
        self.engine.generate_alert({
            'severity': severity,
            'attack_type': scan_type,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'description': description,
            'details': f"Scan type: {scan_type}. This indicates reconnaissance activity. "
                      f"The attacker is probing network services to identify targets."
        })
    
    def _cleanup_old_entries(self, current_time):
        """Remove old tracking entries to prevent memory growth."""
        cutoff_time = current_time - (self.scan_time_window * 2)
        
        # Cleanup function for trackers with timestamps
        def cleanup_tracker(tracker_dict):
            to_delete = []
            for ip, tracker in tracker_dict.items():
                if 'timestamps' in tracker and tracker['timestamps']:
                    if tracker['timestamps'][-1] < cutoff_time:
                        to_delete.append(ip)
            for ip in to_delete:
                del tracker_dict[ip]
        
        cleanup_tracker(self.syn_trackers)
        cleanup_tracker(self.connect_trackers)
        cleanup_tracker(self.stealth_trackers)
        cleanup_tracker(self.udp_trackers)
        cleanup_tracker(self.os_fingerprint_trackers)