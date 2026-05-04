import threading
from datetime import datetime
from collections import defaultdict, deque
import time

from core.detectors.scan_detector import ScanDetector
from core.detectors.flood_detector import FloodDetector
from core.detectors.brute_force_detector import BruteForceDetector
from core.detectors.arp_detector import ARPDetector
from core.detectors.slowloris_detector import SlowlorisDetector
from core.detectors.ddos_detector import DDoSDetector


class DetectionEngine:
    
    def __init__(self, database):
        self.db = database
        self.enabled = True
        self._alert_lock = threading.Lock()
        
        # Initialize all detectors
        self.detectors = {
            'scan': ScanDetector(self),
            'flood': FloodDetector(self),
            'brute_force': BruteForceDetector(self),
            'arp': ARPDetector(self),
            'slowloris': SlowlorisDetector(self),
            'ddos': DDoSDetector(self)
        }
        
        # Flow tracking (shared read-only by detectors)
        self.flows = {}
        self.flows_lock = threading.RLock()
        
        # Statistics
        self.stats = {
            'packets_analyzed': 0,
            'alerts_generated': 0,
            'detections_by_type': defaultdict(int)
        }
        self.stats_lock = threading.Lock()
        
        # Alert deduplication (prevent alert spam)
        self.recent_alerts = deque(maxlen=1000)
        self.alert_cache = {}  # key -> last_alert_time
        self.alert_cooldown = 60  # seconds
    
    def process_packet(self, packet):
        if not self.enabled:
            return
        
        try:
            # Store packet in database
            try:
                self.db.insert_packet(packet)
            except Exception as e:
                print(f"[!] Database insert error: {e}")
            
            # Update statistics
            with self.stats_lock:
                self.stats['packets_analyzed'] += 1
            
            # Update flow tracking for TCP
            if packet.get('protocol') == 'TCP':
                try:
                    self._update_flow(packet)
                except Exception as e:
                    print(f"[!] Flow update error: {e}")
            
            # Run through all enabled detectors
            for name, detector in self.detectors.items():
                if detector.enabled:
                    try:
                        detector.analyze(packet)
                    except Exception as e:
                        print(f"[!] Detector {name} error: {e}")
                        import traceback
                        traceback.print_exc()
        
        except Exception as e:
            print(f"[!] Detection engine critical error: {e}")
            import traceback
            traceback.print_exc()
    
    def _update_flow(self, packet):
        flow_key = f"{packet['src_ip']}:{packet['src_port']}->{packet['dst_ip']}:{packet['dst_port']}"
        reverse_key = f"{packet['dst_ip']}:{packet['dst_port']}->{packet['src_ip']}:{packet['src_port']}"
        
        with self.flows_lock:
            flags = packet.get('flags', '')
            
            # SYN packet (connection initiation)
            if 'SYN' in flags and 'ACK' not in flags:
                self.flows[flow_key] = {
                    'state': 'SYN_SENT',
                    'start_time': packet['timestamp'],
                    'last_seen': packet['timestamp'],
                    'packets': 1,
                    'bytes': packet['length']
                }
            
            # SYN-ACK packet (connection response)
            elif 'SYN' in flags and 'ACK' in flags:
                if reverse_key in self.flows:
                    self.flows[reverse_key]['state'] = 'SYN_RECEIVED'
                    self.flows[reverse_key]['last_seen'] = packet['timestamp']
            
            # ACK packet (connection established or data transfer)
            elif 'ACK' in flags:
                if flow_key in self.flows:
                    flow = self.flows[flow_key]
                    if flow['state'] in ['SYN_SENT', 'SYN_RECEIVED']:
                        flow['state'] = 'ESTABLISHED'
                    flow['last_seen'] = packet['timestamp']
                    flow['packets'] += 1
                    flow['bytes'] += packet['length']
                elif reverse_key in self.flows:
                    flow = self.flows[reverse_key]
                    if flow['state'] == 'SYN_RECEIVED':
                        flow['state'] = 'ESTABLISHED'
                    flow['last_seen'] = packet['timestamp']
                    flow['packets'] += 1
                    flow['bytes'] += packet['length']
            
            # FIN packet (connection termination)
            elif 'FIN' in flags:
                if flow_key in self.flows:
                    self.flows[flow_key]['state'] = 'FIN_WAIT'
                    self.flows[flow_key]['last_seen'] = packet['timestamp']
            
            # RST packet (connection reset)
            elif 'RST' in flags:
                if flow_key in self.flows:
                    self.flows[flow_key]['state'] = 'CLOSED'
                if reverse_key in self.flows:
                    self.flows[reverse_key]['state'] = 'CLOSED'
            
            # Cleanup old flows (older than 5 minutes)
            current_time = packet['timestamp']
            to_delete = [
                key for key, flow in self.flows.items()
                if current_time - flow['last_seen'] > 300
            ]
            for key in to_delete:
                del self.flows[key]
    
    def generate_alert(self, alert_data):
        with self._alert_lock:
            # Create alert key for deduplication
            alert_key = (
                alert_data['attack_type'],
                alert_data['src_ip'],
                alert_data.get('dst_ip', '')
            )
            
            current_time = time.time()
            
            # Check if similar alert was recently generated
            if alert_key in self.alert_cache:
                last_time = self.alert_cache[alert_key]
                if current_time - last_time < self.alert_cooldown:
                    return  # Suppress duplicate
            
            # Update cache
            self.alert_cache[alert_key] = current_time
            
            # Add timestamp if not present
            if 'timestamp' not in alert_data:
                alert_data['timestamp'] = current_time
            
            # Store alert in database
            alert_id = self.db.insert_alert(alert_data)
            
            # Update statistics
            with self.stats_lock:
                self.stats['alerts_generated'] += 1
                self.stats['detections_by_type'][alert_data['attack_type']] += 1
            
            # Add to recent alerts queue
            self.recent_alerts.append({
                'id': alert_id,
                'timestamp': alert_data['timestamp'],
                'severity': alert_data['severity'],
                'attack_type': alert_data['attack_type'],
                'src_ip': alert_data['src_ip']
            })
            
            # Print to console for monitoring
            print(f"[ALERT] {alert_data['severity']} - {alert_data['attack_type']} "
                  f"from {alert_data['src_ip']}")
            
            return alert_id
    
    def get_flow(self, flow_key):
        with self.flows_lock:
            return self.flows.get(flow_key)

    def flow_exists(self, src_ip, dst_ip, dst_port):
        flow_key = f"{src_ip}:{dst_port}->{dst_ip}:{dst_port}"
        reverse_key = f"{dst_ip}:{dst_port}->{src_ip}:{dst_port}"
        with self.flows_lock:
            flow = self.flows.get(flow_key) or self.flows.get(reverse_key)
            return flow is not None and flow.get('state') == 'ESTABLISHED'
    
    def get_stats(self):
        with self.stats_lock:
            return self.stats.copy()
    
    def enable_detector(self, detector_name):
        if detector_name in self.detectors:
            self.detectors[detector_name].enabled = True
    
    def disable_detector(self, detector_name):
        if detector_name in self.detectors:
            self.detectors[detector_name].enabled = False
    
    def get_detector_status(self):
        return {
            name: {
                'enabled': detector.enabled,
                'description': detector.description
            }
            for name, detector in self.detectors.items()
        }
