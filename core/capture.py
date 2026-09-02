"""
Packet Capture Layer - Scapy-based packet sniffing
Enhanced with raw packet storage for PCAP export

ARCHITECTURE:
- Uses Scapy for live packet capture
- Decoupled from detection logic
- Thread-safe packet queue
- Supports start/stop control from UI
- Stores raw packets for PCAP export
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Raw
from datetime import datetime
import threading
import queue
from collections import deque


class PacketCapture:
    """
    Handles live packet capture using Scapy.
    Enhanced with raw packet storage for PCAP export.
    """
    
    def __init__(self, detection_engine, interface=None, max_raw_packets=10000):
        self.detection_engine = detection_engine
        self.interface = interface
        self.running = False
        self.packet_queue = queue.Queue(maxsize=10000)
        self._stop_event = threading.Event()
        
        # Statistics
        self.stats = {
            'total_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'icmp_packets': 0,
            'arp_packets': 0,
            'other_packets': 0
        }
        self._stats_lock = threading.Lock()
        
        # NEW: Store raw Scapy packets for PCAP export
        self.raw_packets = deque(maxlen=max_raw_packets)
        self._raw_packets_lock = threading.Lock()
    
    def start(self):
        """Start packet capture."""
        if self.running:
            print("[*] Capture already running")
            return
        
        self.running = True
        self._stop_event.clear()
        print(f"[*] Starting packet capture on interface: {self.interface or 'default'}")
        
        while self.running and not self._stop_event.is_set():
            try:
                # Start sniffing with timeout to check stop condition
                sniff(
                    iface=self.interface,
                    prn=self._packet_callback,
                    store=False,
                    stop_filter=lambda x: self._stop_event.is_set(),
                    timeout=5  # Check stop condition every 5 seconds
                )
            except KeyboardInterrupt:
                print("[*] Keyboard interrupt in capture")
                break
            except Exception as e:
                print(f"[!] Packet capture error: {e}")
                print("[*] Restarting capture in 2 seconds...")
                import time
                time.sleep(2)
                if not self._stop_event.is_set():
                    print("[*] Resuming packet capture...")
                    continue
                else:
                    break
        
        self.running = False
        print("[*] Packet capture stopped")
    
    def stop(self):
        """Stop packet capture."""
        if not self.running:
            print("[*] Capture is not running")
            return
            
        print("[*] Stopping packet capture...")
        self.running = False
        self._stop_event.set()
        
        # Give scapy a moment to notice the stop event
        import time
        time.sleep(0.2)
    
    def _packet_callback(self, packet):
        """Process each captured packet."""
        try:
            # Store raw packet for PCAP export
            with self._raw_packets_lock:
                self.raw_packets.append(packet)
            
            # Parse packet into standardized format
            parsed = self._parse_packet(packet)
            
            if parsed:
                # Update statistics
                with self._stats_lock:
                    self.stats['total_packets'] += 1
                    proto = parsed['protocol']
                    if proto == 'TCP':
                        self.stats['tcp_packets'] += 1
                    elif proto == 'UDP':
                        self.stats['udp_packets'] += 1
                    elif proto == 'ICMP':
                        self.stats['icmp_packets'] += 1
                    elif proto == 'ARP':
                        self.stats['arp_packets'] += 1
                    else:
                        self.stats['other_packets'] += 1
                
                # Send to detection engine (non-blocking)
                try:
                    self.detection_engine.process_packet(parsed)
                except Exception as e:
                    print(f"[!] Detection engine error: {e}")
        
        except Exception as e:
            print(f"[!] Packet parsing error: {e}")
    
    def _parse_packet(self, packet):
        """Parse Scapy packet into standardized dictionary."""
        
        # Only process IP packets (and ARP for L2 attacks)
        if not (packet.haslayer(IP) or packet.haslayer(ARP)):
            return None
        
        parsed = {
            'timestamp': datetime.now().timestamp(),
            'length': len(packet),
            'raw_packet': packet  # Keep reference for advanced analysis
        }
        
        # ARP packets (Layer 2)
        if packet.haslayer(ARP):
            arp = packet[ARP]
            parsed.update({
                'protocol': 'ARP',
                'src_ip': arp.psrc,
                'dst_ip': arp.pdst,
                'src_mac': arp.hwsrc,
                'dst_mac': arp.hwdst,
                'arp_op': arp.op  # 1=request, 2=reply
            })
            return parsed
        
        # IP packets
        if packet.haslayer(IP):
            ip = packet[IP]
            parsed.update({
                'src_ip': ip.src,
                'dst_ip': ip.dst,
                'ttl': ip.ttl,
                'ip_flags': ip.flags
            })
            
            # TCP packets
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                
                # Extract TCP flags
                flags = []
                if tcp.flags.F: flags.append('FIN')
                if tcp.flags.S: flags.append('SYN')
                if tcp.flags.R: flags.append('RST')
                if tcp.flags.P: flags.append('PSH')
                if tcp.flags.A: flags.append('ACK')
                if tcp.flags.U: flags.append('URG')
                if tcp.flags.E: flags.append('ECE')
                if tcp.flags.C: flags.append('CWR')
                
                parsed.update({
                    'protocol': 'TCP',
                    'src_port': tcp.sport,
                    'dst_port': tcp.dport,
                    'flags': '|'.join(flags) if flags else 'NONE',
                    'seq': tcp.seq,
                    'ack': tcp.ack,
                    'window': tcp.window
                })
            
            # UDP packets
            elif packet.haslayer(UDP):
                udp = packet[UDP]
                parsed.update({
                    'protocol': 'UDP',
                    'src_port': udp.sport,
                    'dst_port': udp.dport
                })
            
            # ICMP packets
            elif packet.haslayer(ICMP):
                icmp = packet[ICMP]
                parsed.update({
                    'protocol': 'ICMP',
                    'icmp_type': icmp.type,
                    'icmp_code': icmp.code
                })
            
            else:
                # Other IP protocols
                parsed['protocol'] = 'OTHER'
            
            # Extract payload preview (first 50 bytes)
            if packet.haslayer(Raw):
                payload = bytes(packet[Raw])
                parsed['payload_preview'] = payload[:50].hex()
                parsed['payload_size'] = len(payload)
            
            return parsed
        
        return None
    
    def get_stats(self):
        """Get capture statistics."""
        with self._stats_lock:
            return self.stats.copy()
    
    def is_running(self):
        """Check if capture is running."""
        return self.running
    
    def get_recent_raw_packets(self, limit=1000):
        """
        Get recent raw Scapy packets for PCAP export.
        
        Args:
            limit: Maximum number of packets to return
            
        Returns:
            List of Scapy packet objects
        """
        with self._raw_packets_lock:
            # Return most recent packets up to limit
            packets = list(self.raw_packets)
            return packets[-limit:] if len(packets) > limit else packets
    
    def clear_raw_packets(self):
        """Clear stored raw packets."""
        with self._raw_packets_lock:
            self.raw_packets.clear()
            print("[*] Cleared raw packet storage")
