"""
Database Layer - Thread-safe SQLite with WAL mode

ARCHITECTURAL RULES:
1. No shared cursors or connections
2. Each query gets its own cursor, scoped to function
3. WAL mode for concurrent read/write
4. Request-scoped connections in Flask (handled by context manager)
"""

import sqlite3
import threading
from datetime import datetime
from contextlib import contextmanager


class Database:
    """Thread-safe database layer with WAL mode."""
    
    def __init__(self, db_path='nids.db'):
        self.db_path = db_path
        self.local = threading.local()
        self._lock = threading.Lock()
    
    def _get_connection(self):
        """Get thread-local connection."""
        if not hasattr(self.local, 'connection'):
            conn = sqlite3.connect(self.db_path, check_same_thread=False)
            conn.row_factory = sqlite3.Row  # Return rows as dicts
            # Enable WAL mode for concurrent access
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('PRAGMA synchronous=NORMAL')
            self.local.connection = conn
        return self.local.connection
    
    @contextmanager
    def get_cursor(self):
        """Context manager for thread-safe cursor access."""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            yield cursor
            conn.commit()
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            cursor.close()
    
    def initialize(self):
        """Initialize database schema."""
        with self.get_cursor() as cursor:
            # Packets table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS packets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT NOT NULL,
                    flags TEXT,
                    length INTEGER NOT NULL,
                    payload_preview TEXT
                )
            ''')
            
            # Flows table (TCP connections)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS flows (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    flow_key TEXT UNIQUE NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    src_port INTEGER NOT NULL,
                    dst_port INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    packets_count INTEGER DEFAULT 0,
                    bytes_count INTEGER DEFAULT 0,
                    start_time REAL NOT NULL,
                    last_seen REAL NOT NULL
                )
            ''')
            
            # Alerts table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    severity TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    description TEXT NOT NULL,
                    details TEXT,
                    acknowledged BOOLEAN DEFAULT 0
                )
            ''')
            
            # Detection rules table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS detection_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE NOT NULL,
                    enabled BOOLEAN DEFAULT 1,
                    detector_type TEXT NOT NULL,
                    config TEXT,
                    description TEXT
                )
            ''')
            
            # Configuration table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
            ''')
            
            # Statistics table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS statistics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    metric_name TEXT NOT NULL,
                    metric_value REAL NOT NULL
                )
            ''')
            
            # Create indexes for performance
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_packets_timestamp 
                ON packets(timestamp)
            ''')
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_packets_ips 
                ON packets(src_ip, dst_ip)
            ''')
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp 
                ON alerts(timestamp)
            ''')
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_alerts_severity 
                ON alerts(severity)
            ''')
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_flows_key 
                ON flows(flow_key)
            ''')
            
            # Insert default configuration
            default_config = {
                'capture_enabled': 'true',
                'scan_threshold': '10',
                'flood_threshold': '100',
                'brute_force_threshold': '5',
                'time_window': '60'
            }
            
            for key, value in default_config.items():
                cursor.execute('''
                    INSERT OR IGNORE INTO config (key, value) 
                    VALUES (?, ?)
                ''', (key, value))
    
    def insert_packet(self, packet_data):
        """Insert captured packet into database."""
        with self.get_cursor() as cursor:
            cursor.execute('''
                INSERT INTO packets 
                (timestamp, src_ip, dst_ip, src_port, dst_port, 
                 protocol, flags, length, payload_preview)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                packet_data['timestamp'],
                packet_data['src_ip'],
                packet_data['dst_ip'],
                packet_data.get('src_port'),
                packet_data.get('dst_port'),
                packet_data['protocol'],
                packet_data.get('flags'),
                packet_data['length'],
                packet_data.get('payload_preview')
            ))
            return cursor.lastrowid
    
    def insert_alert(self, alert_data):
        """Insert security alert into database."""
        with self.get_cursor() as cursor:
            cursor.execute('''
                INSERT INTO alerts 
                (timestamp, severity, attack_type, src_ip, dst_ip, 
                 src_port, dst_port, description, details)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                alert_data['timestamp'],
                alert_data['severity'],
                alert_data['attack_type'],
                alert_data['src_ip'],
                alert_data.get('dst_ip'),
                alert_data.get('src_port'),
                alert_data.get('dst_port'),
                alert_data['description'],
                alert_data.get('details')
            ))
            return cursor.lastrowid
    
    def get_recent_packets(self, limit=100, filters=None):
        """Get recent packets with optional filtering."""
        with self.get_cursor() as cursor:
            query = 'SELECT * FROM packets WHERE 1=1'
            params = []
            
            if filters:
                if filters.get('src_ip'):
                    query += ' AND src_ip = ?'
                    params.append(filters['src_ip'])
                if filters.get('dst_ip'):
                    query += ' AND dst_ip = ?'
                    params.append(filters['dst_ip'])
                if filters.get('protocol'):
                    query += ' AND protocol = ?'
                    params.append(filters['protocol'])
                if filters.get('src_port'):
                    query += ' AND src_port = ?'
                    params.append(filters['src_port'])
                if filters.get('dst_port'):
                    query += ' AND dst_port = ?'
                    params.append(filters['dst_port'])
            
            query += ' ORDER BY timestamp DESC LIMIT ?'
            params.append(limit)
            
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
    
    def get_recent_alerts(self, limit=100, acknowledged=None):
        """Get recent alerts."""
        with self.get_cursor() as cursor:
            query = 'SELECT * FROM alerts WHERE 1=1'
            params = []
            
            if acknowledged is not None:
                query += ' AND acknowledged = ?'
                params.append(1 if acknowledged else 0)
            
            query += ' ORDER BY timestamp DESC LIMIT ?'
            params.append(limit)
            
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
    
    def get_alert_stats(self, time_window=3600):
        """Get alert statistics for dashboard."""
        with self.get_cursor() as cursor:
            now = datetime.now().timestamp()
            cutoff = now - time_window
            
            # Count by severity
            cursor.execute('''
                SELECT severity, COUNT(*) as count 
                FROM alerts 
                WHERE timestamp > ? 
                GROUP BY severity
            ''', (cutoff,))
            severity_stats = {row['severity']: row['count'] 
                            for row in cursor.fetchall()}
            
            # Count by attack type
            cursor.execute('''
                SELECT attack_type, COUNT(*) as count 
                FROM alerts 
                WHERE timestamp > ? 
                GROUP BY attack_type 
                ORDER BY count DESC 
                LIMIT 10
            ''', (cutoff,))
            attack_stats = [dict(row) for row in cursor.fetchall()]
            
            # Total counts
            cursor.execute('''
                SELECT COUNT(*) as total 
                FROM alerts 
                WHERE timestamp > ?
            ''', (cutoff,))
            total = cursor.fetchone()['total']
            
            return {
                'total': total,
                'by_severity': severity_stats,
                'by_attack_type': attack_stats
            }
    
    def get_config(self, key):
        """Get configuration value."""
        with self.get_cursor() as cursor:
            cursor.execute('SELECT value FROM config WHERE key = ?', (key,))
            row = cursor.fetchone()
            return row['value'] if row else None
    
    def set_config(self, key, value):
        """Set configuration value."""
        with self.get_cursor() as cursor:
            cursor.execute('''
                INSERT OR REPLACE INTO config (key, value) 
                VALUES (?, ?)
            ''', (key, value))
    
    def acknowledge_alert(self, alert_id):
        """Mark alert as acknowledged."""
        with self.get_cursor() as cursor:
            cursor.execute('''
                UPDATE alerts SET acknowledged = 1 WHERE id = ?
            ''', (alert_id,))

    def get_alerts_for_report(self, since=None, severity=None, include_acknowledged=True):
        """Get alerts for report generation with filtering."""
        with self.get_cursor() as cursor:
            query = 'SELECT * FROM alerts WHERE 1=1'
            params = []
            
            if since:
                query += ' AND timestamp >= ?'
                params.append(since)
            
            if severity:
                query += ' AND severity = ?'
                params.append(severity)
            
            if not include_acknowledged:
                query += ' AND acknowledged = 0'
            
            query += ' ORDER BY timestamp DESC'
            
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
    
    def clear_old_data(self, days=7):
        """Clear data older than specified days."""
        with self.get_cursor() as cursor:
            cutoff = datetime.now().timestamp() - (days * 86400)
            
            cursor.execute('DELETE FROM packets WHERE timestamp < ?', (cutoff,))
            packets_deleted = cursor.rowcount
            
            cursor.execute('DELETE FROM statistics WHERE timestamp < ?', (cutoff,))
            stats_deleted = cursor.rowcount
            
            return {
                'packets_deleted': packets_deleted,
                'stats_deleted': stats_deleted
            }
