from flask import Flask, render_template, jsonify, request
from datetime import datetime
import json


def create_app(database, capture, detection_engine):
    
    app = Flask(__name__)
    app.config['SECRET_KEY'] = 'nids-secure-key-change-in-production'
    
    app.db = database
    app.capture = capture
    app.detection_engine = detection_engine
    
    
    
    @app.route('/')
    def index():
        """Main dashboard page."""
        return render_template('index.html')
    
    @app.route('/traffic')
    def traffic():
        """Live traffic monitoring page."""
        return render_template('traffic.html')
    
    @app.route('/alerts')
    def alerts():
        """Alerts management page."""
        return render_template('alerts.html')
    
    @app.route('/rules')
    def rules():
        """Detection rules management page."""
        return render_template('rules.html')
    
    @app.route('/config')
    def config():
        """Configuration page."""
        return render_template('config.html')
    
    @app.route('/test')
    def test_page():
        """Simple test page to verify API is working."""
        return render_template('test.html')
    
    
    
    @app.route('/api/status')
    def api_status():
        """Get system status."""
        try:
            capture_stats = app.capture.get_stats()
            detection_stats = app.detection_engine.get_stats()
            
            print(f"[API] Status request - Packets: {capture_stats.get('total_packets', 0)}, Alerts: {detection_stats.get('alerts_generated', 0)}")
            
            return jsonify({
                'capture_running': app.capture.is_running(),
                'capture_stats': capture_stats,
                'detection_stats': detection_stats,
                'timestamp': datetime.now().timestamp()
            })
        except Exception as e:
            print(f"[API] Status error: {e}")
            import traceback
            traceback.print_exc()
            return jsonify({
                'capture_running': False,
                'capture_stats': {
                    'total_packets': 0,
                    'tcp_packets': 0,
                    'udp_packets': 0,
                    'icmp_packets': 0,
                    'arp_packets': 0,
                    'other_packets': 0
                },
                'detection_stats': {
                    'packets_analyzed': 0,
                    'alerts_generated': 0
                },
                'timestamp': datetime.now().timestamp()
            })
    
    @app.route('/api/packets')
    def api_packets():
        """Get recent packets with optional filtering."""
        limit = request.args.get('limit', 100, type=int)
        
        filters = {}
        if request.args.get('src_ip'):
            filters['src_ip'] = request.args.get('src_ip')
        if request.args.get('dst_ip'):
            filters['dst_ip'] = request.args.get('dst_ip')
        if request.args.get('protocol'):
            filters['protocol'] = request.args.get('protocol')
        if request.args.get('src_port'):
            filters['src_port'] = int(request.args.get('src_port'))
        if request.args.get('dst_port'):
            filters['dst_port'] = int(request.args.get('dst_port'))
        
        packets = app.db.get_recent_packets(limit=limit, filters=filters if filters else None)
        
        return jsonify({
            'packets': packets,
            'count': len(packets)
        })
    
    @app.route('/api/alerts')
    def api_alerts():
        """Get recent alerts."""
        limit = request.args.get('limit', 100, type=int)
        acknowledged = request.args.get('acknowledged')
        
        if acknowledged is not None:
            acknowledged = acknowledged.lower() == 'true'
        
        alerts = app.db.get_recent_alerts(limit=limit, acknowledged=acknowledged)
        
        return jsonify({
            'alerts': alerts,
            'count': len(alerts)
        })
    
    @app.route('/api/alerts/<int:alert_id>/acknowledge', methods=['POST'])
    def api_acknowledge_alert(alert_id):
        """Acknowledge an alert."""
        app.db.acknowledge_alert(alert_id)
        return jsonify({'success': True})
    
    @app.route('/api/alert_stats')
    def api_alert_stats():
        """Get alert statistics."""
        try:
            time_window = request.args.get('window', 3600, type=int)
            stats = app.db.get_alert_stats(time_window=time_window)
            print(f"[API] Alert stats - Total: {stats.get('total', 0)}")
            return jsonify(stats)
        except Exception as e:
            print(f"[API] Alert stats error: {e}")
            import traceback
            traceback.print_exc()
            return jsonify({
                'total': 0,
                'by_severity': {},
                'by_attack_type': []
            })
    
    @app.route('/api/detectors')
    def api_detectors():
        """Get detector status."""
        status = app.detection_engine.get_detector_status()
        return jsonify(status)
    
    @app.route('/api/detectors/<detector_name>/toggle', methods=['POST'])
    def api_toggle_detector(detector_name):
        """Enable or disable a detector."""
        data = request.get_json()
        enabled = data.get('enabled', True)
        
        if enabled:
            app.detection_engine.enable_detector(detector_name)
        else:
            app.detection_engine.disable_detector(detector_name)
        
        return jsonify({'success': True, 'enabled': enabled})
    
    @app.route('/api/capture/toggle', methods=['POST'])
    def api_toggle_capture():
        """Toggle packet capture on/off."""
        if app.capture.is_running():
            # Stop capture
            app.capture.stop()
            # Give it a moment to stop
            import time
            time.sleep(0.5)
            return jsonify({'success': True, 'running': False})
        else:
            # Start capture in a new thread
            import threading
            capture_thread = threading.Thread(target=app.capture.start, daemon=True)
            capture_thread.start()
            # Give it a moment to start
            import time
            time.sleep(0.5)
            return jsonify({'success': True, 'running': True})
    
    @app.route('/api/config')
    def api_get_config():
        """Get configuration values."""
        config_keys = [
            'capture_enabled',
            'scan_threshold',
            'flood_threshold',
            'brute_force_threshold',
            'time_window'
        ]
        
        config = {}
        for key in config_keys:
            value = app.db.get_config(key)
            config[key] = value
        
        return jsonify(config)
    
    @app.route('/api/config', methods=['POST'])
    def api_set_config():
        """Update configuration values."""
        data = request.get_json()
        
        for key, value in data.items():
            app.db.set_config(key, str(value))
        
        return jsonify({'success': True})
    
    @app.route('/api/cleanup', methods=['POST'])
    def api_cleanup():
        """Clean up old data."""
        data = request.get_json()
        days = data.get('days', 7)
        
        result = app.db.clear_old_data(days=days)
        return jsonify(result)
    
    
    
    @app.errorhandler(404)
    def not_found(error):
        return jsonify({'error': 'Not found'}), 404
    
    @app.errorhandler(500)
    def internal_error(error):
        return jsonify({'error': 'Internal server error'}), 500
    
    
    return app
