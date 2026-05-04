import sys
import signal
import threading
import time
import atexit
from pathlib import Path

from core.capture import PacketCapture
from core.database import Database
from core.detection_engine import DetectionEngine
from web.app import create_app

capture_instance = None
capture_thread = None
shutdown_event = threading.Event()


def signal_handler(signum, frame):
    print("\n[*] Shutdown signal received. Cleaning up...")
    shutdown_event.set()
    cleanup()
    sys.exit(0)


def cleanup():
    """Cleanup function called on exit."""
    global capture_instance
    
    if capture_instance:
        print("[*] Stopping packet capture...")
        capture_instance.stop()
        
        # Wait for capture thread to finish
        if capture_thread and capture_thread.is_alive():
            print("[*] Waiting for capture thread to finish...")
            capture_thread.join(timeout=3)
        
        print("[*] Cleanup complete.")


def main():
    global capture_instance, capture_thread
    
    if sys.platform != 'win32':
        import os
        if os.geteuid() != 0:
            print("[!] ERROR: Root privileges required for packet capture")
            print("[!] Please run with: sudo python app.py")
            sys.exit(1)
    
    print("=" * 60)
    print("  Professional Network Intrusion Detection System")
    print("  Version: 2.0")
    print("=" * 60)
    
    # Initialize database
    print("[*] Initializing database...")
    db = Database()
    db.initialize()
    
    # Initialize detection engine
    print("[*] Initializing detection engine...")
    detection_engine = DetectionEngine(db)
    
    # Initialize packet capture
    print("[*] Initializing packet capture...")
    capture_instance = PacketCapture(detection_engine)
    
    # Register signal handlers
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # Register cleanup function
    atexit.register(cleanup)
    
    # Start packet capture in background thread
    print("[*] Starting packet capture thread...")
    capture_thread = threading.Thread(
        target=capture_instance.start,
        daemon=True,
        name="PacketCaptureThread"
    )
    capture_thread.start()
    
    # Small delay to ensure capture starts
    time.sleep(1)
    
    # Create and configure Flask app
    print("[*] Starting web dashboard...")
    app = create_app(db, capture_instance, detection_engine)
    
    print("\n" + "=" * 60)
    print("  NIDS is running!")
    print("  Dashboard: http://localhost:5000")
    print("  Press Ctrl+C to stop")
    print("=" * 60 + "\n")
    
    try:
        
        app.run(
            host='0.0.0.0',
            port=5000,
            debug=False,
            threaded=True,
            use_reloader=False
        )
    except KeyboardInterrupt:
        print("\n[*] Keyboard interrupt received")
    except Exception as e:
        print(f"\n[!] Error: {e}")
    finally:
        cleanup()


if __name__ == '__main__':
    main()