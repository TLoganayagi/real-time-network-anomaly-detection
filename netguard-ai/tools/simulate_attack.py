"""
Attack Simulation Script for NetGuard AI Demo
==============================================
This script generates suspicious network traffic patterns to trigger
anomaly detection and demonstrate the automated response workflow.

Usage: python tools/simulate_attack.py [attack_type]
Attack types: port_scan, dos, random_traffic
"""

import socket
import time
import random
import sys
from datetime import datetime


def print_banner():
    print("\n" + "="*60)
    print("🎯 NetGuard AI - Attack Simulation Tool")
    print("="*60)
    print("⚠️  This tool generates suspicious network traffic")
    print("    for demonstration purposes only!\n")


def port_scan_attack(target="127.0.0.1", num_ports=50):
    """
    Simulate a port scanning attack.
    Rapidly connects to multiple ports to trigger anomaly detection.
    """
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] 🔍 Starting PORT SCAN attack...")
    print(f"Target: {target}")
    print(f"Scanning {num_ports} ports...\n")
    
    scan_count = 0
    for port in range(1, num_ports + 1):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            result = sock.connect_ex((target, port))
            sock.close()
            
            scan_count += 1
            if scan_count % 10 == 0:
                print(f"  ✓ Scanned {scan_count} ports...")
            
            time.sleep(0.05)  # Small delay between scans
            
        except Exception as e:
            print(f"  ⚠️  Error on port {port}: {e}")
            continue
    
    print(f"\n✅ Port scan complete! Scanned {scan_count} ports")
    print(f"⏰ This should trigger ANOMALY DETECTION in 5-10 seconds...")


def dos_attack(target="127.0.0.1", port=8000, duration=10):
    """
    Simulate a simple DoS attack.
    Sends rapid requests to overwhelm the target.
    """
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] 💥 Starting DoS attack simulation...")
    print(f"Target: {target}:{port}")
    print(f"Duration: {duration} seconds\n")
    
    start_time = time.time()
    request_count = 0
    
    while time.time() - start_time < duration:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            sock.connect((target, port))
            
            # Send HTTP-like request
            request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
            sock.send(request)
            sock.close()
            
            request_count += 1
            if request_count % 50 == 0:
                print(f"  ✓ Sent {request_count} requests...")
            
            time.sleep(0.01)  # Very short delay
            
        except Exception as e:
            # Ignore connection errors (expected for DoS)
            pass
    
    print(f"\n✅ DoS simulation complete! Sent {request_count} requests")
    print(f"⏰ This should trigger HIGH-LEVEL THREAT response...")


def random_traffic(target="127.0.0.1", duration=15):
    """
    Generate random suspicious traffic patterns.
    """
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] 🎲 Generating random traffic...")
    print(f"Target: {target}")
    print(f"Duration: {duration} seconds\n")
    
    start_time = time.time()
    action_count = 0
    
    while time.time() - start_time < duration:
        try:
            # Random port
            port = random.choice([22, 23, 80, 443, 3306, 3389, 5432, 8080, 8443, 9000])
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.2)
            result = sock.connect_ex((target, port))
            sock.close()
            
            action_count += 1
            if action_count % 20 == 0:
                print(f"  ✓ Generated {action_count} connections...")
            
            time.sleep(random.uniform(0.05, 0.3))
            
        except Exception:
            pass
    
    print(f"\n✅ Random traffic complete! Generated {action_count} connections")
    print(f"⏰ Check dashboard for anomaly detections...")


def main():
    print_banner()
    
    # Parse attack type
    attack_type = sys.argv[1] if len(sys.argv) > 1 else "port_scan"
    
    print(f"Selected attack type: {attack_type.upper()}")
    print("\n⏳ Starting in 3 seconds... (Ctrl+C to cancel)")
    time.sleep(3)
    
    try:
        if attack_type == "port_scan":
            port_scan_attack(num_ports=100)
        
        elif attack_type == "dos":
            dos_attack(duration=15)
        
        elif attack_type == "random_traffic":
            random_traffic(duration=20)
        
        else:
            print(f"❌ Unknown attack type: {attack_type}")
            print("Available types: port_scan, dos, random_traffic")
            return
        
        print("\n" + "="*60)
        print("📊 DEMO INSTRUCTIONS:")
        print("="*60)
        print("1. Open dashboard: http://localhost:8000/dashboard")
        print("2. Watch for anomaly detections (orange alert)")
        print("3. Check 'Recent Responses' section for automated actions")
        print("4. Look for: Detection → Classification → Action → Log")
        print("="*60 + "\n")
        
    except KeyboardInterrupt:
        print("\n\n⚠️  Attack simulation cancelled by user")
    except Exception as e:
        print(f"\n❌ Error during simulation: {e}")


if __name__ == "__main__":
    main()
