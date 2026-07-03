#!/usr/bin/env python3
"""
Attack Simulator for IDS Testing

This script simulates various network attacks to test the intrusion detection system:
1. DDoS Attack: Simulates a distributed denial of service attack with many SYN packets
2. Man in the Middle Attack: Simulates ARP spoofing activity
3. Port Scanning: Simulates scanning multiple ports on a target
4. SQL Injection: Simulates SQL injection attempts in HTTP traffic

Usage: python attack_simulator.py [attack_type]
attack_type can be: ddos, mitm, portscan, sqlinjection, or all
"""

import requests
import random
import time
import sys
import argparse
from datetime import datetime

# Configuration
IDS_API_URL = "http://localhost:5000/api/insert_packet"
ATTACK_DURATION = 10  # seconds
ATTACK_INTENSITY = 3  # packets per second

# Generate random IPs for simulation
def random_ip():
    return f"{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"

def generate_random_src_ips(count=5):
    """Generate a pool of random source IPs"""
    return [random_ip() for _ in range(count)]

def generate_random_dst_ips(count=3):
    """Generate a pool of random destination IPs"""
    return [random_ip() for _ in range(count)]

# Common boilerplate packet fields
def create_base_packet():
    return {
        "timestamp": datetime.now().isoformat(),
        "packet_size": random.randint(60, 1500),
        "anomaly": True,  # Mark all test packets as anomalies
        "ttl": random.randint(32, 128)
    }

def simulate_ddos_attack():
    """Simulate a DDoS attack with multiple source IPs targeting a specific port"""
    print("🚀 Starting DDoS attack simulation...")
    
    # Target information
    target_ip = "192.168.1.100"  # Target server
    target_port = 80  # Web server port
    attack_sources = generate_random_src_ips(20)  # 20 different attack sources
    
    start_time = time.time()
    packet_count = 0
    
    while time.time() - start_time < ATTACK_DURATION:
        # Create packet with TCP SYN flood characteristics
        packet = create_base_packet()
        packet.update({
            "src_ip": random.choice(attack_sources),
            "dst_ip": target_ip,
            "src_port": random.randint(30000, 65535),
            "dst_port": target_port,
            "protocol": 6,  # TCP
            "tcp_flags": "S",  # SYN flag
            "window_size": 65535,
            "tcp_options": "MSS=1460,SAckOK,TS",
            "attack_type": "DDoS Attack"  # Hint for our IDS
        })
        
        # Send packet to the IDS
        try:
            response = requests.post(IDS_API_URL, json=packet)
            if response.status_code == 200:
                packet_count += 1
                if packet_count % 5 == 0:
                    print(f"✓ Sent {packet_count} DDoS packets")
            else:
                print(f"✗ Failed to send packet: {response.status_code} - {response.text}")
        except Exception as e:
            print(f"✗ Error sending packet: {e}")
        
        # Control the attack rate
        time.sleep(1 / ATTACK_INTENSITY)
    
    print(f"✅ DDoS simulation completed. Sent {packet_count} packets.")

def simulate_mitm_attack():
    """Simulate a Man-in-the-Middle attack with ARP spoofing"""
    print("🕵️ Starting Man-in-the-Middle attack simulation...")
    
    # Network information for the simulation
    gateway_ip = "192.168.1.1"
    victim_ips = ["192.168.1.50", "192.168.1.51", "192.168.1.52"]
    attacker_ip = "192.168.1.200"
    
    start_time = time.time()
    packet_count = 0
    
    while time.time() - start_time < ATTACK_DURATION:
        victim_ip = random.choice(victim_ips)
        
        # Create ARP spoofing packet
        packet = create_base_packet()
        packet.update({
            "src_ip": attacker_ip,
            "dst_ip": victim_ip,
            "protocol": 1,  # ARP
            "src_mac": "00:11:22:33:44:55",  # Attacker MAC
            "dst_mac": "FF:FF:FF:FF:FF:FF",  # Broadcast
            "is_arp_spoof": True,
            "arp_sender_ip": gateway_ip,  # Pretending to be the gateway
            "arp_target_ip": victim_ip,
            "attack_type": "Man in the Middle"  # Hint for our IDS
        })
        
        # Add intercepted data for some packets
        if random.random() < 0.3:
            packet["intercepted_data"] = True
            packet["sensitive_info"] = True
        
        # Send packet to the IDS
        try:
            response = requests.post(IDS_API_URL, json=packet)
            if response.status_code == 200:
                packet_count += 1
                if packet_count % 3 == 0:
                    print(f"✓ Sent {packet_count} MITM packets")
            else:
                print(f"✗ Failed to send packet: {response.status_code} - {response.text}")
        except Exception as e:
            print(f"✗ Error sending packet: {e}")
        
        # Control the attack rate
        time.sleep(1 / ATTACK_INTENSITY)
    
    print(f"✅ MITM simulation completed. Sent {packet_count} packets.")

def simulate_port_scan():
    """Simulate a port scanning attack"""
    print("🔍 Starting Port Scanning attack simulation...")
    
    # Target information
    target_ip = "192.168.1.150"  # Target server
    scan_src_ip = "192.168.1.210"  # Scanner IP
    scan_type = "TCP SYN"
    
    # Common ports to scan
    common_ports = [21, 22, 23, 25, 53, 80, 110, 115, 135, 139, 
                   143, 445, 993, 995, 1433, 3306, 3389, 5900, 8080]
    
    start_time = time.time()
    packet_count = 0
    
    while time.time() - start_time < ATTACK_DURATION:
        # Select a batch of ports to scan
        ports_to_scan = random.sample(common_ports, min(5, len(common_ports)))
        
        for port in ports_to_scan:
            # Create port scanning packet
            packet = create_base_packet()
            packet.update({
                "src_ip": scan_src_ip,
                "dst_ip": target_ip,
                "src_port": random.randint(30000, 65535),
                "dst_port": port,
                "protocol": 6,  # TCP
                "tcp_flags": "S",  # SYN flag for TCP scan
                "scan_type": scan_type,
                "attack_type": "Port Scanning"  # Hint for our IDS
            })
            
            # Send packet to the IDS
            try:
                response = requests.post(IDS_API_URL, json=packet)
                if response.status_code == 200:
                    packet_count += 1
                    if packet_count % 5 == 0:
                        print(f"✓ Sent {packet_count} port scan packets")
                else:
                    print(f"✗ Failed to send packet: {response.status_code} - {response.text}")
            except Exception as e:
                print(f"✗ Error sending packet: {e}")
            
            # Brief pause between port scans
            time.sleep(0.2)
    
    print(f"✅ Port scanning simulation completed. Scanned {packet_count} ports.")

def simulate_sql_injection():
    """Simulate SQL injection attacks on a web server"""
    print("💉 Starting SQL Injection attack simulation...")
    
    # Target information
    target_ip = "192.168.1.100"
    target_port = 80
    attack_src_ip = "192.168.1.220"
    
    # SQL injection payloads
    sql_payloads = [
        "' OR 1=1 --",
        "admin'; DROP TABLE users; --",
        "1'; SELECT * FROM users WHERE 't'='t",
        "' UNION SELECT username, password FROM users --",
        "'; INSERT INTO users VALUES ('hacker','password123'); --",
        "' OR '1'='1",
        "' OR username LIKE '%admin%",
        "'; WAITFOR DELAY '0:0:5' --",
        "1 OR SLEEP(5)",
        "' AND (SELECT 5430 FROM (SELECT(SLEEP(5)))ABCD) AND 'VSpW'='VSpW"
    ]
    
    start_time = time.time()
    packet_count = 0
    
    while time.time() - start_time < ATTACK_DURATION:
        # Select a random SQL injection payload
        payload = random.choice(sql_payloads)
        
        # Create HTTP packet with SQL injection
        packet = create_base_packet()
        packet.update({
            "src_ip": attack_src_ip,
            "dst_ip": target_ip,
            "src_port": random.randint(30000, 65535),
            "dst_port": target_port,
            "protocol": 6,  # TCP
            "payload": f"POST /login.php HTTP/1.1\r\nHost: {target_ip}\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nusername={payload}&password=anything",
            "http_method": "POST",
            "http_uri": "/login.php",
            "attack_type": "SQL Injection"  # Hint for our IDS
        })
        
        # Send packet to the IDS
        try:
            response = requests.post(IDS_API_URL, json=packet)
            if response.status_code == 200:
                packet_count += 1
                print(f"✓ Sent SQL injection payload: {payload}")
            else:
                print(f"✗ Failed to send packet: {response.status_code} - {response.text}")
        except Exception as e:
            print(f"✗ Error sending packet: {e}")
        
        # Control the attack rate
        time.sleep(1 / ATTACK_INTENSITY)
    
    print(f"✅ SQL injection simulation completed. Sent {packet_count} attack payloads.")

def run_all_attacks():
    """Run all attack simulations sequentially"""
    print("🚨 Starting comprehensive attack simulation...")
    
    simulate_port_scan()
    time.sleep(2)
    simulate_ddos_attack()
    time.sleep(2)
    simulate_mitm_attack()
    time.sleep(2)
    simulate_sql_injection()
    
    print("🏁 All attack simulations completed!")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simulate network attacks for IDS testing")
    parser.add_argument("attack_type", nargs="?", default="all", 
                        choices=["ddos", "mitm", "portscan", "sqlinjection", "all"],
                        help="Type of attack to simulate")
    
    args = parser.parse_args()
    
    print("================================================================")
    print("🔥 IDS Attack Simulator 🔥")
    print("================================================================")
    print("This tool simulates network attacks to test intrusion detection systems.")
    print("⚠️  FOR EDUCATIONAL AND TESTING PURPOSES ONLY ⚠️")
    print("================================================================")
    
    try:
        if args.attack_type == "ddos":
            simulate_ddos_attack()
        elif args.attack_type == "mitm":
            simulate_mitm_attack()
        elif args.attack_type == "portscan":
            simulate_port_scan()
        elif args.attack_type == "sqlinjection":
            simulate_sql_injection()
        else:
            run_all_attacks()
    
    except KeyboardInterrupt:
        print("\n⚠️ Attack simulation interrupted by user.")
    except requests.exceptions.ConnectionError:
        print("\n❌ Error: Cannot connect to the IDS API. Make sure the server is running at", IDS_API_URL)
    except Exception as e:
        print(f"\n❌ An error occurred: {e}")
    
    print("\n👋 Exiting attack simulator.")