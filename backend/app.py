from flask import Flask, jsonify, request, render_template, send_file
from flask_socketio import SocketIO, emit
from pymongo import MongoClient
import subprocess
from collections import Counter
from flask_cors import CORS
import pandas as pd
import threading
import datetime
import pickle
import os
from fpdf import FPDF
import json
import re

app = Flask(__name__)
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")  # Enable WebSocket communication

# MongoDB connection
client = MongoClient("mongodb://localhost:27017/")
db = client['ids_database']
packets_collection = db['packets']
notifications_collection = db['notifications']

# Load the trained ML model and feature columns
try:
    with open("anomaly_detector.pkl", "rb") as f:
        anomaly_model = pickle.load(f)
    with open("feature_columns.pkl", "rb") as f:
        feature_columns = pickle.load(f)
except FileNotFoundError:
    print("Warning: Model files not found. Some features may not work.")
    anomaly_model = None
    feature_columns = None

# ----------------- Helper Functions -----------------

def run_script(script_name):
    """Run a script in a separate thread."""
    def target():
        try:
            result = subprocess.run(["python", script_name], capture_output=True, text=True)
            if result.returncode != 0:
                print(f"Error running {script_name}: {result.stderr}")
            else:
                print(f"Output of {script_name}: {result.stdout}")
        except Exception as e:
            print(f"Error running {script_name}: {e}")

    thread = threading.Thread(target=target, daemon=True)
    thread.start()

# Enhanced attack detection logic
def detect_attack_type(packet):
    """Analyze a packet to determine the type of attack."""
    
    # Default to unknown if we can't determine
    attack_type = "Unknown"
    
    # DDoS attack typically shows up as many packets from the same source in a short time
    if packet['protocol'] == 6 and ('tcp_flags' in packet and packet['tcp_flags'] == 'S'):
        attack_type = "DDoS Attack"
    
    # Man in the Middle often involves ARP spoofing or suspicious routing
    elif packet['protocol'] == 1 and 'is_arp_spoof' in packet and packet['is_arp_spoof']:
        attack_type = "Man in the Middle"
    
    # Port scanning shows as connections to multiple ports
    elif packet['dst_port'] in range(1, 1024) and 'scan_type' in packet and packet['scan_type']:
        attack_type = "Port Scanning"
    
    # SQL Injection typically seen in HTTP traffic with SQL statements
    elif packet['dst_port'] == 80 and 'payload' in packet:
        if packet['payload'] and re.search(r'\b(SELECT|INSERT|UPDATE|DELETE)\b', packet['payload'], re.IGNORECASE):
            attack_type = "SQL Injection"
            
    return attack_type

# Function to insert notifications when anomalies are detected
def check_for_anomalies_and_notify(packet):
    try:
        if packet.get('anomaly', False):  # If anomaly is detected
            # Determine attack type
            attack_type = detect_attack_type(packet)
            
            # Create notification message based on attack type
            notification_message = (
                f"🚨 {attack_type} detected! Suspicious activity from {packet['src_ip']} to {packet['dst_ip']} "
                f"on port {packet['dst_port']} with protocol {packet['protocol']}."
            )
            
            # Add to the database
            new_notification = {
                "message": notification_message,
                "timestamp": datetime.datetime.now(),
                "attack_type": attack_type,
                "src_ip": packet['src_ip'],
                "dst_ip": packet['dst_ip'],
                "port": packet['dst_port'],
                "protocol": packet['protocol']
            }
            
            notification_id = notifications_collection.insert_one(new_notification).inserted_id

            # Emit the notification to all connected clients
            socketio.emit("new_notification", {"message": notification_message})

            print("🔔 Real-time notification sent:", notification_message)
            return True, attack_type

    except Exception as e:
        print(f"Error processing notifications: {e}")
    
    return False, None


def start_background_tasks():
    """Start background processes."""
    print("Starting background tasks...")
    run_script("capture_packets.py")
    run_script("retrain_model.py")

# ----------------- API Endpoints -----------------

@app.route('/')
def index():
    try:
        return render_template('index.html')
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    
@app.route("/trigger_notification")
def trigger_notification():
    message = "⚠️ Suspicious activity detected!"
    socketio.emit("new_notification", {"message": message})
    return jsonify({"status": "Notification sent"}), 200

@app.route('/api/packets', methods=['GET'])
def get_packets():
    try:
        packets = list(packets_collection.find().sort("timestamp", -1).limit(100))
        for packet in packets:
            packet["_id"] = str(packet["_id"])
            packet['anomaly'] = "Yes" if packet.get('anomaly', False) else "No"
        return jsonify(packets), 200
    except Exception as e:
        print(f"Error fetching packets: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/traffic_analysis', methods=['GET'])
def traffic_analysis():
    try:
        packets = list(packets_collection.find())
        df = pd.DataFrame(packets)

        if df.empty:
            return jsonify({"message": "No data available for analysis"}), 200

        total_packets = len(df)
        # Handle case where 'anomaly' column might not exist
        total_anomalies = df['anomaly'].sum() if 'anomaly' in df.columns else 0

        top_src_ips = Counter(df['src_ip']).most_common(5)
        top_dst_ips = Counter(df['dst_ip']).most_common(5)
        protocol_distribution = df['protocol'].value_counts().to_dict()

        analysis = {
            "total_packets": total_packets,
            "total_anomalies": int(total_anomalies),
            "anomaly_percentage": round((total_anomalies / total_packets) * 100, 2) if total_packets > 0 else 0,
            "top_source_ips": top_src_ips,
            "top_destination_ips": top_dst_ips,
            "protocol_distribution": protocol_distribution
        }

        return jsonify(analysis), 200

    except Exception as e:
        print(f"Error in traffic analysis: {e}")
        return jsonify({"error": str(e)}), 500


@app.route('/api/threat_classification', methods=['GET'])
def threat_classification():
    try:
        # Get all notifications as they contain attack classifications
        notifications = list(notifications_collection.find())
        
        # If no notifications, check for anomalies in packets
        if not notifications:
            packets = list(packets_collection.find({"anomaly": True}))
            classifications = []
            
            for packet in packets:
                attack_type = detect_attack_type(packet)
                
                classifications.append({
                    "src_ip": packet['src_ip'],
                    "dst_ip": packet['dst_ip'],
                    "dst_port": packet['dst_port'],
                    "protocol": packet['protocol'],
                    "threat_type": attack_type
                })
                
            return jsonify({"classified_threats": classifications}), 200
        
        # Use notifications as they contain the attack types
        classifications = []
        for notif in notifications:
            if 'attack_type' in notif:
                classifications.append({
                    "src_ip": notif.get('src_ip', 'Unknown'),
                    "dst_ip": notif.get('dst_ip', 'Unknown'),
                    "dst_port": notif.get('port', 0),
                    "protocol": notif.get('protocol', 0),
                    "threat_type": notif['attack_type']
                })

        return jsonify({"classified_threats": classifications}), 200

    except Exception as e:
        print(f"Error in threat classification: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/retrain_model', methods=['POST'])
def retrain_model():
    try:
        result = subprocess.run(["python", "retrain_model.py"], capture_output=True, text=True)

        if result.returncode == 0:
            return jsonify({"message": "Model retrained successfully", "output": result.stdout}), 200
        else:
            print(f"Model retraining failed: {result.stderr}")
            return jsonify({"error": "Model retraining failed", "details": result.stderr}), 500

    except Exception as e:
        print(f"Error in model retraining: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/notifications', methods=['GET'])
def get_notifications():
    try:
        notifications = list(notifications_collection.find().sort("timestamp", -1).limit(10))
        
        if not notifications:
            return jsonify([]), 200

        # Convert ObjectId to string and format timestamps
        for notification in notifications:
            notification["_id"] = str(notification["_id"])
            if isinstance(notification.get("timestamp"), datetime.datetime):
                notification["timestamp"] = notification["timestamp"].isoformat()

        return jsonify(notifications), 200

    except Exception as e:
        print(f"Error fetching notifications: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/insert_packet', methods=['POST'])
def insert_packet():
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "Invalid JSON"}), 400

        # Process the packet data
        print("🔔 Received Packet:", data)
        
        # If the packet is marked as an anomaly, process notification
        if data.get('anomaly', False):
            was_notified, attack_type = check_for_anomalies_and_notify(data)
            if was_notified:
                # Update the packet with detected attack type
                data['attack_type'] = attack_type
        
        # Store the packet
        packets_collection.insert_one(data)
        
        return jsonify({"message": "Packet processed successfully", "anomaly_detected": data.get('anomaly', False)}), 200
    
    except Exception as e:
        print("Error inserting packet:", str(e))
        return jsonify({"error": str(e)}), 500

def suggest_preventive_measures(df, attack_types):
    """
    Suggest preventive measures based on detected attack patterns.
    """
    recommendations = []

    if "DDoS Attack" in attack_types:
        recommendations.append("1. DDoS Mitigation: Enable rate limiting on your network equipment and consider using a DDoS protection service.")
        recommendations.append("2. Implement traffic filtering through the use of ACLs (Access Control Lists) on routers and firewalls.")
    
    if "Man in the Middle" in attack_types:
        recommendations.append("3. MitM Prevention: Implement certificate pinning for your applications and use HTTPS for all communications.")
        recommendations.append("4. Enable encryption for all sensitive network traffic and implement proper authentication mechanisms.")
    
    if "Port Scanning" in attack_types:
        recommendations.append("5. Port Scan Defense: Configure your firewall to detect and block hosts that attempt to connect to multiple ports in rapid succession.")
        recommendations.append("6. Consider implementing port knocking or single packet authorization for sensitive services.")

    if "SQL Injection" in attack_types:
        recommendations.append("7. SQL Injection Prevention: Use parameterized queries and prepared statements in all database interactions.")
        recommendations.append("8. Implement web application firewalls (WAF) configured to detect and block SQL injection attempts.")

    if not recommendations:
        recommendations.append("No specific threats detected. Maintain regular security audits and keep all systems updated.")

    return recommendations

@app.route('/generate_report', methods=['GET'])
def generate_report():
    try:
        # Fetch packets data
        packets = list(packets_collection.find())
        df = pd.DataFrame(packets) if packets else pd.DataFrame()
        
        # Fetch notifications for attack types
        notifications = list(notifications_collection.find())
        notif_df = pd.DataFrame(notifications) if notifications else pd.DataFrame()
        
        if df.empty and notif_df.empty:
            return jsonify({"message": "No data available for report generation"}), 200

        # Extracting stats
        total_packets = len(df)
        anomalies = df['anomaly'].sum() if 'anomaly' in df.columns and not df.empty else 0
        anomaly_percentage = round((anomalies / total_packets) * 100, 2) if total_packets > 0 else 0

        top_src_ips = Counter(df['src_ip']).most_common(5) if 'src_ip' in df.columns and not df.empty else []
        top_dst_ips = Counter(df['dst_ip']).most_common(5) if 'dst_ip' in df.columns and not df.empty else []
        
        # Get unique attack types from notifications
        attack_types = set()
        if not notif_df.empty and 'attack_type' in notif_df.columns:
            attack_types = set(notif_df['attack_type'].unique())
        
        # Get recommendations based on attack types
        preventive_measures = suggest_preventive_measures(df, attack_types)

        # Generate PDF Report
        pdf = FPDF()
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()
        pdf.set_font("Arial", size=16, style='B')
        pdf.cell(200, 10, txt="Intrusion Detection System - Security Report", ln=True, align="C")

        pdf.ln(10)
        pdf.set_font("Arial", size=12)
        pdf.cell(200, 10, txt=f"Generated on: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True)
        pdf.cell(200, 10, txt=f"Total Packets: {total_packets}", ln=True)
        pdf.cell(200, 10, txt=f"Total Anomalies: {anomalies}", ln=True)
        pdf.cell(200, 10, txt=f"Anomaly Percentage: {anomaly_percentage}%", ln=True)
        pdf.ln(10)

        # Add section for detected attacks
        pdf.set_font("Arial", style='B', size=14)
        pdf.cell(200, 10, txt="Detected Attacks:", ln=True)
        pdf.set_font("Arial", size=12)
        
        if attack_types:
            for attack in attack_types:
                pdf.cell(200, 10, txt=f"• {attack}", ln=True)
        else:
            pdf.cell(200, 10, txt="No specific attacks detected", ln=True)
        pdf.ln(5)

        pdf.set_font("Arial", style='B', size=14)
        pdf.cell(200, 10, txt="Top Source IPs:", ln=True)
        pdf.set_font("Arial", size=12)
        for ip, count in top_src_ips:
            pdf.cell(200, 10, txt=f"{ip}: {count} occurrences", ln=True)
        pdf.ln(5)

        pdf.set_font("Arial", style='B', size=14)
        pdf.cell(200, 10, txt="Top Destination IPs:", ln=True)
        pdf.set_font("Arial", size=12)
        for ip, count in top_dst_ips:
            pdf.cell(200, 10, txt=f"{ip}: {count} occurrences", ln=True)
        pdf.ln(10)

        pdf.set_font("Arial", style='B', size=14)
        pdf.cell(200, 10, txt="Recommended Preventive Measures:", ln=True)
        pdf.set_font("Arial", size=12)
        for measure in preventive_measures:
            pdf.multi_cell(0, 10, measure)
        pdf.ln(5)
        
        # Add recent alerts section
        if not notif_df.empty:
            pdf.set_font("Arial", style='B', size=14)
            pdf.cell(200, 10, txt="Recent Security Alerts:", ln=True)
            pdf.set_font("Arial", size=10)
            
            recent_alerts = notifications[:5]  # Get 5 most recent notifications
            for alert in recent_alerts:
                alert_time = alert['timestamp'].strftime('%Y-%m-%d %H:%M:%S') if isinstance(alert['timestamp'], datetime.datetime) else str(alert['timestamp'])
                pdf.multi_cell(0, 8, f"[{alert_time}] {alert['message']}")
            pdf.ln(5)

        # Save and return PDF file
        pdf_output_path = "intrusion_report.pdf"
        pdf.output(pdf_output_path)
        return send_file(pdf_output_path, as_attachment=True)

    except Exception as e:
        print(f"Error generating report: {e}")
        return jsonify({"error": str(e)}), 500

@socketio.on('connect')
def handle_connect():
    print('Client connected to WebSocket')

@socketio.on('disconnect')
def handle_disconnect():
    print('Client disconnected from WebSocket')

if __name__ == '__main__':
    start_background_tasks()
    socketio.run(app, debug=True, host="0.0.0.0", port=5000)