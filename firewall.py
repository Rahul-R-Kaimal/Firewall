from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
import logging
from collections import defaultdict
import time
import threading

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')
blocked_logger = logging.getLogger('blocked')
allowed_logger = logging.getLogger('allowed')

blocked_handler = logging.FileHandler('blocked_packets.log')
allowed_handler = logging.FileHandler('allowed_packets.log')

blocked_logger.addHandler(blocked_handler)
allowed_logger.addHandler(allowed_handler)

# Firewall Settings
BLOCKED_IPS = []
BLOCKED_PORTS = [9999]
STATEFUL_CONNECTIONS = defaultdict(list)
DDOS_THRESHOLD = 100  # Packets per 10 seconds
ip_packet_count = defaultdict(int)
ip_timestamps = defaultdict(list)

def detect_ddos(ip_layer):
    current_time = time.time()
    source_ip = ip_layer.src

    # Track packets per IP
    ip_packet_count[source_ip] += 1
    ip_timestamps[source_ip].append(current_time)
    ip_timestamps[source_ip] = [t for t in ip_timestamps[source_ip] if current_time - t <= 10]

    if len(ip_timestamps[source_ip]) > DDOS_THRESHOLD:
        msg = f"DDoS Attack Detected from {source_ip}" 
        print(msg)
        blocked_logger.info(msg)
        
        # Add to blocked IPs if not already there
        if source_ip not in BLOCKED_IPS:
            BLOCKED_IPS.append(source_ip)
        
        # Clear tracking data to prevent repeated detections
        ip_timestamps[source_ip] = []
        ip_packet_count[source_ip] = 0
        
        return True
    return False

def stateful_inspection(ip_layer, proto):
    connection = (ip_layer.src, ip_layer.dst, proto.dport)
    reverse_connection = (ip_layer.dst, ip_layer.src, proto.sport)
    
    if proto.flags == 2:  # SYN Flag - allow connection initiation
        STATEFUL_CONNECTIONS[connection].append('SYN')
        return True
    elif proto.flags == 16:  # ACK Flag
        if connection in STATEFUL_CONNECTIONS and 'SYN' in STATEFUL_CONNECTIONS[connection]:
            STATEFUL_CONNECTIONS[connection].append('ACK')
            return True
        elif reverse_connection in STATEFUL_CONNECTIONS and 'SYN' in STATEFUL_CONNECTIONS[reverse_connection]:
            STATEFUL_CONNECTIONS[reverse_connection].append('ACK')
            return True
        else:
            # ACK without prior SYN - should be blocked
            return False
    elif proto.flags == 18:  # SYN+ACK Flag
        if reverse_connection in STATEFUL_CONNECTIONS:
            STATEFUL_CONNECTIONS[reverse_connection].append('SYN+ACK')
            return True
        return False
    
    # For established connections
    return (connection in STATEFUL_CONNECTIONS and 'SYN' in STATEFUL_CONNECTIONS[connection]) or \
           (reverse_connection in STATEFUL_CONNECTIONS and 'SYN' in STATEFUL_CONNECTIONS[reverse_connection])

def packet_callback(packet):
    if IP in packet:
        ip_layer = packet[IP]
        proto = packet.getlayer(TCP) or packet.getlayer(UDP) or packet.getlayer(ICMP)

        # Check DDoS Detection
        if detect_ddos(ip_layer):
            msg = f"Blocked: DDoS Attack from {ip_layer.src}"
            print(msg)
            blocked_logger.info(msg)
            return

        # Stateful Inspection
        if isinstance(proto, TCP) and not stateful_inspection(ip_layer, proto):
            msg = f"Blocked: Invalid TCP Session {ip_layer.src}:{proto.sport} -> {ip_layer.dst}:{proto.dport}"
            print(msg)
            blocked_logger.info(msg)
            return

        # IP Blocking (check early to block known bad IPs)
        if ip_layer.src in BLOCKED_IPS or ip_layer.dst in BLOCKED_IPS:
            msg = f"Blocked IP: {ip_layer.src} -> {ip_layer.dst}"
            print(msg)
            blocked_logger.info(msg)
            return

        # Port Blocking
        if isinstance(proto, (TCP, UDP)) and proto.dport in BLOCKED_PORTS:
            msg = f"Blocked Port: {ip_layer.src}:{proto.sport} -> {ip_layer.dst}:{proto.dport}"
            print(msg)
            blocked_logger.info(msg)
            return

        msg = f"Allowed: {ip_layer.src} -> {ip_layer.dst}"
        print(msg)
        allowed_logger.info(msg)

print("Starting Advanced Firewall... Press Ctrl+C to stop.")
sniff(prn=packet_callback, filter="ip", store=0)
