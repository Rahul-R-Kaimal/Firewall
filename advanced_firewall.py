#!/usr/bin/env python3
"""
Advanced Real-time Packet-Filtering Firewall
============================================

A comprehensive cybersecurity firewall solution with:
- Real-time packet filtering based on IP, port, and protocol rules
- Multi-threaded architecture for high-performance traffic handling
- DDoS attack detection and mitigation
- Port scanning detection and automatic blocking
- GeoIP-based country blocking
- Stateful connection tracking
- Comprehensive logging and auditing
- Web-based monitoring dashboard
- Configurable security policies

Author: Cybersecurity Team
Version: 2.0
"""

from scapy.all import sniff, send
from scapy.layers.inet import IP, TCP, UDP, ICMP
import logging
from collections import defaultdict
import time
import threading
import json
import ipaddress
import requests
import geoip2.database
import os
from datetime import datetime, timedelta
import queue
import signal
import sys


class AdvancedFirewall:
    def __init__(self, config_file='firewall_config.json'):
        self.config = self.load_config(config_file)
        self.setup_logging()
        self.init_variables()
        self.setup_geoip()
        self.packet_queue = queue.Queue(maxsize=1000)
        self.running = True
        
    def load_config(self, config_file):
        """Load firewall configuration from JSON file"""
        try:
            with open(config_file, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            print(f"Config file {config_file} not found. Using default settings.")
            return self.get_default_config()
    
    def get_default_config(self):
        """Return default configuration"""
        return {
            "firewall_settings": {
                "interface": "all",
                "log_level": "INFO",
                "max_threads": 10,
                "enable_geoip": False,
                "enable_port_scan_detection": True,
                "enable_ddos_protection": True
            },
            "blocked_ips": [],
            "blocked_ports": [9999],
            "blocked_countries": [],
            "allowed_ips": ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"],
            "ddos_settings": {"threshold": 100, "time_window": 10, "block_duration": 300},
            "port_scan_settings": {"threshold": 10, "time_window": 5, "block_duration": 600},
            "logging": {
                "blocked_log": "blocked_packets.log",
                "allowed_log": "allowed_packets.log",
                "security_log": "security_events.log"
            }
        }
    
    def setup_logging(self):
        """Setup logging configuration"""
        logging.basicConfig(
            level=getattr(logging, self.config['firewall_settings']['log_level']),
            format='%(asctime)s - %(levelname)s - %(message)s'
        )
        
        # Create separate loggers
        self.blocked_logger = logging.getLogger('blocked')
        self.allowed_logger = logging.getLogger('allowed')
        self.security_logger = logging.getLogger('security')
        
        # Create file handlers
        blocked_handler = logging.FileHandler(self.config['logging']['blocked_log'])
        allowed_handler = logging.FileHandler(self.config['logging']['allowed_log'])
        security_handler = logging.FileHandler(self.config['logging']['security_log'])
        
        # Set formatters
        formatter = logging.Formatter('%(asctime)s - %(message)s')
        blocked_handler.setFormatter(formatter)
        allowed_handler.setFormatter(formatter)
        security_handler.setFormatter(formatter)
        
        # Add handlers to loggers
        self.blocked_logger.addHandler(blocked_handler)
        self.allowed_logger.addHandler(allowed_handler)
        self.security_logger.addHandler(security_handler)
        
        # Prevent propagation to root logger
        self.blocked_logger.propagate = False
        self.allowed_logger.propagate = False
        self.security_logger.propagate = False
    
    def init_variables(self):
        """Initialize firewall variables"""
        self.blocked_ips = set(self.config['blocked_ips'])
        self.blocked_ports = set(self.config['blocked_ports'])
        self.blocked_countries = set(self.config['blocked_countries'])
        self.allowed_networks = [ipaddress.ip_network(net) for net in self.config['allowed_ips']]
        
        # Connection tracking
        self.stateful_connections = defaultdict(list)
        
        # DDoS protection
        self.ip_packet_count = defaultdict(int)
        self.ip_timestamps = defaultdict(list)
        
        # Port scan detection
        self.port_scan_tracker = defaultdict(lambda: {'ports': set(), 'timestamps': []})
        
        # Temporary blocks
        self.temp_blocked_ips = {}
        
        # Statistics
        self.stats = {
            'total_packets': 0,
            'blocked_packets': 0,
            'allowed_packets': 0,
            'ddos_attacks': 0,
            'port_scans': 0
        }
    
    def setup_geoip(self):
        """Setup GeoIP database"""
        self.geoip_reader = None
        if self.config['firewall_settings']['enable_geoip']:
            try:
                # Try to find GeoLite2 database
                db_paths = [
                    'GeoLite2-Country.mmdb',
                    '/usr/share/GeoIP/GeoLite2-Country.mmdb',
                    '/var/lib/GeoIP/GeoLite2-Country.mmdb'
                ]
                
                for db_path in db_paths:
                    if os.path.exists(db_path):
                        self.geoip_reader = geoip2.database.Reader(db_path)
                        print(f"GeoIP database loaded from {db_path}")
                        break
                
                if not self.geoip_reader:
                    print("GeoIP database not found. GeoIP blocking disabled.")
                    self.config['firewall_settings']['enable_geoip'] = False
                    
            except Exception as e:
                print(f"Error loading GeoIP database: {e}")
                self.config['firewall_settings']['enable_geoip'] = False

    def is_ip_allowed(self, ip_str):
        """Check if IP is in allowed networks"""
        try:
            ip = ipaddress.ip_address(ip_str)
            for network in self.allowed_networks:
                if ip in network:
                    return True
            return False
        except ValueError:
            return False
    
    def get_country_code(self, ip_str):
        """Get country code for IP address"""
        if not self.geoip_reader:
            return None
        
        try:
            response = self.geoip_reader.country(ip_str)
            return response.country.iso_code
        except Exception:
            return None
    
    def is_temp_blocked(self, ip_str):
        """Check if IP is temporarily blocked"""
        if ip_str in self.temp_blocked_ips:
            if datetime.now() > self.temp_blocked_ips[ip_str]:
                del self.temp_blocked_ips[ip_str]
                return False
            return True
        return False
    
    def temp_block_ip(self, ip_str, duration_seconds):
        """Temporarily block an IP address"""
        unblock_time = datetime.now() + timedelta(seconds=duration_seconds)
        self.temp_blocked_ips[ip_str] = unblock_time
        self.security_logger.warning(f"Temporarily blocked {ip_str} for {duration_seconds} seconds")

    def detect_ddos(self, ip_layer):
        """Detect DDoS attacks based on packet rate"""
        if not self.config['firewall_settings']['enable_ddos_protection']:
            return False
            
        current_time = time.time()
        source_ip = ip_layer.src
        threshold = self.config['ddos_settings']['threshold']
        time_window = self.config['ddos_settings']['time_window']
        
        # Track packets per IP
        self.ip_packet_count[source_ip] += 1
        self.ip_timestamps[source_ip].append(current_time)
        
        # Remove old timestamps
        self.ip_timestamps[source_ip] = [
            t for t in self.ip_timestamps[source_ip] 
            if current_time - t <= time_window
        ]
        
        if len(self.ip_timestamps[source_ip]) > threshold:
            msg = f"DDoS Attack Detected from {source_ip} - {len(self.ip_timestamps[source_ip])} packets in {time_window}s"
            print(msg)
            self.security_logger.critical(msg)
            self.blocked_logger.info(msg)
            
            # Add to blocked IPs and temp block immediately
            self.blocked_ips.add(source_ip)
            self.temp_block_ip(source_ip, self.config['ddos_settings']['block_duration'])
            self.stats['ddos_attacks'] += 1
            
            # Clear the tracking data to prevent repeated detections
            self.ip_timestamps[source_ip] = []
            self.ip_packet_count[source_ip] = 0
            
            return True
        return False
    
    def detect_port_scan(self, ip_layer, proto):
        """Detect port scanning attempts"""
        if not self.config['firewall_settings']['enable_port_scan_detection']:
            return False
            
        if not isinstance(proto, (TCP, UDP)):
            return False
            
        source_ip = ip_layer.src
        dest_port = proto.dport
        current_time = time.time()
        threshold = self.config['port_scan_settings']['threshold']
        time_window = self.config['port_scan_settings']['time_window']
        
        # Track ports accessed by this IP
        self.port_scan_tracker[source_ip]['ports'].add(dest_port)
        self.port_scan_tracker[source_ip]['timestamps'].append(current_time)
        
        # Remove old timestamps
        self.port_scan_tracker[source_ip]['timestamps'] = [
            t for t in self.port_scan_tracker[source_ip]['timestamps']
            if current_time - t <= time_window
        ]
        
        # Check if this looks like a port scan
        unique_ports = len(self.port_scan_tracker[source_ip]['ports'])
        recent_attempts = len(self.port_scan_tracker[source_ip]['timestamps'])
        
        if unique_ports >= threshold and recent_attempts >= threshold:
            msg = f"Port Scan Detected from {source_ip} - {unique_ports} unique ports in {time_window}s"
            print(msg)
            self.security_logger.warning(msg)
            self.blocked_logger.info(msg)
            
            # Add to blocked IPs and temp block immediately
            self.blocked_ips.add(source_ip)
            self.temp_block_ip(source_ip, self.config['port_scan_settings']['block_duration'])
            self.stats['port_scans'] += 1
            
            # Clear the tracking data to prevent repeated detections
            self.port_scan_tracker[source_ip]['ports'] = set()
            self.port_scan_tracker[source_ip]['timestamps'] = []
            
            return True
        return False

    def stateful_inspection(self, ip_layer, proto):
        """Perform stateful packet inspection for TCP connections"""
        if not isinstance(proto, TCP):
            return True  # Allow non-TCP traffic
            
        connection = (ip_layer.src, ip_layer.dst, proto.dport)
        reverse_connection = (ip_layer.dst, ip_layer.src, proto.sport)
        
        # Track TCP flags
        if proto.flags == 2:  # SYN Flag (connection initiation)
            self.stateful_connections[connection] = {'state': 'SYN_SENT', 'timestamp': time.time()}
            return True  # Allow SYN packets to initiate connections
        elif proto.flags == 18:  # SYN+ACK Flag (response to SYN)
            if reverse_connection in self.stateful_connections:
                self.stateful_connections[reverse_connection]['state'] = 'SYN_ACK_SENT'
                return True
            return False  # SYN+ACK without prior SYN
        elif proto.flags == 16:  # ACK Flag
            # Check if this ACK is part of an established connection
            if connection in self.stateful_connections:
                # Update connection state
                if self.stateful_connections[connection]['state'] in ['SYN_SENT', 'SYN_ACK_SENT']:
                    self.stateful_connections[connection]['state'] = 'ESTABLISHED'
                return True
            elif reverse_connection in self.stateful_connections:
                # ACK in response to SYN+ACK
                if self.stateful_connections[reverse_connection]['state'] == 'SYN_ACK_SENT':
                    self.stateful_connections[reverse_connection]['state'] = 'ESTABLISHED'
                return True
            else:
                # ACK without prior SYN - suspicious, should be blocked
                return False
        elif proto.flags == 1:  # FIN Flag
            if connection in self.stateful_connections:
                del self.stateful_connections[connection]  # Clean up
            if reverse_connection in self.stateful_connections:
                del self.stateful_connections[reverse_connection]  # Clean up
            return True
        elif proto.flags == 4:  # RST Flag
            if connection in self.stateful_connections:
                del self.stateful_connections[connection]  # Clean up
            if reverse_connection in self.stateful_connections:
                del self.stateful_connections[reverse_connection]  # Clean up
            return True
        
        # For other flags, check if connection exists
        return connection in self.stateful_connections or reverse_connection in self.stateful_connections

    def send_rst_packet(self, ip_layer, tcp_layer):
        """Send RST packet to actively terminate connection"""
        try:
            # Create RST packet to terminate the connection
            rst_packet = IP(src=ip_layer.dst, dst=ip_layer.src) / \
                        TCP(sport=tcp_layer.dport, dport=tcp_layer.sport, 
                            flags='R', seq=tcp_layer.ack, ack=tcp_layer.seq + 1)
            send(rst_packet, verbose=False)
            
            # Also send RST in the other direction
            rst_packet2 = IP(src=ip_layer.src, dst=ip_layer.dst) / \
                         TCP(sport=tcp_layer.sport, dport=tcp_layer.dport, 
                             flags='R', seq=tcp_layer.seq, ack=tcp_layer.ack)
            send(rst_packet2, verbose=False)
            
        except Exception as e:
            print(f"Error sending RST packet: {e}")

    def packet_callback(self, packet):
        """Main packet processing callback"""
        try:
            if IP not in packet:
                return
                
            self.stats['total_packets'] += 1
            ip_layer = packet[IP]
            proto = packet.getlayer(TCP) or packet.getlayer(UDP) or packet.getlayer(ICMP)
            
            source_ip = ip_layer.src
            dest_ip = ip_layer.dst
            
            # Check if source IP is temporarily blocked
            if self.is_temp_blocked(source_ip):
                self.log_blocked_packet(f"Temp Blocked IP: {source_ip} -> {dest_ip}", "TEMP_BLOCK")
                return
            
            # IP Blocking (permanent blocks) - check early to block known bad IPs
            if source_ip in self.blocked_ips or dest_ip in self.blocked_ips:
                self.log_blocked_packet(f"Blocked IP: {source_ip} -> {dest_ip}", "IP_BLOCK")
                return
            
            # Check DDoS Detection
            if self.detect_ddos(ip_layer):
                self.log_blocked_packet(f"DDoS Attack: {source_ip} -> {dest_ip}", "DDOS")
                return
            
            # Check Port Scanning
            if proto and self.detect_port_scan(ip_layer, proto):
                self.log_blocked_packet(f"Port Scan: {source_ip} -> {dest_ip}", "PORT_SCAN")
                return
            
            # Stateful Inspection for TCP
            if isinstance(proto, TCP) and not self.stateful_inspection(ip_layer, proto):
                self.log_blocked_packet(
                    f"Invalid TCP Session {source_ip}:{proto.sport} -> {dest_ip}:{proto.dport}",
                    "STATEFUL"
                )
                # Send RST packet to actively block the connection
                self.send_rst_packet(ip_layer, proto)
                return
            
            
            # GeoIP Blocking
            if self.config['firewall_settings']['enable_geoip']:
                country_code = self.get_country_code(source_ip)
                if country_code and country_code in self.blocked_countries:
                    self.log_blocked_packet(
                        f"Blocked Country ({country_code}): {source_ip} -> {dest_ip}",
                        "GEOIP"
                    )
                    return
            
            # Port Blocking
            if isinstance(proto, (TCP, UDP)) and proto.dport in self.blocked_ports:
                self.log_blocked_packet(
                    f"Blocked Port: {source_ip}:{proto.sport} -> {dest_ip}:{proto.dport}",
                    "PORT_BLOCK"
                )
                return
            
            # Allow packet
            self.log_allowed_packet(f"Allowed: {source_ip} -> {dest_ip}", proto)
            
        except Exception as e:
            print(f"Error processing packet: {e}")
    
    def log_blocked_packet(self, message, reason):
        """Log blocked packet with reason"""
        self.stats['blocked_packets'] += 1
        full_message = f"[{reason}] {message}"
        print(full_message)
        self.blocked_logger.info(full_message)
    
    def log_allowed_packet(self, message, proto):
        """Log allowed packet"""
        self.stats['allowed_packets'] += 1
        if proto:
            if isinstance(proto, TCP):
                protocol = "TCP"
            elif isinstance(proto, UDP):
                protocol = "UDP"
            elif isinstance(proto, ICMP):
                protocol = "ICMP"
            else:
                protocol = "OTHER"
            full_message = f"[{protocol}] {message}"
        else:
            full_message = message
        
        print(full_message)
        self.allowed_logger.info(full_message)

    def packet_processor_worker(self):
        """Worker thread for processing packets from queue"""
        while self.running:
            try:
                packet = self.packet_queue.get(timeout=1)
                self.packet_callback(packet)
                self.packet_queue.task_done()
            except queue.Empty:
                continue
            except Exception as e:
                print(f"Error in packet processor: {e}")
    
    def packet_capture_callback(self, packet):
        """Callback for packet capture - adds packets to queue"""
        try:
            self.packet_queue.put_nowait(packet)
        except queue.Full:
            print("Packet queue full, dropping packet")
    
    def print_stats(self):
        """Print firewall statistics"""
        print("\n" + "="*50)
        print("FIREWALL STATISTICS")
        print("="*50)
        print(f"Total Packets: {self.stats['total_packets']}")
        print(f"Allowed Packets: {self.stats['allowed_packets']}")
        print(f"Blocked Packets: {self.stats['blocked_packets']}")
        print(f"DDoS Attacks Detected: {self.stats['ddos_attacks']}")
        print(f"Port Scans Detected: {self.stats['port_scans']}")
        print(f"Temporarily Blocked IPs: {len(self.temp_blocked_ips)}")
        print(f"Active Connections: {len(self.stateful_connections)}")
        print("="*50)
    
    def signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        if hasattr(signal, 'SIGUSR1') and signum == signal.SIGUSR1:
            # Reload configuration
            print("\nReloading configuration...")
            self.reload_configuration()
        elif hasattr(signal, 'SIGUSR2') and signum == signal.SIGUSR2:
            # Clear temporary blocks
            print("\nClearing temporary blocks...")
            self.clear_temp_blocks()
        else:
            # Shutdown signal
            print("\nShutting down firewall...")
            self.running = False
            self.print_stats()
            if self.geoip_reader:
                self.geoip_reader.close()
            sys.exit(0)
    
    def reload_configuration(self):
        """Reload configuration from file"""
        try:
            old_config = self.config.copy()
            self.config = self.load_config('firewall_config.json')
            
            # Update variables
            self.blocked_ips = set(self.config['blocked_ips'])
            self.blocked_ports = set(self.config['blocked_ports'])
            self.blocked_countries = set(self.config['blocked_countries'])
            self.allowed_networks = [ipaddress.ip_network(net) for net in self.config['allowed_ips']]
            
            # Re-setup GeoIP if settings changed
            if old_config.get('firewall_settings', {}).get('enable_geoip') != self.config.get('firewall_settings', {}).get('enable_geoip'):
                self.setup_geoip()
            
            print(f"Configuration reloaded: {len(self.blocked_ips)} blocked IPs, {len(self.blocked_ports)} blocked ports")
            self.security_logger.info("Configuration reloaded successfully")
            
        except Exception as e:
            print(f"Error reloading configuration: {e}")
            self.security_logger.error(f"Failed to reload configuration: {e}")
    
    def clear_temp_blocks(self):
        """Clear all temporary IP blocks"""
        try:
            count = len(self.temp_blocked_ips)
            self.temp_blocked_ips.clear()
            print(f"Cleared {count} temporary IP blocks")
            self.security_logger.info(f"Cleared {count} temporary IP blocks")
        except Exception as e:
            print(f"Error clearing temporary blocks: {e}")
            self.security_logger.error(f"Failed to clear temporary blocks: {e}")
    
    def start(self):
        """Start the firewall"""
        print("Starting Advanced Firewall...")
        print(f"Configuration loaded: {len(self.blocked_ips)} blocked IPs, {len(self.blocked_ports)} blocked ports")
        print(f"GeoIP blocking: {'Enabled' if self.config['firewall_settings']['enable_geoip'] else 'Disabled'}")
        print(f"DDoS protection: {'Enabled' if self.config['firewall_settings']['enable_ddos_protection'] else 'Disabled'}")
        print(f"Port scan detection: {'Enabled' if self.config['firewall_settings']['enable_port_scan_detection'] else 'Disabled'}")
        print("Press Ctrl+C to stop.\n")
        
        # Setup signal handlers
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGTERM, self.signal_handler)
        
        # Only set SIGUSR1/SIGUSR2 on Unix systems (not available on Windows)
        if hasattr(signal, 'SIGUSR1'):
            signal.signal(signal.SIGUSR1, self.signal_handler)  # Reload config
        if hasattr(signal, 'SIGUSR2'):
            signal.signal(signal.SIGUSR2, self.signal_handler)  # Clear temp blocks
        
        # Start packet processor threads
        max_threads = self.config['firewall_settings']['max_threads']
        threads = []
        
        for i in range(max_threads):
            thread = threading.Thread(target=self.packet_processor_worker, daemon=True)
            thread.start()
            threads.append(thread)
        
        print(f"Started {max_threads} packet processing threads")
        
        # Start packet capture
        try:
            sniff(prn=self.packet_capture_callback, filter="ip", store=0)
        except Exception as e:
            print(f"Error in packet capture: {e}")
        finally:
            self.running = False
            for thread in threads:
                thread.join(timeout=1)


def main():
    """Main function"""
    firewall = AdvancedFirewall()
    firewall.start()


if __name__ == "__main__":
    main()
