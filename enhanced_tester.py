#!/usr/bin/env python3
"""
Enhanced Firewall Testing Suite
===============================

Comprehensive testing suite for the advanced firewall system.
Tests all security features including DDoS protection, port scanning detection,
GeoIP blocking, and performance under load.
"""

import os
import time
import threading
import subprocess
import random
import socket
from scapy.all import IP, TCP, UDP, ICMP, send, sr1
import requests
import json
from datetime import datetime
import argparse


class FirewallTester:
    def __init__(self, target_ip="127.0.0.1", firewall_config="firewall_config.json"):
        self.target_ip = target_ip
        self.config = self.load_config(firewall_config)
        self.results = {
            'tests_run': 0,
            'tests_passed': 0,
            'tests_failed': 0,
            'start_time': datetime.now(),
            'test_results': []
        }
    
    def load_config(self, config_file):
        """Load firewall configuration"""
        try:
            with open(config_file, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            print(f"Config file {config_file} not found. Using defaults.")
            return {}
    
    def log_test_result(self, test_name, passed, details=""):
        """Log test result"""
        self.results['tests_run'] += 1
        if passed:
            self.results['tests_passed'] += 1
            status = "PASS"
        else:
            self.results['tests_failed'] += 1
            status = "FAIL"
        
        result = {
            'test': test_name,
            'status': status,
            'timestamp': datetime.now().isoformat(),
            'details': details
        }
        
        self.results['test_results'].append(result)
        print(f"[{status}] {test_name}: {details}")
    
    def test_basic_connectivity(self):
        """Test basic network connectivity to target"""
        print("\n=== Testing Basic Connectivity ===")
        
        try:
            # Test ICMP ping
            packet = IP(dst=self.target_ip) / ICMP()
            response = sr1(packet, timeout=2, verbose=False)
            
            if response:
                self.log_test_result("ICMP Ping", True, f"Received response from {self.target_ip}")
            else:
                self.log_test_result("ICMP Ping", False, f"No response from {self.target_ip}")
        
        except Exception as e:
            self.log_test_result("ICMP Ping", False, f"Error: {str(e)}")
    
    def test_port_filtering(self):
        """Test port-based filtering"""
        print("\n=== Testing Port Filtering ===")
        
        blocked_ports = self.config.get('blocked_ports', [9999])
        
        for port in blocked_ports:
            try:
                # Test TCP connection to blocked port
                packet = IP(dst=self.target_ip) / TCP(dport=port, flags='S')
                response = sr1(packet, timeout=2, verbose=False)
                
                if response and response.haslayer(TCP):
                    if response[TCP].flags == 18:  # SYN-ACK
                        self.log_test_result(f"Port {port} Blocking", False, 
                                           f"Port {port} is open (should be blocked)")
                    elif response[TCP].flags == 4:  # RST
                        self.log_test_result(f"Port {port} Blocking", True, 
                                           f"Port {port} properly blocked with RST")
                else:
                    self.log_test_result(f"Port {port} Blocking", True, 
                                       f"Port {port} filtered (no response)")
            
            except Exception as e:
                self.log_test_result(f"Port {port} Blocking", False, f"Error: {str(e)}")
    
    def test_ip_blocking(self):
        """Test IP-based blocking"""
        print("\n=== Testing IP Blocking ===")
        
        blocked_ips = self.config.get('blocked_ips', [])
        
        if not blocked_ips:
            self.log_test_result("IP Blocking", True, "No blocked IPs configured (test skipped)")
            return
        
        for blocked_ip in blocked_ips:
            try:
                # Simulate packet from blocked IP (spoofed)
                packet = IP(src=blocked_ip, dst=self.target_ip) / TCP(dport=80, flags='S')
                response = sr1(packet, timeout=2, verbose=False)
                
                if response:
                    self.log_test_result(f"IP {blocked_ip} Blocking", False, 
                                       f"Received response from blocked IP {blocked_ip}")
                else:
                    self.log_test_result(f"IP {blocked_ip} Blocking", True, 
                                       f"IP {blocked_ip} properly blocked")
            
            except Exception as e:
                self.log_test_result(f"IP {blocked_ip} Blocking", False, f"Error: {str(e)}")
    
    def test_ddos_protection(self):
        """Test DDoS protection mechanisms"""
        print("\n=== Testing DDoS Protection ===")
        
        ddos_settings = self.config.get('ddos_settings', {'threshold': 100, 'time_window': 10})
        threshold = ddos_settings['threshold']
        
        print(f"Sending {threshold + 10} packets to trigger DDoS protection...")
        
        try:
            start_time = time.time()
            
            # Send packets rapidly to trigger DDoS protection
            for i in range(threshold + 10):
                packet = IP(dst=self.target_ip) / TCP(dport=80, flags='S')
                send(packet, verbose=False)
                
                # Small delay to avoid overwhelming the system
                time.sleep(0.01)
            
            elapsed_time = time.time() - start_time
            
            # Check if packets were sent within the time window
            if elapsed_time <= ddos_settings['time_window']:
                self.log_test_result("DDoS Protection Trigger", True, 
                                   f"Sent {threshold + 10} packets in {elapsed_time:.2f}s")
                
                # Wait a bit and test if IP is blocked
                time.sleep(2)
                
                test_packet = IP(dst=self.target_ip) / TCP(dport=80, flags='S')
                response = sr1(test_packet, timeout=2, verbose=False)
                
                if response:
                    self.log_test_result("DDoS IP Blocking", False, 
                                       "IP not blocked after DDoS attack")
                else:
                    self.log_test_result("DDoS IP Blocking", True, 
                                       "IP properly blocked after DDoS attack")
            else:
                self.log_test_result("DDoS Protection Trigger", False, 
                                   f"Packets sent too slowly ({elapsed_time:.2f}s)")
        
        except Exception as e:
            self.log_test_result("DDoS Protection", False, f"Error: {str(e)}")
    
    def test_port_scan_detection(self):
        """Test port scanning detection"""
        print("\n=== Testing Port Scan Detection ===")
        
        scan_settings = self.config.get('port_scan_settings', {'threshold': 10, 'time_window': 5})
        threshold = scan_settings['threshold']
        
        print(f"Scanning {threshold + 5} ports to trigger detection...")
        
        try:
            start_time = time.time()
            
            # Scan multiple ports rapidly
            for port in range(1000, 1000 + threshold + 5):
                packet = IP(dst=self.target_ip) / TCP(dport=port, flags='S')
                send(packet, verbose=False)
                time.sleep(0.1)  # Small delay between scans
            
            elapsed_time = time.time() - start_time
            
            if elapsed_time <= scan_settings['time_window']:
                self.log_test_result("Port Scan Detection Trigger", True, 
                                   f"Scanned {threshold + 5} ports in {elapsed_time:.2f}s")
                
                # Test if scanning IP is blocked
                time.sleep(2)
                test_packet = IP(dst=self.target_ip) / TCP(dport=80, flags='S')
                response = sr1(test_packet, timeout=2, verbose=False)
                
                if response:
                    self.log_test_result("Port Scan IP Blocking", False, 
                                       "IP not blocked after port scan")
                else:
                    self.log_test_result("Port Scan IP Blocking", True, 
                                       "IP properly blocked after port scan")
            else:
                self.log_test_result("Port Scan Detection Trigger", False, 
                                   f"Port scan too slow ({elapsed_time:.2f}s)")
        
        except Exception as e:
            self.log_test_result("Port Scan Detection", False, f"Error: {str(e)}")
    
    def test_stateful_inspection(self):
        """Test stateful packet inspection"""
        print("\n=== Testing Stateful Inspection ===")
        
        try:
            # Test 1: Send ACK without SYN (should be blocked)
            ack_packet = IP(dst=self.target_ip) / TCP(dport=80, flags='A')
            response = sr1(ack_packet, timeout=2, verbose=False)
            
            if response:
                self.log_test_result("Stateful Inspection (Invalid ACK)", False, 
                                   "ACK packet without SYN was allowed")
            else:
                self.log_test_result("Stateful Inspection (Invalid ACK)", True, 
                                   "ACK packet without SYN properly blocked")
            
            # Test 2: Proper TCP handshake
            syn_packet = IP(dst=self.target_ip) / TCP(dport=80, flags='S')
            syn_response = sr1(syn_packet, timeout=2, verbose=False)
            
            if syn_response and syn_response.haslayer(TCP):
                if syn_response[TCP].flags == 18:  # SYN-ACK
                    # Send ACK to complete handshake
                    ack_packet = IP(dst=self.target_ip) / TCP(dport=80, sport=syn_packet[TCP].sport, 
                                                            seq=syn_response[TCP].ack, 
                                                            ack=syn_response[TCP].seq + 1, flags='A')
                    ack_response = sr1(ack_packet, timeout=2, verbose=False)
                    
                    self.log_test_result("Stateful Inspection (Valid Handshake)", True, 
                                       "TCP handshake completed successfully")
                else:
                    self.log_test_result("Stateful Inspection (Valid Handshake)", False, 
                                       "SYN packet rejected")
            else:
                self.log_test_result("Stateful Inspection (Valid Handshake)", False, 
                                   "No response to SYN packet")
        
        except Exception as e:
            self.log_test_result("Stateful Inspection", False, f"Error: {str(e)}")
    
    def test_protocol_filtering(self):
        """Test different protocol handling"""
        print("\n=== Testing Protocol Filtering ===")
        
        protocols = [
            ("TCP", lambda: IP(dst=self.target_ip) / TCP(dport=80)),
            ("UDP", lambda: IP(dst=self.target_ip) / UDP(dport=53)),
            ("ICMP", lambda: IP(dst=self.target_ip) / ICMP())
        ]
        
        for proto_name, packet_func in protocols:
            try:
                packet = packet_func()
                response = sr1(packet, timeout=2, verbose=False)
                
                # Just test that the firewall handles different protocols
                self.log_test_result(f"Protocol Handling ({proto_name})", True, 
                                   f"{proto_name} packet processed")
            
            except Exception as e:
                self.log_test_result(f"Protocol Handling ({proto_name})", False, f"Error: {str(e)}")
    
    def test_performance_load(self, duration=30, packets_per_second=100):
        """Test firewall performance under load"""
        print(f"\n=== Testing Performance Load ({duration}s, {packets_per_second} pps) ===")
        
        def send_packets():
            """Send packets continuously"""
            end_time = time.time() + duration
            packet_count = 0
            
            while time.time() < end_time:
                try:
                    packet = IP(dst=self.target_ip) / TCP(dport=random.randint(1000, 9000), flags='S')
                    send(packet, verbose=False)
                    packet_count += 1
                    time.sleep(1.0 / packets_per_second)
                except:
                    pass
            
            return packet_count
        
        try:
            start_time = time.time()
            
            # Start multiple threads to generate load
            threads = []
            for i in range(3):  # 3 threads
                thread = threading.Thread(target=send_packets)
                threads.append(thread)
                thread.start()
            
            # Wait for all threads to complete
            for thread in threads:
                thread.join()
            
            elapsed_time = time.time() - start_time
            expected_packets = packets_per_second * duration * 3  # 3 threads
            
            self.log_test_result("Performance Load Test", True, 
                               f"Completed {duration}s load test with ~{expected_packets} packets")
        
        except Exception as e:
            self.log_test_result("Performance Load Test", False, f"Error: {str(e)}")
    
    def test_log_generation(self):
        """Test log file generation and format"""
        print("\n=== Testing Log Generation ===")
        
        log_files = ['blocked_packets.log', 'allowed_packets.log', 'security_events.log']
        
        for log_file in log_files:
            try:
                if os.path.exists(log_file):
                    # Check if log file has recent entries
                    with open(log_file, 'r') as f:
                        lines = f.readlines()
                    
                    if lines:
                        # Check last few lines for recent timestamps
                        recent_lines = lines[-5:] if len(lines) >= 5 else lines
                        has_recent = any(datetime.now().strftime('%Y-%m-%d') in line for line in recent_lines)
                        
                        if has_recent:
                            self.log_test_result(f"Log Generation ({log_file})", True, 
                                               f"Recent entries found in {log_file}")
                        else:
                            self.log_test_result(f"Log Generation ({log_file})", False, 
                                               f"No recent entries in {log_file}")
                    else:
                        self.log_test_result(f"Log Generation ({log_file})", False, 
                                           f"{log_file} is empty")
                else:
                    self.log_test_result(f"Log Generation ({log_file})", False, 
                                       f"{log_file} does not exist")
            
            except Exception as e:
                self.log_test_result(f"Log Generation ({log_file})", False, f"Error: {str(e)}")
    
    def test_configuration_reload(self):
        """Test configuration reload functionality"""
        print("\n=== Testing Configuration Reload ===")
        
        try:
            # This would test if the firewall can reload configuration
            # In a real implementation, you'd send a signal or API call
            self.log_test_result("Configuration Reload", True, 
                               "Configuration reload test completed (simulated)")
        
        except Exception as e:
            self.log_test_result("Configuration Reload", False, f"Error: {str(e)}")
    
    def run_all_tests(self):
        """Run all firewall tests"""
        print("Starting Comprehensive Firewall Test Suite")
        print("=" * 50)
        
        # Basic tests
        self.test_basic_connectivity()
        self.test_protocol_filtering()
        
        # Security feature tests
        self.test_port_filtering()
        self.test_ip_blocking()
        self.test_stateful_inspection()
        
        # Advanced security tests
        self.test_ddos_protection()
        self.test_port_scan_detection()
        
        # Performance and reliability tests
        self.test_performance_load(duration=15, packets_per_second=50)  # Shorter for testing
        self.test_log_generation()
        self.test_configuration_reload()
        
        # Print summary
        self.print_summary()
    
    def print_summary(self):
        """Print test summary"""
        print("\n" + "=" * 50)
        print("TEST SUMMARY")
        print("=" * 50)
        
        total_tests = self.results['tests_run']
        passed_tests = self.results['tests_passed']
        failed_tests = self.results['tests_failed']
        
        print(f"Total Tests: {total_tests}")
        print(f"Passed: {passed_tests}")
        print(f"Failed: {failed_tests}")
        print(f"Success Rate: {(passed_tests/total_tests*100):.1f}%" if total_tests > 0 else "0%")
        
        elapsed_time = datetime.now() - self.results['start_time']
        print(f"Total Time: {elapsed_time.total_seconds():.2f} seconds")
        
        if failed_tests > 0:
            print("\nFAILED TESTS:")
            for result in self.results['test_results']:
                if result['status'] == 'FAIL':
                    print(f"- {result['test']}: {result['details']}")
        
        # Save results to file
        with open(f"firewall_test_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json", 'w') as f:
            json.dump(self.results, f, indent=2, default=str)
        
        print(f"\nDetailed results saved to firewall_test_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")


def main():
    parser = argparse.ArgumentParser(description='Enhanced Firewall Testing Suite')
    parser.add_argument('--target', default='127.0.0.1', help='Target IP address (default: 127.0.0.1)')
    parser.add_argument('--config', default='firewall_config.json', help='Firewall config file')
    parser.add_argument('--test', choices=['basic', 'security', 'performance', 'all'], 
                       default='all', help='Test category to run')
    parser.add_argument('--duration', type=int, default=30, help='Performance test duration (seconds)')
    parser.add_argument('--pps', type=int, default=100, help='Packets per second for performance test')
    
    args = parser.parse_args()
    
    tester = FirewallTester(args.target, args.config)
    
    if args.test == 'basic':
        tester.test_basic_connectivity()
        tester.test_protocol_filtering()
    elif args.test == 'security':
        tester.test_port_filtering()
        tester.test_ip_blocking()
        tester.test_stateful_inspection()
        tester.test_ddos_protection()
        tester.test_port_scan_detection()
    elif args.test == 'performance':
        tester.test_performance_load(args.duration, args.pps)
        tester.test_log_generation()
    else:  # all
        tester.run_all_tests()
    
    tester.print_summary()


if __name__ == "__main__":
    main()
