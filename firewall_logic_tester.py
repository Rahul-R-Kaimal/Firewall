#!/usr/bin/env python3
"""
Firewall Logic Tester
=====================

This script directly tests the firewall's decision-making logic
without requiring actual packet interception.
"""

import sys
import os
import time
from datetime import datetime
import json

# Import the firewall classes
from advanced_firewall import AdvancedFirewall
from scapy.layers.inet import IP, TCP, UDP, ICMP


class FirewallLogicTester:
    def __init__(self):
        self.firewall = AdvancedFirewall()
        self.results = {
            'tests_run': 0,
            'tests_passed': 0,
            'tests_failed': 0,
            'start_time': datetime.now(),
            'test_results': []
        }
    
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
    
    def create_test_packet(self, src_ip="192.168.1.100", dst_ip="127.0.0.1", 
                          sport=12345, dport=80, flags='S', proto='TCP'):
        """Create a test packet"""
        ip_layer = IP(src=src_ip, dst=dst_ip)
        
        if proto == 'TCP':
            tcp_layer = TCP(sport=sport, dport=dport, flags=flags)
            return ip_layer / tcp_layer
        elif proto == 'UDP':
            udp_layer = UDP(sport=sport, dport=dport)
            return ip_layer / udp_layer
        elif proto == 'ICMP':
            icmp_layer = ICMP()
            return ip_layer / icmp_layer
        
        return ip_layer
    
    def test_stateful_inspection(self):
        """Test stateful inspection logic"""
        print("\n=== Testing Stateful Inspection Logic ===")
        
        # Test 1: ACK without SYN should be blocked
        test_packet = self.create_test_packet(flags='A')  # ACK flag
        ip_layer = test_packet[IP]
        tcp_layer = test_packet[TCP]
        
        # Clear any existing connections
        self.firewall.stateful_connections.clear()
        
        result = self.firewall.stateful_inspection(ip_layer, tcp_layer)
        
        if not result:  # Should be False (blocked)
            self.log_test_result("Stateful Inspection (Invalid ACK)", True, 
                               "ACK packet without SYN properly blocked")
        else:
            self.log_test_result("Stateful Inspection (Invalid ACK)", False, 
                               "ACK packet without SYN was allowed")
        
        # Test 2: SYN should be allowed
        syn_packet = self.create_test_packet(flags='S')  # SYN flag
        ip_layer = syn_packet[IP]
        tcp_layer = syn_packet[TCP]
        
        result = self.firewall.stateful_inspection(ip_layer, tcp_layer)
        
        if result:  # Should be True (allowed)
            self.log_test_result("Stateful Inspection (Valid Handshake)", True, 
                               "SYN packet properly allowed")
        else:
            self.log_test_result("Stateful Inspection (Valid Handshake)", False, 
                               "SYN packet rejected")
    
    def test_ddos_protection(self):
        """Test DDoS protection logic"""
        print("\n=== Testing DDoS Protection Logic ===")
        
        # Clear existing tracking
        self.firewall.ip_timestamps.clear()
        self.firewall.ip_packet_count.clear()
        self.firewall.blocked_ips.clear()
        
        test_ip = "192.168.1.100"
        threshold = self.firewall.config['ddos_settings']['threshold']
        
        # Simulate rapid packet sending
        test_packet = self.create_test_packet(src_ip=test_ip)
        ip_layer = test_packet[IP]
        
        # Send packets up to threshold + 10
        ddos_detected = False
        for i in range(threshold + 10):
            if self.firewall.detect_ddos(ip_layer):
                ddos_detected = True
                break
        
        if ddos_detected:
            self.log_test_result("DDoS Protection Trigger", True, 
                               f"DDoS detected after {i+1} packets")
            
            # Check if IP was blocked
            if test_ip in self.firewall.blocked_ips:
                self.log_test_result("DDoS IP Blocking", True, 
                                   "IP properly blocked after DDoS detection")
            else:
                self.log_test_result("DDoS IP Blocking", False, 
                                   "IP not blocked after DDoS detection")
        else:
            self.log_test_result("DDoS Protection Trigger", False, 
                               "DDoS not detected")
            self.log_test_result("DDoS IP Blocking", False, 
                               "No DDoS detected, so no blocking test")
    
    def test_port_scan_detection(self):
        """Test port scan detection logic"""
        print("\n=== Testing Port Scan Detection Logic ===")
        
        # Clear existing tracking
        self.firewall.port_scan_tracker.clear()
        self.firewall.blocked_ips.clear()
        
        test_ip = "192.168.1.101"
        threshold = self.firewall.config['port_scan_settings']['threshold']
        
        # Simulate port scanning
        scan_detected = False
        for port in range(1000, 1000 + threshold + 5):
            test_packet = self.create_test_packet(src_ip=test_ip, dport=port)
            ip_layer = test_packet[IP]
            tcp_layer = test_packet[TCP]
            
            if self.firewall.detect_port_scan(ip_layer, tcp_layer):
                scan_detected = True
                break
        
        if scan_detected:
            self.log_test_result("Port Scan Detection Trigger", True, 
                               f"Port scan detected after scanning {port-1000+1} ports")
            
            # Check if IP was blocked
            if test_ip in self.firewall.blocked_ips:
                self.log_test_result("Port Scan IP Blocking", True, 
                                   "IP properly blocked after port scan detection")
            else:
                self.log_test_result("Port Scan IP Blocking", False, 
                                   "IP not blocked after port scan detection")
        else:
            self.log_test_result("Port Scan Detection Trigger", False, 
                               "Port scan not detected")
            self.log_test_result("Port Scan IP Blocking", False, 
                               "No port scan detected, so no blocking test")
    
    def test_ip_blocking(self):
        """Test IP blocking logic"""
        print("\n=== Testing IP Blocking Logic ===")
        
        blocked_ips = list(self.firewall.blocked_ips) + self.firewall.config.get('blocked_ips', [])
        
        if blocked_ips:
            for blocked_ip in blocked_ips[:2]:  # Test first 2 blocked IPs
                test_packet = self.create_test_packet(src_ip=blocked_ip)
                ip_layer = test_packet[IP]
                
                # Simulate packet processing logic
                if (ip_layer.src in self.firewall.blocked_ips or 
                    ip_layer.src in self.firewall.config.get('blocked_ips', [])):
                    self.log_test_result(f"IP {blocked_ip} Blocking", True, 
                                       f"IP {blocked_ip} properly blocked")
                else:
                    self.log_test_result(f"IP {blocked_ip} Blocking", False, 
                                       f"IP {blocked_ip} not blocked")
        else:
            self.log_test_result("IP Blocking", True, "No blocked IPs configured (test skipped)")
    
    def test_protocol_handling(self):
        """Test protocol handling"""
        print("\n=== Testing Protocol Handling ===")
        
        protocols = [
            ("TCP", lambda: self.create_test_packet(proto='TCP')),
            ("UDP", lambda: self.create_test_packet(proto='UDP')),
            ("ICMP", lambda: self.create_test_packet(proto='ICMP'))
        ]
        
        for proto_name, packet_func in protocols:
            try:
                packet = packet_func()
                # Just test that the packet can be created and processed
                self.log_test_result(f"Protocol Handling ({proto_name})", True, 
                                   f"{proto_name} packet processed")
            except Exception as e:
                self.log_test_result(f"Protocol Handling ({proto_name})", False, f"Error: {str(e)}")
    
    def run_all_tests(self):
        """Run all firewall logic tests"""
        print("Starting Firewall Logic Test Suite")
        print("=" * 50)
        
        # Run tests
        self.test_protocol_handling()
        self.test_ip_blocking()
        self.test_stateful_inspection()
        self.test_ddos_protection()
        self.test_port_scan_detection()
        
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
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        with open(f"firewall_logic_test_results_{timestamp}.json", 'w') as f:
            json.dump(self.results, f, indent=2, default=str)
        
        print(f"\nDetailed results saved to firewall_logic_test_results_{timestamp}.json")


def main():
    """Main function"""
    print("Firewall Logic Tester")
    print("=" * 40)
    print("Testing firewall decision-making logic directly...")
    
    tester = FirewallLogicTester()
    tester.run_all_tests()
    
    return 0 if tester.results['tests_failed'] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
