# Test Script for Firewall Features

import os
import time
from scapy.all import IP, TCP, UDP, ICMP, send

def packet_filtering_test(target_ip):
    print("[Test] Packet Filtering Test")
    packet = IP(src="192.168.1.200", dst=target_ip) / TCP(sport=12345, dport=80)
    send(packet)
    print("Packet sent for filtering test.")

def stateful_inspection_test(target_ip):
    print("[Test] Stateful Packet Inspection Test")
    packet1 = IP(src="192.168.1.200", dst=target_ip) / TCP(sport=12345, dport=80, flags='S')
    packet2 = IP(src="192.168.1.200", dst=target_ip) / TCP(sport=12345, dport=80, flags='A')
    send(packet1)
    time.sleep(1)
    send(packet2)
    print("SYN and ACK packets sent for stateful test.")

def ddos_detection_test(target_ip, target_port, packet_count=200):
    print("[Test] DDoS Detection Test")
    for i in range(packet_count):
        packet = IP(src=f"192.168.1.{i % 255}", dst=target_ip) / TCP(dport=target_port)
        send(packet, verbose=False)
    print("DDoS test completed.")

def port_filtering_test(target_ip):
    print("[Test] Port Filtering Test")
    blocked_port = 9999
    packet = IP(src="192.168.1.200", dst=target_ip) / TCP(sport=12345, dport=blocked_port)
    send(packet)
    print(f"Packet sent to blocked port {blocked_port}.")

def ip_block_test(blocked_ip, target_ip):
    print("[Test] IP Blocking Test")
    packet = IP(src=blocked_ip, dst=target_ip) / TCP(sport=12345, dport=80)
    send(packet)
    print(f"Packet sent from blocked IP {blocked_ip}.")

def geoip_block_test(target_ip, blocked_country_code="RU"):
    print(f"[Test] GeoIP Blocking Test for Country: {blocked_country_code}")
    # Assuming firewall blocks country codes (use real testing IPs if needed)
    packet = IP(src="203.0.113.5", dst=target_ip) / TCP(sport=12345, dport=80)
    send(packet)
    print("GeoIP test packet sent.")

def logging_test(target_ip):
    print("[Test] Logging Test")
    packet = IP(src="192.168.1.200", dst=target_ip) / TCP(sport=12345, dport=80)
    send(packet)
    print("Packet sent for logging verification.")

if __name__ == "__main__":
    target_ip = "192.168.1.100"
    packet_filtering_test(target_ip)
    stateful_inspection_test(target_ip)
    ddos_detection_test(target_ip, 80)
    port_filtering_test(target_ip)
    ip_block_test("192.168.1.105", target_ip)
    geoip_block_test(target_ip)
    logging_test(target_ip)
    print("All tests completed. Check logs for results.")
