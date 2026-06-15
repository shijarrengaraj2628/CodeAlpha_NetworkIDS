from scapy.all import sniff, IP
SUSPICIOUS_IPS = ["192.168.1.100", "10.0.0.5"]

def detect_intrusion(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        print(f"Traffic: {src_ip} -> {dst_ip}")

        if src_ip in SUSPICIOUS_IPS:
            print(f"[ALERT] Suspicious activity detected from {src_ip}")

print("Network Intrusion Detection System Started...")
sniff(prn=detect_intrusion, count=10)