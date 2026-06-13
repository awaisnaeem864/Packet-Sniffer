from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime

# File to store logs
log_file = "network_log.txt"

# Suspicious ports (basic detection)
SUSPICIOUS_PORTS = [4444, 5555, 1337, 9999]

def log(text):
    with open(log_file, "a") as f:
        f.write(text + "\n")

def analyze_packet(packet):
    if not packet.haslayer(IP):
        return

    ip = packet[IP]
    time = datetime.now().strftime("%H:%M:%S")

    protocol = "OTHER"
    details = ""

    # TCP
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        protocol = "TCP"
        details = f"{tcp.sport} → {tcp.dport}"

        # Suspicious port check
        if tcp.dport in SUSPICIOUS_PORTS or tcp.sport in SUSPICIOUS_PORTS:
            print(f"[⚠ ALERT] Suspicious Port Activity: {ip.src} → {ip.dst}:{tcp.dport}")

    # UDP
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        protocol = "UDP"
        details = f"{udp.sport} → {udp.dport}"

    # ICMP
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
        details = "Ping/Request"

    # DNS filter (port 53)
    if packet.haslayer(UDP) and packet[UDP].dport == 53:
        protocol = "DNS Query"

    output = f"[{time}] {ip.src} → {ip.dst} | {protocol} | {details}"

    print(output)
    log(output)

print("\n🚀 Smart Network Sniffer V2 Started...")
print("📡 Monitoring traffic...\n")

sniff(prn=analyze_packet, store=False)