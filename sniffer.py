from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

def analyze_packet(packet):
    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        elif ICMP in packet:
            protocol = "ICMP"
        else:
            protocol = "Other"

        print("\n------------------------------")
        print("Source IP      :", source_ip)
        print("Destination IP :", destination_ip)
        print("Protocol       :", protocol)

        if Raw in packet:
            payload = packet[Raw].load
            print("Payload        :", payload[:50])

print("Starting Network Sniffer...")
print("Capturing packets... Press Ctrl+C to stop.")

sniff(prn=analyze_packet, store=False)
