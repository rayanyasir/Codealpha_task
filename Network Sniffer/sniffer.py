from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, wrpcap
from datetime import datetime
import atexit

# storage for packets
captured_packets = []

def preview_payload(payload_bytes, limit=32):
    s = payload_bytes[:limit]
    return ''.join(chr(b) if 32 <= b < 127 else '.' for b in s)

# callback for every packet
def handle_packet(pkt):
    t = datetime.now().strftime("%H:%M:%S")

    if IP in pkt:  
        ip = pkt[IP]

        proto = None
        sport = dport = ''
        if TCP in pkt:
            proto = "TCP"
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
        elif UDP in pkt:
            proto = "UDP"
            sport, dport = pkt[UDP].sport, pkt[UDP].dport
        elif ICMP in pkt:
            proto = "ICMP"
        else:
            proto = f"IPproto({ip.proto})"

        payload = ''
        if Raw in pkt:
            try:
                payload = preview_payload(bytes(pkt[Raw].load))
            except Exception:
                payload = '<binary>'

        length = len(pkt)
        print(f"[{t}] {ip.src}:{sport} -> {ip.dst}:{dport} {proto} len={length} {payload}")

        # save this packet to list
        captured_packets.append(pkt)

def save_pcap():
    if captured_packets:
        filename = "capture.pcap"
        wrpcap(filename, captured_packets)
        print(f"\n✅ Saved {len(captured_packets)} packets to {filename}")
    else:
        print("\n⚠️ No packets captured, nothing saved.")

def main():
    print("Sniffer started successfully. Press CTRL+C to stop.")
    atexit.register(save_pcap)  # always save when program exits
    sniff(prn=handle_packet, store=False)

if __name__ == "__main__":
    main()
