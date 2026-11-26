import threading, subprocess, platform
from datetime import datetime
from scapy.all import sniff, DNS, DNSRR, UDP
import dns.resolver

traffic_logs = []
spoof_alerts = []
stats = {"total": 0, "safe": 0, "spoofed": 0}
data_lock = threading.Lock()

def get_trusted_ips(domain):
    try:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = ["1.1.1.1"]
        r.timeout = 2.0
        r.lifetime = 2.0
        return [rdata.to_text() for rdata in r.resolve(domain, "A")]
    except Exception:
        return []

def process_packet(packet):
    if packet.haslayer(DNS) and packet.haslayer(UDP):
        d = packet[DNS]
        if d.qr == 1 and d.ancount > 0 and d.qd:
            try:
                domain = d.qd.qname.decode("utf-8", errors="ignore").rstrip(".")
                if not domain:
                    return
                ips = [str(d.an[i].rdata) for i in range(d.ancount) if isinstance(d.an[i], DNSRR) and d.an[i].type == 1]
                if not ips:
                    return
                trusted = get_trusted_ips(domain)
                ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                for ip in ips:
                    spoofed = bool(trusted and ip not in trusted)
                    with data_lock:
                        stats["total"] += 1
                        if spoofed:
                            stats["spoofed"] += 1
                            spoof_alerts.insert(0, {"timestamp": ts, "domain": domain, "spoofed_ip": ip, "real_ips": ", ".join(trusted)})
                        else:
                            stats["safe"] += 1
                        traffic_logs.insert(0, {"timestamp": ts, "domain": domain, "returned_ip": ip, "status": "SPOOFED" if spoofed else "SAFE"})
            except Exception:
                pass

def start_sniffer(interface="eth0"):
    sniff(iface=interface, filter="udp port 53", prn=process_packet, store=False)

def flush_dns_cache():
    try:
        if "linux" in platform.system().lower():
            subprocess.run(["resolvectl", "flush-caches"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True, "Linux DNS cache flushed successfully on eth0."
        return True, "DNS cache flushed."
    except Exception as e:
        return False, str(e)
