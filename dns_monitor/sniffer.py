from scapy.all import sniff, get_if_list
from datetime import datetime
from dns_monitor.analyzer import analyze_domain
from dns_monitor.paths import LOG_FILE
import requests

IP_COUNTRY_CACHE = {}


def get_ip_info(ip):
    if ip in IP_COUNTRY_CACHE:
        return IP_COUNTRY_CACHE[ip]

    try:
        res = requests.get(f"http://ip-api.com/json/{ip}", timeout=2).json()
        country = res.get("country", "Unknown")
    except:
        country = "Unknown"

    IP_COUNTRY_CACHE[ip] = country
    return country


def log_data(timestamp, domain, status, ip="Unknown", country="Unknown"):
    log = f"{timestamp},{domain},{status},{ip},{country}\n"
    with open(LOG_FILE, mode='a') as file:
        file.write(log)


def process_packet(packet):
    timestamp = datetime.now().strftime("%H:%M:%S")
    ip = packet["IP"].dst if packet.haslayer("IP") else "Unknown"
    country = get_ip_info(ip) if ip != "Unknown" else "Unknown"

    # 🟢 DNS Traffic
    if packet.haslayer("DNSQR"):
        domain = packet["DNSQR"].qname.decode(errors="ignore").rstrip('.')
        if domain == "ip-api.com":
            return

        status = analyze_domain(domain)

        print(f"[DNS] {domain} → {status}")
        log_data(timestamp, domain, status, ip, country)

    # 🔵 HTTPS Traffic (DoH detection)
    elif packet.haslayer("TCP") and packet.haslayer("Raw"):
        try:
            payload = packet["Raw"].load.decode(errors="ignore").lower()

            # Detect known DoH providers
            if "dns.google" in payload:
                domain = "DoH (Google)"
                result = "Encrypted DNS"

            elif "cloudflare-dns.com" in payload:
                domain = "DoH (Cloudflare)"
                result = "Encrypted DNS"

            elif "quad9.net" in payload:
                domain = "DoH (Quad9)"
                result = "Encrypted DNS"

            else:
                return  # ignore normal HTTPS

            print(f"[HTTPS] {domain} → {result}")
            log_data(timestamp, domain, result, ip, country)

        except:
            pass


def start_sniffing():
    interfaces = get_if_list()

    print("\n🔍 Testing interfaces...\n")

    for iface in interfaces:
        try:
            print(f"👉 Trying: {iface}")

            packets = sniff(
                iface=iface,
                filter="tcp port 443 or udp port 53",
                timeout=5,
                store=True
            )

            if packets:
                print(f"\n✅ Working interface found: {iface}\n")

                sniff(
                    iface=iface,
                    filter="tcp port 443 or udp port 53",
                    prn=process_packet,
                    store=False
                )

                break
            else:
                print("❌ No traffic on this interface\n")

        except Exception as e:
            print(f"❌ Error on {iface}: {e}\n")
