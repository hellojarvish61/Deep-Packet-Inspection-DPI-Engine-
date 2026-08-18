#!/usr/bin/env python3
"""
Generate a LARGE pcap file for throughput benchmarking, reusing the
packet-crafting helpers from generate_test_pcap.py.
"""
import sys
import random
sys.path.insert(0, '.')
from generate_test_pcap import (
    PCAPWriter, create_ethernet_header, create_ip_header, create_tcp_header,
    create_udp_header, create_tls_client_hello, create_http_request, create_dns_query
)

random.seed(42)

TARGET_PACKETS = int(sys.argv[1]) if len(sys.argv) > 1 else 200_000
OUT_FILE = sys.argv[2] if len(sys.argv) > 2 else 'bench.pcap'

writer = PCAPWriter(OUT_FILE)

user_mac = '00:11:22:33:44:55'
gateway_mac = 'aa:bb:cc:dd:ee:ff'

snis = [
    'www.google.com', 'www.youtube.com', 'www.facebook.com', 'www.instagram.com',
    'twitter.com', 'www.amazon.com', 'www.netflix.com', 'github.com',
    'discord.com', 'zoom.us', 'web.telegram.org', 'www.tiktok.com',
    'open.spotify.com', 'www.cloudflare.com', 'www.microsoft.com', 'www.apple.com'
]
http_hosts = ['example.com', 'httpbin.org', 'test-site.local', 'news.example.org']
dns_domains = ['www.google.com', 'www.youtube.com', 'www.facebook.com', 'api.twitter.com']

seq_base = 1000
packets_written = 0

while packets_written < TARGET_PACKETS:
    choice = random.random()
    src_port = random.randint(49152, 65535)
    user_ip = f"192.168.1.{random.randint(2,254)}"

    if choice < 0.55:
        # TLS connection: SYN, SYN-ACK, ACK, Client Hello (4 packets)
        sni = random.choice(snis)
        dst_ip = f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        dst_port = 443

        eth = create_ethernet_header(user_mac, gateway_mac)
        tcp = create_tcp_header(src_port, dst_port, seq_base, 0, 0x02)
        ip = create_ip_header(user_ip, dst_ip, 6, len(tcp))
        writer.write_packet(eth + ip + tcp); packets_written += 1

        tcp = create_tcp_header(dst_port, src_port, seq_base + 1000, seq_base + 1, 0x12)
        ip = create_ip_header(dst_ip, user_ip, 6, len(tcp))
        eth2 = create_ethernet_header(gateway_mac, user_mac)
        writer.write_packet(eth2 + ip + tcp); packets_written += 1

        eth = create_ethernet_header(user_mac, gateway_mac)
        tcp = create_tcp_header(src_port, dst_port, seq_base + 1, seq_base + 1001, 0x10)
        ip = create_ip_header(user_ip, dst_ip, 6, len(tcp))
        writer.write_packet(eth + ip + tcp); packets_written += 1

        tls_data = create_tls_client_hello(sni)
        tcp = create_tcp_header(src_port, dst_port, seq_base + 1, seq_base + 1001, 0x18)
        ip = create_ip_header(user_ip, dst_ip, 6, len(tcp) + len(tls_data))
        writer.write_packet(eth + ip + tcp + tls_data); packets_written += 1

        seq_base += 10000

    elif choice < 0.75:
        # HTTP connection: SYN + GET request (2 packets)
        host = random.choice(http_hosts)
        dst_ip = f"93.184.{random.randint(0,255)}.{random.randint(1,254)}"
        dst_port = 80

        eth = create_ethernet_header(user_mac, gateway_mac)
        tcp = create_tcp_header(src_port, dst_port, seq_base, 0, 0x02)
        ip = create_ip_header(user_ip, dst_ip, 6, len(tcp))
        writer.write_packet(eth + ip + tcp); packets_written += 1

        http_data = create_http_request(host, path=f"/page{random.randint(1,50)}")
        tcp = create_tcp_header(src_port, dst_port, seq_base + 1, 1, 0x18)
        ip = create_ip_header(user_ip, dst_ip, 6, len(tcp) + len(http_data))
        writer.write_packet(eth + ip + tcp + http_data); packets_written += 1

        seq_base += 10000

    else:
        # DNS query (1 packet)
        domain = random.choice(dns_domains)
        dns_server = '8.8.8.8'
        dns_data = create_dns_query(domain)
        eth = create_ethernet_header(user_mac, gateway_mac)
        udp = create_udp_header(src_port, 53, len(dns_data))
        ip = create_ip_header(user_ip, dns_server, 17, len(udp) + len(dns_data))
        writer.write_packet(eth + ip + udp + dns_data); packets_written += 1

writer.close()
print(f"Wrote {packets_written} packets to {OUT_FILE}")
