#!/usr/bin/env python3
"""
Generate a test PCAP file with various protocols for DPI testing.
Includes TLS Client Hello with SNI, HTTP, DNS, etc.
"""

import struct
import random

class PCAPWriter:
    def __init__(self, filename):
        self.file = open(filename, 'wb')
        self.write_global_header()
        self.timestamp = 1700000000
        
    def write_global_header(self):
        # Magic, version 2.4, timezone 0, sigfigs 0, snaplen 65535, linktype Ethernet
        header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        self.file.write(header)
        
    def write_packet(self, data):
        ts_sec = self.timestamp
        ts_usec = random.randint(0, 999999)
        self.timestamp += 1
        
        pkt_header = struct.pack('<IIII', ts_sec, ts_usec, len(data), len(data))
        self.file.write(pkt_header)
        self.file.write(data)
        
    def close(self):
        self.file.close()


def create_ethernet_header(src_mac, dst_mac, ethertype=0x0800):
    return bytes.fromhex(dst_mac.replace(':', '')) + \
           bytes.fromhex(src_mac.replace(':', '')) + \
           struct.pack('>H', ethertype)


def create_ip_header(src_ip, dst_ip, protocol, payload_len):
    version_ihl = 0x45
    tos = 0
    total_len = 20 + payload_len
    ident = random.randint(1, 65535)
    flags_frag = 0x4000  # Don't fragment
    ttl = 64
    checksum = 0
    
    header = struct.pack('>BBHHHBBH',
                         version_ihl, tos, total_len,
                         ident, flags_frag,
                         ttl, protocol, checksum)
    
    header += bytes([int(x) for x in src_ip.split('.')])
    header += bytes([int(x) for x in dst_ip.split('.')])
    
    return header


def create_tcp_header(src_port, dst_port, seq, ack, flags, payload_len=0):
    data_offset = 5 << 4  # 5 * 4 = 20 bytes
    window = 65535
    checksum = 0
    urgent = 0
    
    return struct.pack('>HHIIBBHHH',
                       src_port, dst_port,
                       seq, ack,
                       data_offset, flags,
                       window, checksum, urgent)


def create_udp_header(src_port, dst_port, payload_len):
    length = 8 + payload_len
    checksum = 0
    return struct.pack('>HHHH', src_port, dst_port, length, checksum)


def create_tls_client_hello(sni):
    """Create a TLS Client Hello with SNI extension."""
    
    # SNI extension
    sni_bytes = sni.encode('ascii')
    sni_entry = struct.pack('>BH', 0, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack('>H', len(sni_entry)) + sni_entry
    sni_ext = struct.pack('>HH', 0x0000, len(sni_list)) + sni_list
    
    # Supported versions extension (TLS 1.3)
    supported_versions = struct.pack('>HHB', 0x002b, 3, 2) + struct.pack('>H', 0x0304)
    
    # All extensions
    extensions = sni_ext + supported_versions
    extensions_data = struct.pack('>H', len(extensions)) + extensions
    
    # Client Hello body
    client_version = struct.pack('>H', 0x0303)  # TLS 1.2
    random_bytes = bytes([random.randint(0, 255) for _ in range(32)])
    session_id = struct.pack('B', 0)  # No session ID
    cipher_suites = struct.pack('>H', 4) + struct.pack('>HH', 0x1301, 0x1302)  # TLS_AES_128_GCM, TLS_AES_256_GCM
    compression = struct.pack('BB', 1, 0)  # No compression
    
    client_hello_body = client_version + random_bytes + session_id + cipher_suites + compression + extensions_data
    
    # Handshake header
    handshake = struct.pack('B', 0x01)  # Client Hello
    handshake += struct.pack('>I', len(client_hello_body))[1:]  # 3-byte length
    handshake += client_hello_body
    
    # TLS record header
    record = struct.pack('B', 0x16)  # Handshake
    record += struct.pack('>H', 0x0301)  # TLS 1.0 for record layer
    record += struct.pack('>H', len(handshake))
    record += handshake
    
    return record


def create_http_request(host, path='/', method='GET', user_agent='DPI-Test/1.0',
                        content_type=None, body=None):
    """Create an HTTP/1.1 request packet payload."""
    lines = [
        f"{method} {path} HTTP/1.1",
        f"Host: {host}",
        f"User-Agent: {user_agent}",
        "Accept: */*",
        "Connection: keep-alive",
    ]
    if content_type:
        lines.append(f"Content-Type: {content_type}")
    if body:
        lines.append(f"Content-Length: {len(body)}")
    lines += ['', '']  # blank line terminator
    request = '\r\n'.join(lines).encode()
    if body:
        request += body.encode() if isinstance(body, str) else body
    return request


def create_http_response(status_code=200, status_text='OK',
                         content_type='text/html', server='nginx/1.18.0',
                         body='<html><body>OK</body></html>',
                         location=None):
    """Create an HTTP/1.1 response packet payload."""
    body_bytes = body.encode() if isinstance(body, str) else body
    lines = [
        f"HTTP/1.1 {status_code} {status_text}",
        f"Server: {server}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body_bytes)}",
    ]
    if location:
        lines.append(f"Location: {location}")
    lines += ['', '']
    return '\r\n'.join(lines).encode() + body_bytes


def create_dns_query(domain):
    # Transaction ID
    txid = struct.pack('>H', random.randint(1, 65535))
    # Flags: standard query
    flags = struct.pack('>H', 0x0100)
    # Questions: 1, Answers: 0, Authority: 0, Additional: 0
    counts = struct.pack('>HHHH', 1, 0, 0, 0)
    
    # Question section
    question = b''
    for label in domain.split('.'):
        question += struct.pack('B', len(label)) + label.encode()
    question += struct.pack('B', 0)  # Null terminator
    question += struct.pack('>HH', 1, 1)  # Type A, Class IN
    
    return txid + flags + counts + question


def main():
    writer = PCAPWriter('test_dpi.pcap')
    
    # Source: User's machine
    user_mac    = '00:11:22:33:44:55'
    user_ip     = '192.168.1.100'
    gateway_mac = 'aa:bb:cc:dd:ee:ff'
    
    # --- TLS connections with SNI ---
    tls_connections = [
        ('142.250.185.206', 'www.google.com',     443),
        ('142.250.185.110', 'www.youtube.com',    443),
        ('157.240.1.35',    'www.facebook.com',   443),
        ('157.240.1.174',   'www.instagram.com',  443),
        ('104.244.42.65',   'twitter.com',        443),
        ('52.94.236.248',   'www.amazon.com',     443),
        ('23.52.167.61',    'www.netflix.com',    443),
        ('140.82.114.4',    'github.com',         443),
        ('104.16.85.20',    'discord.com',        443),
        ('35.186.224.25',   'zoom.us',            443),
        ('35.186.227.140',  'web.telegram.org',   443),
        ('99.86.0.100',     'www.tiktok.com',     443),
        ('35.186.224.47',   'open.spotify.com',   443),
        ('192.0.78.24',     'www.cloudflare.com', 443),
        ('13.107.42.14',    'www.microsoft.com',  443),
        ('17.253.144.10',   'www.apple.com',      443),
    ]

    # --- HTTP connections (Deep HTTP Inspection test cases) ---
    # Each tuple: (dst_ip, host, path, method, user_agent, content_type, body)
    http_connections = [
        # Standard browser GET
        ('93.184.216.34',   'example.com',  '/',              'GET',  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0',
         None, None),
        # API GET with curl
        ('185.199.108.153', 'httpbin.org',  '/get',           'GET',  'curl/7.88.1',
         None, None),
        # POST with JSON body (login attempt)
        ('93.184.216.34',   'example.com',  '/api/v1/login',  'POST', 'python-requests/2.28.0',
         'application/json', '{"username":"admin","password":"test123"}'),
        # Bot scraper
        ('185.199.108.153', 'httpbin.org',  '/api/data?page=1','GET','Scrapy/2.9 (+https://scrapy.org)',
         None, None),
        # Admin path (useful for --block-path /admin)
        ('93.184.216.34',   'example.com',  '/admin/settings','GET', 'Mozilla/5.0 (X11; Linux x86_64)',
         None, None),
    ]

    # --- HTTP response scenarios ---
    http_responses = [
        # 200 OK JSON API
        ('93.184.216.34', 200, 'OK',           'application/json', 'nginx/1.18.0',
         '{"status":"ok","data":[]}', None),
        # 301 Redirect
        ('185.199.108.153', 301, 'Moved Permanently', 'text/html', 'Apache/2.4',
         '<html>Redirecting...</html>', 'https://httpbin.org/get'),
        # 404 Not Found
        ('93.184.216.34', 404, 'Not Found',    'text/html', 'nginx/1.18.0',
         '<html><body>Not Found</body></html>', None),
    ]

    # --- DNS queries ---
    dns_queries = [
        'www.google.com',
        'www.youtube.com',
        'www.facebook.com',
        'api.twitter.com',
    ]
    
    seq_base = 1000
    
    # Generate TLS/HTTPS packets
    for dst_ip, sni, dst_port in tls_connections:
        src_port = random.randint(49152, 65535)
        
        eth = create_ethernet_header(user_mac, gateway_mac)
        
        # TCP SYN
        tcp = create_tcp_header(src_port, dst_port, seq_base, 0, 0x02)
        ip  = create_ip_header(user_ip, dst_ip, 6, len(tcp))
        writer.write_packet(eth + ip + tcp)
        
        # TCP SYN-ACK
        tcp = create_tcp_header(dst_port, src_port, seq_base + 1000, seq_base + 1, 0x12)
        ip  = create_ip_header(dst_ip, user_ip, 6, len(tcp))
        writer.write_packet(create_ethernet_header(gateway_mac, user_mac) + ip + tcp)
        
        # TCP ACK
        tcp = create_tcp_header(src_port, dst_port, seq_base + 1, seq_base + 1001, 0x10)
        ip  = create_ip_header(user_ip, dst_ip, 6, len(tcp))
        writer.write_packet(eth + ip + tcp)
        
        # TLS Client Hello with SNI
        tls_data = create_tls_client_hello(sni)
        tcp = create_tcp_header(src_port, dst_port, seq_base + 1, seq_base + 1001, 0x18)
        ip  = create_ip_header(user_ip, dst_ip, 6, len(tcp) + len(tls_data))
        writer.write_packet(eth + ip + tcp + tls_data)
        
        seq_base += 10000

    # Generate HTTP request + response pairs
    for i, (dst_ip, host, path, method, ua, ct, body) in enumerate(http_connections):
        src_port = random.randint(49152, 65535)
        eth = create_ethernet_header(user_mac, gateway_mac)
        
        # TCP SYN
        tcp = create_tcp_header(src_port, 80, seq_base, 0, 0x02)
        ip  = create_ip_header(user_ip, dst_ip, 6, len(tcp))
        writer.write_packet(eth + ip + tcp)
        
        # HTTP Request (PSH+ACK)
        http_req  = create_http_request(host, path, method, ua, ct, body)
        tcp = create_tcp_header(src_port, 80, seq_base + 1, 1, 0x18)
        ip  = create_ip_header(user_ip, dst_ip, 6, len(tcp) + len(http_req))
        writer.write_packet(eth + ip + tcp + http_req)
        
        # HTTP Response (from server side) — use matching response from http_responses list
        resp_tuple = http_responses[i % len(http_responses)]
        _, status_code, status_text, resp_ct, server, resp_body, location = resp_tuple
        http_res = create_http_response(status_code, status_text, resp_ct, server, resp_body, location)
        tcp = create_tcp_header(80, src_port, 1, seq_base + 1 + len(http_req), 0x18)
        ip  = create_ip_header(dst_ip, user_ip, 6, len(tcp) + len(http_res))
        writer.write_packet(create_ethernet_header(gateway_mac, user_mac) + ip + tcp + http_res)
        
        seq_base += 10000

    # Generate DNS queries
    dns_server = '8.8.8.8'
    for domain in dns_queries:
        src_port = random.randint(49152, 65535)
        dns_data = create_dns_query(domain)
        eth = create_ethernet_header(user_mac, gateway_mac)
        udp = create_udp_header(src_port, 53, len(dns_data))
        ip  = create_ip_header(user_ip, dns_server, 17, len(udp) + len(dns_data))
        writer.write_packet(eth + ip + udp + dns_data)
    
    # Add some traffic from a blocked source IP
    blocked_source_ip = '192.168.1.50'
    for _ in range(5):
        src_port = random.randint(49152, 65535)
        dst_ip   = '172.217.0.100'
        eth = create_ethernet_header('00:11:22:33:44:56', gateway_mac)
        tcp = create_tcp_header(src_port, 443, seq_base, 0, 0x02)
        ip  = create_ip_header(blocked_source_ip, dst_ip, 6, len(tcp))
        writer.write_packet(eth + ip + tcp)
        seq_base += 1000
    
    writer.close()
    print("Created test_dpi.pcap with test traffic:")
    print(f"  - {len(tls_connections)} TLS/HTTPS connections with SNI")
    print(f"  - {len(http_connections)} HTTP request+response pairs (GET, POST, varied User-Agents)")
    print(f"  - {len(dns_queries)} DNS queries")
    print(f"  - 5 packets from blocked IP {blocked_source_ip}")
    print()
    print("Test Deep HTTP Inspection with:")
    print("  ./dpi_engine test_dpi.pcap out.pcap")
    print("  ./dpi_engine test_dpi.pcap out.pcap --block-useragent curl")
    print("  ./dpi_engine test_dpi.pcap out.pcap --block-path /admin")
    print("  ./dpi_engine test_dpi.pcap out.pcap --block-useragent python-requests")


if __name__ == '__main__':
    main()

