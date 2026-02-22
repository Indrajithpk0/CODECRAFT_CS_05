#!/usr/bin/env python3
"""
====================================================
  CODECRAFT_CS_05 - Network Packet Analyzer
  Developed for educational purposes only.
  Unauthorized packet sniffing is illegal.
====================================================
"""

import socket
import struct
import textwrap
import argparse
import datetime
import sys
import os

# ─── Constants ────────────────────────────────────────────────────────────────
TAB_1 = '\t '
TAB_2 = '\t\t '
TAB_3 = '\t\t\t '
DATA_TAB = '\t\t\t\t '

PROTOCOLS = {
    1:  'ICMP',
    6:  'TCP',
    17: 'UDP',
    58: 'ICMPv6',
}


# ─── Ethernet Frame ───────────────────────────────────────────────────────────
def parse_ethernet_frame(data):
    dest_mac, src_mac, proto = struct.unpack('! 6s 6s H', data[:14])
    return (
        get_mac_addr(dest_mac),
        get_mac_addr(src_mac),
        socket.htons(proto),
        data[14:]
    )

def get_mac_addr(bytes_addr):
    return ':'.join(f'{b:02x}' for b in bytes_addr).upper()


# ─── IPv4 Packet ──────────────────────────────────────────────────────────────
def parse_ipv4_packet(data):
    version_header_len = data[0]
    version = version_header_len >> 4
    header_len = (version_header_len & 15) * 4
    ttl, proto, src, target = struct.unpack('! 8x B B 2x 4s 4s', data[:20])
    return (
        version,
        header_len,
        ttl,
        proto,
        ipv4(src),
        ipv4(target),
        data[header_len:]
    )

def ipv4(addr):
    return '.'.join(map(str, addr))


# ─── ICMP Packet ──────────────────────────────────────────────────────────────
def parse_icmp_packet(data):
    icmp_type, code, checksum = struct.unpack('! B B H', data[:4])
    return icmp_type, code, checksum, data[4:]


# ─── TCP Segment ──────────────────────────────────────────────────────────────
def parse_tcp_segment(data):
    src_port, dest_port, sequence, acknowledgement, offset_reserved_flags = struct.unpack(
        '! H H L L H', data[:14]
    )
    offset = (offset_reserved_flags >> 12) * 4
    flag_urg = (offset_reserved_flags & 32) >> 5
    flag_ack = (offset_reserved_flags & 16) >> 4
    flag_psh = (offset_reserved_flags & 8) >> 3
    flag_rst = (offset_reserved_flags & 4) >> 2
    flag_syn = (offset_reserved_flags & 2) >> 1
    flag_fin = offset_reserved_flags & 1
    return (
        src_port, dest_port, sequence, acknowledgement,
        flag_urg, flag_ack, flag_psh, flag_rst, flag_syn, flag_fin,
        data[offset:]
    )


# ─── UDP Segment ──────────────────────────────────────────────────────────────
def parse_udp_segment(data):
    src_port, dest_port, size = struct.unpack('! H H 2x H', data[:8])
    return src_port, dest_port, size, data[8:]


# ─── Payload Formatter ────────────────────────────────────────────────────────
def format_multi_line(prefix, string, size=80):
    size -= len(prefix)
    if isinstance(string, bytes):
        string = ''.join(r'\x{:02x}'.format(byte) for byte in string)
        if size % 2:
            size -= 1
    return '\n'.join([prefix + line for line in textwrap.wrap(string, size)])


# ─── Display Functions ────────────────────────────────────────────────────────
def print_header():
    print("=" * 70)
    print("       CODECRAFT_CS_05 — Network Packet Analyzer")
    print("       For Educational Use Only | Authorized Networks Only")
    print("=" * 70)
    print(f"  Capture started at: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 70)
    print()

def print_ethernet(dest_mac, src_mac, proto):
    print(f'\n[+] Ethernet Frame:')
    print(f'{TAB_1}Destination MAC : {dest_mac}')
    print(f'{TAB_1}Source MAC      : {src_mac}')
    print(f'{TAB_1}Protocol        : {proto}')

def print_ipv4(version, header_len, ttl, proto, src, target):
    proto_name = PROTOCOLS.get(proto, f'Other ({proto})')
    print(f'{TAB_1}IPv4 Packet:')
    print(f'{TAB_2}Version        : {version}')
    print(f'{TAB_2}Header Length  : {header_len}')
    print(f'{TAB_2}TTL            : {ttl}')
    print(f'{TAB_2}Protocol       : {proto_name}')
    print(f'{TAB_2}Source IP      : {src}')
    print(f'{TAB_2}Destination IP : {target}')

def print_icmp(icmp_type, code, checksum):
    print(f'{TAB_2}ICMP Packet:')
    print(f'{TAB_3}Type     : {icmp_type}')
    print(f'{TAB_3}Code     : {code}')
    print(f'{TAB_3}Checksum : {checksum}')

def print_tcp(src_port, dest_port, seq, ack, urg, a, psh, rst, syn, fin):
    print(f'{TAB_2}TCP Segment:')
    print(f'{TAB_3}Source Port      : {src_port}')
    print(f'{TAB_3}Destination Port : {dest_port}')
    print(f'{TAB_3}Sequence         : {seq}')
    print(f'{TAB_3}Acknowledgement  : {ack}')
    print(f'{TAB_3}Flags → URG:{urg} ACK:{a} PSH:{psh} RST:{rst} SYN:{syn} FIN:{fin}')

def print_udp(src_port, dest_port, size):
    print(f'{TAB_2}UDP Segment:')
    print(f'{TAB_3}Source Port      : {src_port}')
    print(f'{TAB_3}Destination Port : {dest_port}')
    print(f'{TAB_3}Length           : {size}')

def print_data(data, label="Data"):
    if data:
        print(f'{TAB_2}{label}:')
        print(format_multi_line(DATA_TAB, data))


# ─── Main Sniffer ─────────────────────────────────────────────────────────────
def sniff(packet_count=0, protocol_filter=None, log_file=None):
    """
    Start sniffing packets.
    :param packet_count: Number of packets to capture (0 = unlimited)
    :param protocol_filter: Filter by protocol name e.g. 'TCP', 'UDP', 'ICMP'
    :param log_file: Optional file path to save output
    """
    try:
        conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    except PermissionError:
        print("[ERROR] Root/Administrator privileges required to run packet sniffer.")
        print("        Run with: sudo python3 packet_sniffer.py")
        sys.exit(1)
    except OSError:
        print("[ERROR] AF_PACKET not supported on this OS (requires Linux).")
        sys.exit(1)

    print_header()

    captured = 0
    log = open(log_file, 'w') if log_file else None

    def output(text):
        print(text)
        if log:
            log.write(text + '\n')

    try:
        while True:
            raw_data, _ = conn.recvfrom(65536)
            dest_mac, src_mac, eth_proto, data = parse_ethernet_frame(raw_data)

            # IPv4
            if eth_proto == 8:
                version, header_len, ttl, proto, src, target, ipv4_data = parse_ipv4_packet(data)
                proto_name = PROTOCOLS.get(proto, 'OTHER')

                if protocol_filter and proto_name != protocol_filter.upper():
                    continue

                print_ethernet(dest_mac, src_mac, eth_proto)
                print_ipv4(version, header_len, ttl, proto, src, target)

                # ICMP
                if proto == 1:
                    icmp_type, code, checksum, icmp_data = parse_icmp_packet(ipv4_data)
                    print_icmp(icmp_type, code, checksum)
                    print_data(icmp_data)

                # TCP
                elif proto == 6:
                    (sp, dp, seq, ack, urg, a, psh, rst, syn, fin, tcp_data) = parse_tcp_segment(ipv4_data)
                    print_tcp(sp, dp, seq, ack, urg, a, psh, rst, syn, fin)
                    print_data(tcp_data)

                # UDP
                elif proto == 17:
                    sp, dp, size, udp_data = parse_udp_segment(ipv4_data)
                    print_udp(sp, dp, size)
                    print_data(udp_data)

                else:
                    print_data(ipv4_data, label="Other IPv4 Data")

            captured += 1
            if packet_count and captured >= packet_count:
                print(f"\n[✓] Captured {captured} packets. Stopping.")
                break

    except KeyboardInterrupt:
        print(f"\n[✓] Capture interrupted by user. Total packets captured: {captured}")
    finally:
        if log:
            log.close()
        conn.close()


# ─── CLI Entry Point ──────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description='CODECRAFT_CS_05 - Network Packet Analyzer (Educational Use Only)'
    )
    parser.add_argument(
        '-c', '--count',
        type=int, default=0,
        help='Number of packets to capture (default: unlimited)'
    )
    parser.add_argument(
        '-f', '--filter',
        type=str, default=None,
        choices=['TCP', 'UDP', 'ICMP'],
        help='Filter packets by protocol'
    )
    parser.add_argument(
        '-o', '--output',
        type=str, default=None,
        help='Save output to a log file'
    )
    args = parser.parse_args()

    print("\n[!] ETHICAL USE NOTICE:")
    print("    This tool is for educational and authorized network analysis only.")
    print("    Unauthorized interception of network traffic is illegal.")
    print("    Ensure you have explicit permission before capturing on any network.\n")

    sniff(packet_count=args.count, protocol_filter=args.filter, log_file=args.output)


if __name__ == '__main__':
    main()
