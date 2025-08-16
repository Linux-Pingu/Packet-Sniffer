import socket, struct

# Create raw socket
sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
sniffer.bind(("192.168.1.100", 0))  # Change to your IP
sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
try:
    sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)  # Windows only
except:
    pass

while True:
    raw_packet, addr = sniffer.recvfrom(65565)

    # --- IP Header ---
    ip_header = raw_packet[:20]
    iph = struct.unpack('!BBHHHBBH4s4s', ip_header)
    protocol = iph[6]
    src_addr = socket.inet_ntoa(iph[8])
    dst_addr = socket.inet_ntoa(iph[9])

    # --- If TCP or UDP, extract ports ---
    if protocol == 6:  # TCP
        tcp_header = raw_packet[20:40]
        tcph = struct.unpack('!HHLLBBHHH', tcp_header)
        print(f"TCP {src_addr}:{tcph[0]} -> {dst_addr}:{tcph[1]}")
    elif protocol == 17:  # UDP
        udp_header = raw_packet[20:28]
        udph = struct.unpack('!HHHH', udp_header)
        print(f"UDP {src_addr}:{udph[0]} -> {dst_addr}:{udph[1]}")
    else:
        print(f"Protocol: {protocol} | {src_addr} -> {dst_addr}")




#By Linux-Pingu