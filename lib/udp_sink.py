"""[UDPDATA] UDP sink on a server host (UDP port 9000).
Packets whose payload starts with b'E' are echoed back (two-way traffic, like a VoIP
call); everything else is just received and dropped (one-way, like a video stream).
Started by new_attack.py / udp_dataset.py on every server, next to dnsmasq (DNS, port 53).
  python3 udp_sink.py
"""
import socket

s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
s.bind(('::', 9000))
while True:
    try:
        data, addr = s.recvfrom(4096)
        if data[:1] == b'E':
            s.sendto(data[:160], addr)
    except Exception:
        pass
