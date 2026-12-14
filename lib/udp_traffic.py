"""[UDPDATA] One UDP traffic generator for BOTH benign and attack traffic (so the tool
itself can never give the label away). Real UDP sockets from the host's own address.

  python3 udp_traffic.py <server_ipv6> --profile voip|video|dns|flood --rate R
                         --duration S [--pattern const|pulse] [--seed N]

  voip   two-way: 160-byte packets with an echo request; the server's udp_sink replies
  video  one-way: 800-1200-byte packets to the sink
  dns    real DNS AAAA queries to dnsmasq on port 53 (random names), answers read back
  flood  one-way: 64-512-byte packets to the sink port 9000, which never answers them
         ([UDPREPLY] was random closed ports -> rate-limited ICMPv6 "port unreachable" replies)
  ping       [v2] real ICMPv6 echo requests (benign; the server kernel replies)
  icmpflood  [v2] ICMPv6 echo requests at flood rates
  fragflood  [v2] 2000-4000-byte UDP datagrams -> the kernel splits them into real IPv6 fragments
  --rate     packets (or queries) per second; the caller draws it at random
  --pattern  const = steady; pulse = random ON (1-4 s) / OFF (1-4 s) periods
Prints one summary line: profile, rate, pattern, packets sent, seconds.
"""
import argparse, random, socket, struct, time

ap = argparse.ArgumentParser()
ap.add_argument('server')
ap.add_argument('--profile', required=True,
                choices=['voip', 'video', 'dns', 'flood', 'ping', 'icmpflood', 'fragflood'])  # [UDPDATA-v2] last 3
ap.add_argument('--rate', type=float, required=True)
ap.add_argument('--duration', type=float, default=20.0)
ap.add_argument('--pattern', default='const', choices=['const', 'pulse'])
ap.add_argument('--seed', type=int, default=None)
a = ap.parse_args()
rnd = random.Random(a.seed)

s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setblocking(False)
# [UDPDATA-v2] ICMPv6 echo via a raw socket (root in mininet; the kernel fills the checksum)
if a.profile in ('ping', 'icmpflood'):
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    s.setblocking(False)


def dns_query():
    name = f'h{rnd.randrange(10**6)}.svc.test'
    q = struct.pack('>HHHHHH', rnd.randrange(65536), 0x0100, 1, 0, 0, 0)
    for label in name.split('.'):
        q += bytes([len(label)]) + label.encode()
    return q + b'\x00' + struct.pack('>HH', 28, 1)                # AAAA, IN


def send_one():
    if a.profile == 'voip':
        s.sendto(b'E' + bytes(159), (a.server, 9000))
    elif a.profile == 'video':
        s.sendto(b'N' + bytes(rnd.randint(800, 1200) - 1), (a.server, 9000))
    elif a.profile == 'dns':
        s.sendto(dns_query(), (a.server, 53))
    elif a.profile in ('ping', 'icmpflood'):                       # [UDPDATA-v2] ICMPv6 echo request
        body = bytes(56 if a.profile == 'ping' else rnd.randint(8, 512))
        s.sendto(struct.pack('>BBHHH', 128, 0, 0, 0x4242, rnd.randrange(65536)) + body, (a.server, 0))
    elif a.profile == 'fragflood':                                 # [UDPDATA-v2] > MTU -> kernel fragments it
        # host links are MTU 9500 (p4-utils jumbo frames): 2000-4000 B went out WHOLE (v2 bug).
        # 12000-20000 B forces 2-3 real IPv6 fragments per datagram.
        s.sendto(bytes(rnd.randint(12000, 20000)), (a.server, 9000))   # [UDPREPLY] open sink, never answered
    else:                                                          # flood
        # [UDPREPLY] to the open sink port 9000 (never answers non-echo packets): random CLOSED
        # ports made the server kernel send rate-limited "port unreachable" replies.
        s.sendto(bytes(rnd.randint(64, 512)), (a.server, 9000))


def drain():                                                       # read replies (voip / dns)
    try:
        while True: s.recv(4096)
    except (BlockingIOError, OSError):
        pass


t0 = time.time(); end = t0 + a.duration; sent = 0
on_until = t0 + (rnd.uniform(1, 4) if a.pattern == 'pulse' else a.duration)
nxt = t0
while True:
    now = time.time()
    if now >= end: break
    if a.pattern == 'pulse' and now >= on_until:                   # OFF period, then ON again
        time.sleep(min(rnd.uniform(1, 4), max(0.0, end - now))); now = time.time()
        on_until = now + rnd.uniform(1, 4); nxt = now
        continue
    if now < nxt:
        time.sleep(min(nxt - now, 0.05)); continue
    try:
        send_one(); sent += 1
    except OSError:
        pass
    nxt += 1.0 / a.rate
    if sent % 20 == 0: drain()
print(f'[udp] {a.profile} rate={a.rate:.0f} pattern={a.pattern} sent={sent} in {time.time()-t0:.1f}s')
