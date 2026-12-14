"""[STRESS] stress.py -- heavier-than-normal load (same harness and scoring as new_attack.py, which is untouched).

Run ONCE from the mininet prompt (do NOT start controller.py yourself):
    mininet> py exec(open('stress.py').read())

Scenarios (12 attackers + 12 benign ab clients in every attack scenario, so false
positives are measured at the same time):
  benign    24 clients ab -n 100 -c 5           -> 0 blocked   (FIN counter must stay quiet)
  flash     24 clients ab -n 200 -c 40          -> 0 blocked   (heavy legit FIN volume)
  anomaly   NULL / XMAS / SYN+FIN / SYN+RST     -> dropped in the switch, 0 reach a server
  synip     SYN with src = dst (SynonymousIP)   -> dropped in the switch; scored per victim server [EXTRA-SYNIP]
  finflood  FIN+ACK flood                       -> attackers blocked (TEARDOWN)
  rstflood  RST flood                           -> attackers blocked (TEARDOWN)
  portscan  SYN to 40 different ports           -> attackers blocked (PORTSCAN)
  fragflood IPv6 fragments (inner ACK/UDP/ICMP) -> attackers blocked (FRAGFLOOD)        [EXTRA-L3]
  udpflood  UDP flood                           -> attackers blocked (UDPFLOOD)         [EXTRA-L3]
  icmpflood ICMPv6 echo flood                   -> attackers blocked (ICMPFLOOD)        [EXTRA-L3]
  pingsweep echo requests to all 8 servers      -> attackers blocked (PINGSWEEP)        [EXTRA-L3]
  (icmpflood / pingsweep: the benign half also runs a real ping6 at 5/s -> must NOT be blocked)
  osscan    real nmap -6 -O (port scan + OS fingerprint probes)                        [EXTRA-OSSCAN]
            -> caught if BLOCKED (port scan) OR REPORTED (its Null / SYN+FIN / Xmas probes)
Per scenario: fresh controller -> traffic -> stop -> score from tmp/threshold_evals.csv
(blocks), tmp/extra_events.csv (detections) and the server pcaps (what got through).
"""


def main(net):
    import os, sys, time, signal, subprocess, csv
    sys.path.insert(0, '/home/ayush/lite/lib')
    import fattree as ft
    from scapy.all import PcapReader, IPv6, TCP

    HERE, TMP = '/home/ayush/lite', '/home/ayush/lite/tmp'
    ATK, CTRL = HERE + '/lib/attack_extra.py', HERE + '/controller.py'
    os.makedirs(TMP, exist_ok=True)
    G, R, C, Y, B, D, Z = '\033[32m', '\033[31m', '\033[36m', '\033[33m', '\033[1m', '\033[2m', '\033[0m'

    # [STRESS] heavier-than-normal load to find where the detector starts to make mistakes
    SCENARIOS = ['flash50', 'flash60',           # [STRESS] ladder between normal (40) and heavy (80)
                 'flash80', 'flash120',          # legit only: 24 clients x 80 / 120 concurrent connections
                 'synmix', 'udpmix', 'chaos']     # floods at full rate mixed with heavy legit traffic
    # [UDPDATA] legit UDP users (random DNS / VoIP / video) and a UDP flood rate ladder
    UDPGEN = HERE + '/lib/udp_traffic.py'
    # [UDPREPLY] video removed: real video has a feedback channel (RTCP / QUIC ACKs) this testbed
    # cannot simulate, so a one-way "video" would be an unfair benign class.
    UDP_PROFILES = {'voip': (25, 60), 'dns': (1, 20)}                       # random rate range per profile
    UDP_LADDER = [10, 25, 50, 100, 200, 400, 800]                           # flood pps, cycled over attackers
    UDP = {'prof': {}, 'rate': {}}                                          # truth for scoring
    # [BITMAP] spoof scenarios: 3 random victim servers; scored by the switch BITMAP
    # (ncspoof also shows the digest-based server-table result next to it)
    SPOOF_MODES = {'ncspoof': 'nonconn', 'inspoof': 'inconn', 'synspoof': 'syn'}
    # [EXTRA-OSSCAN] real nmap instead of attack_extra.py: top-100 port scan + OS detection
    # --send-ip: send through the kernel's IPv6 socket, so the kernel's STATIC neighbor
    # entries are used. Without it nmap does its own multicast Neighbor Discovery, which
    # this fabric never delivers (exact-MAC forwarding) -> "0 hosts up", no scan.
    NMAP = 'nmap -6 -O -n -Pn -T4 --send-ip --top-ports 100 --host-timeout 25s'
    ATTACK = {  # scenario -> attack_extra.py arguments
        'anomaly':  '--mode anomaly --count 200',
        'synip':    '--mode synip --count 200',                    # [EXTRA-SYNIP]
        'fragflood': '--mode frag --count 1200',                   # [EXTRA-L3] (>=3 windows of 100 per detector)
        'udpflood':  '--mode udp --count 1000',                    # [EXTRA-L3]
        'icmpflood': '--mode icmp --count 1000',                   # [EXTRA-L3]
        'pingsweep': '--mode sweep --count 40 --rate 20',          # [EXTRA-L3] 5 pings to each of 8 servers
        'pshflood':  '--mode pshack --count 400',                  # [PSHACK] out-of-connection data
        'ncspoof':   '--mode udp --spoof --count 1000',            # [NCSPOOF] spoofed UDP at chosen victims
        'inspoof':   '--mode fin --spoof --count 1000',            # [BITMAP] spoofed FIN flood
        'finflood': '--mode fin --count 400',
        'rstflood': '--mode rst --count 400',
        'portscan': '--mode scan --count 40 --rate 50',
    }
    WAIT = {'benign': 10, 'flash': 12, 'anomaly': 12, 'finflood': 12, 'rstflood': 12, 'portscan': 15,
            'synip': 12,                                           # [EXTRA-SYNIP]
            'fragflood': 15, 'udpflood': 12, 'icmpflood': 12, 'pingsweep': 12,   # [EXTRA-L3]
            'osscan': 30,                                                         # [EXTRA-OSSCAN]
            'pshflood': 12,                                                       # [PSHACK]
            'ncspoof': 12,                                                        # [NCSPOOF]
            'inspoof': 12, 'synspoof': 12,                                        # [BITMAP]
            'udpbenign': 25, 'udpladder': 45,
            'flash50': 20, 'flash60': 22, 'flash80': 25, 'flash120': 35, 'synmix': 25, 'udpmix': 40, 'chaos': 40}   # [STRESS]                                     # [UDPDATA] 20 s / [UDPREPLY] 40 s
    PING_TOO = ('icmpflood', 'pingsweep', 'ncspoof')               # [EXTRA-L3] benign also pings

    # ---------- helpers (same pattern as launch.py) ----------
    def clean_state():
        for f in ('threshold_evals.csv', 'extra_events.csv', 'run_roles.csv',
                  'nc_spoof_detected.csv',                     # [NCSPOOF]
                  'bm_spoof_detected.csv'):                    # [BITMAP]
            try: os.remove(f'{TMP}/{f}')
            except OSError: pass

    def rotate_pcaps():
        net.get(ft.SERVERS[0]).cmd('killall tcpdump 2>/dev/null'); time.sleep(0.5)
        for s in ft.SERVERS:
            net.get(s).cmd(f'rm -f {TMP}/cap_{s}.pcap')
            net.get(s).cmd(f'tcpdump -i {s}-eth0 -w {TMP}/cap_{s}.pcap >/dev/null 2>&1 &')
        time.sleep(1)

    def start_controller():
        log = f'{TMP}/ctrl_new_attack.log'
        p = subprocess.Popen(['python3', CTRL], stdout=open(log, 'w'), stderr=subprocess.STDOUT, cwd=HERE)
        for _ in range(90):
            time.sleep(1)
            try:
                if 'RUNNING' in open(log).read(): return p
            except Exception: pass
        print(f'   {Y}[warn] controller did not report RUNNING in 90s (see {log}){Z}')
        return p

    def stop_controller(p):
        try: p.send_signal(signal.SIGINT); p.wait(timeout=15)
        except Exception:
            try: p.kill()
            except Exception: pass
        time.sleep(1)

    def stop_traffic():
        for h in ft.CLIENTS:
            net.get(h).cmd('pkill -f attack_extra.py 2>/dev/null; pkill -f attack.py 2>/dev/null; '   # [STRESS]
                           'killall ab 2>/dev/null; '
                           'killall ping6 ping 2>/dev/null; '          # [EXTRA-L3] ping6
                           'killall nmap 2>/dev/null; '                # [EXTRA-OSSCAN]
                           'pkill -f udp_traffic.py 2>/dev/null')      # [UDPDATA]

    def start_udp_services():                                  # [UDPDATA] sink (9000) + DNS (53) per server
        net.get(ft.SERVERS[0]).cmd("pkill -f udp_sink.py; pkill -f 'svc.test' ; sleep 0.3")
        for s in ft.SERVERS:
            ip = ft.HOST_BY_NAME[s]['ipv6']
            net.get(s).cmd(f'python3 {HERE}/lib/udp_sink.py >/dev/null 2>&1 &')
            net.get(s).cmd(f'dnsmasq -k --conf-file=/dev/null --no-resolv --no-hosts --bind-interfaces '
                           f'--listen-address={ip} --port=53 --address=/svc.test/2001:db8::1 --user=root '
                           f'--pid-file=/tmp/dnsmasq_{s}.pid >/dev/null 2>&1 &')
        time.sleep(1)

    NC = {'victims': []}                                       # [NCSPOOF] truth for the ncspoof run

    def run_traffic(mode):
        roles = {}
        if mode in ('flash50', 'flash60', 'flash80', 'flash120', 'synmix', 'udpmix', 'chaos'):   # [STRESS]
            import random
            start_udp_services()
            SYN = f'{HERE}/lib/attack.py'
            for i, h in enumerate(ft.CLIENTS):
                tgt, ip = ft.TARGET[h], ft.HOST_BY_NAME[h]['ipv6']
                half = i < len(ft.CLIENTS) // 2
                if mode in ('flash50', 'flash60'):                 # same as flash80, fewer connections
                    c = 50 if mode == 'flash50' else 60
                    net.get(h).cmd(f'ab -r -n 250 -c {c} http://[{tgt}]:80/ >{TMP}/ab_{h}.log 2>&1 &'); roles[ip] = 'benign'
                elif mode == 'flash80':
                    net.get(h).cmd(f'ab -r -n 300 -c 80 http://[{tgt}]:80/ >{TMP}/ab_{h}.log 2>&1 &'); roles[ip] = 'benign'
                elif mode == 'flash120':
                    net.get(h).cmd(f'ab -r -n 400 -c 120 http://[{tgt}]:80/ >{TMP}/ab_{h}.log 2>&1 &'); roles[ip] = 'benign'
                elif mode == 'synmix':                 # full-rate SYN flood + heavy flash on the same fabric
                    if half:
                        net.get(h).cmd(f'python3 {SYN} {tgt} 12 >{TMP}/atk_{h}.log 2>&1 &'); roles[ip] = 'attacker'
                    else:
                        net.get(h).cmd(f'ab -r -n 300 -c 60 http://[{tgt}]:80/ >{TMP}/ab_{h}.log 2>&1 &'); roles[ip] = 'benign'
                elif mode == 'udpmix':                 # 800-pps UDP floods + busy legit VoIP (3 calls) and DNS
                    if half:
                        net.get(h).cmd(f'python3 {UDPGEN} {tgt} --profile flood --rate 800 --duration 30 '
                                       f'>{TMP}/udp_{h}.log 2>&1 &'); roles[ip] = 'attacker'
                    else:
                        p, r = random.choice([('voip', 150), ('dns', 60)])
                        net.get(h).cmd(f'python3 {UDPGEN} {tgt} --profile {p} --rate {r} --duration 30 '
                                       f'>{TMP}/udp_{h}.log 2>&1 &'); roles[ip] = 'benign'
                elif mode == 'chaos':                  # every attack family at once + heavy legit web, ping, VoIP
                    if half:
                        k = i % 4
                        cmd = [f'python3 {SYN} {tgt} 12',
                               f'python3 {UDPGEN} {tgt} --profile flood --rate 800 --duration 30',
                               f'python3 {ATK} {tgt} --mode fin --count 2000',
                               f'python3 {ATK} {tgt} --mode icmp --count 3000'][k]
                        net.get(h).cmd(f'{cmd} >{TMP}/atk_{h}.log 2>&1 &'); roles[ip] = 'attacker'
                    else:
                        net.get(h).cmd(f'ab -r -n 300 -c 60 http://[{tgt}]:80/ >{TMP}/ab_{h}.log 2>&1 &')
                        net.get(h).cmd(f'ping6 -i 0.2 -c 100 {tgt} >{TMP}/ping_{h}.log 2>&1 &')
                        net.get(h).cmd(f'python3 {UDPGEN} {tgt} --profile voip --rate 50 --duration 30 '
                                       f'>{TMP}/udp_{h}.log 2>&1 &'); roles[ip] = 'benign'
            return roles
        if mode in SPOOF_MODES:                                # [NCSPOOF] [BITMAP] 3 random victim servers
            import random
            NC['victims'] = random.sample([ft.HOST_BY_NAME[s]['ipv6'] for s in ft.SERVERS], 3)
            print('   spoofed victims: ' + ' '.join(sorted(
                n for n, h in ft.HOST_BY_NAME.items() if h['ipv6'] in NC['victims'])))
        if mode in ('udpbenign', 'udpladder'):                 # [UDPDATA]
            import random
            start_udp_services(); UDP['prof'].clear(); UDP['rate'].clear()
            for i, h in enumerate(ft.CLIENTS):
                tgt, ip = ft.TARGET[h], ft.HOST_BY_NAME[h]['ipv6']
                if mode == 'udpbenign':                        # every client = a random legit UDP user
                    p = random.choice(list(UDP_PROFILES)); r = random.uniform(*UDP_PROFILES[p])
                    UDP['prof'][ip] = (p, r); roles[ip] = 'benign'
                else:                                          # every client = a flood at a ladder rate
                    p, r = 'flood', UDP_LADDER[i % len(UDP_LADDER)]
                    UDP['rate'][ip] = r; roles[ip] = 'attacker'
                dur = 40 if mode == 'udpladder' else 20      # [UDPREPLY] slow floods need time:
                net.get(h).cmd(f'python3 {UDPGEN} {tgt} --profile {p} --rate {r:.1f} --duration {dur} '
                               f'>{TMP}/udp_{h}.log 2>&1 &')  # a 10-pps flood fills 4 windows in ~20 s
            return roles
        for i, h in enumerate(ft.CLIENTS):
            tgt, ip = ft.TARGET[h], ft.HOST_BY_NAME[h]['ipv6']
            if mode in SPOOF_MODES and i < len(ft.CLIENTS) // 2:   # [NCSPOOF] [BITMAP] attackers hit victims
                tgt = NC['victims'][i % len(NC['victims'])]
            if mode == 'synspoof' and i < len(ft.CLIENTS) // 2:    # [BITMAP] spoofed SYN = lib/attack.py
                net.get(h).cmd(f'python3 {HERE}/lib/attack.py {tgt} 8 --spoof >{TMP}/atk_{h}.log 2>&1 &')
                roles[ip] = 'attacker'
                continue
            if mode == 'flash':
                net.get(h).cmd(f'ab -r -n 200 -c 40 http://[{tgt}]:80/ >{TMP}/ab_{h}.log 2>&1 &'); roles[ip] = 'benign'
            elif mode == 'benign' or i >= len(ft.CLIENTS) // 2:
                net.get(h).cmd(f'ab -r -n 100 -c 5 http://[{tgt}]:80/ >{TMP}/ab_{h}.log 2>&1 &'); roles[ip] = 'benign'
                if mode in PING_TOO:                           # [EXTRA-L3] legit ping, 5/s
                    net.get(h).cmd(f'ping6 -i 0.2 -c 40 {tgt} >{TMP}/ping_{h}.log 2>&1 &')
            elif mode == 'osscan':                             # [EXTRA-OSSCAN]
                net.get(h).cmd(f'{NMAP} {tgt} >{TMP}/atk_{h}.log 2>&1 &'); roles[ip] = 'attacker'
            else:
                net.get(h).cmd(f'python3 {ATK} {tgt} {ATTACK[mode]} >{TMP}/atk_{h}.log 2>&1 &'); roles[ip] = 'attacker'
        return roles

    def illegal(fl):
        return fl == 0 or fl & 0x029 == 0x029 or fl & 0x003 == 0x003 or fl & 0x006 == 0x006

    def score(mode, roles):
        blocked = set()
        if os.path.exists(f'{TMP}/threshold_evals.csv'):
            blocked = {r['src_ip'] for r in csv.DictReader(open(f'{TMP}/threshold_evals.csv'))
                       if r.get('blocked') == 'BLOCK'}
        events = list(csv.DictReader(open(f'{TMP}/extra_events.csv'))) \
            if os.path.exists(f'{TMP}/extra_events.csv') else []
        reported = {e['src_ip'] for e in events if e['kind'] == 'ANOMALY'}
        leaked = 0                                             # illegal-flag packets that reached a server
        if mode == 'anomaly':
            for s in ft.SERVERS:
                try:
                    for p in PcapReader(f'{TMP}/cap_{s}.pcap'):
                        if IPv6 in p and TCP in p and roles.get(p[IPv6].src) == 'attacker' \
                                and illegal(int(p[TCP].flags)):
                            leaked += 1
                except Exception:
                    pass
        atk = [ip for ip, r in roles.items() if r == 'attacker']
        ben = [ip for ip, r in roles.items() if r == 'benign']
        cnt = {}                                               # [EXTRA-L3] show every event kind seen
        for e in events:
            cnt[e['kind']] = cnt.get(e['kind'], 0) + 1
        kinds = ' '.join(f'{k}:{v}' for k, v in sorted(cnt.items())) or 'none'
        if mode == 'udpbenign':                                # [UDPDATA] which legit users got blocked
            by = {}
            for ip, (p, r) in UDP['prof'].items():
                b = by.setdefault(p, [0, 0, []]); b[1] += 1
                if ip in blocked: b[0] += 1; b[2].append(f'{r:.0f}')
            text = '  '.join(f"{p}: {b[0]}/{b[1]} blocked" + (f" (at {','.join(b[2])} pps)" if b[2] else '')
                             for p, b in sorted(by.items()))
            return dict(TP=0, atk=0, FP=sum(ip in blocked for ip in ben), ben=len(ben), leaked=leaked,
                        kinds=f'{kinds}  {text}')
        if mode == 'udpladder':                                # [UDPDATA] detection per flood rate
            per = {}
            for ip, r in UDP['rate'].items():
                c = per.setdefault(r, [0, 0]); c[1] += 1; c[0] += ip in blocked
            text = ' '.join(f'{r}pps:{c[0]}/{c[1]}' for r, c in sorted(per.items()))
            return dict(TP=sum(ip in blocked for ip in atk), atk=len(atk), FP=0, ben=0, leaked=leaked,
                        kinds=f'{kinds}  {text}')
        if mode in SPOOF_MODES:                                # [NCSPOOF] [BITMAP] score per victim SERVER
            vic = set(NC['victims'])
            bm = set()                                         # bitmap verdict for this attack kind
            if os.path.exists(f'{TMP}/bm_spoof_detected.csv'):
                bm = {r['server_ip'] for r in csv.DictReader(open(f'{TMP}/bm_spoof_detected.csv'))
                      if r['kind'] == SPOOF_MODES[mode]}
            text = (f'{kinds}  BITMAP victims {len(vic & bm)}/{len(vic)}, '
                    f'false-alarm servers {len(bm - vic)}')
            # [NOSRVTABLE] the digest-based server table (DIGEST column for ncspoof) was removed
            return dict(TP=len(vic & bm), atk=len(vic),
                        FP=sum(ip in blocked for ip in ben), ben=len(ben), leaked=leaked, kinds=text)
        if mode == 'synip':                                    # [EXTRA-SYNIP] forged src = victim, so
            victims = {ft.TARGET[h['name']] for h in ft.HOSTS  #   score per attacked SERVER, not per attacker
                       if roles.get(h['ipv6']) == 'attacker'}
            flagged = {e['dst_ip'] for e in events if e['kind'] == 'SYNIP'}
            for s in ft.SERVERS:                               #   leaked = src==dst packets that arrived
                try:
                    for p in PcapReader(f'{TMP}/cap_{s}.pcap'):
                        if IPv6 in p and p[IPv6].src == p[IPv6].dst: leaked += 1
                except Exception:
                    pass
            return dict(TP=len(victims & flagged), atk=len(victims),
                        FP=sum(ip in blocked for ip in ben), ben=len(ben), leaked=leaked, kinds=kinds)
        caught = reported if mode == 'anomaly' else blocked    # anomaly = detected+dropped, not blocked
        if mode == 'osscan':                                   # [EXTRA-OSSCAN] blocked OR reported
            caught = blocked | reported
        return dict(TP=sum(ip in caught for ip in atk), atk=len(atk),
                    FP=sum(ip in blocked for ip in ben), ben=len(ben), leaked=leaked, kinds=kinds)

    # ---------- [HARNESS] pick scenarios: numbers like "3 5 6", Enter = all ----------
    print('\n' + '  '.join(f'{B}{i}{Z} {m}' for i, m in enumerate(SCENARIOS, 1)))
    try:
        ans = input('scenarios to run (e.g. 3 5 6, Enter = all): ')
    except Exception:
        ans = ''
    RUN = [SCENARIOS[int(x) - 1] for x in ans.replace(',', ' ').split()
           if x.isdigit() and 1 <= int(x) <= len(SCENARIOS)] or list(SCENARIOS)
    print(f'{C}running: {" ".join(RUN)}{Z}')

    # ---------- run ----------
    res = {}
    for mode in RUN:                                                  # [HARNESS] was SCENARIOS
        print(f'\n{B}{C}#### SCENARIO: {mode} ####{Z}')
        clean_state(); rotate_pcaps()
        ctrl = start_controller()
        time.sleep(5)                       # [GRACE] let the controller's 5 s grace period pass
                                            # (leftover connections from the previous scenario close)
        roles = run_traffic(mode)
        time.sleep(WAIT[mode])
        stop_traffic(); time.sleep(3)
        stop_controller(ctrl)
        res[mode] = r = score(mode, roles)
        try:                                                   # [FINRST] keep each scenario's events
            import shutil; shutil.copy(f'{TMP}/extra_events.csv', f'{TMP}/extra_events_{mode}.csv')
        except OSError:
            pass
        print(f"   caught {r['TP']}/{r['atk']} attackers   benign blocked {r['FP']}/{r['ben']}   "
              f"events {r['kinds']}" + (f"   illegal pkts reached servers: {r['leaked']}"
                                        if mode in ('anomaly', 'synip') else ''))   # [EXTRA-SYNIP] synip
    net.get(ft.SERVERS[0]).cmd('killall tcpdump 2>/dev/null')

    # ---------- summary ----------
    pct = lambda n, d: f'{100*n/d:.1f}%' if d else 'n/a'
    print('\n' + '=' * 96)
    print(f'  {B}STRESS SUMMARY{Z}   (anomaly: caught = detected + dropped in switch; others: caught = blocked)')
    print('=' * 96)
    print(f"  {'scenario':10s} {'caught':>9s} {'recall':>8s} {'benign FP':>10s} {'FPR':>7s} {'leaked':>7s}   events")
    print('  ' + '-' * 92)
    for mode in SCENARIOS:
        if mode not in res:                                           # [HARNESS] not run -> dashes
            print(f"  {D}{mode:10s} {'-':>9s} {'-':>8s} {'-':>10s} {'-':>7s} {'-':>7s}   not run{Z}")
            continue
        r = res[mode]
        fpc = R if r['FP'] else G
        print(f"  {mode:10s} {str(r['TP'])+'/'+str(r['atk']):>9s} {pct(r['TP'], r['atk']):>8s} "
              f"{fpc}{str(r['FP'])+'/'+str(r['ben']):>10s}{Z} {fpc}{pct(r['FP'], r['ben']):>7s}{Z} "
              f"{(str(r['leaked']) if mode in ('anomaly', 'synip') else '-'):>7s}   {D}{r['kinds']}{Z}")
    with open(f'{TMP}/stress_results.csv', 'w') as fh:                 # [STRESS] for the deck graph
        fh.write('scenario,caught,attackers,benign_blocked,benign\n')
        for m, r in res.items():
            fh.write(f"{m},{r['TP']},{r['atk']},{r['FP']},{r['ben']}\n")
    print('=' * 96)
    print(f'  {D}leaked = illegal-flag packets that reached a server (should be 0). '
          f'Controller log: tmp/ctrl_new_attack.log, events: tmp/extra_events.csv{Z}')




main(net)
