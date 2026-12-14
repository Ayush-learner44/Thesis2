"""launch.py -- ALL-scenarios runner for the my2 Clos fabric (no MODE editing).

Run ONCE from the mininet prompt.  DO NOT run controller.py separately -- this
script OWNS the controller (fresh one per scenario for clean detection state),
runs the traffic, stops it, and scores it with verify.py:

    mininet> py exec(open('launch.py').read())

Per scenario: clean tmp -> rotate server pcaps -> start fresh controller -> run
traffic -> stop controller -> PRINT verify.py's full coloured matrix -> record
metrics. At the end a coloured SUMMARY table (TP/FN/FP/TN, recall/precision/F1/
FPR/FNR + spoofing). Everything is inside main(net) for mininet's exec scope.
"""

def main(net):
    import os, sys, time, signal, subprocess, csv, random
    sys.path.insert(0, '/home/ayush/lite/lib')
    import fattree as ft

    HERE, TMP = '/home/ayush/lite', '/home/ayush/lite/tmp'
    ATK, CTRL, VERIFY = HERE + '/lib/attack.py', HERE + '/controller.py', HERE + '/lib/verify.py'
    os.makedirs(TMP, exist_ok=True)
    G, R, C, Y, B, D, Z = '\033[32m', '\033[31m', '\033[36m', '\033[33m', '\033[1m', '\033[2m', '\033[0m'

    SCENARIOS = ['benign', 'flash', 'attack', 'mixed', 'lrddos', 'partial', 'spoof']
    DUR_ATTACK   = 4
    LR_RATES     = [5, 10, 25, 50, 75, 100]        # pps, cycled over clients
    # LR_COUNT   = 100                             # <-- THR32 (revert): ~3 digests at thr=32 -> -3 -> blocks
    LR_COUNT     = 192                             # <-- THR64: 3 digests at thr=64 (192/64) -> -3 -> blocks
    SWEEP_COUNTS = [10, 20, 30, 40, 50, 75, 150, 400]
    # ---- flood volumes bumped for thr=64 (higher bar needs more SYNs); flip to THR32 to revert ----
    # PARTIAL_COUNT = 150                          # <-- THR32 (revert)
    PARTIAL_COUNT  = 400                           # <-- THR64
    # MIXED_COUNT   = 0 ; MIXED_DUR = DUR_ATTACK   # <-- THR32 (revert): count 0 = unlimited within 4s (original mixed)
    MIXED_COUNT    = 400                           # <-- THR64
    MIXED_DUR      = 8                             # <-- THR64 (was DUR_ATTACK=4); needs time to push SYNs past ab starvation
    # WAIT = {'benign': 10, 'flash': 12, 'attack': DUR_ATTACK + 8, 'mixed': DUR_ATTACK + 8,
    #         'lrddos': 30, 'partial': 15, 'spoof': 16, 'spoof-sweep': 26}   # <-- THR32 (revert)
    WAIT = {'benign': 10, 'flash': 12, 'attack': DUR_ATTACK + 8, 'mixed': MIXED_DUR + 10,
            'lrddos': 30, 'partial': 18, 'spoof': 16, 'spoof-sweep': 26}     # <-- THR64

    # ---------- helpers ----------
    def clean_state():
        for f in ('threshold_evals.csv', 'run_roles.csv', 'spoof_targets.csv',
                  'spoof_sweep.csv', 'spoof_detected.csv', 'spoof_summary.txt'):
            try: os.remove(TMP + '/' + f)
            except OSError: pass

    def rotate_pcaps():
        net.get(ft.SERVERS[0]).cmd('killall tcpdump 2>/dev/null')   # shared PID ns -> kills all
        time.sleep(0.5)
        for s in ft.SERVERS:
            net.get(s).cmd('rm -f %s/cap_%s.pcap' % (TMP, s))
            net.get(s).cmd('tcpdump -i %s-eth0 -w %s/cap_%s.pcap >/dev/null 2>&1 &' % (s, TMP, s))
        time.sleep(1)

    def syn_threshold():                                     # read SYN_THRESHOLD from the compiled p4 source
        try:
            for l in open(HERE + '/p4src/ddos_detector.p4'):
                if l.strip().startswith('//'): continue      # skip the commented THR32 revert line
                if 'SYN_THRESHOLD' in l and 'const' in l:
                    return l.split('=')[1].split(';')[0].strip()
        except Exception: pass
        return '?'

    def ctrl_stats():                                        # digest counts from this scenario's controller log
        st = dict(first_seen='?', threshold='?', evidence='?', blocked='?')
        try: txt = open(TMP + '/ctrl_launch.log').read()
        except Exception: return st
        line = next((l for l in txt.split('\n') if 'FINAL |' in l), None)
        if not line:                                         # controller killed before FINAL -> last STATS line
            stat = [l for l in txt.split('\n') if 'STATS |' in l]
            line = stat[-1] if stat else None
        if line:
            for k, tag in (('first_seen', 'FirstSeen:'), ('threshold', 'Threshold:'),
                           ('evidence', 'Evidence:'), ('blocked', 'Blocked:')):
                if tag in line:
                    try: st[k] = line.split(tag)[1].split()[0]
                    except Exception: pass
        return st

    def start_controller():
        log = TMP + '/ctrl_launch.log'
        p = subprocess.Popen(['python3', CTRL], stdout=open(log, 'w'), stderr=subprocess.STDOUT, cwd=HERE)
        for _ in range(90):
            time.sleep(1)
            try:
                if 'RUNNING' in open(log).read(): return p
            except Exception: pass
        print('   %s[warn] controller did not report RUNNING in 90s%s' % (Y, Z))
        return p

    def stop_controller(p):
        try:
            p.send_signal(signal.SIGINT); p.wait(timeout=15)
        except Exception:
            try: p.kill()
            except Exception: pass
        time.sleep(1)

    def stop_traffic():
        for h in ft.CLIENTS:
            net.get(h).cmd('pkill -f attack.py 2>/dev/null; killall ab 2>/dev/null')

    def write_roles(roles):
        with open(TMP + '/run_roles.csv', 'w') as f:
            f.write('src_ip,role\n')
            for h in roles:
                f.write('%s,%s\n' % (ft.HOST_BY_NAME[h]['ipv6'], roles[h]))

    def run_traffic(mode):
        roles, heavy, light = {}, [], []
        if mode == 'spoof':
            vics = random.sample(ft.SERVERS, random.randint(3, len(ft.SERVERS)))
            heavy = [ft.HOST_BY_NAME[s]['ipv6'] for s in ft.SERVERS if s in vics]
            light = [ft.HOST_BY_NAME[s]['ipv6'] for s in ft.SERVERS if s not in vics]
            with open(TMP + '/spoof_targets.csv', 'w') as f:
                f.write('server_ip\n'); [f.write(ip + '\n') for ip in heavy]
            print('   spoof victims: %s' % vics)
        if mode == 'spoof-sweep':
            with open(TMP + '/spoof_sweep.csv', 'w') as f:
                f.write('server_ip,sources\n')
                for i in range(len(ft.SERVERS)):
                    f.write('%s,%d\n' % (ft.HOST_BY_NAME[ft.SERVERS[i]]['ipv6'], SWEEP_COUNTS[i % len(SWEEP_COUNTS)]))
        for i, h in enumerate(ft.CLIENTS):
            tgt = ft.TARGET[h]
            if mode == 'benign':
                net.get(h).cmd('ab -r -n 100 -c 5 http://[%s]:80/ >%s/ab_%s.log 2>&1 &' % (tgt, TMP, h)); roles[h] = 'benign'
            elif mode == 'flash':
                net.get(h).cmd('ab -r -n 200 -c 40 http://[%s]:80/ >%s/ab_%s.log 2>&1 &' % (tgt, TMP, h)); roles[h] = 'benign'
            elif mode == 'attack':
                net.get(h).cmd('python3 %s %s %d >%s/atk_%s.log 2>&1 &' % (ATK, tgt, DUR_ATTACK, TMP, h)); roles[h] = 'attacker'
            elif mode == 'mixed':
                if i < len(ft.CLIENTS) // 2:
                    # net.get(h).cmd('python3 %s %s %d >%s/atk_%s.log 2>&1 &' % (ATK, tgt, DUR_ATTACK, TMP, h))   # <-- THR32 (revert)
                    net.get(h).cmd('python3 %s %s %d --count %d >%s/atk_%s.log 2>&1 &' % (ATK, tgt, MIXED_DUR, MIXED_COUNT, TMP, h)); roles[h] = 'attacker'   # <-- THR64
                else:
                    net.get(h).cmd('ab -r -n 100 -c 5 http://[%s]:80/ >%s/ab_%s.log 2>&1 &' % (tgt, TMP, h)); roles[h] = 'benign'
            elif mode == 'lrddos':
                r = LR_RATES[i % len(LR_RATES)]
                net.get(h).cmd('python3 %s %s 120 --rate %d --count %d >%s/atk_%s.log 2>&1 &' % (ATK, tgt, r, LR_COUNT, TMP, h)); roles[h] = 'attacker'
            elif mode == 'partial':
                # net.get(h).cmd('python3 %s %s 8 --count 150 >%s/atk_%s.log 2>&1 &' % (ATK, tgt, TMP, h))   # <-- THR32 (revert)
                net.get(h).cmd('python3 %s %s 8 --count %d >%s/atk_%s.log 2>&1 &' % (ATK, tgt, PARTIAL_COUNT, TMP, h))   # <-- THR64
                net.get(h).cmd('ab -r -n 50 -c 20 http://[%s]:80/ >%s/ab_%s.log 2>&1 &' % (tgt, TMP, h)); roles[h] = 'attacker'
            elif mode == 'spoof':
                nl = len(light)
                if i < nl:
                    net.get(h).cmd('ab -r -n 200 -c 20 http://[%s]:80/ >%s/ab_%s.log 2>&1 &' % (light[i], TMP, h)); roles[h] = 'benign'
                else:
                    net.get(h).cmd('python3 %s %s 12 --spoof >%s/atk_%s.log 2>&1 &' % (ATK, heavy[(i - nl) % len(heavy)], TMP, h)); roles[h] = 'attacker'
            elif mode == 'spoof-sweep':
                if i < len(ft.SERVERS):
                    net.get(h).cmd('python3 %s %s 22 --spoof --count %d >%s/atk_%s.log 2>&1 &'
                                   % (ATK, ft.HOST_BY_NAME[ft.SERVERS[i]]['ipv6'], SWEEP_COUNTS[i % len(SWEEP_COUNTS)], TMP, h)); roles[h] = 'attacker'
        write_roles(roles)

    def show_verify(mode):
        out = subprocess.run(['python3', VERIFY], capture_output=True, text=True, cwd=HERE).stdout
        open('%s/verify_%s.txt' % (TMP, mode), 'w').write(out)   # FULL output (incl. matrix) saved to file
        lines = out.split('\n')
        def _idx(s): return next((i for i, l in enumerate(lines) if s in l), None)
        i_cm, i_sp = _idx('CONFUSION MATRIX'), _idx('SPOOFING DETECTION')
        # always show the CLOS VERIFICATION per-host table; DROP the per-scenario confusion
        # matrix (it's in the summary); show the SPOOFING block only for the spoof runs.
        print('\n'.join(lines[:i_cm - 1]).rstrip() if i_cm else out.rstrip())
        if mode == 'spoof' and i_sp is not None:
            print('\n'.join(lines[i_sp - 1:]).rstrip())
        else:
            print('=' * 68)

    def score(mode):
        roles = {r['src_ip']: r['role'] for r in csv.DictReader(open(TMP + '/run_roles.csv'))}
        blocked = set()
        if os.path.exists(TMP + '/threshold_evals.csv'):
            for r in csv.DictReader(open(TMP + '/threshold_evals.csv')):
                if r.get('blocked') == 'BLOCK': blocked.add(r['src_ip'])
        atk = [ip for ip, ro in roles.items() if ro == 'attacker']
        ben = [ip for ip, ro in roles.items() if ro == 'benign']
        TP = sum(ip in blocked for ip in atk); FN = len(atk) - TP
        FP = sum(ip in blocked for ip in ben); TN = len(ben) - FP
        rate = lambda n, d: (n / d) if d else None
        rec, prec = rate(TP, TP + FN), rate(TP, TP + FP)
        fpr, fnr = rate(FP, FP + TN), rate(FN, TP + FN)
        f1 = (2 * prec * rec / (prec + rec)) if (prec and rec) else None
        srec = floor = None
        det = ({r['server_ip'] for r in csv.DictReader(open(TMP + '/spoof_detected.csv'))}
               if os.path.exists(TMP + '/spoof_detected.csv') else set())
        if os.path.exists(TMP + '/spoof_targets.csv'):
            truth = {r['server_ip'] for r in csv.DictReader(open(TMP + '/spoof_targets.csv'))}
            srec = rate(len(truth & det), len(truth))
        elif os.path.exists(TMP + '/spoof_sweep.csv'):
            sweep = {r['server_ip']: int(r['sources']) for r in csv.DictReader(open(TMP + '/spoof_sweep.csv'))}
            hits = sorted(n for ip, n in sweep.items() if ip in det)
            floor = hits[0] if hits else None
        return dict(TP=TP, FN=FN, FP=FP, TN=TN, rec=rec, prec=prec, fpr=fpr, fnr=fnr, f1=f1, srec=srec, floor=floor)

    # ---------- [HARNESS] pick scenarios: numbers like "3 5 6", Enter = all ----------
    print('\n' + '  '.join('%s%d%s %s' % (B, i, Z, m) for i, m in enumerate(SCENARIOS, 1)))
    try:
        ans = input('scenarios to run (e.g. 3 5 6, Enter = all): ')
    except Exception:
        ans = ''
    RUN = [SCENARIOS[int(x) - 1] for x in ans.replace(',', ' ').split()
           if x.isdigit() and 1 <= int(x) <= len(SCENARIOS)] or list(SCENARIOS)
    print('%srunning: %s%s' % (C, ' '.join(RUN), Z))

    # ---------- run the chosen scenarios ----------
    results = {}
    THR = syn_threshold()
    print('\n%s%s[SYN threshold = %s SYNs per detector digest]%s' % (B, Y, THR, Z))
    for mode in RUN:                                                  # [HARNESS] was SCENARIOS
        print('\n%s%s#### SCENARIO: %s ####%s' % (B, C, mode, Z))
        clean_state(); rotate_pcaps()
        ctrl = start_controller()
        time.sleep(5)                       # [GRACE] let the controller's 5 s grace period pass
                                            # (leftover connections from the previous scenario close)
        run_traffic(mode)
        time.sleep(WAIT[mode])
        stop_traffic(); time.sleep(3)
        stop_controller(ctrl)
        show_verify(mode)
        st = ctrl_stats()
        print('  %sdigests%s  first_seen=%s  threshold=%s  evidence=%s  %s|%s  blocked=%s'
              % (C, Z, st['first_seen'], st['threshold'], st['evidence'], D, Z, st['blocked']))
        results[mode] = score(mode)
        results[mode]['stats'] = st

    net.get(ft.SERVERS[0]).cmd('killall tcpdump 2>/dev/null')

    # ---------- coloured SUMMARY ----------
    pct = lambda x: ('%.1f%%' % (x * 100)) if x is not None else 'n/a'
    def cell(v, w, col=''):                                # pad plain, then colour (keeps alignment)
        return (col + str(v).rjust(w) + Z) if col else str(v).rjust(w)
    print('\n' + '=' * 116)
    print('  %sSUMMARY%s  (per-scenario; full coloured matrices above & in tmp/verify_<mode>.txt)  [threshold = %s SYNs]' % (B, Z, THR))
    print('  %shighlighted cols: FP & FPR (false alarms), recall, F1;  seen/thr/evid = digest counts%s' % (D, Z))
    print('=' * 116)
    hdr = [('scenario', 12), ('TP', 4), ('FN', 4), ('FP', 4), ('TN', 4),
           ('recall', 8), ('prec', 8), ('F1', 8), ('FPR', 8), ('FNR', 8), ('spoofR', 8),
           ('seen', 7), ('thr', 6), ('evid', 7)]
    print('  ' + ' '.join(cell(h, w, B if i == 0 else B + C) for i, (h, w) in enumerate(hdr)))
    print('  ' + '-' * 112)
    for mode in SCENARIOS:
        if mode not in results:                                       # [HARNESS] not run -> dashes
            print('  ' + ' '.join([cell(mode, 12, D)] + [cell('-', w, D) for _, w in hdr[1:]]))
            continue
        r = results[mode]
        row = [
            cell(mode, 12, C),
            cell(r['TP'], 4, G),
            cell(r['FN'], 4, (R if r['FN'] else D)),
            cell(r['FP'], 4, (B + R if r['FP'] else G)),          # FP = worst -> bold red when >0
            cell(r['TN'], 4, D),
            cell(pct(r['rec']), 8, (G if r['rec'] == 1 else (Y if r['rec'] else D))),   # recall highlighted
            cell(pct(r['prec']), 8, C),
            cell(pct(r['f1']), 8, B + C),                          # F1 highlighted
            cell(pct(r['fpr']), 8, (B + R if r['fpr'] else G)),    # FPR highlighted
            cell(pct(r['fnr']), 8, (R if r['fnr'] else D)),
            cell(pct(r['srec']), 8, (G if r['srec'] else D)),
            cell(r['stats']['first_seen'], 7, D),
            cell(r['stats']['threshold'], 6, C),
            cell(r['stats']['evidence'], 7, D),
        ]
        print('  ' + ' '.join(row))
    print('=' * 116)
    print('  %sTP%s attackers blocked   %sFN%s attackers missed   %sFP%s benign blocked (false alarm)   %sTN%s benign served'
          % (G, Z, R, Z, R, Z, G, Z))
    print('  %srecall%s TP/(TP+FN) caught   %sprecision%s TP/(TP+FP) real blocks   %sF1%s harmonic(P,R)' % (C, Z, C, Z, C, Z))
    print('  %sFPR%s FP/(FP+TN) false-alarm rate   %sFNR%s FN/(TP+FN) miss rate   %sspoofR%s spoof victims caught'
          % (C, Z, C, Z, C, Z))
    print('  %sseen%s first_seen digests   %sthr%s threshold digests (1 per %s SYNs -> higher thr = fewer, more SYNs slip)   %sevid%s completion/evidence digests'
          % (C, Z, C, Z, THR, C, Z))
    print('  %sn/a = metric undefined here (no attackers -> no recall; no benign -> no FPR).  TPR=recall, TNR=1-FPR.%s' % (D, Z))
    print('  %sdone -- controller was owned by this script; none left running (mininet has no controller now)%s' % (D, Z))


main(net)
