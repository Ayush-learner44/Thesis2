"""P4Runtime controller for the Clos fat-tree.

Installs l2_forward on all 20 switches; runs detection on the 8 aggregation
switches. Per THRESHOLD it computes windowed features, scores the flow with the
lean model, and blocks a source (on every detector) once its reputation score
hits BLOCK_SCORE. Self-contained: the detection classes are here, not imported.
Run:  python3 controller.py
"""
import os, sys, time, math, pickle, threading, logging, ipaddress, subprocess, collections
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'lib'))
sys.path.insert(0, '/home/ayush/p4-tools/p4-utils')
import fattree as ft
from extra_attacks import ExtraDetectors                       # [EXTRA] lib/extra_attacks.py
from p4utils.utils.sswitch_p4runtime_API import SimpleSwitchP4RuntimeAPI
from p4utils.utils.helper import load_topo

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s', datefmt='%H:%M:%S')
log = logging.getLogger('clos')

MODELS_DIR = os.path.join(HERE, 'models')
TOPO_PATH  = os.path.join(HERE, 'topology.json')
os.makedirs(os.path.join(HERE, 'tmp'), exist_ok=True)          # run artifacts (gitignored)
EVAL_CSV   = os.path.join(HERE, 'tmp', 'threshold_evals.csv')
P4FILES = {'core': ('p4src/ft_core_p4rt.txt', 'p4src/ft_core.json'),
           'agg':  ('p4src/ddos_detector_p4rt.txt', 'p4src/ddos_detector.json'),
           'edge': ('p4src/ft_edge_p4rt.txt', 'p4src/ft_edge.json')}
THRIFT = {sw: 9090 + i for i, sw in enumerate(ft.CORES + ft.AGGS + ft.EDGES)}

# reputation: never block on one window (+1 benign, -1 attack, block at <= -2)
REWARD, PENALTY, CAP, BLOCK_SCORE = 1, 1, 3, -2
# THRESHOLD = 64        # <-- THR64
# THRESHOLD = 32        # <-- THR32
# THRESHOLD = 16        # <-- THR16
THRESHOLD = 48          # <-- THR48 (current); MUST match SYN_THRESHOLD in p4src/ddos_detector.p4

def role(sw): return 'core' if sw in ft.CORES else ('agg' if sw in ft.AGGS else 'edge')
def _ip6(raw): return str(ipaddress.ip_address(bytes(raw)))
IP2NAME = {h['ipv6']: h['name'] for h in ft.HOSTS}          # readable spoof-victim names


def _digest_names(p4rt):                                    # [EXTRA-L3] P4Info digest id -> name
    import re
    try:
        txt = open(os.path.join(HERE, p4rt)).read()
    except OSError:
        return {}
    return {int(i): n for i, n in
            re.findall(r'digests\s*\{\s*preamble\s*\{\s*id:\s*(\d+)\s*name:\s*"(\w+)"', txt)}


class LeanModel:
    """LightGBM tiny model (20 trees x 4 leaves, models/lgbm_pureack.txt) over 6 windowed features.
    Trained by thesis_essentials/dataset_gen_2/train_compare.py on a by-host split."""
    ORDER = ['syn_count', 'ack_count', 'unacked', 'completion_ratio', 'syn_rate_pps', 'duration_s']
    def __init__(self, d):
        try:
            import lightgbm as lgb
        except ImportError:                                     # launch.py runs us as root (mininet) and
            sys.path.append('/home/ayush/.local/lib/python3.10/site-packages')   # lightgbm is in ayush's user site;
            import lightgbm as lgb                              # appended LAST so it never shadows root's packages
        self.model = lgb.Booster(model_file=os.path.join(d, 'lgbm_pureack.txt'))
        log.info(f"model: LightGBM {self.model.num_trees()} trees (models/lgbm_pureack.txt)")
    def predict(self, f):                                       # True = attack
        x = np.array([[float(f[k]) for k in self.ORDER]], dtype=np.float32)
        return self.model.predict(x, num_threads=1)[0] > 0.5


class Reporter:
    """Single home for real-time console output (timestamped, coloured, aligned).
    Detection logic only calls seen()/vote()/block()/mark(); formatting lives here."""
    _C = dict(t='\033[2m', SEEN='\033[36m', BENIGN='\033[32m', ATTACK='\033[33m',
              BLOCK='\033[1;31m', mark='\033[1;35m', z='\033[0m')
    def _stamp(self): return f"{self._C['t']}{time.strftime('%H:%M:%S')}{self._C['z']}"
    def seen(self, ip, port):
        print(f"{self._stamp()} {self._C['SEEN']}SEEN {self._C['z']} {ip:<22} :{port}  new flow", flush=True)
    def vote(self, ip, verdict, score, compl, syn, ack):
        c = self._C[verdict]
        print(f"{self._stamp()} {c}VOTE {verdict:<6}{self._C['z']} {ip:<22} "
              f"score={score:+d} compl={compl:.2f} syn={syn} ack={ack}", flush=True)
    def block(self, ip, score):
        print(f"{self._stamp()} {self._C['BLOCK']}BLOCK{self._C['z']} {ip:<22} "
              f"score={score} -> dropped on all detectors", flush=True)
    def mark(self, text):
        print(f"{self._stamp()} {self._C['mark']}── {text} ──{self._C['z']}", flush=True)


class SpoofBitmap:
    """[NOSRVTABLE] Spoofed-flood victim detection from the switch bitmap ONLY.
    Replaces the old digest-based SERVER table (EntropyMonitor: uncompleted-source sets fed
    by FIRST_SEEN / EVIDENCE, the non-conn source sets fed by VOLUME, Tsallis entropy).
    The bitmap already covered every kind the server table did (and FIN/RST too), needs no
    digest per spoofed packet, and gave the same 3/3 victims. Backup: backup_pre_nosrvtable/.
    Per 2 s window, estimated DISTINCT sources per server for 3 kinds:
      syn     = sent a SYN but never completed (syn bit AND NOT completed bit)
      nonconn = sent UDP / ICMP echo / fragments      inconn = sent FIN / RST / PSH-ACK
    >= card_thresh (50) -> that server is flagged as a spoofed-flood victim of that kind."""
    BM_KINDS = ('syn', 'nonconn', 'inconn')

    def __init__(self, reporter, tmp=None, card_thresh=50):
        self.rep, self.tmp, self.card_thresh = reporter, tmp, card_thresh
        self.lock = threading.Lock()
        self.bm_suspects = {}                                  # (server_ip, kind) -> peak estimate
        if tmp: self.dump()                                    # start every run with empty result files

    def bitmap(self, dst, syn_unc, nc, inc):
        hit = []
        for kind, est in zip(self.BM_KINDS, (syn_unc, nc, inc)):
            if est >= self.card_thresh:
                with self.lock:
                    self.bm_suspects[(dst, kind)] = max(self.bm_suspects.get((dst, kind), 0), est)
                hit.append(f'{kind}~{est:.0f}')
        if hit:
            self.rep.mark(f'BITMAP SPOOF on {IP2NAME.get(dst, dst)}: ' + ' '.join(hit) + ' distinct sources')
            if self.tmp: self.dump()

    def suspects(self, kind=None):                             # {server_ip: peak} (one kind, or max over all)
        with self.lock: sus = dict(self.bm_suspects)
        out = {}
        for (ip, k), c in sus.items():
            if kind is None or k == kind: out[ip] = max(out.get(ip, 0), c)
        return out

    def dump(self):
        num = lambda c: 99999 if c == float('inf') else int(round(c))
        with self.lock: sus = dict(self.bm_suspects)
        with open(os.path.join(self.tmp, 'bm_spoof_detected.csv'), 'w') as f:   # all kinds (new_attack.py)
            f.write('server_ip,kind,peak_sources\n')
            for (ip, k), c in sorted(sus.items()):
                f.write(f'{ip},{k},{num(c)}\n')
        # SYN kind in the old file name/format, so launch.py + verify.py still score the spoof run
        with open(os.path.join(self.tmp, 'spoof_detected.csv'), 'w') as f:
            f.write('server_ip,peak_uncompleted\n')
            for ip, c in sorted(self.suspects('syn').items(), key=lambda kv: -kv[1]):
                f.write(f'{ip},{num(c)}\n')


class FlowTable:
    """Per-flow state, ONE row per flow key (src, dst, dport, proto):
      [0] first_seen   [1] ack_count (SYN window)   [2] last_eval   [3] syn_score
      [4] completions  (handshakes EVER completed; never reset)              [FINRST]
      [5] finrst_score (FIN/RST/PSH-ACK windows: +1 if completions, else -1)  [ROW]
      [6] nc_streak    (non-connection flood windows in a row)                [ROW]
      [7] nc_last      (controller time of the previous non-conn window)      [ROW]
      [8] created      (controller time this row was created)              [FLOW-GRACE]
      [9] td_pending   ("no handshake" windows seen while the flow was < 1 s old,
                        settled by the sweeper once it is older)             [FLOW-GRACE]
      [10] nc_req      non-connection REQUEST packets (full 48-packet windows) [UDPREPLY]
      [11] nc_rep      non-connection REPLY packets from the server             [UDPREPLY]
    Non-connection traffic uses the key (src, dst, 0, 0), like the switch.
    SYN counting is windowed IN THE DATA PLANE (each THRESHOLD digest = one window)."""
    NEW = staticmethod(lambda ts=0: [ts, 0, ts, 0, 0, 0, 0, 0.0, time.time(), 0, 0, 0])   # [ROW] [FLOW-GRACE] [UDPREPLY]
    def nc_add(self, fk, req=0, rep=0):                         # [UDPREPLY] -> (requests, replies)
        with self.lock:
            e = self._row(fk)
            e[10] += req; e[11] += rep
            return e[10], e[11]
    def __init__(self, cap=100_000):
        self.t, self.lock, self.cap = {}, threading.Lock(), cap
        self.pending = set()                                    # [FLOW-GRACE] keys with td_pending > 0
    def td_defer(self, fk):                                     # [FLOW-GRACE] park a too-early window
        with self.lock:
            self._row(fk)[9] += 1
            self.pending.add(fk)
    def td_ready(self, grace):                                  # [FLOW-GRACE] -> [(fk, n, completions)]
        out, now = [], time.time()
        with self.lock:
            for fk in list(self.pending):
                e = self.t.get(fk)
                if e is None:
                    self.pending.discard(fk); continue
                if now - e[8] >= grace:
                    out.append((fk, e[9], e[4])); e[9] = 0
                    self.pending.discard(fk)
        return out
    def _row(self, fk, ts=0):                                   # [ROW] get-or-create (caller holds lock)
        e = self.t.get(fk)
        if e is None:
            if len(self.t) >= self.cap: del self.t[next(iter(self.t))]
            e = self.t[fk] = self.NEW(ts)
        return e
    def record(self, fk, ts):                                   # note a new flow once; True if new
        with self.lock:
            if fk in self.t: return False
            self._row(fk, ts)
            return True
    def finrst_bump(self, fk, good, cap):                       # [ROW] FIN/RST/PSH-ACK score
        with self.lock:
            e = self._row(fk)
            e[5] = min(cap, e[5] + 1) if good else e[5] - 1
            return e[5]
    def nc_window(self, fk, now, fast=None):                    # [ROW] non-conn window bookkeeping
        """fast=None: first packet of a window (just remember the start time).
           fast=True/False: a full window; update the streak. Returns (prev_time, streak)."""
        with self.lock:
            e = self._row(fk)
            prev = e[7] or now
            if fast is None:
                if not e[7]: e[7] = now
                return prev, e[6]
            e[7] = now
            e[6] = e[6] + 1 if fast else 0
            return prev, e[6]
    def add_ack(self, fk):                                      # EVIDENCE -> +1 windowed ack
        # [ROW-FIX] create the row if FIRST_SEEN hasn't arrived yet (digests from two switches
        # are handled on different threads, so EVIDENCE can come first). Before: the completion
        # was dropped -> completions stayed 0 -> legit FIN/PSH-ACK windows looked like a flood.
        with self.lock:
            e = self._row(fk)
            e[1] += 1
            e[4] += 1                                           # [FINRST] lifetime completions
    def completions(self, fk):                                  # [FINRST]
        with self.lock:
            e = self.t.get(fk)
            return e[4] if e else 0
    def age(self, fk):                                          # [FLOW-GRACE] seconds since row creation
        with self.lock:
            e = self._row(fk)
            return time.time() - e[8]
    def bump(self, fk, d):                                      # move reputation score (capped)
        with self.lock:
            e = self._row(fk)
            e[3] = min(CAP, e[3] + d); return e[3]
    def snap(self, fk, ts):                                     # read ACK window + reset, atomically
        with self.lock:
            e = self._row(fk, ts)
            fs, ack, start = e[0], e[1], e[2]
            e[1], e[2] = 0, ts
            return fs, ack, start


class Controller:
    def __init__(self):
        self.model = LeanModel(MODELS_DIR)
        self.flows = FlowTable()
        self.report = Reporter()
        self.spoof = SpoofBitmap(self.report, tmp=os.path.join(HERE, 'tmp'))  # [NOSRVTABLE] bitmap only
        self.extra = ExtraDetectors(os.path.join(HERE, 'tmp'), self.flows)  # [EXTRA] [ROW] scores live in the flow rows
        self.digest_names = _digest_names(P4FILES['agg'][0])    # [EXTRA-L3] dispatch digests by name
        self._last_evt = 0.0                                    # ts of last digest (activity monitor)
        self.sw = {}
        self.blocked = set()
        self.stats = dict(first_seen=0, threshold=0, evidence=0, benign=0, suspicious=0, blocked=0)
        self.lock = threading.Lock()
        self.csv = open(EVAL_CSV, 'w')
        self.csv.write('time_us,sw,src_ip,dst_port,syn_d,ack_d,unacked,'
                       'completion_ratio,syn_rate_pps,duration_s,verdict,score,blocked\n')
        self.topo = load_topo(TOPO_PATH)
        self._connect(); self._reset(); self._forward(); self._digests()

    # ---- setup ----
    def _connect(self):
        for s in self.topo.get_p4switches():
            p4rt, jsn = P4FILES[role(s)]
            try:
                self.sw[s] = SimpleSwitchP4RuntimeAPI(self.topo.get_p4switch_id(s),
                              self.topo.get_grpc_port(s), p4rt_path=p4rt, json_path=jsn)
            except Exception as e:
                log.error(f"connect {s}: {e}")
        log.info(f"connected {len(self.sw)}/20 switches")

    # what each detecting switch role holds ([EXTRA]: edges now count FIN/RST vs SYN)
    # detection runs ONLY on the 8 aggregation switches (edge/core = plain forwarders)
    RESET = {'agg': (('MyIngress.dangerous_table', 'MyIngress.protected_servers',
                      'MyIngress.server_src'),                            # [UDPREPLY]
                     ('cms_row0', 'cms_row1', 'anomaly_seen',             # [EXTRA] anomaly_seen
                      'spoof_bm'))}                                       # [BITMAP]
                                                                          # [13-BIT] nonconn lives in cms_row0/1
    DIGESTS = {'agg': ('first_seen_digest_t', 'threshold_digest_t', 'evidence_digest_t',
                       'anomaly_digest_t',                                # [EXTRA]
                       'volume_digest_t',                                 # [EXTRA-L3]
                       'teardown_digest_t',                               # [FINRST]
                       'reply_digest_t')}                                 # [UDPREPLY]

    def _reset(self):                                          # clean slate on each start
        for s in ft.AGGS:
            api = self.sw.get(s)
            if not api: continue
            tables, regs = self.RESET[role(s)]
            for t in tables:
                try: api.table_clear(t)
                except Exception: pass
            subprocess.run(['simple_switch_CLI', '--thrift-port', str(THRIFT[s])],
                           input=''.join(f'register_reset MyIngress.{r}\n' for r in regs),
                           capture_output=True, text=True, timeout=15)

    def _forward(self):                                        # l2_forward on all switches
        for s, rules in ft.ROUTES.items():
            api = self.sw.get(s)
            if not api: continue
            for mac, port in rules:
                try: api.table_add('MyIngress.l2_forward', 'MyIngress.forward', [mac], [str(port)])
                except Exception as e:
                    if 'exist' not in str(e).lower(): log.warning(f"{s} l2: {e}")
        log.info("forwarding installed on all 20 switches")
        for s in ft.AGGS:                                      # detection only toward these servers
            api = self.sw.get(s)
            if not api: continue
            for sidx, srv in enumerate(ft.SERVERS):            # [BITMAP] server number = spoof_bm row
                try: api.table_add('MyIngress.protected_servers', 'MyIngress.protect',
                                   [ft.HOST_BY_NAME[srv]['ipv6']], [str(sidx)])
                except Exception as e:
                    if 'exist' not in str(e).lower(): log.warning(f"{s} protect {srv}: {e}")
                try: api.table_add('MyIngress.server_src', 'MyIngress.from_server',   # [UDPREPLY]
                                   [ft.HOST_BY_NAME[srv]['ipv6']])
                except Exception as e:
                    if 'exist' not in str(e).lower(): log.warning(f"{s} server_src {srv}: {e}")
        log.info(f"protected servers installed on {len(ft.AGGS)} detectors: {ft.SERVERS}")

    def _digests(self):                                       # enable digests on detectors
        for s in ft.AGGS:
            api = self.sw.get(s)
            if not api: continue
            for d in self.DIGESTS[role(s)]:
                # BATCHED: the switch packs up to 32 digest records into one message, or
                # flushes whatever it has after 1 ms. Every record is still handled
                # individually below; only the number of messages drops. (was 0 / 1)
                try: api.digest_enable(d, max_timeout_ns=1_000_000, max_list_size=32, ack_timeout_ns=0)
                except Exception as e: log.warning(f"{s} digest {d}: {e}")
        log.info(f"digests enabled on {len(ft.AGGS)} detectors")

    def _block(self, ip):                                     # drop rule on every detector
        for s in ft.AGGS:
            api = self.sw.get(s)
            if not api: continue
            try: api.table_add('MyIngress.dangerous_table', 'MyIngress.drop', [ip])
            except Exception as e:
                if 'exist' not in str(e).lower(): log.warning(f"block {ip} {s}: {e}")

    # ---- digest handlers ----
    def _first_seen(self, m, s):
        fk = (_ip6(m[0].bitstring), _ip6(m[1].bitstring),
              int.from_bytes(m[2].bitstring, 'big'), int.from_bytes(m[3].bitstring, 'big'))
        if self.flows.record(fk, int.from_bytes(m[4].bitstring, 'big')):   # genuinely NEW flow only
            self.report.seen(fk[0], fk[2])                      # print once
            with self.lock: self.stats['first_seen'] += 1
            if self.extra.first_seen(fk[0], fk[1], fk[2]):     # [EXTRA] many distinct ports -> scan
                self._extra_block(fk[0], fk[2], s, 'PORTSCAN')
        # a re-fired FIRST_SEEN for an already-known flow (post-reset) does nothing:
        # no print, no stat.

    def _evidence(self, m, s):
        src, dst = _ip6(m[0].bitstring), _ip6(m[1].bitstring)
        fk = (src, dst, int.from_bytes(m[2].bitstring, 'big'), int.from_bytes(m[3].bitstring, 'big'))
        self.flows.add_ack(fk)
        with self.lock: self.stats['evidence'] += 1

    def _threshold(self, m, s):
        src, dst = _ip6(m[0].bitstring), _ip6(m[1].bitstring)
        port, proto = int.from_bytes(m[2].bitstring, 'big'), int.from_bytes(m[3].bitstring, 'big')
        cms, ts = int.from_bytes(m[4].bitstring, 'big'), int.from_bytes(m[5].bitstring, 'big')
        fk = (src, dst, port, proto)
        with self.lock:
            self.stats['threshold'] += 1
            if src in self.blocked: return
        _, ack, start = self.flows.snap(fk, ts)
        syn = cms if cms > 0 else THRESHOLD                         # data plane windows SYNs: 1 digest = THRESHOLD
        unacked = max(0, syn - ack)
        compl = ack / syn if syn else 0.0
        elapsed = max(0.001, (ts - start) / 1e6)
        feats = dict(syn_count=syn, ack_count=ack, unacked=unacked, completion_ratio=compl,
                     syn_rate_pps=syn / elapsed, duration_s=elapsed)
        attack = self.model.predict(feats)
        score = self.flows.bump(fk, -PENALTY if attack else REWARD)
        do_block = score <= BLOCK_SCORE
        self.report.vote(src, 'ATTACK' if attack else 'BENIGN', score, compl, syn, ack)
        self.csv.write(f"{ts},{s},{src},{port},{syn},{ack},{unacked},{compl:.4f},"
                       f"{syn/elapsed:.2f},{elapsed:.4f},{'ATTACK' if attack else 'BENIGN'},"
                       f"{score},{'BLOCK' if do_block else ''}\n"); self.csv.flush()
        if do_block:
            with self.lock:
                if src in self.blocked: return
                self.blocked.add(src); self.stats['blocked'] += 1
            self.report.block(src, score)
            self._block(src)
        else:
            with self.lock:
                self.stats['suspicious' if attack else 'benign'] += 1

    # ---- [EXTRA] rule-based detectors (logic in lib/extra_attacks.py) ----
    def _anomaly(self, m, s):                                  # illegal flags, already dropped
        src, dst = _ip6(m[0].bitstring), _ip6(m[1].bitstring)
        self.extra.anomaly(src, dst, int.from_bytes(m[2].bitstring, 'big'))
        self.report.mark(f'ANOMALY {src} -> {IP2NAME.get(dst, dst)} (dropped in switch)')

    def _teardown(self, m, s):                                 # [FINRST] FIN/RST window
        src, dst = _ip6(m[0].bitstring), _ip6(m[1].bitstring)
        port, proto = int.from_bytes(m[2].bitstring, 'big'), int.from_bytes(m[3].bitstring, 'big')
        count, flags = int.from_bytes(m[4].bitstring, 'big'), int.from_bytes(m[5].bitstring, 'big')
        fk = (src, dst, port, proto)                            # same key as the SYN detector
        if self.extra.teardown(fk, flags, count, self.flows.completions(fk)):
            self._extra_block(src, port, s, 'TEARDOWN')

    def _extra_block(self, src, port, s, kind):                # same block path as the SYN detector
        if os.environ.get('NOBLOCK'):                          # [UDPDATA] data collection: record only
            self.report.mark(f'(NOBLOCK) would block {src} ({kind})')
            return
        with self.lock:
            if src in self.blocked: return
            self.blocked.add(src); self.stats['blocked'] += 1
        self.csv.write(f"{int(time.time()*1e6)},{s},{src},{port},,,,,,,{kind},,BLOCK\n"); self.csv.flush()
        self.report.mark(f'BLOCK {src} ({kind}) -> dropped on all detectors')
        self._block(src)

    def _volume(self, m, s):                                   # [EXTRA-L3] fragments / UDP / ICMP / sweep
        src, dst = _ip6(m[0].bitstring), _ip6(m[1].bitstring)
        kind, count, ts = (int.from_bytes(m[i].bitstring, 'big') for i in (2, 3, 4))
        reason = self.extra.volume(s, src, dst, kind, count, ts)
        if reason:
            self._extra_block(src, 0, s, reason)

    # [EXTRA-L3] digests are dispatched by NAME (P4Info id -> name); member count is the
    # fallback (volume_digest_t has 5 members, same as first_seen, so count alone can't work)
    BY_NAME = {'first_seen_digest_t': '_first_seen', 'threshold_digest_t': '_threshold',
               'evidence_digest_t': '_evidence', 'anomaly_digest_t': '_anomaly',
               'volume_digest_t': '_volume', 'teardown_digest_t': '_teardown',   # [FINRST]
               'reply_digest_t': '_reply'}                                        # [UDPREPLY]

    def _reply(self, m, s):                                    # [UDPREPLY] server replied N times
        client, server = _ip6(m[0].bitstring), _ip6(m[1].bitstring)
        self.flows.nc_add((client, server, 0, 0), rep=int.from_bytes(m[2].bitstring, 'big'))
    HANDLERS = {3: '_anomaly', 4: '_evidence', 5: '_first_seen', 6: '_threshold'}  # fallback only

    def _recv(self, s):
        api = self.sw.get(s)
        if not api: return
        while True:
            try:
                dl = api.get_digest_list(timeout=1)
                if dl is None: continue
                self._last_evt = time.time()                    # feed the activity monitor
                by_name = self.BY_NAME.get(self.digest_names.get(dl.digest_id))   # [EXTRA-L3]
                for d in dl.data:
                    m = d.struct.members
                    h = by_name or self.HANDLERS.get(len(m))   # [EXTRA] was a 3-way if/else
                    if h: getattr(self, h)(m, s)
            except Exception as e:
                if 'timeout' not in str(e).lower(): log.error(f"digest {s}: {e}")

    def _monitor(self):                                        # print traffic START/IDLE transitions
        active = False
        while True:
            time.sleep(1)
            idle = time.time() - self._last_evt
            if not active and idle < 1.5:
                active = True; self.report.mark('traffic START (digests arriving)')
            elif active and idle >= 6:                         # 6s so bursty traffic doesn't flap
                active = False; self.report.mark('traffic IDLE — launch stopped')

    # [BITMAP] every 2 s: read spoof_bm from all 8 detectors (one thrift call each), reset it,
    # OR the copies together (the spray splits a client's SYN and its ACK across switches),
    # then count per server row and hand the estimates to SpoofBitmap.
    # [ANOMRESET] the same thread also clears anomaly_seen every ANOM_RESET_S seconds. That
    # register only limits ANOMALY reports (illegal packets are always dropped by the switch);
    # without a reset a bucket stayed silent for the whole run, so an attack that kept going,
    # or a new source hashing to an already-used bucket, was never reported again.
    # Now: at most one report per bucket per switch every ANOM_RESET_S.
    BM_COLS, BM_SYN, BM_DONE, BM_NC, BM_IN = 2048, 0b1000, 0b0100, 0b0010, 0b0001
    ANOM_RESET_S = 4.0                                         # [ANOMRESET] = every 2nd bitmap poll

    @staticmethod
    def _lc(k, m):                                             # linear counting: distinct ~ -m ln(1 - k/m)
        return float('inf') if k >= m else -m * math.log(1 - k / m)

    def _bm_poll(self, every=2.0):
        from p4utils.utils.sswitch_thrift_API import SimpleSwitchThriftAPI
        cli = {}
        for s in ft.AGGS:
            try: cli[s] = SimpleSwitchThriftAPI(THRIFT[s])
            except Exception as e: log.warning(f"bitmap thrift {s}: {e}")
        m = self.BM_COLS
        anom_every, tick = max(1, round(self.ANOM_RESET_S / every)), 0   # [ANOMRESET]
        while True:
            time.sleep(every)
            tick += 1
            if tick % anom_every == 0:                         # [ANOMRESET] fresh report budget
                for s, t in cli.items():
                    try: t.register_reset('MyIngress.anomaly_seen')
                    except Exception as e: log.warning(f"anomaly reset {s}: {e}")
            merged = [0] * (len(ft.SERVERS) * m)
            for s, t in cli.items():
                try:
                    vals = t.register_read('MyIngress.spoof_bm')
                    t.register_reset('MyIngress.spoof_bm')
                except Exception as e:
                    log.warning(f"bitmap read {s}: {e}"); continue
                merged = [a | b for a, b in zip(merged, vals)]
            for i, srv in enumerate(ft.SERVERS):
                row = merged[i * m:(i + 1) * m]
                syn_unc = sum(1 for c in row if c & self.BM_SYN and not c & self.BM_DONE)
                nc = sum(1 for c in row if c & self.BM_NC)
                inc = sum(1 for c in row if c & self.BM_IN)
                self.spoof.bitmap(ft.HOST_BY_NAME[srv]['ipv6'],
                                    self._lc(syn_unc, m), self._lc(nc, m), self._lc(inc, m))

    def _td_sweep(self, every=0.5):                            # [FLOW-GRACE] settle parked windows
        from extra_attacks import TD_FLOW_GRACE_S
        while True:
            time.sleep(every)
            for fk, n, done in self.flows.td_ready(TD_FLOW_GRACE_S):
                if self.extra.settle(fk, n, done):
                    self._extra_block(fk[0], fk[2], 'sweep', 'TEARDOWN')

    def start(self):
        self.extra.t0 = time.time()                            # [GRACE] grace period starts now
        threading.Thread(target=self._td_sweep, daemon=True).start()   # [FLOW-GRACE]
        for s in ft.AGGS:
            threading.Thread(target=self._recv, args=(s,), daemon=True).start()
        threading.Thread(target=self._monitor, daemon=True).start()
        threading.Thread(target=self._bm_poll, daemon=True).start()      # [BITMAP] 2s spoof bitmap + [ANOMRESET]
        log.info(f"CLOS controller RUNNING  detectors={ft.AGGS}")
        self.report.mark('controller RUNNING — waiting for traffic')
        def _spoof():                                          # readable spoof-suspect summary (most-hit first)
            sp = sorted(self.spoof.suspects().items(), key=lambda kv: -kv[1])
            return (', '.join(f"{IP2NAME.get(ip, ip)}({min(c, 99999):.0f})" for ip, c in sp) if sp else 'none')
        try:
            while True:
                time.sleep(10)
                with self.lock: s = dict(self.stats)
                log.info(f"STATS | FirstSeen:{s['first_seen']} Threshold:{s['threshold']} "
                         f"Evidence:{s['evidence']} Benign:{s['benign']} "
                         f"Suspicious:{s['suspicious']} Blocked:{s['blocked']} "
                         f"| Spoof-suspect: {_spoof()} | Extra: {self.extra.summary()}")
        except KeyboardInterrupt:
            with self.lock: s = dict(self.stats)
            self.spoof.dump()
            print(f"\nFINAL | FirstSeen:{s['first_seen']} Threshold:{s['threshold']} "
                  f"Evidence:{s['evidence']} Benign:{s['benign']} "
                  f"Suspicious:{s['suspicious']} Blocked:{s['blocked']} "
                  f"| Spoof-suspect: {_spoof()} | Extra: {self.extra.summary()}")


if __name__ == '__main__':
    Controller().start()
