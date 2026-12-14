"""Extra (non-SYN-flood) attack detectors for the controller. Rule-based, no ML model.

  ANOMALY   illegal TCP flags (Null / Xmas / SYN+FIN / SYN+RST). The switch already
            DROPPED the packets; this only records who sent them (no block: the
            source may be forged, and dropping already neutralises it).
  TEARDOWN  FIN / RST / PSH-ACK flood (v4). The aggregation switch counts packets that
            only make sense inside a connection (FIN, RST, PSH+ACK) per flow in a 3-bit
            field of the CMS cell and sends a teardown_digest every 4. The controller asks
            ONE question: did this flow ever complete a handshake (completions column of
            the flow row)? A legit client always has; an out-of-connection flood never
            does. Bad window -1 / good +1 (cap 3), block at -2. No rate and no SYN ratio
            (v1-v3 used those and false-flagged flash crowds).
  [UDPREPLY] UDP / fragment floods are judged by REPLIES, not rate: the switch reports the
            server's replies per client (reply_digest_t); a client whose requests go
            unanswered is a flood at ANY rate. ICMP echo keeps the rate rule.
  [ROW]     All scores/streaks live in the controller's FlowTable row (finrst_score,
            nc_streak, nc_last); only the port-scan and ping-sweep SETS stay here.
  PORTSCAN  one source opening flows to many distinct (server, port) pairs. Uses the
            FIRST_SEEN digests that already exist (each probed port = new flow key).

Every event is appended to tmp/extra_events.csv (kind,time,src,dst,detail) so
new_attack.py can score runs. To remove this feature: delete this file and the
lines tagged [EXTRA] in controller.py (backup: backup_pre_attacks/).
"""
import os, time, threading, collections

# [EXTRA-L3] non-TCP volume detectors (volume_digest_t from ddos_detector.p4)
#   FRAGFLOOD  IPv6 fragments (covers ACK / UDP / ICMP fragmentation)   kind 1
#   UDPFLOOD   UDP                                                     kind 2
#   ICMPFLOOD  ICMPv6 echo requests (Neighbor Discovery never counted) kind 3
#   PINGSWEEP  one source pinging many protected servers (ping sweep / host discovery)
# [13-BIT] Rate = VOL_THRESHOLD packets / time since the previous window of the SAME
# (src, dst), measured with the CONTROLLER's clock (digest arrival time) -> one clock for
# all switches. The streak is kept per (src, dst) row in the FlowTable (key src,dst,0,0),
# so flood windows from a00 and a01 add up (v1 kept it per switch -> partial recall, wk 38).
VOL_THRESHOLD  = 48   # must match NC_THRESHOLD in p4src/ddos_detector.p4
VOL_PPS        = 50   # a window faster than this is a flood window
VOL_BLOCK      = 2    # consecutive flood windows (from any switch) before block
SWEEP_HOSTS    = 4    # distinct protected servers pinged by one source -> ping sweep
# [UDPREPLY] UDP / fragments: a window is BAD if, once >= REPLY_MIN_REQ request packets were seen,
# fewer than 1/REPLY_RATIO of them were answered by the server. Margin: the spray splits
# requests over 2 switches and replies over 2 others, and only FULL 48-packet windows are
# reported, so a perfectly answered client can lag by ~2 windows. No rate involved.
# ICMP echo keeps the rate rule: the server kernel answers EVERY ping, even a ping flood.
REPLY_MIN_REQ  = 4 * VOL_THRESHOLD   # 192 packets
REPLY_RATIO    = 3
VOL_KIND       = {1: 'FRAGFLOOD', 2: 'UDPFLOOD', 3: 'ICMPFLOOD'}

SCAN_PORTS     = 20   # distinct (dst, port) pairs from one source -> port scan
TD_CAP         = 3    # [FINRST] FIN/RST score: +1 per window of a flow WITH completed
TD_BLOCK_SCORE = -2   #   handshakes (cap 3), -1 per window of a flow with NONE, block at -2
TD_FLOW_GRACE_S = 1.0 # [FLOW-GRACE] a "no handshake" window only counts once the flow's row is
                      #   at least this old: a client's GETs (PSH+ACK) follow its handshake within
                      #   microseconds, so its completion digest may still be in flight
TD_GRACE_S     = 5    # [GRACE] after the controller starts, FIN/RST/PSH-ACK windows are NOT
                      #   scored for this long: connections opened before the controller existed
                      #   have no recorded handshake, and closing them must not look like a flood

def flag_name(f):
    if f == 0:                 return 'NULL'
    if f & 0x029 == 0x029:     return 'XMAS'
    if f & 0x003 == 0x003:     return 'SYN+FIN'
    if f & 0x006 == 0x006:     return 'SYN+RST'
    return hex(f)


class ExtraDetectors:
    def __init__(self, tmp, flows):
        self.lock = threading.Lock()
        self.flows = flows                                 # [ROW] the controller's FlowTable
        self.t0 = time.time()                              # [GRACE] reset by Controller.start()
        self.ports = collections.defaultdict(set)          # src -> {(dst, port)}   (a set, not a score)
        self.counts = collections.Counter()                # kind -> events (log only)
        self.pinged = collections.defaultdict(set)         # [EXTRA-L3] src -> {servers pinged} (a set)
        # [UDPDATA] opt-in dataset logging: UDP_LOG=<csv path> -> one row per full non-conn window
        self.udp_log = os.environ.get('UDP_LOG')
        self.vlog = {}                                     # (src, dst) -> [n_windows, sum_pps, prev_pps]
        if self.udp_log and not os.path.exists(self.udp_log):   # [UDPREPLY] append across controller restarts
            with open(self.udp_log, 'w') as f:
                f.write('time,sw,src_ip,dst_ip,kind,count,pps,prev_pps,mean_pps,n_windows,streak,'
                        'req,rep,unanswered,reply_ratio\n')            # [UDPREPLY] last 4
        self.path = os.path.join(tmp, 'extra_events.csv')
        with open(self.path, 'w') as f:
            f.write('kind,time,src_ip,dst_ip,detail\n')

    def _log(self, kind, src, dst, detail):
        with self.lock:
            self.counts[kind] += 1
            with open(self.path, 'a') as f:
                f.write(f'{kind},{time.time():.3f},{src},{dst},{detail}\n')

    # ---- called by the controller's digest handlers; return True = block src ----
    def anomaly(self, src, dst, flags):
        if src == dst:                                     # [EXTRA-SYNIP] src forged = victim
            self._log('SYNIP', src, dst, 'src == dst')
            return False
        self._log('ANOMALY', src, dst, flag_name(flags))
        return False                                       # already dropped in the switch

    # [FINRST] v4: a window is BAD only if the flow never completed a handshake.
    # Its own score (finrst_score column of the flow row), same mechanics as SYN:
    #   good window +1 (cap +3), bad window -1, block at <= -2 (fired once).
    def teardown(self, fk, flags, count, completions):
        src, dst = fk[0], fk[1]
        kind = 'RST' if flags & 0x004 else 'FIN' if flags & 0x001 else 'PSHACK'   # [PSHACK] label
        if time.time() - self.t0 < TD_GRACE_S:                                    # [GRACE]
            self._log('TD_GRACE', src, dst, f'{count} {kind} ignored (controller just started)')
            return False
        if completions == 0 and self.flows.age(fk) < TD_FLOW_GRACE_S:            # [FLOW-GRACE]
            self.flows.td_defer(fk)                                               #   park it, don't drop it
            self._log('TD_WAIT', src, dst, f'{count} {kind}, 0 handshakes yet, flow < {TD_FLOW_GRACE_S:.0f}s old')
            return False
        s = self.flows.finrst_bump(fk, completions > 0, TD_CAP)                  # [ROW]
        if completions > 0:
            self._log('TD_OK', src, dst, f'{count} {kind}, {completions} handshakes, score {s}')
            return False
        self._log('TEARDOWN', src, dst, f'{count} {kind}, 0 handshakes, score {s}')
        return s == TD_BLOCK_SCORE                         # fire the block exactly once

    # [FLOW-GRACE] called by the controller's sweeper for windows parked while the flow was
    # < 1 s old. Completions arrived since -> they were legit (dropped). Still none -> each
    # parked window counts as bad, so a flood that already STOPPED is still blocked.
    def settle(self, fk, n, completions):
        src, dst = fk[0], fk[1]
        if completions > 0:
            self._log('TD_SETTLED_OK', src, dst, f'{n} parked windows dropped ({completions} handshakes)')
            return False
        s = 0
        for _ in range(n):
            s = self.flows.finrst_bump(fk, False, TD_CAP)
        self._log('TEARDOWN', src, dst, f'{n} parked windows, 0 handshakes, score {s}')
        return s <= TD_BLOCK_SCORE                         # the controller ignores repeat blocks

    def first_seen(self, src, dst, port):
        with self.lock:
            self.ports[src].add((dst, port))
            n = len(self.ports[src])
        if n == SCAN_PORTS:                                # crossed the line -> block once
            self._log('PORTSCAN', src, dst, f'{n} distinct ports')
            return True
        return False

    # [EXTRA-L3] returns the block reason ('FRAGFLOOD', 'UDPFLOOD', 'ICMPFLOOD', 'PINGSWEEP') or None
    def volume(self, sw, src, dst, kind, count, ts_us):   # ts_us (switch clock) no longer used
        now = time.time()                                  # [13-BIT] controller clock
        fk = (src, dst, 0, 0)                              # [ROW] non-conn row, same key as the switch
        if count == 1:                                     # first packet of a window
            self.flows.nc_window(fk, now)                  #   = start time of the first window
            if kind == 3:                                  # echo request -> sweep check
                with self.lock:
                    self.pinged[src].add(dst)
                    n = len(self.pinged[src])
                if n == SWEEP_HOSTS:
                    self._log('PINGSWEEP', src, dst, f'{n} servers pinged')
                    return 'PINGSWEEP'
            return None
        prev, _ = self.flows.nc_window(fk, now)            # [ROW] peek the previous window time
        pps = count / max(1e-3, now - prev)
        req, rep = self.flows.nc_add(fk, req=count)        # [UDPREPLY] requests vs server replies
        if kind == 3:                                      # ICMP echo: answered even when flooding
            bad = pps >= VOL_PPS
        else:                                              # UDP / fragments: who answers?
            bad = req >= REPLY_MIN_REQ and rep * REPLY_RATIO < req
        _, n = self.flows.nc_window(fk, now, fast=bad)     # [ROW] update time + streak
        if self.udp_log:                                   # [UDPDATA] one dataset row per window
            with self.lock:
                v = self.vlog.setdefault((src, dst), [0, 0.0, 0.0])
                prev = v[2]; v[0] += 1; v[1] += pps; v[2] = pps
                row = (f'{now:.3f},{sw},{src},{dst},{kind},{count},{pps:.2f},{prev:.2f},'
                       f'{v[1] / v[0]:.2f},{v[0]},{n},{req},{rep},{req - rep},{rep / req:.3f}\n')
                with open(self.udp_log, 'a') as f: f.write(row)
        if not bad:
            return None
        name = VOL_KIND.get(kind, f'KIND{kind}')
        self._log(name, src, dst, f'{pps:.0f} pps, answered {rep}/{req} (from {sw}), window {n}')
        return name if n == VOL_BLOCK else None

    def summary(self):
        with self.lock:
            return ' '.join(f'{k}:{v}' for k, v in sorted(self.counts.items())) or 'none'
