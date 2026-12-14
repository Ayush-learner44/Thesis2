# 🛡️ lite — In-Network DDoS Detection on a P4 Fat-Tree

A P4 (BMv2) + controller system that detects and blocks **17 attack types** inside a
k = 4 fat-tree datacenter fabric, where flowlet spraying means **no single switch ever
sees a whole connection**. Detection runs **only on the 8 aggregation switches**; edge
and core switches are plain forwarders. The controller combines evidence across
switches and blocks a source on every detector.

> `lite/` is the lean, current version of `my2/` (`my2/` is the older, untouched copy).

**Legend:** ✅ done & verified live · ⏳ implemented, awaiting a live run · 🛠️ planned · ❌ not feasible in-switch

---

## 🚀 Quick start

```bash
cd /home/ayush/lite && sudo python3 network.py          # boots the fabric + 8 servers
mininet> py exec(open('launch.py').read())               # SYN-flood suite (7 scenarios)
mininet> py exec(open('new_attack.py').read())           # extra-attack suite (14 scenarios)
```
- Both runners start **their own controller** per scenario — don't run `controller.py` yourself.
- Both ask which scenarios to run: type numbers (`3 5 6`) or **Enter = all**. Skipped ones show as `-` in the summary.
- Restart `network.py` **only** when a `.p4` file changes.
- Results: printed summary + `tmp/verify_<scenario>.txt` (launch) · `tmp/extra_events_<scenario>.csv` (new_attack).

---

## 🌐 Topology (k = 4 fat-tree)

| Tier | Switches | Role |
|------|----------|------|
| Core | 4 (`c00 c01 c10 c11`) | plain down-forwarder |
| Aggregation | 8 (`a00 … a31`) | **detector** (`p4src/ddos_detector.p4`) |
| Edge | 8 (`e00 … e31`) | plain forwarder + **flowlet spray** over 2 uplinks |
| Hosts | 32 | 8 servers (pod 2: `h17 … h24`) + 24 clients |

IPv6 only (`hN = 2001:1:1::N`, hex). Every client talks cross-pod, so every flow is sprayed:
a connection's SYN and its ACK usually leave on **different** uplinks → different detectors.

---

## ⚙️ Data plane — one aggregation switch, per packet

```
① blocklist (dangerous_table)      known attacker source → DROP
② gate                              arrived UP from an edge (port 1–2) AND to a protected server?
                                    (no → just forward; each packet is judged once)
③ drop on sight                     illegal TCP flags (Null, Xmas, SYN+FIN, SYN+RST) or src == dst
                                    → one anomaly digest per flow bucket, packet dropped
④ CMS update (2 rows × 2048 cells)  per-flow counters, each code path touches only its field:
     SYN                → syn +1            (FIRST_SEEN digest on a new flow; THRESHOLD digest at 48)
     pure ACK (no data) → syn −1            (EVIDENCE digest = a completed handshake)
     FIN / RST / PSH+ACK→ finrst +1         (TEARDOWN digest every 4)
     UDP / ICMP echo / IPv6 fragment → nonconn +1   (VOLUME digest on the first packet and at 48)
④b spoof bitmap (8 servers × 2048 cells × 4 bit)   🆕
     the same packet sets ONE class bit in its server's row (no digest):
     [ syn | completed | nonconn | inconn ]   (column = idx0, reused — no new hash)
⑤ forward (l2_forward)
```

### 🧱 CMS cell (16 bit)
```
[ flag:1 | syn:6 | nonconn:6 | finrst:3 ]
```
| Field | Counts | Reset at | Digest |
|-------|--------|----------|--------|
| `flag` | "completion already reported" (once per flow on symmetric paths) | count → 0 | — |
| `syn` | +1 SYN, −1 pure ACK | 48 | THRESHOLD |
| `nonconn` | UDP + ICMPv6 echo + fragments (one sum, key = src, dst) | 48 | VOLUME |
| `finrst` | FIN + RST + PSH-ACK | 4 | TEARDOWN |

Memory per detector: 2 × 2048 × 16 bit (8 KB) + `anomaly_seen` 2048 × 1 bit (256 B)
+ `spoof_bm` 8 × 2048 × 4 bit (8 KB) 🆕.
Digests are **batched**: up to 32 per message, flushed after 1 ms.

---

## 🧠 Controller

### 👤 Client table (`FlowTable`) — one row per flow `(src, dst, dport, proto)`
| # | Column | Meaning |
|---|--------|---------|
| 0 | `first_seen` | first SYN time |
| 1 | `ack` | completions since the last SYN decision (reset each time) — model feature |
| 2 | `last_eval` | time of the last SYN decision |
| 3 | `syn_score` | SYN reputation (+1 benign window, −1 attack window, cap +3, block at −2) |
| 4 | `completions` | handshakes **ever** completed (never reset) |
| 5 | `finrst_score` | FIN/RST/PSH-ACK reputation (same rules) |
| 6 | `nc_streak` | non-connection flood windows in a row |
| 7 | `nc_last` | time of the previous non-connection window (controller clock) |

Non-connection traffic uses rows keyed `(src, dst, 0, 0)` — the same key as the switch.

### 🖥️ Server table (`EntropyMonitor`) — one row per protected server
| Column | Meaning |
|--------|---------|
| `uncompleted_srcs` | sources that sent a SYN but never completed (added on FIRST_SEEN, removed on EVIDENCE) |
| `peak` | highest count once ≥ 50 → spoofed-SYN victim |
| `nc_srcs` | distinct non-connection sources in the last 2 s (cleared every window) |
| `nc_peak` | highest count once ≥ 50 → spoofed UDP/ICMP/fragment victim |
| entropy | Tsallis entropy over the servers — reported only |
| `bm_suspects` 🆕 | from the **spoof bitmap**, every 2 s: estimated distinct sources per server for `syn` (SYN without completion), `nonconn`, `inconn`; ≥ 50 → spoofed-flood victim of that kind. **No digests** — one register read per switch. |

### 🔬 Decisions
- **SYN window** → LightGBM model (`models/lgbm_pureack.txt`, 20 trees × 4 leaves, ~23 µs) → `syn_score`.
- **TEARDOWN window** → "did this flow ever complete a handshake?" → `finrst_score`.
  🆕 **Grace period:** for the first 5 s after the controller starts these windows are not scored
  (connections opened before the controller existed have no recorded handshake).
- **Spoof bitmap** 🆕 → every 2 s: read all 8 detectors, OR them (the spray splits a client's SYN
  and ACK), count per server, reset; linear-counting estimate of distinct sources.
- **VOLUME window** → rate (48 packets / time since previous window) > 50 pps → `nc_streak`; 2 in a row → block.
- Port scan / ping sweep → small sets of (server, port) / servers per source.
- Every block installs a drop rule on **all 8** detectors.

---

## 🎯 Attack coverage

| # | Attack | Detector | Status |
|---|--------|----------|--------|
| 1 | SYN flood (DDoS + DoS) | `syn` + model + score | ✅ |
| 2 | Partial-completion SYN flood | same (pure-ACK model) | ✅ |
| 3 | Low-rate SYN flood | same (2-window score) | ✅ |
| 4 | Spoofed SYN flood | server table `uncompleted_srcs` (names the victim) | ✅ |
| 5 | Flag anomalies (Null, Xmas, SYN+FIN, SYN+RST) | drop on sight | ✅ |
| 6 | SynonymousIP (src = dst) | drop on sight | ✅ |
| 7 | Port scan | FIRST_SEEN, 20 distinct ports | ✅ |
| 8 | OS scan (nmap -O) | caught as port scan | ✅ |
| 9–11 | ACK / UDP / ICMP fragmentation | `nonconn` + rate | ✅ |
| 12 | UDP flood (DDoS + DoS) | `nonconn` + rate | ✅ |
| 13 | ICMP flood | `nonconn` + rate (echo only; NDP never counted) | ✅ |
| 14 | Ping sweep / host discovery | ≥ 4 servers pinged | ✅ |
| 15 | FIN flood | `finrst` + completed-handshake check | ✅ |
| 16 | RST flood | same | ✅ |
| 17 | PSH-ACK flood (out-of-connection) | same | ✅ |
| 18 | Spoofed UDP / ICMP / fragment floods | server table `nc_srcs` (names the victim) | ✅ |
| — | Spoofed FIN / RST / PSH-ACK floods | spoof bitmap `inconn` bit (scenario `inspoof`) | ⏳ |
| — | Spoofed SYN via the bitmap (no digests) | spoof bitmap `syn` AND NOT `completed` (scenario `synspoof`) | ⏳ |
| — | Generic TCP flood (plain-ACK part) | same handshake check | 🛠️ |
| — | Dictionary brute force (SSH/Telnet) | connection-attempt rate to port 22/23 | 🛠️ |
| — | "Sneaky" FIN/RST/PSH-ACK flood that also completes handshakes | ML on logged windows | 🛠️ |
| — | PSH-ACK flood **inside** real connections | per-connection volume rule | 🛠️ |
| — | Spoofing **mitigation** (rate-limit victim, SYN cookies) | detection-only today | 🛠️ |
| — | HTTP flood · SlowLoris · vulnerability scan · DNS spoofing | need application-layer state | ❌ |

---

## 📊 Latest results (all 0 false positives)

| Suite | Result |
|-------|--------|
| `new_attack.py` | anomaly, synip, port scan, OS scan, frag, UDP, ICMP, ping sweep, FIN, RST, PSH-ACK, spoofed UDP: **100%** · benign/flash **0/24** |
| `launch.py` (13-bit cell) | attack, mixed, partial, lrddos **100%** · spoof **8/8 victims** · benign/flash **0/24** |
| `launch.py` on the 16-bit cell | attack, mixed, partial, lrddos **100%** · spoof victims **100%** · flash 1/24 in one run; spoof scenario blocked hosts with leftover connections → fixed by the grace period ⏳ |
| Spoof bitmap + grace period | ⏳ awaiting first live run |

Write-ups: `my2/weekly reports.txt` (weeks 34–39).

---

## 📁 Files

| Path | What |
|------|------|
| `network.py` | boots the fabric, configures IPv6 + static neighbors, starts 8 servers |
| `controller.py` | P4Runtime controller: tables, digest handlers, blocking |
| `launch.py` | SYN-flood suite (7 scenarios) + summary |
| `new_attack.py` | extra-attack suite (14 scenarios) + summary |
| `p4src/ddos_detector.p4` | aggregation detector (the only smart switch) |
| `p4src/ft_edge.p4` · `ft_core.p4` | plain forwarders (edge = flowlet spray) |
| `lib/extra_attacks.py` | rule-based decisions (anomaly, port scan, FIN/RST/PSH-ACK, volume, sweep) |
| `lib/attack.py` · `lib/attack_extra.py` | scapy attack generators (one socket, ~1,400 pkt/s) |
| `lib/verify.py` | server-side scoring for `launch.py` |
| `lib/fattree.py` | topology + routing (single source of truth) |
| `models/lgbm_pureack.txt` | deployed LightGBM model · `lgbm_tiny.txt` = older all-ACK model |
| `TODO.md` | detailed work log and plans · `BACKUPS.md` | what the backup folder is |
| `README.pdf` | CICIoT2023 dataset sheet (reference only, not this project) |

---

## ⚠️ Known limitations

- BMv2 is a software switch: absolute packet rates are low; costs (SYNs leaked per block, memory, digests per flow) are rate-independent.
- Spoofing is **detection-only** (forged sources can't be blocked).
- Spoofed floods cost one digest per spoofed packet today (the planned bitmap removes that).
- Thresholds (48, 50 pps, 50 sources, 20 ports) are tuned to this testbed; a real network needs baseline-relative values.
