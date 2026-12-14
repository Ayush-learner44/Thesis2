# TODO — lite

`lite/` = bare-minimum copy of `my2/` (created 2026-11-15). `my2/` is untouched.
Run: `cd /home/ayush/lite && sudo python3 network.py` then
`mininet> py exec(open('launch.py').read())` (launch.py starts its own controller,
runs all 7 scenarios, prints the summary; per-scenario output in `tmp/verify_<mode>.txt`).
Restart `network.py` only when a `.p4` file or `network.py` changes.

## STATUS — 2026-11-21

### Solved (100% detection, 0 false positives, verified live)
| # | Attack | How |
|---|--------|-----|
| 1 | SYN flood (DDoS + DoS) | CMS `syn` field + LightGBM + 2-window score |
| 2 | Partial-completion SYN flood | same (pure-ACK model) |
| 3 | Low-rate SYN flood | same (score survives slow windows) |
| 4 | Spoofed SYN flood | per-server uncompleted-source count (names the victim) |
| 5 | Flag anomalies (Null, Xmas, SYN+FIN, SYN+RST) | drop on sight in the switch |
| 6 | SynonymousIP (src = dst) | drop on sight in the switch |
| 7 | Port scan | FIRST_SEEN digests, block at 20 distinct ports |
| 8 | OS scan (nmap -O) | caught by port scan (blocked before fingerprinting) |
| 9–11 | ACK / UDP / ICMP fragmentation | CMS `nonconn` field + rate, 2 flood windows |
| 12 | UDP flood (DDoS + DoS) | `nonconn` field + rate |
| 13 | ICMP flood | `nonconn` field + rate (echo requests only; NDP never counted) |
| 14 | Ping sweep / host discovery | ≥ 4 protected servers pinged |
| 15 | FIN flood | CMS `finrst` field (3 bit, window 4) + "did this flow ever complete a handshake?" |
| 16 | RST flood | same (5 runs: 12/12) |
| 17 | PSH-ACK flood (out-of-connection) | joins the `finrst` field (FIN, RST, PSH+ACK); same handshake check (3 runs: 12/12) |

Note: in 1 of 3 runs, 1 benign + 1 flash client were blocked by the FIN/RST/PSH-ACK rule. Cause
(most likely): EVIDENCE arriving before FIRST_SEEN was dropped, so `completions` stayed 0.
Fixed `[ROW-FIX]` (add_ack now creates the row) — awaiting re-run of 1 2 5 6 13.

### ⏳ UDP reply counting — IMPLEMENTED (`[UDPREPLY]`), awaiting live run
Old UDP datasets (`dataset_udp/`, `dataset_nonconn/`) deleted; new dataset to be generated.
Rule now: UDP / fragments bad if ≥ 192 requests and < 1/3 answered (any rate); ICMP echo keeps pps ≥ 50
(the server kernel answers every ping, even a flood). Revert = `cp -r backup_pre_udpreply/* .`

### (design notes) UDP reply counting (the "−1" for non-connection traffic)
Week 42 showed rate alone cannot separate legit UDP from floods (model = threshold). Missing signal:
legit request/response UDP gets packets BACK from the server; a flood gets nothing.

| | +1 (request) | −1 (reply) |
|---|---|---|
| packet | UDP / ICMPv6 echo request, client → protected server | UDP / ICMPv6 echo REPLY, protected server → client |
| how the switch knows | dst is in `protected_servers` (as today) | **src** is a protected server (needs a 2nd table keyed on src — a table can be applied only once) |
| key | (client, server, 0, 0) | same key with src/dst **swapped** → lands in the client's cell |

- Legit DNS / VoIP / ping: requests and replies balance → counter ≈ 0. Flood: only +1 → climbs.
- **Asymmetry, same as SYN/ACK:** requests are counted at the CLIENT's pod aggregation switch, replies
  come up through the SERVER's pod aggregation switch → the −1 must be reported to the controller
  ("UDP EVIDENCE", like TCP EVIDENCE) and subtracted there. Bitmap equivalent: a `replied` bit.
- New feature for the model / rule: replies ÷ requests per window.

**Decisions for the dataset (so the evaluation stays fair):**
- ❌ Drop the one-way **video** profile from the benign set: real video calls have a feedback channel
  (RTCP / QUIC ACKs) that this testbed cannot simulate, so one-way video would be an unfair benign class.
- ❌ Floods no longer target random closed ports (that triggers rate-limited ICMPv6 "port unreachable"
  replies from the server kernel, which would muddy the reply signal): send them to the open sink port
  9000 instead, which never answers non-echo packets → a flood gets exactly zero replies.
- Then re-run `udp_dataset.py` (with real 12–20 KB fragments) and retrain with the reply feature.

### 🆕 UDP realism + dataset — `[UDPDATA]` DONE (weeks 41–42)
- Why: the non-conn flood rule (50 pps) was never tested against LEGIT UDP (the testbed had none).
  A single VoIP call is 50 pps.
- `udpbenign` (#17): every client a random legit UDP user (VoIP 25-60 pps two-way, video 50-400 pps,
  DNS 1-20 q/s via dnsmasq) → how many get blocked, per profile.
- `udpladder` (#18): floods at 10/25/50/100/200/400/800 pps → slowest flood still caught.
- `udp_dataset.py` (~14 min): 12 rounds × 60 s, roles reshuffled every round, random rates and on/off
  patterns, controller in NOBLOCK + UDP_LOG mode → labelled windows, TIME split by round
  (1-7 train, 8-9 val, 10-12 test) → `thesis_essentials/dataset_udp/`. No pcaps.

### ✅ 2026-12-02 (evening) — `[FLOW-GRACE]` v2 VERIFIED (finflood/pshflood 12/12, benign/flash 0/24, spoof 0 blocks) (revert = `cp -r backup_working_2026-12-02b/* .`)
Benign client h1 was blocked in a spoof run: `ab -c 20` sends 20 GETs (PSH+ACK) microseconds after
its handshakes → 4 "no handshake" windows in 3 ms, before the completion digests were processed.
Fix: such a window counts only once the flow's row is ≥ 1 s old (`TD_WAIT` otherwise). Floods are
still blocked, ~1 s later. Client-table row gains column [8] `created`.

### 🆕 2026-12-02 — VERIFIED (tags `[GRACE]`, `[BITMAP]`; revert = `cp -r backup_working_2026-12-02/* .`)
Bitmap: ncspoof / inspoof / synspoof 3/3 victims, 0 false-alarm servers (2 runs each).
Controller grace worked (leftover FIN windows logged `TD_GRACE`), but did not cover GET bursts → `[FLOW-GRACE]`.
| Change | What |
|---|---|
| Grace period | FIN/RST/PSH-ACK windows not scored for 5 s after controller start; runners wait 5 s before traffic |
| Spoof bitmap | `spoof_bm` 8 × 2048 × 4 bit `[syn \| completed \| nonconn \| inconn]` on the aggregation switches; `protect(sidx)` gives the server row; controller polls all 8 every 2 s, ORs, counts, resets; server-table column `bm_suspects` |
| New scenarios | `inspoof` (spoofed FIN, #15) and `synspoof` (spoofed SYN via `lib/attack.py --spoof`, #16), scored by the bitmap; `ncspoof` shows BITMAP and DIGEST side by side |

### Implemented, awaiting live run (older)
| Attack | How |
|---|---|
| Spoofed UDP / ICMP / fragment floods | server table gets 2 new columns `[NCSPOOF]`: `nc_srcs` (distinct sources per server per 2 s, from the existing first-packet volume digests) and `nc_suspects`; ≥ 50 sources → victim flagged. Scenario `ncspoof` (#14): spoofed UDP at 3 random victims + benign ab/ping. Detection-only (forged sources can't be blocked). |

### Remaining
| Attack | Plan | Effort |
|---|---|---|
| Spoofed FIN / RST / PSH-ACK floods | switch must report new sources (first-packet signal) → server table counts them; tables alone can't see unreported packets | Small |
| PSH-ACK flood **inside** a real connection | per-connection volume rule (application-level, like HTTP flood) | Hard |
| Generic TCP flood | mostly covered (SYN, anomaly, FIN/RST/PSH-ACK parts); plain-ACK part = same handshake idea | Small |
| Dictionary brute force (SSH/Telnet) | connection-attempt rate per source to port 22/23 | Medium |
| "Sneaky" FIN/RST/PSH-ACK flood that also completes real handshakes on the same flow | ML on the logged windows (see the v4 section below) | Medium |
| Not feasible in-switch | HTTP flood, SlowLoris, vulnerability scan, DNS spoofing → future work | — |

### Current switch cell (per aggregation switch, 2 rows × 2048)
`[ flag:1 | syn:6 | nonconn:6 | finrst:3 ]` = 16 bit  +  `anomaly_seen` 1 bit
### Controller CLIENT table (FlowTable) — one row per flow (src, dst, dport, proto); non-conn rows use (src, dst, 0, 0)
`[first_seen, ack, last_eval, syn_score, completions, finrst_score, nc_streak, nc_last]`
(port-scan ports and ping-sweep servers stay as small sets in `lib/extra_attacks.py`)
### Controller SERVER table (EntropyMonitor) — one row per protected server
`[uncompleted_srcs (set), peak, nc_srcs (set, per 2 s), nc_peak]` + Tsallis entropy (report only)

## What is different from my2 (all validated live, written up as Weeks 34–36 in my2/weekly reports.txt)
- **Model:** LightGBM tiny (20 trees × 4 leaves, 14 KB, ~23 µs/decision) — `models/lgbm_pureack.txt`,
  loaded directly (no pickle). Was XGBoost 300 trees (239 KB, ~251 µs).
  Trained by `thesis_essentials/dataset_gen_2/` (`extract_pureack.py` → `train_compare.py`-style, by-host split).
  `models/lgbm_tiny.txt` = older model trained on the all-ACK count (kept for comparison).
- **Pure-ACK rule:** an ACK counts only if flags are exactly ACK and TCP payload = 0
  (`p4src/ddos_detector.p4` ACK branch, `lib/verify.py`, and the dataset all use the same rule).
- **Detect once, only toward servers:** detection runs only when `ingress_port <= 2`
  (packet coming UP from an edge) AND dst is in the `protected_servers` table (controller installs h17–h24).
- **Digest batching:** up to 32 records per message, flushed after 1 ms (`controller.py` `_digests`).
- **Result:** EVIDENCE digests −82–87%, every attacker blocked after exactly 2 windows,
  100% detection on all attack classes, 0 FP, spoofing 100%.
- `launch2.py` renamed to `launch.py`; controller falls back to `~/.local` site-packages when run as root.

## [ ] Housekeeping (do first)
- [ ] Put `lite/` under git (or copy back into my2) — none of the above is committed anywhere.
- [ ] Update my2 README/TODO (still say thr 32, RandomForest, partial = limitation).

## [ ] Extra attack types (extensions of the SYN-flood system)
Order: top to bottom. Gives a "detects N attack types" table vs MARS (which covers 5).

| # | Attack | How in this architecture | Effort |
|---|--------|--------------------------|--------|
| 1 | **TCP flag anomalies** (Xmas, Null, SYN+FIN, SYN+RST) | Parser/flag check in the detector, drop on sight. Real stacks never send these → FP ≈ 0. No counter. | Tiny |
| 2 | **RST flood / FIN flood** | Same CMS counting pattern as SYN, per destination, on RST / FIN flags; threshold digest → controller. | Small |
| 3 | **Port scan** | Every probed port is a new flow key → FIRST_SEEN digest already arrives. Controller counts distinct dst ports per source (same idea as the spoof cardinality table). | Small |
| 4 | **ACK flood** | Catch: on the sprayed fat-tree "ACK without SYN at this switch" is NORMAL. Controller must decide: ACKs for flow keys NO detector ever saw a SYN for. | Medium |
| 5 | **UDP flood** | Parser is TCP-only today; add UDP. No handshake → rate/volume per destination; FP risk on legit UDP (DNS, QUIC). | Medium |
| 6 | **ACK-division / optimistic ACK** | Needs per-connection seq/ack tracking (MARS-style state) — counters can't hold it. | Large → likely future work |

**#1–#3 IMPLEMENTED 2026-11-20 — awaiting first live run** (`py exec(open('new_attack.py').read())`):
- P4: blocks tagged `[EXTRA]` in `p4src/ddos_detector.p4` (anomaly drop first; FIN/RST window of 48 carries the SYN count of the same window → controller flags if SYNs < FIN-RST/4 (TD_RATIO), block after 2 such windows).
- Week 37 run 1: anomaly + portscan 100%/0 FP; FIN/RST v1 failed (floor-0 counter → flash FP; generator ~8 pps).
- v2 (ratio at aggs + one-socket sendp): floods 12/12, but flash still 8/24 and 5/24 FP — spray splits SYN and FIN across aggs.
- v3 (2026-11-21): FIN/RST ratio counting MOVED to the client's EDGE (`p4src/ft_edge.p4`, tagged [EXTRA]); aggs keep only the anomaly drop. Controller enables teardown digests + protected_servers on edges. Edge backup: `backup_pre_attacks/p4src/ft_edge.p4`. Awaiting re-run.
- Controller: logic in `lib/extra_attacks.py` (SCAN_PORTS 20, TEARDOWN_BLOCK 2); hooks tagged `[EXTRA]` in `controller.py`.
- Traffic: `lib/attack_extra.py`; runner `new_attack.py` (`launch.py` and `lib/attack.py` untouched).
- Revert: copy `backup_pre_attacks/controller.py` and `backup_pre_attacks/p4src/ddos_detector.p4` back, delete the 3 new files.

## [ ] CICIoT2023 attack list (README.pdf) — what fits this design
Rules: detection ONLY on the aggregation switches (`ddos_detector.p4`) + controller; edge/core stay plain
forwarders. IPv6 only. Same pattern as the anomaly / port-scan detectors: a flag/header check, a small
counter with a threshold digest, or the controller counting digests. (Web-based, Mirai, ARP spoofing skipped.)

### Already done
| Attack | Status |
|---|---|
| SYN Flood (DDoS + DoS) | ✅ main detector |
| Port Scan | ✅ 100%, 0 FP |

### [ ] Easy — same pattern
| Attack | How on the aggregation switch | Effort |
|---|---|---|
| **SynonymousIP Flood** | Packets where **src IP = dst IP** (victim's own address forged as source). One `if`, drop on sight, like the anomaly check. No legit packet does this. | Tiny |
| **ACK / UDP / ICMP Fragmentation** | IPv6 fragments carry a **Fragment header** (next-header = 44); routers never fragment in IPv6, so legit fragments are rare. Parse it, count fragments per source with a small counter, digest past a threshold. **One detector covers all 3.** | Small |
| **ICMP Flood** | Parse ICMPv6, count **Echo Requests only** (type 128) per source → threshold digest. Must NOT touch Neighbor Discovery (types 133–137) or the network breaks. | Small |
| **UDP Flood** (DDoS + DoS) | Parse UDP, count packets per source → threshold digest; controller checks the rate. Fine in the testbed (no legit UDP); a real network needs a higher threshold (DNS/QUIC). | Small |
| **Ping Sweep / Host Discovery** | Like port scan: controller counts **distinct destinations** per source. Limit: the switch only watches the 8 protected servers, so threshold must be low (e.g. 5+ servers). | Small |
| **OS Scan** (nmap -O) | **Mostly covered already**: odd flag probes → anomaly drop; SYNs to many ports → port scan. Needs a test run only. | Test only |

Suggested order: SynonymousIP (one `if`) → fragmentation (3 attacks at once) → ICMP flood → UDP flood → ping sweep → OS-scan test.

- [~] **SynonymousIP — IMPLEMENTED 2026-11-21, awaiting live run** (`new_attack.py` scenario `synip`).
  One extra condition in the existing drop-on-sight check (`src == dst`), reuses `anomaly_seen` + `anomaly_digest_t`;
  controller logs it as `SYNIP`. Scored per victim server (forged src = victim). All lines tagged `[EXTRA-SYNIP]`.
  Revert: copy `backup_pre_synip/*` back (p4src/ddos_detector.p4, new_attack.py, lib/extra_attacks.py, lib/attack_extra.py).
- [~] **Fragmentation (ACK/UDP/ICMP), UDP flood, ICMP flood, ping sweep / host discovery — IMPLEMENTED 2026-11-21,
  awaiting live run** (`new_attack.py` scenarios `fragflood`, `udpflood`, `icmpflood`, `pingsweep`). All tagged `[EXTRA-L3]`.
  - P4 (aggregation only): parser also reads IPv6 Fragment (44) / UDP (17) / ICMPv6 (58); gate no longer requires
    TCP (TCP block inside unchanged); one volume counter `vol_row0/1` keyed (src, dst, kind: 1 frag, 2 UDP,
    3 echo-request; NDP never counted); `volume_digest_t` on the first packet of a window and every 100 packets.
  - Controller: digests now dispatched by NAME from the P4Info (member count = fallback); `_volume` handler.
  - Logic (`lib/extra_attacks.py`): rate per window per switch (switch clocks differ), flood if > 50 pps,
    block after 2 flood windows; ping sweep = one source pinging ≥ 4 protected servers.
  - Benign half in icmpflood / pingsweep also runs a real `ping6` at 5/s (must NOT be blocked).
  Revert: copy `backup_pre_l3/*` back (controller.py, new_attack.py, p4src/ddos_detector.p4, lib/*).
- [~] **13-BIT CELL REDESIGN — 2026-11-21, awaiting live run** (tagged `[13-BIT]`; revert: copy `backup_pre_13bit/*` back).
  - CMS cell `[flag:1 | syn:6 | nonconn:6]` = 13 bits (was `[flag:1 | count:7]`). `vol_row0/1` REMOVED.
    UDP / ICMP echo / fragments add into the `nonconn` field of the same cells; key (src, dst, 0, 0).
    TCP key unchanged → SYN cells identical; SYN code preserves nonconn, ACKs never touch it.
  - SYN_THRESHOLD and NC_THRESHOLD = 48 (6-bit fields, max 63; 64 no longer representable).
  - Controller: rate from the CONTROLLER clock (digest arrival), flood streak per ATTACKER across all switches
    (fixes the per-switch split that gave fragflood 75% / udpflood 92% / icmpflood 58%).
  - Touches the SYN detector → MUST re-run `launch.py` (7 SYN scenarios) as well as `new_attack.py`.
- [~] **OS scan test — ADDED 2026-11-21, awaiting live run** — now with `--send-ip` (nmap's own multicast
  Neighbor Discovery is never delivered on this exact-MAC fabric → "0 hosts up"). (`new_attack.py` scenario `osscan`, tagged `[EXTRA-OSSCAN]`).
  Real `nmap -6 -O -n -Pn -T4 --top-ports 100` (nmap 7.80). No P4/controller change: expected to be caught by the
  existing port-scan detector (≥20 ports) and the anomaly drop (its Null / SYN+FIN+PSH+URG / Xmas probes).
  Scored as caught if blocked OR reported. Revert: copy `backup_pre_osscan/new_attack.py` back.

### [ ] Possible, but not the easy way
| Attack | Problem |
|---|---|
| **RSTFIN Flood** | Floods caught 100%, but legit flash crowds trip it (12–46% FP). Unsolved (weekly report week 37). Ratio counting at the edge was tried and REVERTED (edge must stay dumb). |
| **PSHACK Flood** | Same problem as FIN/RST: legit traffic is full of PSH+ACK, so it needs the same "compared to SYNs" ratio, with the same flash FP. |
| **TCP Flood** (generic) | Partly covered (SYN, anomaly, RST/FIN parts); the plain-ACK part is the same open problem. |
| **Dictionary Brute Force** | SSH/Telnet only: count connection attempts per source to port 22/23. Needs a separate SYN-rate counter (the CMS is decremented by ACKs). Medium. |

## [x] Remove the digest-based SERVER table (EntropyMonitor) — the spoof bitmap replaces it
Decided 2026-11-23. CODE DONE 2026-11-25 (tag `[NOSRVTABLE]`, backup `backup_pre_nosrvtable/`,
weekly report Week 44). VERIFIED LIVE 2026-11-26: launch.py spoof 3/3, ncspoof/inspoof/synspoof 3/3, 0 false-alarm servers, 0 legit blocked.
- [x] `EntropyMonitor` replaced by `SpoofBitmap` (bitmap only); feeds removed from FIRST_SEEN,
      EVIDENCE and VOLUME handlers; entropy thread + console line removed.
- [x] Entropy dropped (it was report-only).
- [x] Result files: `bm_spoof_detected.csv` (all kinds) + `spoof_detected.csv` (bitmap SYN kind, old
      format, so launch.py / verify.py still score). `nc_spoof_detected.csv` and `spoof_summary.txt`
      are no longer written; the ncspoof DIGEST column was removed from new_attack.py / stress.py.
- [ ] Note: this does NOT remove the FIRST_SEEN digest flood under spoofing (FIRST_SEEN is still
      needed for flow rows + port scan). To cut those messages, rate-limit FIRST_SEEN separately.
- [x] LIVE RUN: launch.py 7 (alone), new_attack.py ncspoof / inspoof / synspoof → victims all flagged,
      0 false-alarm servers. If not: `cp -r backup_pre_nosrvtable/* .`

## [x] Anomaly register periodic reset — CODE DONE 2026-11-25 (tag `[ANOMRESET]`)
`anomaly_seen` is cleared on all 8 detectors every 4 s (`Controller.ANOM_RESET_S`, inside `_bm_poll`).
Illegal packets are always dropped; the reset only refreshes the one-report-per-bucket budget.
- [x] VERIFIED: anomaly + osscan 12/12, 0 leaked; slow test (h1, 20 pps, 10 s) gave 6 ANOMALY reports vs 2 before. LIVE RUN: new_attack.py anomaly + osscan → 12/12, 0 leaked, ANOMALY reports repeat while the attack lasts.

## [ ] New ideas (2026-12-14, after reading INDDoS)
- [ ] **Replay real traffic** with `tcpreplay` / `tcprewrite` (sudo apt install tcpreplay). Best fits:
      the spoof bitmap (only counts distinct sources, no handshake needed) and realistic background load.
      Candidates: CIC-IDS2017 / CIC-DDoS2019 raw pcaps (labelled, both directions), a real attack trace
      (e.g. the Booter DNS-amplification traces INDDoS used), MAWI (public) or CAIDA (free, needs access
      request) as background. Catches: traces are IPv4 (convert to IPv6 with Scapy), addresses must be
      rewritten onto our 24 clients / 8 servers, replay is one-way (servers will not complete replayed
      handshakes, so the handshake / reply rules can't be judged fairly), and it must be sampled down to
      what BMv2 handles.
- [ ] **Test DNS amplification** (reflection). Expected: the reply rule blocks each reflector (192+ packets,
      none answered) and the bitmap names the victim (>= 50 reflectors in 2 s). Never tested: say
      "likely detected, not tested" until it is.
- [ ] **Sensitivity analysis like INDDoS Fig. 7**: vary spoof-bitmap width (512 / 1024 / 2048 columns), the
      50-source victim threshold, and CMS width; plot recall / precision / F1 for each. (Only the SYN
      threshold was swept so far: 16 / 32 / 48 / 64.)

## [ ] Other open items
- [ ] Spoofing MITIGATION (detection-only today): victim-side rate-limit + SYN cookies
      (`net.ipv4.tcp_syncookies=1` on the server hosts — applies to IPv6 too) + RST-innocence whitelist.
- [ ] (Parked until asked) Count ACKs in the switch, one EVIDENCE per N ACKs — needs P4 redesign + flush/timeout; FP risk.
- [ ] (Optional) Exact handshake-ACK counting via edge-switch marking (1 bit per connection at the client's edge).
- [ ] (Optional) Bursty-benign stress test (ab -c 70 / -c 100) with the LightGBM + pure-ACK version — the only test where the model judges benign traffic.
- [ ] Thesis write-up + slides (df.pptx style).

## [x] (LAST) FIN/RST flood v4 — DONE 2026-11-21: finflood/rstflood 12/12 (2 runs), benign 0/24, flash 0/24
Then extended: PSH+ACK joins the same field ([PSHACK], awaiting run); scores moved into the FlowTable row ([ROW]).
## (implementation notes)
Tagged `[FINRST]`. Aggregation switch only. CMS cell now 16 bit `[flag:1 | syn:6 | nonconn:6 | finrst:3]`;
teardown_digest every 4 FIN/RST per flow. Controller: FlowTable row has a 5th column `completions`
(lifetime EVIDENCE, never reset); window with 0 completions = bad (-1), else good (+1, cap 3);
separate FIN/RST score per source, block at -2. Per-scenario event logs: `tmp/extra_events_<mode>.csv`.
Revert = `cp -r backup_working_2026-11-21/* .`
Known limit: an attacker that ALSO completes real handshakes on the same flow is never flagged
(the "sneaky" case) -> the ML idea below.

## (original plan) FIN/RST flood v4 — cut flash-crowd FP below ~5% (rule first, ML only if needed)
Goal: FIN/RST floods are already caught 100%; the problem is legit flash crowds being blocked
(12.5–46% FP in week 37). Target: flash FP ≤ 5%.

A model only helps if the features SEPARATE flash windows from flood windows — we don't yet know
what the blocked flash windows look like, so MEASURE first, model second.

**Key feature, already free: completed handshakes.** For every flow key the controller already
knows how many handshakes completed — the EVIDENCE digests from the SYN detector, keyed exactly
like the teardown digest.

| | SYNs in window | **Completed handshakes** | Time to fill 48 FIN/RST |
|---|---|---|---|
| FIN/RST flood | ~0 | **0** (never handshakes) | milliseconds |
| Flash client (ab) | sometimes few (that's the FP) | **many** (every request completes) | seconds |

A flood source has zero completions; a flash client has dozens. That alone might push flash FP to
~0 with a simple rule, before any model.

Plan:
1. **Put the ratio detector back — aggregation switch only** (`ddos_detector.p4`). Teardown digest
   carries FIN/RST count + SYN count (as v2). Edge/core untouched.
2. **Controller builds features per teardown window:** FIN/RST, SYNs, ratio, **completed handshakes**
   (EVIDENCE for the same flow), window duration / FIN rate, flow age. Log EVERY window to a CSV.
   (Also: new_attack.py must keep a copy of `extra_events.csv` per scenario — currently overwritten.)
3. **Collect data from live runs:** flash, benign, FIN flood, RST flood, plus a **sneaky attacker**
   that does real `ab` connections AND floods FINs (the case where a model earns its place over a
   rule). Labels free from roles. Training on live digests = dataset matches exactly what the
   controller sees at decision time.
4. **Simple rule first** (ratio + "completions ≈ 0"). Only if flash FP stays > ~5%, train a tiny
   LightGBM on the logged windows (by-host split, same as before).
5. **Score:** same mechanics as the SYN detector (+1 good window, −1 bad, block at −2) but a
   **separate** score per flow — sharing one would let a client's clean SYN windows cancel its
   FIN-flood windows (or the reverse).

Note: `ab` = one small GET, then the connection closes with FIN+ACK — exactly the legit teardown
traffic the data needs.

**Risk:** if flash windows look like floods on EVERY feature (no completions, few SYNs), no model
can fix it. Steps 1–3 answer that in a couple of runs, before any training.

Touches: `ddos_detector.p4` (aggregation only), controller hooks, `lib/extra_attacks.py`, a
sneaky-attacker mode in `lib/attack_extra.py`, and per-scenario event copies in `new_attack.py`.
