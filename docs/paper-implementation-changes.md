# From Observation to Label — paper ↔ implementation changes

Companion to *"From Observation to Label: Automating Privacy Assessment of IoT
Devices Using Packet Sniffing"* (Ticu-Jianu & Boja, ConferenceIE 2026), written
while preparing the journal extension. It records, section by section, where the
code now implements the paper as published, where the paper was ambiguous and an
interpretation was chosen, where the code **deliberately differs** from the
published text, and what was **added** for the journal data collection.

Code references are `file → function` under `src/iot_inspector/`. The rubric is
pure and unit-tested (`src/tests/test_privacy_scoring.py`, 17 tests; run
`.venv/Scripts/python.exe -m unittest src/tests/test_privacy_scoring.py`).

Legend for the *Status* column: **As published** · **Interpreted** (paper silent
or ambiguous, choice approved by the author) · **Changed** (paper text should be
updated) · **New** (not in the conference paper).

---

## 1. Where things live

| Concern | File → function |
|---|---|
| Rubric (all penalties, grade table, overall grade) | `privacy_scoring.py` → `score_awareness`, `score_disclosure_traffic`, `score_disclosure_manual`, `score_storage`, `score_control`, `grade_device` |
| Penalty → letter table | `privacy_scoring.py` → `penalty_to_grade` (`_GRADE_THRESHOLDS`) |
| Overall grade | `privacy_scoring.py` → `avg_grade` |
| Conservative defaults / auditor input merge | `privacy_scoring.py` → `default_fields`, `merged_fields` |
| "Assessment incomplete" flag | `privacy_scoring.py` → `missing_evidence` |
| Traffic statistics (per device, accumulated) | `privacy_labels_page.py` → `merge_flow_rows`, `_update_accumulated_stats`, `get_traffic_stats` |
| Persistence of auditor input | `privacy_labels_page.py` → `save_assessment` / `load_assessment` (`config.json`, key `privacy_label@<mac>`) |
| Experiment markers, hourly snapshots, CSV export | `privacy_labels_page.py` → `add_marker`, `snapshot_all`, `build_dataset_zip`, `convergence_rows` |
| Traffic-derived evidence (encryption, hidden destinations, DNS) | `privacy_scoring.py` → `encryption_breakdown`, `measured_encryption`, `hidden_share`; `privacy_labels_page.py` → `record_dns_query`, `dns_evidence`, `render_measured_evidence` |
| Reverse DNS of unnamed IPs | `privacy_labels_page.py` → `resolve_ptr_names`, `hosting_providers`, `ptr_provider` |
| Capture topology (hotspot mode) | `hotspot_mode.py` → `enable` |
| Startup wiring (threads, DB settings, packet callback) | `page_manager.py` → `start_inspector_once`, `_packet_callback` |
| Secondary heuristic page (not the paper's model) | `device_grader_page.py` |

---

## 2. §3 Methodology and Table 1

| Paper | Implementation | Status |
|---|---|---|
| Same penalty→grade table for all four dimensions: 0–1 A, 2–3 B, … ≥15 G | `_GRADE_THRESHOLDS = [(1,A),(3,B),(5,C),(8,D),(11,E),(14,F)]`, else G; used by every dimension | As published (the conference build used different tables per dimension; unified) |
| Overall = simple average of the four grades | Letters → 0..6, mean, **rounded half-up** (C,D → D) | Interpreted: rounding rule not stated in the paper |
| Grades D and below flagged as elevated risk | Dashboard ⚠️ on D–G | As published |
| Opacity treated as risk (undisclosed scores worse than disclosed) | Every "Unknown/Undisclosed" option carries a penalty; defaults are the undisclosed values | As published |
| Table 1: Storage and Control have traffic **proxies** (upload volume, remote ratio, tracker presence) | `score_storage(f)` and `score_control(f)` use **auditor fields only**; no traffic proxy enters them | **Discrepancy to resolve in the text**: either drop the proxies from Table 1 or state they are indicative only. (Only traffic pre-fills now: remote ratio → *cloud routing*, measured encryption → B4 — both Disclosure.) |
| Table 1 lists trackers under **Disclosure**; §5 says a tracker "added a further penalty to its **Awareness** score" | Trackers scored in `score_disclosure_traffic` | Interpreted (h): follows Table 1. **Fix the §5 sentence.** |
| "The assessment is not presented as complete until those gaps are addressed" (§1) | `missing_evidence` lists Storage/Control fields still Unknown/Undisclosed; dashboard shows 🧩 and exports `missing_fields` | As published (was not implemented in the conference build) |

---

## 3. §4.2 Scoring logic — bullet by bullet

Rubric codes (A1, B4, …) are what the UI and exported `*_reasons` columns print.

### A · Data Awareness (`score_awareness`)

| Paper bullet | Implementation | Status |
|---|---|---|
| Upload >100 MB +3, 10–100 +2, 1–10 +1 | Same (MB = 10⁶ bytes, all-time upload) | As published |
| Domain diversity >10 +2, 4–10 +1 | Same thresholds, but the count is **distinct domains + remote IPs never named by DNS/SNI** (§7.1) | **Changed** |
| Flow count >500 adds +1 (beacon) | Same; "flow" = **connection** (§6.2), not a DB row | As published (definition made explicit) |
| Collection frequency: continuous +3, periodic +1, on-demand 0, undisclosed +1 | `[A1]` same | As published |
| Cross-check +2 if traffic contradicts the declaration | `[A1-X]` +2 when declared *On-demand* and > 10 connections/h, or *Periodic* and > 60 connections/h (rate over the observation window, min 1 h) | Interpreted: thresholds not in the paper |
| Granularity raw +2, fine +1, coarse/anonymous 0, undisclosed +1 | `[A2]` same | As published |
| "selecting raw granularity also adds +1 there as well" | `[B7]` +1 in **Disclosure** | Interpreted: "there" read as Disclosure |

### B · Data Disclosure (`score_disclosure_traffic` + `score_disclosure_manual`)

The dimension score is traffic part + auditor part (one penalty total, one grade).

| Paper bullet | Implementation | Status |
|---|---|---|
| Remote ratio >90 % +3; 62–90 % +2; 21–60 % +1; ≤20 % 0 | >90 % +3, >60 % +2, >20 % +1 | Interpreted (a): the published bands leave gaps (60–62 %, 20–21 %) |
| +2 if remote flows include sensitive data; each sensitive type +2 | `[B1]` +2 **and** +2 per sensitive type when sensitive data leaves the LAN | Interpreted (c): both bullets applied together |
| Jurisdiction spread ≥5 countries +2, 2–4 +1 | Same; countries from GeoLite2 for **remote peers only** | As published |
| Trackers >1 +2, 1 +1 | Same | As published |
| Third-party: government/brokers +3 (×2 sensitive) | `[B2]` same; **Partners/Advertisers +2 (×2)**, only *Cloud vendors* +1 | Interpreted (e): paper names only gov/brokers |
| Routing jurisdictions +1 per extra destination | `[B3]` `len − 1`; undeclared +1. Declared jurisdictions are **pre-filled from observed countries** | Interpreted (d) |
| Encryption: unencrypted +3, +10 if sensitive | `[B4]` same; **Partially +1, Unknown +3**. Default value now **measured from traffic** (§7.3); contradiction noted as `[B4-X]` (no penalty) | Interpreted (b) + **New** default |
| Cloud routing for local actions +1 | `[B5]` +1 unless "No"; defaults to "Yes" when any remote connection exists | As published |
| Purpose: marketing +3 (×2), profiling +2 (×2), analytics 0, undisclosed +2 | `[B6]` same | As published |

### C · Data Storage (`score_storage`)

| Paper bullet | Implementation | Status |
|---|---|---|
| Remote storage +3 (+5 sensitive); unknown +1; partially +2 | `[C2]` same | As published |
| Retention ≥3 y +5, 1–3 y +4, 6 m–1 y +2, 30–180 d +2, ≤30 d +1, session 0, undisclosed +3 | `[C3]` same buckets; old labels from the conference build mapped onto them (`_LEGACY_RETENTION`) | As published (i: +3 kept) |
| Exposure: public non-sensitive +1, public sensitive +10, undisclosed +2 | `[C4]` same | As published |
| Storage jurisdiction +1 per extra | `[C5]` same; **undisclosed +2** | Interpreted: carried over from the conference implementation |

### D · User Control & Transparency (`score_control`)

| Paper bullet | Implementation | Status |
|---|---|---|
| Access customisation: none +3, undisclosed +3, monolithic +1; ×2 sensitive | `[D0]` same | As published |
| Access to stored data / stop transfers / delete: no +3, undisclosed +3, partially +1; ×2 sensitive | `[D1]`, `[D2]`, `[D3]` same; D3 = 0 when remote storage is "No" (nothing to delete) | As published + interpretation for D3 |
| Transparency reports: absent +2, undisclosed +1 | `[D4]` same, not amplified | As published |
| Legal commitments / certifications subtract 1; capped (§5) | `[D5]` −1 each, **cap −3**, score floor 0 | Interpreted (f): cap value not stated |

Interpretation letters (a)–(i) are the ones listed in the `privacy_scoring.py`
module docstring, approved by the author during the rewrite.

---

## 4. §5 Results — statements affected

| Paper statement | What the implementation does now | Action for the journal |
|---|---|---|
| "each dimension and each category within it have adjusting controls that allow an auditor to manually override each automated decision" | Every field is editable; **per-dimension grade override** (`saved["overrides"]`), shown ✋ and exported; the computed grade is kept alongside the final one | Keep; mention that both computed and overridden grades are recorded |
| "grades can then be saved to the database" | Auditor input is saved to `config.json`; traffic statistics and snapshots to SQLite (`debug_mem_db.db`) | Reword: "assessments and traffic statistics persist across runs" |
| Remote vs local "by checking whether the counterpart endpoint has a visible MAC rather an IP … excluding 10/8, 172.16/12, 192.168/16, loopback, link-local" | A connection is **local only if** the peer MAC is a known LAN device **and** the peer IP is private **and** no DNS/SNI hostname is known for it; everything else is remote (`merge_flow_rows`) | Replace with this rule |
| Hub-dependent devices: the hub takes the penalty | Unchanged | Keep as limitation |
| Results on 2 sockets + 4 bulbs (Tuya), Nest Hub, Midea AC | The conference numbers were collected with ARP spoofing, which **did not reliably intercept the Tuya devices** (§6.4) | Re-collect with the hotspot topology; do not reuse conference counts |
| "every command … routed through Tuya's or NetHome Plus' cloud broker" | Not measured by the tool; the tool measures remote ratio only | Either run the cloud-vs-local toggle experiment or soften the claim |
| "Endpoint resolution confirmed … AWS EC2 instances in Germany or United States" | Now reproducible in-tool: GeoLite2 countries + reverse DNS provider (`amazonaws.com`) for unnamed IPs (§7.2) | Cite the tool output |

---

## 5. §4.1 Architecture — statements affected

| Paper statement | Actual platform | Action |
|---|---|---|
| Writes into SQLite "through the Peewee ORM" | libinspector uses **raw `sqlite3`** with a read-write lock | Correct |
| "enriches each observed flow through DNS resolution and **ASN lookup**" | DNS + TLS SNI hostname mapping; **no ASN lookup**. Country via GeoLite2 at scoring time; reverse DNS added for unnamed IPs | Correct |
| Flow table has start/end timestamps, registered domain, **country code**, **tracker company** | `network_flows` stores **one row per (second, 5-tuple)** with byte/packet counters and src/dest hostnames; country and tracker status are computed by the module (`get_country_from_ip_addr`, `is_ad_tracked`) | Correct; describe the connection reconstruction (§6.2) |
| "required no changes to IoT Inspector's data collection pipeline" | The module now (i) switches the DB to disk + WAL, (ii) patches libinspector at runtime for hotspot capture, (iii) adds a packet callback for DNS resolver counting — all from the app side, libinspector source untouched | Reword: "no changes to libinspector's source; capture topology and DB settings are configured by the module at start-up" |

---

## 6. Measurement corrections (methods section material)

### 6.1 Persistence
Conference build: in-memory DB, so statistics vanished on restart and
multi-day observation was impossible. Now: file DB (`debug_mem_db.db`, set via
`USE_IN_MEMORY_DB=0` in `page_manager.start_inspector_once`), statistics
accumulated in table `privacy_stats`.

### 6.2 Connections instead of rows
`network_flows` holds one row per second per 5-tuple, so a 10-minute TLS session
counted as ~600 "flows". Now a **connection** = rows sharing the same
direction-insensitive (endpoint pair, protocol) key, counted once until the pair
has been idle > `FLOW_IDLE_SECONDS = 60` s (NetFlow-style inactive timeout).
Open pairs are carried across merges so a connection is never double-counted.
Affects: the beacon rule (>500), the A1-X rate, the B remote ratio.

### 6.3 Settled, incremental merge
Rows are merged only once older than `SETTLE_SECONDS = 180` s, so per-second
byte counters are final and libinspector's hostname back-fill (every 120 s) has
run. Each row is read exactly once (`_update_accumulated_stats`). Destination
countries were previously never filled — fixed.

### 6.4 Capture topology: ARP spoofing → access point (hotspot)
Observed: with ARP spoofing, a bulb toggle produced **zero** captured packets and
a 15-minute watch saw no traffic from any of the four Tuya/Espressif devices,
while spoofed ARP replies were being sent. Upload, connection and beacon metrics
were therefore undercounted for exactly the devices under study.
Now: the Inspector host runs a **Windows Mobile Hotspot** and all IoT devices
join it, so the host is their real gateway and every packet crosses the hotspot
adapter — no spoofing involved. `hotspot_mode.enable()` (auto-enabled when an
adapter holds `192.168.137.1`; `INSPECTOR_HOTSPOT_IP` overrides, `off` disables):
- captures on the hotspot adapter with the host as gateway;
- maps off-link (public) IPs to the gateway MAC so internet flows are kept
  (libinspector dropped them in this topology);
- keeps DNS/DHCP addressed to the host (the hotspot's resolver), which the
  sniffer filter otherwise discarded.

Verification: 20-s live sniff vs DB — every unicast flow present within 5 s;
only broadcast/multicast (Tuya UDP 6667 discovery, mDNS) absent, by design.

**Methods text:** devices under test were connected to an access point hosted by
the measurement machine, so all their traffic traversed the capture interface;
phones/PCs used for control may share it but are excluded from analysis.

### 6.5 Processing throughput and timestamp accuracy
libinspector commits every packet; on a file DB with SQLite's default journal
each commit waits for an fsync → ~250 packets/s ceiling (measured). Above it the
processing queue grew without bound, and because flows are stamped with
*processing* time (`int(time.time())`), timestamps drifted by minutes. Now
`PRAGMA journal_mode=WAL; synchronous=NORMAL` (~32 000 writes/s measured).
**Residual limitation:** flow timestamps are still processing time, not capture
time; with no backlog the difference is sub-second.

### 6.6 Power-cycling procedure
Tuya devices hold their cloud connections for hours/days, so a capture started
mid-session sees neither DNS nor TLS handshakes. **Procedure:** start capture,
start an experiment period, then power-cycle all IoT devices.

---

## 7. New indicators (journal additions)

All are computed from the same accumulated statistics and appear in the
Privacy Labels → Traffic tab ("Measured evidence"), the Device Grader page,
the hourly snapshots and the export. Only 7.1 and 7.3 can change a grade.

### 7.1 Unnamed remote IPs → Awareness destination count — **Changed rubric input**
*Observation:* after power-cycling, the Tuya devices opened new connections
(ports 8886 and 443, AWS Frankfurt) with **no DNS query** returning those IPs and
**no TLS SNI extracted** on 443 (8886 is not dissected as TLS). The
"distinct domains" indicator therefore read 0 and made them look quiet.

*Definition:* `privacy_stats.remote_ips = {ip: hostname or ""}`; an IP is
*unnamed* if no DNS/SNI name was ever seen for it (a later name upgrades it).
Awareness uses `destinations = distinct domains + unnamed IPs` with the
published thresholds (>10 +2, 4–10 +1). Reason text:
`"N distinct destinations contacted (D domains + U unnamed IPs)"`.

*Limitation:* cloud IP rotation inflates U over long captures; report it as
"distinct remote endpoints".

### 7.2 Reverse DNS of unnamed IPs — **New, display only**
Background thread (every 60 s, ≤50 IPs) stores `gethostbyaddr` results in table
`ptr_names` — **separate** from libinspector's `hostnames`, so PTR names never
count as contacted domains. Shown as hosting provider (last 2 labels, 3 for
`co.uk`-style suffixes): e.g. `ec2-3-64-85-28.eu-central-1.compute.amazonaws.com`
→ `amazonaws.com`. Interpretation: who *hosts* the endpoint, not what the
device asked for.

### 7.3 Measured encryption in transit → B4 default — **New**
Remote bytes per peer port (`privacy_stats.port_bytes`, e.g. `{"tcp/8886": 1906}`)
classified as TLS (`443, 8443, 853, 8883, 8886, 5228, 5223, 993, 995, 465`),
plaintext (`80, 8080, 1883, 21, 23, 25, 110, 143`) or other.
`measured_encryption`: *Yes* if no plaintext and other < 10 %; *No* if
plaintext > 50 %; else *Partially*; *Unknown* if no remote bytes.
Used as the **default** B4 value when the auditor has not set one; a declared
value that differs is reported as `[B4-X] Declared X but traffic measures Y`
with **no penalty** (extends the paper's own A1-X idea, §6 Discussion).

First observation: Nest Hub 98 % TLS with plaintext `tcp/80` to
`www.gstatic.com` (content not inspected; consistent with a connectivity check)
→ *Partially* (+1). Tuya devices and phone 100 % → *Yes*.

*Limitation:* port-based, not payload-based.

### 7.4 Hidden destinations share — **New, evidence only**
`hidden_share = unnamed IPs / all remote IPs`. First observation: Tuya 100 %,
Nest 6 %, phone 20 %. Candidate transparency signal (Control) for a future
rubric revision; currently not scored.

### 7.5 DNS bypass — **New, evidence only**
Packet callback counts each device's plain DNS queries per resolver (table
`dns_queries`). A resolver outside the LAN = the device bypasses the network's
own DNS (and any filtering on it). Flows to well-known public resolvers on other
ports are flagged as encrypted DNS (DoT/DoH). First observation: Nest Hub
queries `8.8.8.8` and `8.8.4.4` directly (plus the hotspot resolver); Tuya
devices issued no DNS queries at all.

### 7.6 Grade convergence — **New, analysis**
From hourly snapshots: for each device and each grade (overall and per
dimension), `hours_to_stable` = capture time until the grade reached its final
value for good; `stable_for_hours` = how long it has held since (evidence
margin); `changes` = number of grade flips (`grade_convergence`). Answers "how
long must a device be observed before its label is trustworthy?"

*Limitation:* hourly resolution; "final" means final at export time.

---

## 8. Research tooling (journal data collection)

- **Experiment markers** (`privacy_markers`): *periods* (idle / active /
  custom, last until the next) and *events* (instant, optional device).
- **Hourly snapshots** (`privacy_snapshots`): per device — all traffic stats,
  `{dim}_score / _grade / _final`, overall, `missing_fields`, plus
  `n_unnamed_ips`, `n_remote_ips`, `pct_encrypted`, `n_public_resolvers`;
  tagged with the current period. Duplicate guard if two threads fire.
- **Export** (zip of CSVs): `snapshots.csv`, `markers.csv`,
  `labels_current.csv` (fields, reasons, overrides, evidence columns
  `unnamed_ips`, `hosting_providers_ptr`, `measured_encryption`,
  `plaintext_ports`, `port_bytes`, `hidden_share`, `dns_resolvers`,
  `encrypted_dns`), `traffic_per_minute.csv`, `convergence.csv`.

---

## 9. Device Grader vs Privacy Labels

`device_grader_page.py` is a separate heuristic 0–100 score (tracker
avoidance 30 %, vendor ID 20 %, hostname diversity 20 %, traffic volume 15 %,
encryption 15 %). **It is not the paper's model** and its weights are not
validated. Changes: hostname diversity counts unnamed IPs; tracker avoidance
returns 50 ("cannot be checked") instead of 80 when destinations are hidden;
encryption uses the measured TLS share; the all-time evidence is displayed.
Possible use in the paper: a contrast showing how a traffic-only score is fooled
by DNS-less devices (Tuya scored 100 on diversity before the change).

---

## 10. Threats to validity (to state in the journal)

1. Port-based encryption classification (7.3).
2. Unnamed-IP count inflated by cloud IP rotation (7.1).
3. Flow timestamps are processing time (6.5).
4. Hub-dependent devices: the hub absorbs the penalty (§5 of the paper).
5. A1-X thresholds (10/h, 60/h) and the D5 cap (−3) are author choices.
6. Broadcast/multicast LAN traffic (e.g. Tuya UDP 6667) is not counted.
7. Hourly snapshot resolution limits convergence precision (7.6).
8. Host-side capture outages (e.g. the hotspot Wi-Fi adapter crashing) look like
   device silence in the data; see [observations.md](observations.md) O1.
