# Field observations

Things seen while running IoT Inspector, newest first. Each entry gives what
was observed, the evidence, and what it means for the data.

---

## 2026-12-01 — Startup race, then hotspot run 03:03–14:21

### O13. App silently fell back to ARP-spoofing the home LAN when started before the hotspot was ready
- **Observed:** at ~02:57 the hotspot reported `On` but no adapter held
  192.168.137.1; the address appeared seconds later. The app launched at 02:58:13.
  When the core started (03:02:13, on first page load) there was no
  `[hotspot_mode] Capturing …` line; instead
  `[networking] Gateway IP address: 192.168.50.1 … Host IP address: 192.168.50.217`
  (Ethernet), `[arp_spoof] Gateway … MAC address not found` and
  `Spoofing internet traffic for 7 devices` on the home LAN.
- **Cause:** `hotspot_mode.enable()` looks the adapter up in `scapy.conf.ifaces`,
  which is populated once at import (process start, 02:58:23) — before the hotspot
  adapter had its address. `enable()` then returns `False` and libinspector's
  normal spoofing mode runs, with no error.
- **Duration:** 03:02:15 → ~03:02:45 (process killed). No `192.168.50.x` flows
  were stored.
- **Fix applied:** restarted at 03:03:12 once scapy listed the adapter;
  `[hotspot_mode] Capturing on Local Area Connection* 2` at 03:03:51.
- **To prevent:** start the app only after `Local Area Connection* 2` shows
  192.168.137.1, or make `hotspot_mode` wait/refuse instead of falling back when a
  hotspot is up but not yet visible to scapy.

### O14. ARP spoof thread still runs in hotspot mode — harmless
- **Observed:** `[arp_spoof] Spoofed internet traffic for 10 devices` keeps logging
  after the hotspot line (also ~4,900 times on 2026-11-30).
- **Interpretation:** gateway and host are both 192.168.137.1 on the hotspot
  adapter, so the replies advertise this PC's real MAC; nothing on the home LAN is
  touched. Do not read these lines as evidence of spoofing.

### O15. Run summary 03:03:51–14:21 (~10.6 h, idle period continues)
- 36,108 flow rows; all 6 Tuya devices rejoined by 03:04 (~850–950 rows each,
  continuous to 14:20); Nest Hub 10.4k rows; hotspot host `5a:96:1d:57:54:09`
  8.6k rows (DNS/DHCP responses); Samsung phone present 03:03–03:19 only.
- No network-wide gaps observed; no repeat of the O1 adapter crash.

---

## 2026-11-30 — Idle baseline, 02:30–13:12 (hotspot, ~10.7 h)

App restarted 02:30 (`[hotspot_mode] Capturing …` 02:30:10); experiment period
`idle` started 02:32 and still open at 13:12. No network-wide gap > 5 min;
75,280 flow rows. Grades are from hourly `privacy_snapshots` (last 12:30).

| Device | Active | Up / Down | Destinations | Overall grade |
|---|---|---|---|---|
| 6× Tuya | whole window | ~0.15 / ~0.11 MB each | `a3.tuyaeu.com` only (0–2 domains, 1 country, 0 trackers) | D every snapshot |
| Google Nest Hub `1c:53:f9:c6:7a:a3` | whole window | 10.1 / 55.4 MB | 30 domains, 1 country, 9 trackers | E every snapshot |
| Samsung `04:d6:aa:3c:aa:9d` | 02:30–03:09 | 4.0 / 238 MB | 83 domains, 11 countries, 15 trackers | E |

### O9. Tuya devices: constant low heartbeat, no DNS
- **Observed:** each Tuya device ~1,500 flow rows / ~250 KB total in 10.7 h, to a
  single Tuya EU endpoint; `dns_queries` has **no rows** for any of them;
  `pct_encrypted` = 100.
- **Interpretation:** cloud endpoints are hard-coded IPs (consistent with §7.5 of
  the change log). Idle behaviour is stable enough to serve as the baseline.

### O10. Nest Hub dominates traffic and bypasses the local resolver
- **Observed:** 59.5k of 75.3k flow rows. DNS: 8.8.4.4 ×6,122, 8.8.8.8 ×6,100,
  hotspot resolver 192.168.137.1 ×6,013 — about two-thirds of lookups skip the
  local resolver (`n_public_resolvers` = 2). Top hosts: `ccp-lh.googleusercontent.com`,
  `www.gstatic.com`, `play.googleapis.com`, `clients3.google.com`,
  `assistant-s3-pa.googleapis.com`. `pct_encrypted` = 99.
- **Impact:** DNS-based hostname labelling on the host only sees a third of the
  Hub's lookups; names come from SNI/rDNS for the rest.

### O11. Samsung device is a phone (confirms O3)
- **Observed:** 238 MB down in 39 min, Play/Assistant/gstatic hosts plus
  `stream.tuyaeu.com` (the Tuya app), then left at 03:09.
- **Impact:** exclude from device results; its presence briefly overlapped the
  start of the idle period (02:32–03:09).

### O12. Grades fully converged during idle
- **Observed:** every hourly snapshot in the window has the same overall grade
  per device (Tuya `D`, Nest Hub `E`). Control is `F` for all devices (no
  manual control/transparency inputs entered).
- **Impact:** idle-baseline grades are settled; any change during an `active`
  period can be attributed to the activity.

---

## 2026-11-29 — Hotspot run (capture started 02:06, Windows Mobile Hotspot)

Setup: hotspot adapter `Local Area Connection* 2` (192.168.137.1), `hotspot_mode`
auto-enabled (`[hotspot_mode] Capturing on Local Area Connection* 2 …` at 02:06:14).
8 devices on the hotspot: 6× Tuya (`d8:c8:0c:*`, `18:de:50:*`), Google Nest Hub
(`1c:53:f9:c6:7a:a3`), Samsung (`04:d6:aa:3c:aa:9d`).

### O1. 14.3 h capture outage caused by the host Wi-Fi adapter crashing
- **Observed:** every device's traffic stopped in the same minute and resumed together:
  last flow 07:55–07:56, next flow 22:13 (gap 14.29–14.30 h for all 7 non-Samsung devices).
- **Cause:** Windows System log, 07:56:23, provider `Netwtw10` (Intel Wi-Fi 6 AX201):
  `5007 TX/CMD timeout (TfdQueue hanged)` → `5002 adapter is not functioning properly`
  → `5005 internal error and has failed` → `5032 Miniport reset watchdog`.
  The hotspot runs on this adapter, so all clients dropped.
- **Not the cause:** the host stayed on (no sleep/boot/shutdown events; periodic
  DCOM 10016 events kept logging every 2 min). IoT Inspector stayed up (dashboard
  HTTP 200 throughout). Recovery at 22:13 left no system event.
- **Impact:** 07:55–22:13 is an outage, not idle behaviour. Exclude it from idle
  baselines and rate metrics: `connections_per_hour` divides by first→last flow
  span, so the gap deflates the rate.
- **Mitigation:** update the AX201 driver; disable "Allow the computer to turn off
  this device to save power" on the adapter; consider a silent-network alert.

### O2. Devices get new IPs after rejoining the hotspot
- **Observed:** after the 22:13 recovery most devices had different 192.168.137.x
  addresses (e.g. `d8:c8:0c:a1:ec:0e` .249 → .233, Nest Hub .155 → .130).
- **Impact:** none for the tool (devices keyed by MAC), but IP-based filters or
  notes from before an outage are stale afterwards.

### O3. Samsung device silent from 02:35
- **Observed:** `04:d6:aa:3c:aa:9d` (SAMSUNG ELECTRO-MECHANICS) last flow 02:35,
  next 22:13 (19.6 h) — 5 h before the adapter crash.
- **Interpretation:** likely a phone that slept or left; unrelated to O1. Not an
  IoT device under test — exclude from device results.

### O4. A device joined mid-run
- **Observed:** `d8:c8:0c:6b:35:6b` (Tuya) first flow 02:23, not present at 02:06.
- **Impact:** its capture window is shorter; compare per-hour rates, not totals.

### O5. Device-ID API unreachable for the whole run
- **Observed:** every call to `http://100.99.193.120:8080/predict`
  (`background/device_id_api_thread.py`) fails with `ConnectTimeoutError`, about
  every 21 s. `Test-NetConnection 100.99.193.120 -Port 8080` fails; the route goes
  out the LAN adapter (192.168.50.217), not a VPN/mesh. 100.64.0.0/10 is a
  CGNAT / overlay range (Tailscale-style), so this is a private upstream host.
- **Impact:** names fall back to mDNS name → OUI vendor → "Unknown Device"
  (the request error is re-raised as `RuntimeError`, which triggers the fallback).
  Capture, flows and privacy scoring do not depend on it. Each attempt still sends
  device metadata, remote hostnames and `prolific_id` to that host when reachable.
- **Note:** `device_grader_page.py` docstring still names the old host `159.65.184.153`.

### O6. Inspector core starts only when a browser session opens the dashboard
- **Observed:** Streamlit answered HTTP 200 before any capture; the
  `[hotspot_mode] Capturing …` line appeared ~40 s later, once the browser tab
  loaded (`page_manager.start_inspector_once`).
- **Impact:** launching headless (no tab) captures nothing. Record capture start
  from the log line, not from the launch time.

### O7. All hotspot devices were inspected despite "will NOT inspect every device by default"
- **Observed:** log says `SCAN_ALL_DEVICES value: None … will NOT inspect every
  device by default`, yet all 8 hotspot devices had `is_inspected = 1` in `devices`
  (flags persisted from earlier sessions in `debug_mem_db.db`).
- **Impact:** a fresh DB would start with nothing inspected — enable devices in the
  UI before a new collection run.

### O8. UDP ephemeral port exhaustion on the host
- **Observed:** System log 16:14:21, `Tcpip 4266`: "request to allocate an
  ephemeral port number from the global UDP port space has failed due to all such
  ports being in use" — during the outage window.
- **Interpretation:** cause not established (the app was retrying the Device-ID API
  over TCP, not UDP). Worth watching if it recurs during capture.
