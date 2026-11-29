# Field observations

Things seen while running IoT Inspector, newest first. Each entry gives what
was observed, the evidence, and what it means for the data.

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
