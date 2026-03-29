"""
Privacy Labels Page — IoT Inspector
====================================
Grades each monitored device using the privacy-centric labelling methodology from:
  "Tracing the Invisible: A Privacy-Centric Labelling System for IoT Data Flows"
  (Ticu-Jianu & Boja, 2025)

Four dimensions graded A–G:
  • Data Awareness    – auto-graded from observed network traffic
  • Data Disclosure   – auto-graded from observed network traffic
  • Data Storage      – cannot be observed; starts at D, manually adjustable
  • Control & Transparency – cannot be observed; starts at D, manually adjustable

Overall grade = simple average of the four dimension grades.

──────────────────────────────────────────────────────────────────────────────
MANUAL GRADING SCORING MODEL  (v3.0)
──────────────────────────────────────────────────────────────────────────────

All four dimensions are now fully wired — no form field is cosmetic-only.
Grades update dynamically as the assessor fills in fields; no save required
to see the live effect.  Penalty tables are documented below for
reproducibility in a research paper.

─── DIMENSION A: DATA AWARENESS (auto + manual supplement) ──────────────────

The auto-grade covers upload volume, domain diversity, and flow frequency
from observed traffic.  The manual supplement adds:

  [A1] Declared collection frequency (cross-checked against traffic)
       "Continuous" → +3 (always collecting — highest awareness risk)
       "Periodic"   → +1
       "On-demand"  → 0
       "Unknown"    → +1 (undeclared frequency is a transparency gap)
       Cross-check (penalty applied on top of direct penalty):
         On-demand declared + > 10 flows/hour observed → +2
           (sustained background traffic contradicts on-demand claim)
         Periodic declared  + > 60 flows/hour observed → +2
           (rate exceeds any reasonable periodic interval; behaves as continuous)

  [A2] Data granularity
       "Raw (high detail)" → +2 (full-fidelity data maximises re-identification risk)
       "Fine"              → +1
       "Coarse"            → 0
       "Anonymous"         → 0  (claims unverifiable from traffic; no benefit given)
       "Unknown"           → +1

─── DIMENSION B: DATA DISCLOSURE (auto + manual supplement) ─────────────────

The auto-grade covers remote-flow ratio, country count, and tracker detection.
The manual supplement adds:

  [B1] Sensitive data types leaving the device
       Medical, Audio, Video are HIGH-SENSITIVITY types.
       If any present AND remote flows exist: +2

  [B2] Third-party sharing breadth
       "None"                         →  0
       "Cloud vendors" only           → +1
       "Partners" or "Advertisers"    → +2  (×1.5 if sensitive)
       "Government" or "Data brokers" → +3  (×2   if sensitive)

  [B3] Non-EU jurisdictional routing
       EU only      →  0
       Non-EU       → +1  (×1.5 if sensitive)
       China/Russia → +2  (×1.5 if sensitive)
       Undeclared   → +1

  [B4] Missing encryption in transit
       Yes → 0 | Partially/Unknown → +1 | No → +3

  [B5] Cloud routing for local actions
       "Yes"     → +3  (core architectural privacy concern — applied
                         unconditionally; cloud routing is a deliberate design
                         choice independent of what traffic analysis shows)
       "Unknown" → +1
       "No"      → 0

  [B6] Purpose of data transmission (stacked, no cap)
       "Functional"            → 0
       "Analytics"             → 0  (standard and often necessary use)
       "Behavioural Profiling" → +2  (×2 if sensitive data types)
       "Marketing"             → +3  (×2 if sensitive data types)
                                      Marketing > Profiling: monetisation of
                                      user data for advertising is a more severe
                                      violation than internal profiling.
       "Unknown"               → +1

  [B7] Data granularity cross-effect on Disclosure
       "Raw (high detail)" → +1 (raw data transmitted remotely increases
                                  re-identification risk at the receiver end)
       All other values    → 0

─── DIMENSION C: DATA STORAGE ───────────────────────────────────────────────

Starting score = 0 (grade A).  Penalties accumulate:

  [C1] Local-only storage: "Yes" (local only) → +1
  [C2] Remote/cloud storage: No=0, Unknown=+1, Partially=+2, Yes=+3
       Amplified ×1.5 for sensitive data types.
  [C3] Retention: Session=0, 30d=+1, 2yr=+2, >2yr=+3, Indefinite=+4,
       Undisclosed=+2
  [C4] Stored data exposure:
       Encrypted/Anonymised=0, Unknown=+1,
       Publicly accessible after X years=+3 (+2 extra if sensitive)
  [C5] Storage jurisdiction:
       EU=0, non-EU=+1, China/Russia=+2, Undisclosed=+2
       Amplified ×1.5 for sensitive data types.

─── DIMENSION D: CONTROL & TRANSPARENCY ────────────────────────────────────

Starting score = 0 (grade A).  Penalties accumulate:

  [D0] Access customisation (collection control)
       "Granular permissions" → 0
       "Monolithic opt-out"   → +1
       "No choice"            → +3
       "Unknown"              → +2

  [D1] User access to stored data
       Yes=0, Partially=+1, Unknown=+2, No=+3

  [D2] User can stop data transfers
       Yes=0, Partially=+1, Unknown=+2, No=+3

  [D3] User can delete personal data
       Only evaluated when remote storage is "Yes" or "Partially".
       If no remote storage → auto-treated as "Yes" (field disabled in UI).
       Yes=0, Partially=+1, Unknown=+2, No=+3

  [D4] Transparency reports
       Yes=0, Unknown=+1, No=+2

  [D5] Legal commitments (bonuses — reduce penalty)
       GDPR              → −3
       CCPA/PIPA/others  → −1 each
       Bonus floor = 0 (cannot go negative from legal bonuses alone).

  [D6] Certifications / audits (bonuses — reduce penalty)
       ISO/IEC 27701 → −3  (privacy information management — privacy-specific
                             standard equivalent in weight to GDPR)
       ISO 27001     → −1  (information security management)
       ETSI EN 303 645 → −1  (IoT security baseline)
       SOC 2         → −1  (security and availability audit)
       Combined D5+D6 bonus capped at −6.

  [D6-extra] No certification + cloud storage present → +1
       If remote_storage is "Yes" or "Partially" and no certification
       selected, add +1 (unaudited cloud storage is an additional risk).

Score → grade mapping (shared by Storage and Control):
  0–1  → A | 2–3 → B | 4–5 → C | 6–8 → D | 9–11 → E | 12–14 → F | ≥15 → G

──────────────────────────────────────────────────────────────────────────────
PERSISTENCE STRATEGY
──────────────────────────────────────────────────────────────────────────────

Traffic statistics are accumulated into a ``privacy_stats`` table in the same
SQLite database used by IoT Inspector.  The table is created on first use and
updated incrementally — never wiped — so grades always reflect the ENTIRE
capture history across all application runs.

Schema (privacy_stats):
    mac_address       TEXT  PRIMARY KEY
    flow_count        INTEGER
    remote_flows      INTEGER
    local_flows       INTEGER
    upload_bytes      INTEGER
    download_bytes    INTEGER
    unique_countries  TEXT   (JSON list)
    unique_domains    TEXT   (JSON list)
    tracker_domains   TEXT   (JSON list)
    last_flow_ts      INTEGER  -- newest flow row already merged
    updated_at        INTEGER  -- wall-clock time of last update
"""

import ipaddress
import json
import logging
import time

import streamlit as st

import common
import libinspector.global_state
from libinspector.privacy import is_ad_tracked

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────────────────────────────────────
# Grade constants
# ──────────────────────────────────────────────────────────────────────────────

GRADES = ["A", "B", "C", "D", "E", "F", "G"]

GRADE_COLORS = {
    "A": "#2e7d32",
    "B": "#558b2f",
    "C": "#f9a825",
    "D": "#ef6c00",
    "E": "#c62828",
    "F": "#6a1b9a",
    "G": "#1a1a1a",
}

GRADE_TO_NUM = {g: i for i, g in enumerate(GRADES)}
NUM_TO_GRADE = {i: g for i, g in enumerate(GRADES)}

CONFIG_PREFIX        = "privacy_label@"
DEFAULT_MANUAL_GRADE = "D"

# Data types considered high-sensitivity (see scoring model in module docstring).
# Location is included alongside Medical/Audio/Video because granular location data
# enables physical tracking and presents a distinct personal safety risk.
HIGH_SENSITIVITY_TYPES = {"Medical", "Audio", "Video", "Location"}

# Score → grade mapping for penalty-based dimensions (Storage, Control)
# Thresholds are inclusive lower bounds; last entry is the catch-all.
_PENALTY_GRADE_MAP = [
    (0,  "A"),
    (2,  "B"),
    (4,  "C"),
    (6,  "D"),
    (9,  "E"),
    (12, "F"),
    (15, "G"),
]


def _penalty_to_grade(score: int) -> str:
    """Convert an accumulated penalty score to a letter grade (A–G)."""
    grade = "G"
    for threshold, letter in _PENALTY_GRADE_MAP:
        if score <= threshold:
            grade = letter
            break
    return grade


def avg_grade(*grades: str) -> str:
    nums = [GRADE_TO_NUM[g] for g in grades if g in GRADE_TO_NUM]
    if not nums:
        return "G"
    return NUM_TO_GRADE[min(6, round(sum(nums) / len(nums)))]


def grade_badge(grade: str, size: int = 36) -> str:
    color = GRADE_COLORS.get(grade, "#888")
    return (
        f'<span style="display:inline-block;background:{color};color:#fff;'
        f'font-weight:700;font-size:{size}px;width:{size + 14}px;height:{size + 14}px;'
        f'line-height:{size + 14}px;text-align:center;border-radius:4px;">{grade}</span>'
    )


# ──────────────────────────────────────────────────────────────────────────────
# Assessment persistence  (config.json via common helpers)
# ──────────────────────────────────────────────────────────────────────────────

def load_assessment(mac: str) -> dict:
    try:
        return common.config_get(CONFIG_PREFIX + mac)
    except KeyError:
        return {}


def save_assessment(mac: str, data: dict):
    common.config_set(CONFIG_PREFIX + mac, data)


# ──────────────────────────────────────────────────────────────────────────────
# Persistent traffic-stats table
# ──────────────────────────────────────────────────────────────────────────────

def _is_private_ip(ip: str) -> bool:
    """
    Return True if *ip* is a private / link-local / loopback address.

    A flow is considered local when the remote endpoint has either a MAC
    address visible on the LAN segment OR a private IP (the latter covers
    devices whose ARP entry had not yet resolved when the packet was captured).
    Any endpoint that has neither a MAC nor a private IP is treated as a
    remote (internet) destination.
    """
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


_SCHEMA_CREATED = False


def _ensure_schema():
    """Create the privacy_stats accumulator table once per process."""
    global _SCHEMA_CREATED
    if _SCHEMA_CREATED:
        return
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    with rwlock:
        db_conn.execute("""
            CREATE TABLE IF NOT EXISTS privacy_stats (
                mac_address       TEXT    PRIMARY KEY,
                flow_count        INTEGER DEFAULT 0,
                remote_flows      INTEGER DEFAULT 0,
                local_flows       INTEGER DEFAULT 0,
                upload_bytes      INTEGER DEFAULT 0,
                download_bytes    INTEGER DEFAULT 0,
                unique_countries  TEXT    DEFAULT '[]',
                unique_domains    TEXT    DEFAULT '[]',
                tracker_domains   TEXT    DEFAULT '[]',
                first_flow_ts     INTEGER DEFAULT 0,
                last_flow_ts      INTEGER DEFAULT 0,
                updated_at        INTEGER DEFAULT 0
            )
        """)
        # Migration: add first_flow_ts to tables created before v3.0
        try:
            db_conn.execute(
                "ALTER TABLE privacy_stats ADD COLUMN first_flow_ts INTEGER DEFAULT 0"
            )
        except Exception:
            pass  # column already exists
        db_conn.commit()
    _SCHEMA_CREATED = True
    logger.info("[privacy_labels] privacy_stats table ensured.")


def _load_accumulated_stats(mac: str, db_conn, rwlock) -> dict:
    with rwlock:
        row = db_conn.execute(
            "SELECT * FROM privacy_stats WHERE mac_address = ?", (mac,)
        ).fetchone()
    if row is None:
        return dict(
            flow_count=0, remote_flows=0, local_flows=0,
            upload_bytes=0, download_bytes=0,
            unique_countries=[], unique_domains=[], tracker_domains=[],
            first_flow_ts=0, last_flow_ts=0, updated_at=0,
        )
    return dict(
        flow_count       = row["flow_count"],
        remote_flows     = row["remote_flows"],
        local_flows      = row["local_flows"],
        upload_bytes     = row["upload_bytes"],
        download_bytes   = row["download_bytes"],
        unique_countries = json.loads(row["unique_countries"] or "[]"),
        unique_domains   = json.loads(row["unique_domains"]   or "[]"),
        tracker_domains  = json.loads(row["tracker_domains"]  or "[]"),
        first_flow_ts    = row["first_flow_ts"] or 0,
        last_flow_ts     = row["last_flow_ts"]  or 0,
        updated_at       = row["updated_at"]    or 0,
    )


def _update_accumulated_stats(mac: str):
    """
    Incrementally merge new network_flows rows into privacy_stats.

    Only rows with timestamp > last_flow_ts are processed, keeping the
    operation O(new rows) rather than O(all rows) on subsequent calls.
    Remote vs local classification uses both MAC presence and IP range
    (see _is_private_ip docstring).
    """
    _ensure_schema()
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    acc = _load_accumulated_stats(mac, db_conn, rwlock)

    countries = set(acc["unique_countries"])
    domains   = set(acc["unique_domains"])
    trackers  = set(acc["tracker_domains"])

    new_flows = new_remote = new_local = new_upload = new_download = 0
    max_ts    = acc["last_flow_ts"]
    # Preserve the earliest timestamp seen; only update if this device has no
    # prior first_flow_ts (i.e. first accumulation pass for this device).
    min_ts    = acc["first_flow_ts"]

    with rwlock:
        rows = db_conn.execute("""
            SELECT src_mac_address, dest_mac_address,
                   src_ip_address,  dest_ip_address,
                   src_hostname,    dest_hostname,
                   byte_count,      timestamp
            FROM network_flows
            WHERE (src_mac_address = ? OR dest_mac_address = ?)
              AND timestamp > ?
        """, (mac, mac, acc["last_flow_ts"])).fetchall()

    for row in rows:
        new_flows += 1
        ts = row["timestamp"] or 0

        if row["src_mac_address"] == mac:
            new_upload += row["byte_count"] or 0
        if row["dest_mac_address"] == mac:
            new_download += row["byte_count"] or 0

        other_mac = (
            row["dest_mac_address"]
            if row["src_mac_address"] == mac
            else row["src_mac_address"]
        )
        other_ip = (
            row["dest_ip_address"]
            if row["src_mac_address"] == mac
            else row["src_ip_address"]
        )
        # A flow is remote only when the remote side has neither a MAC address
        # (LAN hosts always have one visible to the sniffer) nor a private IP.
        if other_mac or _is_private_ip(other_ip or ""):
            new_local += 1
        else:
            new_remote += 1

        for hostname in (row["src_hostname"], row["dest_hostname"]):
            if hostname:
                domains.add(hostname)
                if is_ad_tracked(hostname):
                    trackers.add(hostname)

        if ts > max_ts:
            max_ts = ts
        if ts > 0 and (min_ts == 0 or ts < min_ts):
            min_ts = ts

    now = int(time.time())

    if new_flows == 0:
        with rwlock:
            db_conn.execute(
                "UPDATE privacy_stats SET updated_at = ? WHERE mac_address = ?",
                (now, mac),
            )
            db_conn.commit()
        return

    merged = dict(
        flow_count       = acc["flow_count"]     + new_flows,
        remote_flows     = acc["remote_flows"]   + new_remote,
        local_flows      = acc["local_flows"]    + new_local,
        upload_bytes     = acc["upload_bytes"]   + new_upload,
        download_bytes   = acc["download_bytes"] + new_download,
        unique_countries = sorted(countries),
        unique_domains   = sorted(domains),
        tracker_domains  = sorted(trackers),
        # first_flow_ts: keep the earliest value seen across all passes
        first_flow_ts    = min_ts if min_ts > 0 else acc["first_flow_ts"],
        last_flow_ts     = max_ts,
        updated_at       = now,
    )

    with rwlock:
        db_conn.execute("""
            INSERT INTO privacy_stats
                (mac_address, flow_count, remote_flows, local_flows,
                 upload_bytes, download_bytes,
                 unique_countries, unique_domains, tracker_domains,
                 first_flow_ts, last_flow_ts, updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(mac_address) DO UPDATE SET
                flow_count       = excluded.flow_count,
                remote_flows     = excluded.remote_flows,
                local_flows      = excluded.local_flows,
                upload_bytes     = excluded.upload_bytes,
                download_bytes   = excluded.download_bytes,
                unique_countries = excluded.unique_countries,
                unique_domains   = excluded.unique_domains,
                tracker_domains  = excluded.tracker_domains,
                first_flow_ts    = CASE WHEN privacy_stats.first_flow_ts = 0
                                        THEN excluded.first_flow_ts
                                        ELSE MIN(privacy_stats.first_flow_ts,
                                                 excluded.first_flow_ts) END,
                last_flow_ts     = excluded.last_flow_ts,
                updated_at       = excluded.updated_at
        """, (
            mac,
            merged["flow_count"], merged["remote_flows"], merged["local_flows"],
            merged["upload_bytes"], merged["download_bytes"],
            json.dumps(merged["unique_countries"]),
            json.dumps(merged["unique_domains"]),
            json.dumps(merged["tracker_domains"]),
            merged["first_flow_ts"], merged["last_flow_ts"], merged["updated_at"],
        ))
        db_conn.commit()

    logger.info(
        "[privacy_labels] %s — merged %d new flows (total %d), %d domains, %d trackers",
        mac, new_flows, merged["flow_count"],
        len(merged["unique_domains"]), len(merged["tracker_domains"]),
    )


def get_traffic_stats(mac: str) -> dict:
    """Return accumulated stats covering the entire capture history."""
    _update_accumulated_stats(mac)
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    return _load_accumulated_stats(mac, db_conn, rwlock)


def reset_traffic_stats(mac: str):
    """Wipe accumulated stats so they rebuild from scratch on next load."""
    _ensure_schema()
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    with rwlock:
        db_conn.execute("DELETE FROM privacy_stats WHERE mac_address = ?", (mac,))
        db_conn.commit()
    logger.info("[privacy_labels] Wiped privacy_stats for %s", mac)


# ──────────────────────────────────────────────────────────────────────────────
# Auto-grading (traffic-derived) — Awareness & Disclosure
# ──────────────────────────────────────────────────────────────────────────────

def auto_grade_awareness(
    stats: dict,
    collection_freq: str = "Unknown",
    granularity: str = "Unknown",
) -> tuple[str, list[str]]:
    """
    Data Awareness — traffic proxies plus declared-field supplements.

    Traffic proxies (always active):
      • Upload volume  • Domain diversity  • Flow frequency

    Manual supplements (active when form fields are filled):
      [A1] Declared collection frequency, cross-checked against traffic
      [A2] Data granularity — raw data maximises re-identification risk

    Score 0–6 maps directly to grades A–G.
    """
    score   = 0
    reasons = []

    # ── Traffic proxies ────────────────────────────────────────────────────
    # Upload volume thresholds are calibrated against typical IoT packet sizes.
    # A standard IoT control or telemetry packet is 100–1000 bytes. At one
    # packet per second continuous, that is roughly 0.5–3 MB/hour. Thresholds:
    #   < 1 MB   → idle / very low activity
    #   1–10 MB  → moderate periodic traffic
    #   10–100 MB → frequent telemetry / semi-continuous
    #   > 100 MB → continuous streaming or heavy collection
    upload_mb = stats["upload_bytes"] / 1_000_000
    if upload_mb > 100:
        score += 3
        reasons.append(f"Very high all-time upload ({upload_mb:.1f} MB) — continuous streaming/collection (+3)")
    elif upload_mb > 10:
        score += 2
        reasons.append(f"High all-time upload ({upload_mb:.1f} MB) — frequent telemetry (+2)")
    elif upload_mb > 1:
        score += 1
        reasons.append(f"Moderate all-time upload ({upload_mb:.1f} MB) — periodic traffic (+1)")
    else:
        reasons.append(f"Low all-time upload ({upload_mb:.1f} MB) — idle/low activity ✓")

    # Domain diversity thresholds:
    #   ≤ 3 distinct domains → minimal surface (functional endpoints only)
    #   4–10               → moderate surface
    #   > 10               → broad surface, increases re-identification risk
    n_domains = len(stats["unique_domains"])
    if n_domains > 10:
        score += 2
        reasons.append(f"Contacted {n_domains} distinct domains — broad communication surface (+2)")
    elif n_domains > 3:
        score += 1
        reasons.append(f"Contacted {n_domains} distinct domains — moderate surface (+1)")
    else:
        reasons.append(f"Contacted {n_domains} distinct domains — minimal surface ✓")

    if stats["flow_count"] > 500:
        score += 1
        reasons.append(f"High total flow count ({stats['flow_count']:,}) — frequent beaconing")
    elif stats["flow_count"] > 100:
        reasons.append(f"Moderate total flow count ({stats['flow_count']:,})")
    else:
        reasons.append(f"Low total flow count ({stats['flow_count']:,}) ✓")

    # ── [A1] Declared collection frequency ────────────────────────────────
    # Compute observed flow rate for cross-checking declared frequency.
    # observed_hours uses first_flow_ts and last_flow_ts stored in privacy_stats;
    # floor at 1 hour to avoid division-by-zero on very short captures.
    first_ts = stats.get("first_flow_ts", 0)
    last_ts  = stats.get("last_flow_ts",  0)
    observed_hours = max(1.0, (last_ts - first_ts) / 3600) if first_ts > 0 else 1.0
    flows_per_hour = stats["flow_count"] / observed_hours

    freq_penalties = {"Continuous": 3, "Periodic": 1, "On-demand": 0, "Unknown": 1}
    a1 = freq_penalties.get(collection_freq, 1)
    if a1 > 0:
        score += a1
        reasons.append(
            f"[A1] Declared collection frequency '{collection_freq}' (+{a1})"
        )
    else:
        reasons.append("[A1] Declared 'On-demand' collection — lowest frequency ✓")

    # Cross-check: traffic rate contradicts the declared frequency.
    #
    # Thresholds and penalties (confirmed):
    #   On-demand + > 10 flows/hour  → background polling detected (+2)
    #   Periodic  + > 60 flows/hour  → rate exceeds any reasonable periodic
    #                                   interval; behaves as continuous (+2)
    if collection_freq == "On-demand" and flows_per_hour > 10:
        score += 2
        reasons.append(
            f"[A1-X] Traffic contradicts 'On-demand' claim — "
            f"{flows_per_hour:.1f} flows/hour observed over "
            f"{observed_hours:.1f} h; expected < 10/hour for on-demand (+2)"
        )
    elif collection_freq == "Periodic" and flows_per_hour > 60:
        score += 2
        reasons.append(
            f"[A1-X] Traffic contradicts 'Periodic' claim — "
            f"{flows_per_hour:.1f} flows/hour observed; "
            f"values > 60/hour indicate continuous beaconing (+2)"
        )

    # ── [A2] Data granularity ──────────────────────────────────────────────
    gran_penalties = {
        "Raw (high detail)": 2,
        "Fine":              1,
        "Coarse":            0,
        "Anonymous":         0,  # claim unverifiable; no benefit given
        "Unknown":           1,
    }
    a2 = gran_penalties.get(granularity, 1)
    if a2 > 0:
        score += a2
        reasons.append(
            f"[A2] Data granularity '{granularity}' — "
            f"finer-grained data increases re-identification risk (+{a2})"
        )
    elif granularity == "Anonymous":
        reasons.append(
            "[A2] Data declared anonymous — claim cannot be verified from traffic; "
            "no penalty or benefit applied"
        )
    else:
        reasons.append(f"[A2] Data granularity '{granularity}' — low re-identification risk ✓")

    return NUM_TO_GRADE[min(6, score)], reasons


def auto_grade_disclosure(stats: dict) -> tuple[str, list[str]]:
    """
    Data Disclosure (traffic component) — scored from three observable proxies:
      • Remote-flow ratio (fraction of flows leaving the LAN)
      • Country diversity (jurisdictional spread of destinations)
      • Tracker-domain presence (known ad/analytics endpoints)
    The manual supplement (manual_grade_disclosure) adds further penalties
    based on form-field inputs (data types, third-party sharing, encryption).
    """
    score   = 0
    reasons = []

    remote_ratio = stats["remote_flows"] / max(1, stats["flow_count"])
    if remote_ratio > 0.9:
        score += 3
        reasons.append(f"{remote_ratio:.0%} of all flows go to remote servers")
    elif remote_ratio > 0.6:
        score += 2
        reasons.append(f"{remote_ratio:.0%} of flows are remote")
    elif remote_ratio > 0.2:
        score += 1
        reasons.append(f"{remote_ratio:.0%} of flows are remote")
    else:
        reasons.append(f"Only {remote_ratio:.0%} of flows are remote ✓")

    n_countries = len(stats["unique_countries"])
    if n_countries >= 5:
        score += 2
        reasons.append(f"Data sent to {n_countries} countries — high jurisdictional spread")
    elif n_countries >= 2:
        score += 1
        reasons.append(f"Data sent to {n_countries} countries")
    elif n_countries == 1:
        reasons.append("Data stays within 1 country ✓")
    else:
        reasons.append("No country information available")

    n_trackers = len(stats["tracker_domains"])
    if n_trackers > 1:
        score += 2
        reasons.append(
            f"{n_trackers} tracker/ad domains detected: "
            f"{', '.join(stats['tracker_domains'][:3])}{'…' if n_trackers > 3 else ''} (+2)"
        )
    elif n_trackers == 1:
        score += 1
        reasons.append(f"1 tracker/ad domain detected: {stats['tracker_domains'][0]} (+1)")
    else:
        reasons.append("No tracker domains detected ✓")

    return NUM_TO_GRADE[min(6, score)], reasons


# ──────────────────────────────────────────────────────────────────────────────
# Manual penalty-based grading — Disclosure supplement, Storage, Control
# ──────────────────────────────────────────────────────────────────────────────

def manual_grade_disclosure_supplement(
    data_types: list[str],
    third_party: list[str],
    jurisdictions: list[str],
    encryption_transit: str,
    cloud_routing: str,
    purpose: list[str],
    granularity: str,
    remote_ratio: float,
    auto_disclosure_grade: str,
) -> tuple[str, list[str]]:
    """
    Supplement the traffic-derived Disclosure grade with policy-level penalties.

    Starts from the numeric value of the auto-grade and adds:
      [B1] Sensitive data types leaving the device
      [B2] Third-party sharing breadth (amplified for sensitive data)
      [B3] Non-EU jurisdictional routing (amplified for sensitive data)
      [B4] Missing encryption in transit
      [B5] Cloud routing for local actions — +3 for "Yes", +1 for "Unknown".
           Applied unconditionally: cloud routing is a deliberate architectural
           choice that deserves its own weight independently of traffic analysis.
      [B6] Purpose of data transmission (stacked, no cap)
           Analytics: 0 (standard use), Behavioural Profiling: +2 base (×2 if sensitive),
           Marketing: +3 base (×2 if sensitive)  [Marketing > Profiling]
      [B7] Data granularity cross-effect (Raw adds +1 regardless of sensitivity)

    Returns (grade, [reason strings]).

    Reference: scoring model documented in module docstring section B.
    """
    reasons      = []
    score        = GRADE_TO_NUM.get(auto_disclosure_grade, 3)
    is_sensitive = bool(HIGH_SENSITIVITY_TYPES & set(data_types))
    sens_label   = " (sensitive data amplification)" if is_sensitive else ""
    remote_flows_exist = remote_ratio > 0

    # [B1] Sensitive data leaving the premises
    if is_sensitive and remote_flows_exist:
        score += 2
        types_str = ", ".join(HIGH_SENSITIVITY_TYPES & set(data_types))
        reasons.append(
            f"[B1] Sensitive data types ({types_str}) transmitted off-device — "
            f"elevated disclosure risk (+2)"
        )
    elif is_sensitive:
        reasons.append("[B1] Sensitive data types present but no remote flows observed ✓")
    else:
        reasons.append("[B1] No high-sensitivity data types (Medical/Audio/Video) ✓")

    # [B2] Third-party sharing
    tp_set = set(third_party)
    if {"Government", "Data brokers"} & tp_set:
        base = 3
        multiplier = 2.0 if is_sensitive else 1.0
        penalty = round(base * multiplier)
        score += penalty
        reasons.append(
            f"[B2] Data shared with Government or Data brokers — very high risk "
            f"(+{penalty}{sens_label})"
        )
    elif {"Partners", "Advertisers"} & tp_set:
        base = 2
        multiplier = 1.5 if is_sensitive else 1.0
        penalty = round(base * multiplier)
        score += penalty
        reasons.append(
            f"[B2] Data shared with Partners or Advertisers (+{penalty}{sens_label})"
        )
    elif "Cloud vendors" in tp_set and len(tp_set) == 1:
        score += 1
        reasons.append("[B2] Data shared with cloud vendor infrastructure only (+1)")
    elif "None" in tp_set or not tp_set:
        reasons.append("[B2] No third-party sharing declared ✓")
    else:
        score += 1
        reasons.append(f"[B2] Third-party sharing present: {', '.join(tp_set)} (+1)")

    # [B3] Jurisdictional routing — per-jurisdiction model
    # The first jurisdiction is free (every device must communicate somewhere).
    # EU carries no penalty even when it is an additional jurisdiction.
    # Each jurisdiction beyond the first adds:
    #   +1 for standard jurisdictions (USA, Australia, Other)
    #   +2 for high-risk jurisdictions (China, Russia)
    # Amplified ×1.5 when high-sensitivity data types are present.
    HIGH_RISK_JUR = {"China", "Russia"}
    jur_set = set(jurisdictions)
    jur_score = 0
    jur_reasons = []

    if not jur_set:
        score += 1
        reasons.append("[B3] Jurisdictions undeclared — assumed non-EU risk (+1)")
    else:
        # Sort so high-risk come first for clearer reason strings
        sorted_jurs = sorted(jur_set, key=lambda j: (0 if j in HIGH_RISK_JUR else 1, j))
        first_consumed = False
        for j in sorted_jurs:
            if not first_consumed:
                first_consumed = True
                jur_reasons.append(f"{j} (first — free)")
                continue
            base = 2 if j in HIGH_RISK_JUR else (0 if j == "EU" else 1)
            if base > 0:
                multiplier = 1.5 if is_sensitive else 1.0
                p = round(base * multiplier)
                jur_score += p
                jur_reasons.append(
                    f"{j} (+{p}{' ×1.5 sensitive' if is_sensitive and base > 0 else ''})"
                )
            else:
                jur_reasons.append(f"{j} (+0 EU extra)")

        if jur_score > 0:
            score += jur_score
            reasons.append(
                f"[B3] Jurisdictional routing: {', '.join(jur_reasons)} — total +{jur_score}"
            )
        else:
            reasons.append(
                f"[B3] Jurisdictional routing: {', '.join(jur_reasons)} — no penalty ✓"
            )

    # [B4] Encryption in transit
    enc_penalties = {"Yes": 0, "Partially": 1, "No": 3, "Unknown": 1}
    enc_penalty = enc_penalties.get(encryption_transit, 1)
    if enc_penalty > 0:
        score += enc_penalty
        reasons.append(
            f"[B4] Encryption in transit: '{encryption_transit}' — "
            f"data potentially readable in transit (+{enc_penalty})"
        )
    else:
        reasons.append("[B4] Data encrypted in transit ✓")

    # [B5] Cloud routing for local actions
    # This is the core architectural privacy concern described in
    # Ticu-Jianu & Boja (2025): commands that could remain on the local network
    # are instead routed through cloud infrastructure, creating persistent
    # observation points controlled by third parties. This penalty is applied
    # unconditionally — cloud routing is a deliberate architectural choice
    # that deserves its own weight independently of what traffic analysis shows.
    cloud_routing_penalties = {"Yes": 1, "Unknown": 1, "No": 0}
    b5 = cloud_routing_penalties.get(cloud_routing, 1)
    if b5 > 0:
        score += b5
        reasons.append(
            f"[B5] Cloud routing for local actions: '{cloud_routing}' — "
            f"local commands generate persistent remote observation points (+{b5})"
        )
    else:
        reasons.append("[B5] Local actions handled locally — no unnecessary cloud routing ✓")

    # [B6] Purpose of data transmission (stacked, no cap)
    # Weights: Marketing > Behavioural Profiling > Analytics, reflecting the
    # principle that monetisation of user data for advertising is a more severe
    # privacy violation than internal profiling, which is in turn worse than
    # aggregate analytics. Both are amplified ×2 for sensitive data types.
    purpose_set     = set(purpose)
    purpose_score   = 0
    purpose_reasons = []

    if "Unknown" in purpose_set:
        purpose_score += 1
        purpose_reasons.append("Unknown purpose (+1)")

    if "Analytics" in purpose_set:
        reasons.append("Analytics (+0 — standard and often necessary use ✓)")

    if "Behavioural Profiling" in purpose_set:
        base = 2
        multiplier = 2.0 if is_sensitive else 1.0
        p = round(base * multiplier)
        purpose_score += p
        purpose_reasons.append(f"Behavioural Profiling (+{p}{sens_label})")

    if "Marketing" in purpose_set:
        base = 3
        multiplier = 2.0 if is_sensitive else 1.0
        p = round(base * multiplier)
        purpose_score += p
        purpose_reasons.append(f"Marketing (+{p}{sens_label})")

    if purpose_score > 0:
        score += purpose_score
        reasons.append(
            f"[B6] Non-functional data purposes: "
            f"{'; '.join(purpose_reasons)} — total +{purpose_score}"
        )
    elif "Functional" in purpose_set:
        reasons.append("[B6] Data used for functional purposes only ✓")
    else:
        reasons.append("[B6] No data purposes declared ✓")

    # [B7] Granularity cross-effect on Disclosure
    if granularity == "Raw (high detail)":
        score += 1
        reasons.append(
            "[B7] Raw-granularity data transmitted remotely — "
            "maximises re-identification risk at the receiver end (+1)"
        )
    else:
        reasons.append(f"[B7] Granularity '{granularity}' — no additional Disclosure penalty ✓")

    return _penalty_to_grade(score), reasons


def manual_grade_storage(
    data_types: list[str],
    local_storage: str,
    remote_storage: str,
    retention: str,
    stored_exposure: str,
    storage_jurisdiction: list[str],
) -> tuple[str, list[str]]:
    """
    Data Storage — full penalty-based grade from policy-level fields.

    Penalties accumulate from:
      [C1] Local-only storage signal
      [C2] Remote/cloud storage (amplified for sensitive data)
      [C3] Retention duration
      [C4] Stored data exposure level
      [C5] Storage jurisdiction (amplified for sensitive data)

    Returns (grade, [reason strings]).

    Reference: scoring model documented in module docstring section C.
    """
    reasons  = []
    score    = 0
    is_sensitive = bool(HIGH_SENSITIVITY_TYPES & set(data_types))
    sensitivity_label = " (sensitive data ×2)" if is_sensitive else ""

    # [C1] Local-only storage
    # A penalty is only applied when sensitive data is stored locally, because
    # physical access to the device would expose high-risk personal data.
    # Non-sensitive local-only storage is treated as acceptable.
    if local_storage == "Yes" and remote_storage == "No":
        if is_sensitive:
            score += 1
            reasons.append(
                "[C1] Sensitive data stored locally only — physical access risk (+1)"
            )
        else:
            reasons.append(
                "[C1] Data stored locally only — no remote exposure; "
                "no penalty for non-sensitive data ✓"
            )
    elif local_storage == "No" and remote_storage in ("No", "Unknown"):
        reasons.append("[C1] No local storage declared ✓")
    else:
        reasons.append("[C1] Mixed or undetermined local storage arrangement")

    # [C2] Remote / cloud storage
    # Amplified ×2 (not ×1.5) when sensitive data types are present, reflecting
    # that cloud storage of Medical/Audio/Video/Location data creates a
    # significantly larger attack surface than non-sensitive telemetry.
    remote_penalties = {"No": 0, "Unknown": 1, "Partially": 2, "Yes": 3}
    base_c2 = remote_penalties.get(remote_storage, 1)
    if base_c2 > 0:
        multiplier = 2.0 if is_sensitive else 1.0
        penalty = round(base_c2 * multiplier)
        score += penalty
        label = {
            1: "Unknown cloud storage — assumed remote risk",
            2: "Partial cloud storage present",
            3: "Cloud-primary storage",
        }.get(base_c2, "Remote storage present")
        reasons.append(
            f"[C2] {label}: remote_storage='{remote_storage}' "
            f"(+{penalty}{sensitivity_label})"
        )
    else:
        reasons.append("[C2] No remote / cloud storage declared ✓")

    # [C3] Retention duration
    # Steps are calibrated to meaningful privacy risk windows:
    #   Session     → data is transient; no persistence risk
    #   30 days     → short-term operational logs
    #   6 months    → medium-term; increases re-identification window
    #   1 year      → long-term; significant profiling risk
    #   3 years     → very long-term; high historical re-identification risk
    #   10+ years   → near-indefinite; maximum re-identification risk
    #   Undisclosed → assumed risky
    retention_map = {
        "Session only":    0,
        "Up to 30 days":   1,
        "Up to 6 months":  2,
        "Up to 1 year":    3,
        "Up to 3 years":   4,
        "10+ years":       5,
        "Undisclosed":     2,
    }
    ret_penalty = retention_map.get(retention, 2)
    if ret_penalty > 0:
        score += ret_penalty
        reasons.append(
            f"[C3] Retention duration '{retention}' — "
            f"longer retention increases re-identification risk (+{ret_penalty})"
        )
    else:
        reasons.append("[C3] Session-only retention — data not persisted ✓")

    # [C4] Stored data exposure
    # Public exposure after X years: +1 for non-sensitive data (data will
    # eventually become stale), +10 for sensitive data (Medical/Audio/Video/
    # Location becoming publicly accessible is a severe and irreversible risk).
    if stored_exposure == "Publicly accessible after X years":
        penalty = 10 if is_sensitive else 1
        score += penalty
        reasons.append(
            f"[C4] Data becomes publicly accessible after X years — "
            f"{'SEVERE: sensitive data permanently exposed' if is_sensitive else 'low risk for non-sensitive data'} "
            f"(+{penalty})"
        )
    elif stored_exposure == "Unknown":
        score += 1
        reasons.append("[C4] Stored exposure policy unknown (+1)")
    else:
        reasons.append(f"[C4] Stored exposure: {stored_exposure} ✓")

    # [C5] Storage jurisdiction — per-jurisdiction model (mirrors B3)
    # The first jurisdiction is free. Each additional jurisdiction adds:
    #   +1 for standard jurisdictions
    #   +2 for high-risk jurisdictions (China, Russia)
    # EU extras are also +0 (EU data protection is equivalent regardless of
    # which EU member state hosts the data).
    # Amplified ×1.5 for sensitive data types.
    HIGH_RISK_STOR = {"China", "Russia"}
    stor_jur_set = set(storage_jurisdiction)
    stor_score = 0
    stor_reasons = []

    if not stor_jur_set or stor_jur_set == {"Undisclosed"}:
        score += 2
        reasons.append("[C5] Storage jurisdiction undisclosed — assumed non-EU risk (+2)")
    else:
        sorted_jurs = sorted(
            [j for j in stor_jur_set if j != "Undisclosed"],
            key=lambda j: (0 if j in HIGH_RISK_STOR else 1, j)
        )
        first_consumed = False
        for j in sorted_jurs:
            if not first_consumed:
                first_consumed = True
                stor_reasons.append(f"{j} (first — free)")
                continue
            base = 2 if j in HIGH_RISK_STOR else (0 if j == "EU" else 1)
            if base > 0:
                multiplier = 1.5 if is_sensitive else 1.0
                p = round(base * multiplier)
                stor_score += p
                stor_reasons.append(
                    f"{j} (+{p}{' ×1.5 sensitive' if is_sensitive and base > 0 else ''})"
                )
            else:
                stor_reasons.append(f"{j} (+0 EU extra)")

        if stor_score > 0:
            score += stor_score
            reasons.append(
                f"[C5] Storage jurisdiction: {', '.join(stor_reasons)} — total +{stor_score}"
            )
        else:
            reasons.append(
                f"[C5] Storage jurisdiction: {', '.join(stor_reasons)} — no penalty ✓"
            )

    return _penalty_to_grade(score), reasons


def manual_grade_control(
    data_types: list[str],
    remote_storage: str,
    access_ctrl: str,
    user_access_data: str,
    user_stop_transfer: str,
    user_delete: str,
    transparency_reports: str,
    legal_commitments: list[str],
    certifications: list[str],
) -> tuple[str, list[str]]:
    """
    Control & Transparency — full penalty-based grade.

    Penalties accumulate from:
      [D0] Access customisation (collection-level user control)
      [D1] User access to stored data
      [D2] User ability to stop data transfers
      [D3] User ability to delete personal data (N/A when no remote storage)
      [D4] Transparency report publication
      [D5] Legal commitments (bonuses, reduce penalty)
      [D6] Certifications / audits (bonuses, stacked with D5, cap −6 combined)
      [D6-extra] No certification + cloud storage present → +1

    Returns (grade, [reason strings]).

    Reference: scoring model documented in module docstring section D.
    """
    reasons = []
    score   = 0

    # Sensitive data types amplify all D0–D4 penalties by ×1.5.
    # When the user cannot access, stop, or delete sensitive personal data
    # (Medical, Audio, Video, Location), the privacy harm is proportionally
    # greater than for non-sensitive telemetry.
    is_sensitive = bool(HIGH_SENSITIVITY_TYPES & set(data_types))
    sens_mult    = 1.5 if is_sensitive else 1.0
    sens_note    = " (×1.5 sensitive data)" if is_sensitive else ""

    def _penalise(raw: int) -> int:
        """Apply sensitive-data multiplier and round."""
        return round(raw * sens_mult)

    # [D0] Access customisation — does the user control what gets collected?
    access_map = {
        "Granular permissions": 0,
        "Monolithic opt-out":   1,
        "No choice":            3,
        "Unknown":              2,
    }
    d0_raw = access_map.get(access_ctrl, 2)
    d0 = _penalise(d0_raw)
    if d0 > 0:
        reasons.append(
            f"[D0] Access customisation '{access_ctrl}' — "
            f"{'user has no granular control over collection' if d0_raw >= 3 else 'limited collection control'} "
            f"(+{d0}{sens_note})"
        )
        score += d0
    else:
        reasons.append("[D0] Granular collection permissions available to user ✓")

    # [D1] User access to stored data
    access_map_d1 = {"Yes": 0, "Partially": 1, "Unknown": 2, "No": 3}
    d1_raw = access_map_d1.get(user_access_data, 2)
    d1 = _penalise(d1_raw)
    if d1 > 0:
        score += d1
        reasons.append(
            f"[D1] User access to stored data: '{user_access_data}' — "
            f"limited verifiability of data holdings (+{d1}{sens_note})"
        )
    else:
        reasons.append("[D1] User has full access to stored data ✓")

    # [D2] User can stop data transfers
    stop_map = {"Yes": 0, "Partially": 1, "Unknown": 2, "No": 3}
    d2_raw = stop_map.get(user_stop_transfer, 2)
    d2 = _penalise(d2_raw)
    if d2 > 0:
        score += d2
        reasons.append(
            f"[D2] User cannot stop data transfers ('{user_stop_transfer}') — "
            f"no meaningful consent mechanism (+{d2}{sens_note})"
        )
    else:
        reasons.append("[D2] User can stop data transfers at will ✓")

    # [D3] User can delete personal data
    # Disabled in the UI (auto "Yes") when no remote storage exists.
    no_remote_storage = remote_storage == "No"
    if no_remote_storage:
        reasons.append(
            "[D3] No remote storage — deletion right not applicable "
            "(local data removed by resetting device) ✓"
        )
    else:
        delete_map = {"Yes": 0, "Partially": 1, "Unknown": 2, "No": 3}
        d3_raw = delete_map.get(user_delete, 2)
        d3 = _penalise(d3_raw)
        if d3 > 0:
            score += d3
            reasons.append(
                f"[D3] User cannot delete personal data from remote storage "
                f"('{user_delete}') — likely violates GDPR Art. 17 (+{d3}{sens_note})"
            )
        else:
            reasons.append("[D3] User can delete personal data from remote storage ✓")

    # [D4] Transparency reports
    transp_map = {"Yes": 0, "No": 2, "Unknown": 1}
    d4_raw = transp_map.get(transparency_reports, 1)
    d4 = _penalise(d4_raw)
    if d4 > 0:
        score += d4
        reasons.append(
            f"[D4] Transparency reports: '{transparency_reports}' — "
            f"reduced accountability (+{d4}{sens_note})"
        )
    else:
        reasons.append("[D4] Transparency reports published ✓")

    # [D5] Legal commitments (bonuses)
    legal_bonus_map = {
        "GDPR":                3,
        "CCPA":                1,
        "PIPA":                1,
        "FCC Cyber Trust Mark": 1,
        "Singapore CLS":       1,
        "NIST IR 8425":        1,
    }
    legal_bonus = sum(
        legal_bonus_map.get(c, 0) for c in legal_commitments if c != "None"
    )

    # [D6] Certifications / audits (bonuses)
    # ISO/IEC 27701 is rated at −2 (not −3): while it is the privacy-specific
    # management standard, it is a self-assessed framework; its weight is
    # intentionally kept below GDPR, which carries legal enforceability.
    cert_bonus_map = {
        "ISO/IEC 27701":   2,
        "ISO 27001":       1,
        "ETSI EN 303 645": 1,
        "SOC 2":           1,
    }
    cert_bonus = sum(
        cert_bonus_map.get(c, 0) for c in certifications if c != "None"
    )

    # [D6-extra] No certification + cloud storage present
    has_cloud = remote_storage in ("Yes", "Partially")
    has_cert  = any(c != "None" for c in certifications)
    if has_cloud and not has_cert:
        score += 1
        reasons.append(
            "[D6-extra] No independent certification present despite cloud storage — "
            "unaudited data handling (+1)"
        )

    # Apply combined bonus (capped at −6)
    total_bonus = min(legal_bonus + cert_bonus, 6)
    if total_bonus > 0:
        score = max(0, score - total_bonus)
        active_legal = [c for c in legal_commitments if c != "None"]
        active_certs = [c for c in certifications  if c != "None"]
        bonus_parts  = []
        if active_legal:
            bonus_parts.append(f"legal: {', '.join(active_legal)} (−{legal_bonus})")
        if active_certs:
            bonus_parts.append(f"certs: {', '.join(active_certs)} (−{cert_bonus})")
        reasons.append(
            f"[D5/D6] Accountability bonuses — {'; '.join(bonus_parts)} "
            f"— total −{total_bonus} (combined cap −6) ✓"
        )
    else:
        reasons.append(
            "[D5/D6] No legal commitments or certifications declared — "
            "no accountability bonus"
        )

    return _penalty_to_grade(score), reasons


def compute_auto_grades(
    stats: dict,
    collection_freq: str = "Unknown",
    granularity: str = "Unknown",
) -> dict:
    ag, ar = auto_grade_awareness(stats, collection_freq=collection_freq, granularity=granularity)
    dg, dr = auto_grade_disclosure(stats)
    return dict(
        awareness_grade=ag,  awareness_reasons=ar,
        disclosure_grade=dg, disclosure_reasons=dr,
    )


def compute_manual_grades(
    stats: dict,
    data_types: list[str],
    collection_freq: str,
    granularity: str,
    access_ctrl: str,
    purpose: list[str],
    third_party: list[str],
    jurisdictions: list[str],
    cloud_routing: str,
    encryption_transit: str,
    local_storage: str,
    remote_storage: str,
    retention: str,
    stored_exposure: str,
    storage_jurisdiction: list[str],
    user_access_data: str,
    user_stop_transfer: str,
    user_delete: str,
    transparency_reports: str,
    legal_commitments: list[str],
    certifications: list[str],
    auto_disclosure_grade: str,
) -> dict:
    """
    Compute live penalty-based grades for all four dimensions.
    Awareness uses both traffic stats and declared fields.
    Disclosure supplements the auto-grade with policy fields.
    Storage and Control are fully penalty-scored from form fields.
    Called on every widget interaction for live label updates.
    """
    ag, ar = auto_grade_awareness(
        stats,
        collection_freq=collection_freq,
        granularity=granularity,
    )
    dg_sup, dr_sup = manual_grade_disclosure_supplement(
        data_types=data_types,
        third_party=third_party,
        jurisdictions=jurisdictions,
        encryption_transit=encryption_transit,
        cloud_routing=cloud_routing,
        purpose=purpose,
        granularity=granularity,
        remote_ratio=stats["remote_flows"] / max(1, stats["flow_count"]),
        auto_disclosure_grade=auto_disclosure_grade,
    )
    sg, sr = manual_grade_storage(
        data_types=data_types,
        local_storage=local_storage,
        remote_storage=remote_storage,
        retention=retention,
        stored_exposure=stored_exposure,
        storage_jurisdiction=storage_jurisdiction,
    )
    cg, cr = manual_grade_control(
        data_types=data_types,
        remote_storage=remote_storage,
        access_ctrl=access_ctrl,
        user_access_data=user_access_data,
        user_stop_transfer=user_stop_transfer,
        user_delete=user_delete,
        transparency_reports=transparency_reports,
        legal_commitments=legal_commitments,
        certifications=certifications,
    )
    return dict(
        awareness_grade=ag,                 awareness_reasons=ar,
        disclosure_supplement_grade=dg_sup, disclosure_supplement_reasons=dr_sup,
        storage_grade=sg,                   storage_reasons=sr,
        control_grade=cg,                   control_reasons=cr,
    )


# ──────────────────────────────────────────────────────────────────────────────
# UI helpers
# ──────────────────────────────────────────────────────────────────────────────

def _reasons_expander(title: str, reasons: list[str], grade: str, icon: str = "ℹ️"):
    with st.expander(f"{icon} Why {grade}? — {title}"):
        for r in reasons:
            st.markdown(f"- {r}")


def _manual_note():
    st.info(
        "**This dimension is scored from the form fields below.** "
        "The grade updates dynamically as you fill in details. "
        "Unsaved changes are reflected immediately in the Label Preview tab.",
        icon="📋",
    )


# ──────────────────────────────────────────────────────────────────────────────
# Dashboard
# ──────────────────────────────────────────────────────────────────────────────

def _render_dashboard(devices: list[dict]):
    st.caption(
        "Grades reflect the **entire capture history**. "
        "Storage and Control are penalty-scored from saved assessment fields. "
        "✏️ = saved assessment &nbsp; 🤖 = traffic-only &nbsp; ⚠️ = overall D or worse."
    )

    header_cols = st.columns([2.5, 1, 1, 1, 1, 1.2])
    for col, h in zip(header_cols, ["Device", "Awareness", "Disclosure", "Storage", "Control", "Overall"]):
        col.markdown(f"**{h}**")
    st.divider()

    for d in devices:
        mac   = d["mac_address"]
        name  = common.get_device_custom_name(mac)
        stats = get_traffic_stats(mac)
        auto  = compute_auto_grades(stats)
        saved = load_assessment(mac)

        ag = saved.get("awareness_grade") or auto["awareness_grade"]

        if saved:
            manual = compute_manual_grades(
                stats=stats,
                data_types=saved.get("data_types", []),
                collection_freq=saved.get("collection_freq", "Unknown"),
                granularity=saved.get("granularity", "Unknown"),
                access_ctrl=saved.get("access_ctrl", "Unknown"),
                purpose=saved.get("purpose", []),
                third_party=saved.get("third_party", []),
                jurisdictions=saved.get("jurisdictions", []),
                cloud_routing=saved.get("cloud_routing", "Unknown"),
                encryption_transit=saved.get("encryption_transit", "Unknown"),
                local_storage=saved.get("local_storage", "Unknown"),
                remote_storage=saved.get("remote_storage", "Unknown"),
                retention=saved.get("retention", "Undisclosed"),
                stored_exposure=saved.get("stored_exposure", "Unknown"),
                storage_jurisdiction=saved.get("storage_jurisdiction", ["Undisclosed"]),
                user_access_data=saved.get("user_access_data", "Unknown"),
                user_stop_transfer=saved.get("user_stop_transfer", "Unknown"),
                user_delete=saved.get("user_delete", "Unknown"),
                transparency_reports=saved.get("transparency_reports", "Unknown"),
                legal_commitments=saved.get("legal_commitments", ["None"]),
                certifications=saved.get("certifications", ["None"]),
                auto_disclosure_grade=auto["disclosure_grade"],
            )
            ag      = manual["awareness_grade"]
            dg      = manual["disclosure_supplement_grade"]
            sg      = manual["storage_grade"]
            cg      = manual["control_grade"]
        else:
            ag = saved.get("awareness_grade") or auto["awareness_grade"]
            dg = auto["disclosure_grade"]
            sg = cg = DEFAULT_MANUAL_GRADE

        overall = avg_grade(ag, dg, sg, cg)
        warn    = " ⚠️" if overall in ("D", "E", "F", "G") else ""
        source  = " ✏️" if saved else " 🤖"
        updated = (
            time.strftime("%Y-%m-%d %H:%M", time.localtime(stats["updated_at"]))
            if stats["updated_at"] else "never"
        )

        row_cols = st.columns([2.5, 1, 1, 1, 1, 1.2])
        row_cols[0].markdown(
            f"**{name}**{warn}{source}  \n"
            f"`{mac}` &nbsp; `{d['ip_address']}`  \n"
            f"<span style='font-size:11px;color:grey;'>"
            f"{stats['flow_count']:,} flows · {stats['upload_bytes']/1e6:.1f} MB ↑ · "
            f"last updated {updated}</span>",
            unsafe_allow_html=True,
        )
        for col, g in zip(row_cols[1:], [ag, dg, sg, cg, overall]):
            col.markdown(grade_badge(g, 22), unsafe_allow_html=True)
        st.divider()


# ──────────────────────────────────────────────────────────────────────────────
# Label editor
# ──────────────────────────────────────────────────────────────────────────────

def _render_label_editor(device: dict):
    mac  = device["mac_address"]
    name = common.get_device_custom_name(mac)

    stats      = get_traffic_stats(mac)
    auto       = compute_auto_grades(stats)
    assessment = load_assessment(mac)

    st.markdown(f"### 🏷️ Privacy Label — *{name}*")

    tab_assess, tab_label, tab_traffic = st.tabs(
        ["📝 Assessment & Grading", "🔖 Label Preview", "📡 Observed Traffic"]
    )

    # ── Tab 1 · Assessment ───────────────────────────────────────────────────
    with tab_assess:
        c1, c2 = st.columns(2)

        # ── A · Data Awareness (auto) ──────────────────────────────────────
        with c1:
            st.markdown("#### 🔍 A. Data Awareness")
            st.caption("How much data is the device collecting and transmitting?")
            st.success("Auto-graded from observed network traffic.", icon="🤖")
            _reasons_expander(
                "Awareness", auto["awareness_reasons"], auto["awareness_grade"], "🔍"
            )
            awareness_grade = st.select_slider(
                f"Awareness Grade  *(auto: {auto['awareness_grade']})*",
                options=GRADES,
                value=assessment.get("awareness_grade") or auto["awareness_grade"],
                key=f"ag_{mac}",
            )
            st.markdown("---")
            st.caption("Context fields (feed into Disclosure and Storage scores below):")

            data_types = st.multiselect(
                "Data types collected",
                ["Audio", "Video", "Medical", "Location", "Environmental",
                 "Behavioural", "Network", "Unknown"],
                default=assessment.get("data_types", ["Network"]),
                key=f"dt_{mac}",
                help="Medical, Audio, and Video are treated as high-sensitivity — "
                     "they amplify penalties in Disclosure and Storage.",
            )
            collection_freq = st.selectbox(
                "Collection frequency",
                ["Continuous", "Periodic", "On-demand", "Unknown"],
                index=["Continuous", "Periodic", "On-demand", "Unknown"].index(
                    assessment.get("collection_freq", "Unknown")
                ),
                key=f"freq_{mac}",
            )
            granularity = st.selectbox(
                "Data granularity",
                ["Raw (high detail)", "Fine", "Coarse", "Anonymous", "Unknown"],
                index=["Raw (high detail)", "Fine", "Coarse", "Anonymous", "Unknown"].index(
                    assessment.get("granularity", "Unknown")
                ),
                key=f"gran_{mac}",
            )
            access_ctrl = st.selectbox(
                "Access customisation",
                ["Granular permissions", "Monolithic opt-out", "No choice", "Unknown"],
                index=["Granular permissions", "Monolithic opt-out", "No choice", "Unknown"].index(
                    assessment.get("access_ctrl", "Unknown")
                ),
                key=f"access_{mac}",
            )

        # ── B · Data Disclosure (auto + manual supplement) ────────────────
        with c2:
            st.markdown("#### 📤 B. Data Disclosure")
            st.caption("Where does the data go? Grades update as you fill in fields.")
            st.success(
                "Base grade from traffic. Manual fields below add penalty on top.",
                icon="🤖",
            )
            _reasons_expander(
                "Disclosure (traffic)", auto["disclosure_reasons"],
                auto["disclosure_grade"], "📤"
            )
            st.caption("Optional context (affects computed grade):")

            purpose = st.multiselect(
                "Purpose of transmitted data",
                ["Functional", "Analytics", "Behavioural Profiling", "Marketing", "Unknown"],
                default=assessment.get("purpose", ["Functional"]),
                key=f"purpose_{mac}",
            )
            third_party = st.multiselect(
                "Third-party sharing",
                ["Cloud vendors", "Partners", "Advertisers", "Government", "Data brokers", "None"],
                default=assessment.get("third_party", ["Cloud vendors"]),
                key=f"tp_{mac}",
                help="Government and Data broker sharing trigger the highest penalties, "
                     "especially for sensitive data types.",
            )
            jurisdictions = st.multiselect(
                "Jurisdictional data routing",
                ["EU", "USA", "China", "Russia", "Australia", "Other"],
                default=assessment.get("jurisdictions", []),
                key=f"jur_{mac}",
                help="Routing outside the EU triggers penalties. China and Russia "
                     "routes score highest, amplified for sensitive data types.",
            )
            cloud_routing = st.selectbox(
                "Cloud routing for local actions",
                ["Yes", "No", "Unknown"],
                index=["Yes", "No", "Unknown"].index(
                    assessment.get(
                        "cloud_routing",
                        "Yes" if stats["remote_flows"] > 0 else "Unknown",
                    )
                ),
                key=f"cloud_{mac}",
            )
            encryption_transit = st.selectbox(
                "Data encryption in transit",
                ["Yes", "Partially", "No", "Unknown"],
                index=["Yes", "Partially", "No", "Unknown"].index(
                    assessment.get("encryption_transit", "Unknown")
                ),
                key=f"enc_{mac}",
                help="Unencrypted transit triggers a +3 penalty. Partially → +1.",
            )

        c3, c4 = st.columns(2)

        # ── C · Data Storage (fully manual, penalty-based) ─────────────────
        with c3:
            st.markdown("#### 🗄️ C. Data Storage")
            st.caption("Grade is computed live from the fields below.")
            _manual_note()
            st.caption("Fill in after reviewing the vendor's privacy policy:")

            local_storage = st.selectbox(
                "Local storage",
                ["Yes", "Partially", "No", "Unknown"],
                index=["Yes", "Partially", "No", "Unknown"].index(
                    assessment.get("local_storage", "Unknown")
                ),
                key=f"ls_{mac}",
            )
            remote_storage = st.selectbox(
                "Remote / cloud storage",
                ["Yes", "Partially", "No", "Unknown"],
                index=["Yes", "Partially", "No", "Unknown"].index(
                    assessment.get("remote_storage", "Unknown")
                ),
                key=f"rs_{mac}",
                help="Cloud storage triggers penalties amplified by sensitive data types.",
            )
            retention = st.selectbox(
                "Data retention duration",
                ["Session only", "Up to 30 days", "Up to 6 months",
                 "Up to 1 year", "Up to 3 years", "10+ years", "Undisclosed"],
                index=[
                    "Session only", "Up to 30 days", "Up to 6 months",
                    "Up to 1 year", "Up to 3 years", "10+ years", "Undisclosed",
                ].index(assessment.get("retention", "Undisclosed")),
                key=f"ret_{mac}",
                help="Longer retention increases re-identification risk. Sensitive data becoming public is scored +10.",
            )
            storage_jurisdiction = st.multiselect(
                "Jurisdiction of storage",
                ["EU", "USA", "China", "Russia", "Australia", "Undisclosed"],
                default=assessment.get("storage_jurisdiction", ["Undisclosed"]),
                key=f"sj_{mac}",
                help="Non-EU storage triggers penalties, amplified for sensitive data.",
            )
            stored_exposure = st.selectbox(
                "Stored data exposure",
                ["Encrypted at rest", "Anonymised",
                 "Publicly accessible after X years", "Unknown"],
                index=[
                    "Encrypted at rest", "Anonymised",
                    "Publicly accessible after X years", "Unknown",
                ].index(assessment.get("stored_exposure", "Unknown")),
                key=f"sexp_{mac}",
                help="Public exposure after X years triggers a +3 penalty, "
                     "plus +2 for sensitive data types.",
            )

        # ── D · Control & Transparency (fully manual, penalty-based) ───────
        with c4:
            st.markdown("#### 🔒 D. Control & Transparency")
            st.caption("Grade is computed live from the fields below.")
            _manual_note()
            st.caption("Fill in after reviewing vendor documentation / GDPR commitments:")

            user_access_data = st.selectbox(
                "User access to stored data",
                ["Yes", "Partially", "No", "Unknown"],
                index=["Yes", "Partially", "No", "Unknown"].index(
                    assessment.get("user_access_data", "Unknown")
                ),
                key=f"uad_{mac}",
                help="'No' or 'Unknown' trigger significant penalties.",
            )
            user_stop_transfer = st.selectbox(
                "User can stop data transfers",
                ["Yes", "Partially", "No", "Unknown"],
                index=["Yes", "Partially", "No", "Unknown"].index(
                    assessment.get("user_stop_transfer", "Unknown")
                ),
                key=f"ust_{mac}",
                help="No ability to stop transfers means the user has no meaningful "
                     "consent mechanism. Triggers +3 penalty.",
            )

            # Delete right is only applicable when remote storage exists.
            # When there is no remote storage, deletion is handled by
            # removing/resetting the device (treated as "Yes" automatically).
            no_remote_storage = remote_storage == "No"
            if no_remote_storage:
                st.selectbox(
                    "User can delete personal data",
                    ["N/A — no remote storage (auto: Yes)"],
                    key=f"udel_{mac}",
                    disabled=True,
                    help="No remote storage means local data can be wiped by "
                         "resetting the device. This field is not applicable.",
                )
                user_delete = "Yes"  # treated as capable of deletion
            else:
                user_delete = st.selectbox(
                    "User can delete personal data",
                    ["Yes", "Partially", "No", "Unknown"],
                    index=["Yes", "Partially", "No", "Unknown"].index(
                        assessment.get("user_delete", "Unknown")
                    ),
                    key=f"udel_{mac}",
                    help="Inability to delete remote personal data likely violates "
                         "GDPR Art. 17 (right to erasure). Triggers +3 penalty.",
                )

            transparency_reports = st.selectbox(
                "Transparency reports published",
                ["Yes", "No", "Unknown"],
                index=["Yes", "No", "Unknown"].index(
                    assessment.get("transparency_reports", "Unknown")
                ),
                key=f"tr_{mac}",
                help="Absence of transparency reports reduces accountability score (+2).",
            )
            certifications = st.multiselect(
                "Certifications / audits",
                ["ISO/IEC 27701", "ISO 27001", "ETSI EN 303 645", "SOC 2", "None"],
                default=assessment.get("certifications", ["None"]),
                key=f"cert_{mac}",
            )
            legal_commitments = st.multiselect(
                "Legal commitments",
                ["GDPR", "CCPA", "PIPA", "FCC Cyber Trust Mark",
                 "Singapore CLS", "NIST IR 8425", "None"],
                default=assessment.get("legal_commitments", ["None"]),
                key=f"legal_{mac}",
                help="Legal commitments reduce the Control penalty score. "
                     "GDPR provides the largest reduction (−3).",
            )

        notes = st.text_area(
            "Additional notes",
            value=assessment.get("notes", ""),
            key=f"notes_{mac}",
            placeholder="e.g. Tuya cloud, AWS eu-central-1, MQTT over TLS…",
        )

        # ── Live grade preview inside the Assessment tab ───────────────────
        manual = compute_manual_grades(
            stats=stats,
            data_types=data_types,
            collection_freq=collection_freq,
            granularity=granularity,
            access_ctrl=access_ctrl,
            purpose=purpose,
            third_party=third_party,
            jurisdictions=jurisdictions,
            cloud_routing=cloud_routing,
            encryption_transit=encryption_transit,
            local_storage=local_storage,
            remote_storage=remote_storage,
            retention=retention,
            stored_exposure=stored_exposure,
            storage_jurisdiction=storage_jurisdiction,
            user_access_data=user_access_data,
            user_stop_transfer=user_stop_transfer,
            user_delete=user_delete,
            transparency_reports=transparency_reports,
            legal_commitments=legal_commitments,
            certifications=certifications,
            auto_disclosure_grade=auto["disclosure_grade"],
        )

        ag_live      = manual["awareness_grade"]
        dg_live      = manual["disclosure_supplement_grade"]
        sg_live      = manual["storage_grade"]
        cg_live      = manual["control_grade"]
        overall_live = avg_grade(ag_live, dg_live, sg_live, cg_live)

        st.markdown("---")
        st.markdown("**Live grade preview** *(unsaved)*")
        prev_cols = st.columns(5)
        for col, label, g in zip(
            prev_cols,
            ["Awareness", "Disclosure", "Storage", "Control", "Overall"],
            [ag_live, dg_live, sg_live, cg_live, overall_live],
        ):
            col.markdown(f"<div style='text-align:center'><div style='font-size:11px;"
                         f"color:grey'>{label}</div>{grade_badge(g, 28)}</div>",
                         unsafe_allow_html=True)

        _reasons_expander(
            "Disclosure (manual supplement)",
            manual["disclosure_supplement_reasons"], dg_live, "📤"
        )
        _reasons_expander("Storage", manual["storage_reasons"], sg_live, "🗄️")
        _reasons_expander("Control & Transparency", manual["control_reasons"], cg_live, "🔒")

        col_save, col_reset = st.columns([3, 1])
        with col_save:
            if st.button("💾  Save Assessment", key=f"save_{mac}", type="primary"):
                save_assessment(mac, dict(
                    awareness_grade=awareness_grade,
                    data_types=data_types,
                    collection_freq=collection_freq,
                    granularity=granularity,
                    access_ctrl=access_ctrl,
                    purpose=purpose,
                    third_party=third_party,
                    jurisdictions=jurisdictions,
                    cloud_routing=cloud_routing,
                    encryption_transit=encryption_transit,
                    local_storage=local_storage,
                    remote_storage=remote_storage,
                    retention=retention,
                    storage_jurisdiction=storage_jurisdiction,
                    stored_exposure=stored_exposure,
                    user_access_data=user_access_data,
                    user_stop_transfer=user_stop_transfer,
                    user_delete=user_delete,
                    transparency_reports=transparency_reports,
                    certifications=certifications,
                    legal_commitments=legal_commitments,
                    notes=notes,
                    saved_at=time.time(),
                ))
                common.get_device_custom_name.cache_clear()
                st.success("Assessment saved!", icon="✅")
                st.rerun()

        with col_reset:
            if st.button(
                "🔄 Reset traffic stats", key=f"reset_{mac}",
                help="Wipe accumulated traffic stats; rebuild from all stored flows on next load",
            ):
                reset_traffic_stats(mac)
                st.success("Stats reset — reload to rebuild.", icon="✅")
                st.rerun()

    # ── Tab 2 · Label Preview ────────────────────────────────────────────────
    with tab_label:
        saved = load_assessment(mac)

        ag = saved.get("awareness_grade") or auto["awareness_grade"]

        if saved:
            manual = compute_manual_grades(
                stats=stats,
                data_types=saved.get("data_types", []),
                collection_freq=saved.get("collection_freq", "Unknown"),
                granularity=saved.get("granularity", "Unknown"),
                access_ctrl=saved.get("access_ctrl", "Unknown"),
                purpose=saved.get("purpose", []),
                third_party=saved.get("third_party", []),
                jurisdictions=saved.get("jurisdictions", []),
                cloud_routing=saved.get("cloud_routing", "Unknown"),
                encryption_transit=saved.get("encryption_transit", "Unknown"),
                local_storage=saved.get("local_storage", "Unknown"),
                remote_storage=saved.get("remote_storage", "Unknown"),
                retention=saved.get("retention", "Undisclosed"),
                stored_exposure=saved.get("stored_exposure", "Unknown"),
                storage_jurisdiction=saved.get("storage_jurisdiction", ["Undisclosed"]),
                user_access_data=saved.get("user_access_data", "Unknown"),
                user_stop_transfer=saved.get("user_stop_transfer", "Unknown"),
                user_delete=saved.get("user_delete", "Unknown"),
                transparency_reports=saved.get("transparency_reports", "Unknown"),
                legal_commitments=saved.get("legal_commitments", ["None"]),
                certifications=saved.get("certifications", ["None"]),
                auto_disclosure_grade=auto["disclosure_grade"],
            )
            dg = manual["disclosure_supplement_grade"]
            sg = manual["storage_grade"]
            cg = manual["control_grade"]
            source_note = "saved assessment (penalty-scored)"
        else:
            dg = auto["disclosure_grade"]
            sg = cg = DEFAULT_MANUAL_GRADE
            source_note = "traffic-only (Storage & Control at default D — fill in Assessment tab)"

        overall = avg_grade(ag, dg, sg, cg)
        st.caption(f"Showing: {source_note}")

        st.markdown("#### Summary Label")
        bar_html = "".join(
            f'<span style="background:{GRADE_COLORS[g]};color:#fff;font-weight:700;'
            f'font-size:{"20" if g == overall else "13"}px;'
            f'padding:{"5px 9px" if g == overall else "3px 6px"};'
            f'border-radius:3px;margin-right:3px;">{g}</span>'
            for g in GRADES
        )
        vendor_str = common.config_get(f"oui@{mac}", default="Unknown")
        api_output = common.config_get(f"device_details@{mac}", default={})
        vendor_str = api_output.get("Vendor") or vendor_str

        summary_html = f"""
<div style="border:2px solid #ccc;border-radius:8px;padding:16px;max-width:440px;
            font-family:sans-serif;background:#fafafa;">
  <div style="display:flex;align-items:center;gap:8px;margin-bottom:10px;">
    <span style="font-size:20px;">🔒</span>
    <span style="font-size:16px;font-weight:700;letter-spacing:1px;">PRIVACY</span>
  </div>
  <div style="font-size:11px;color:#555;margin-bottom:6px;">
    <b>Device:</b> {name} &nbsp;|&nbsp; <b>MAC:</b> {mac}
    &nbsp;|&nbsp; <b>Vendor:</b> {vendor_str}
  </div>
  <hr style="margin:6px 0;">
  <div style="margin-bottom:10px;">{bar_html}</div>
  <div style="display:flex;gap:14px;margin-top:8px;">
    {"".join(
        f'<div style="text-align:center;">'
        f'<div style="font-size:10px;color:#555;">{label}</div>'
        f'{grade_badge(g, 26)}</div>'
        for label, g in [("Awareness", ag), ("Disclosure", dg),
                          ("Storage", sg), ("Control", cg)]
    )}
  </div>
</div>"""
        st.markdown(summary_html, unsafe_allow_html=True)
        st.markdown("---")

        st.markdown("#### Detailed Label")

        def _detail_block(icon, title, grade, items, manual_scored=False):
            color    = GRADE_COLORS.get(grade, "#555")
            src_note = (
                " <span style='font-size:10px;color:#888;'>(penalty-scored)</span>"
                if manual_scored
                else " <span style='font-size:10px;color:#888;'>(auto)</span>"
            )
            rows_html = "".join(
                f"<li style='font-size:12px;margin:2px 0;'>{i}</li>" for i in items
            )
            return (
                f'<div style="border:1.5px solid {color};border-radius:6px;'
                f'padding:12px;margin-bottom:10px;">'
                f'<div style="display:flex;justify-content:space-between;'
                f'align-items:center;margin-bottom:6px;">'
                f'<span style="font-weight:700;font-size:14px;">'
                f'{icon} {title}{src_note}</span>'
                f'{grade_badge(grade, 22)}</div>'
                f'<ul style="padding-left:16px;margin:0;">{rows_html}</ul></div>'
            )

        col1, col2 = st.columns(2)
        with col1:
            st.markdown(_detail_block("🔍", "Awareness", ag, [
                f"Data Collected: {', '.join(saved.get('data_types', ['Unknown']))}",
                f"Collection Frequency: {saved.get('collection_freq', 'Unknown')}",
                f"Granularity: {saved.get('granularity', 'Unknown')}",
                f"Access Customisation: {saved.get('access_ctrl', 'Unknown')}",
                f"Upload (all-time): {stats['upload_bytes'] / 1_000_000:.1f} MB",
                f"Distinct domains (all-time): {len(stats['unique_domains'])}",
            ], manual_scored=bool(saved.get("awareness_grade"))), unsafe_allow_html=True)

            st.markdown(_detail_block("🗄️", "Storage", sg, [
                f"Local Storage: {saved.get('local_storage', 'Unknown')}",
                f"Remote Storage: {saved.get('remote_storage', 'Unknown')}",
                f"Retention Duration: {saved.get('retention', 'Undisclosed')}",
                f"Stored Data Exposure: {saved.get('stored_exposure', 'Unknown')}",
                f"Storage Jurisdiction: "
                f"{', '.join(saved.get('storage_jurisdiction', ['Undisclosed']))}",
            ], manual_scored=True), unsafe_allow_html=True)

        with col2:
            st.markdown(_detail_block("📤", "Disclosure", dg, [
                f"Data Leaves Premises: {'Yes' if stats['remote_flows'] > 0 else 'No'}",
                f"Purpose: {', '.join(saved.get('purpose', ['Unknown']))}",
                f"Third-Party Sharing: {', '.join(saved.get('third_party', ['Unknown']))}",
                f"Jurisdictions: "
                f"{', '.join(saved.get('jurisdictions', stats['unique_countries'][:3])) or 'Unknown'}",
                f"Cloud Routing: {saved.get('cloud_routing', 'Unknown')}",
                f"Encryption in Transit: {saved.get('encryption_transit', 'Unknown')}",
                f"Trackers detected: {', '.join(stats['tracker_domains']) or 'None ✓'}",
            ], manual_scored=bool(saved)), unsafe_allow_html=True)

            st.markdown(_detail_block("🔒", "Control & Transparency", cg, [
                f"User Access to Data: {saved.get('user_access_data', 'Unknown')}",
                f"User Can Stop Transfers: {saved.get('user_stop_transfer', 'Unknown')}",
                f"User Can Delete Data: {saved.get('user_delete', 'Unknown')}",
                f"Transparency Reports: {saved.get('transparency_reports', 'Unknown')}",
                f"Certifications: {', '.join(saved.get('certifications', ['None']))}",
                f"Legal Commitments: {', '.join(saved.get('legal_commitments', ['None']))}",
            ], manual_scored=True), unsafe_allow_html=True)

        if saved.get("notes"):
            st.caption(f"📝 Notes: {saved['notes']}")

    # ── Tab 3 · Observed Traffic ─────────────────────────────────────────────
    with tab_traffic:
        st.markdown("#### All-time Traffic Metrics")
        st.caption(
            "Accumulated across **all** capture sessions. "
            "Only new flows are processed each page load."
        )

        if stats["updated_at"]:
            newest_flow = (
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(stats["last_flow_ts"]))
                if stats["last_flow_ts"] else "n/a"
            )
            st.info(
                f"Last updated: "
                f"**{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(stats['updated_at']))}** · "
                f"newest flow: {newest_flow}",
                icon="🕒",
            )

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Total Flows",     f"{stats['flow_count']:,}")
        m2.metric("Remote Flows",    f"{stats['remote_flows']:,}",
                  delta=f"{stats['remote_flows'] / max(1, stats['flow_count']):.0%} of total",
                  delta_color="inverse")
        m3.metric("Countries",       len(stats["unique_countries"]))
        m4.metric("Tracker domains", len(stats["tracker_domains"]))

        m5, m6, m7 = st.columns(3)
        m5.metric("Upload (all-time)",   f"{stats['upload_bytes']   / 1_000_000:.2f} MB")
        m6.metric("Download (all-time)", f"{stats['download_bytes'] / 1_000_000:.2f} MB")
        m7.metric("Unique Domains",      len(stats["unique_domains"]))

        st.markdown("---")
        st.markdown("**Auto-grade breakdown (Awareness & Disclosure traffic component):**")

        with st.expander(f"🔍 Awareness → {auto['awareness_grade']}"):
            for r in auto["awareness_reasons"]:
                st.markdown(f"- {r}")

        with st.expander(f"📤 Disclosure (traffic) → {auto['disclosure_grade']}"):
            for r in auto["disclosure_reasons"]:
                st.markdown(f"- {r}")

        st.info(
            "📤 **Disclosure** gets further penalties from third-party sharing, "
            "jurisdiction, and encryption fields in the Assessment tab.  \n"
            "🗄️ **Storage** and 🔒 **Control** are fully penalty-scored from "
            "the Assessment tab fields.",
            icon="📋",
        )

        if stats["unique_countries"]:
            st.markdown("**Countries contacted:** " + ", ".join(stats["unique_countries"]))
        if stats["tracker_domains"]:
            st.markdown("**Tracker domains:** " + ", ".join(stats["tracker_domains"]))
        if stats["unique_domains"]:
            with st.expander(f"All domains ({len(stats['unique_domains'])})"):
                st.write(", ".join(stats["unique_domains"]))


# ──────────────────────────────────────────────────────────────────────────────
# Main page entry point  (called by page_manager via get_page)
# ──────────────────────────────────────────────────────────────────────────────

def show():
    st.caption(
        "Grades reflect the **entire capture history**. "
        "**Awareness** and **Disclosure** (base) are auto-graded from traffic. "
        "**Disclosure** is further refined, and **Storage** and **Control** are "
        "fully scored from the Assessment tab fields — grades update live as you type."
    )

    _ensure_schema()

    devices = common.get_all_devices()
    if not devices:
        st.info(
            "No devices discovered yet. "
            "IoT Inspector is still scanning — this page will update automatically.",
            icon="📡",
        )
        return

    _render_dashboard(devices)

    st.markdown("---")
    st.markdown("### 🖊️ Review / Edit Device Assessment")
    st.caption("Select a device to see the grading rationale and adjust fields.")

    device_options = {
        f"{common.get_device_custom_name(d['mac_address'])} "
        f"| {d['ip_address']} | {d['mac_address']}": d
        for d in devices
    }
    selected = device_options[
        st.selectbox("Select a device", list(device_options.keys()),
                     label_visibility="hidden")
    ]
    _render_label_editor(selected)
