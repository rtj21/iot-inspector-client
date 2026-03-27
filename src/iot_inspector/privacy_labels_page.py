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
MANUAL GRADING SCORING MODEL  (v2.0)
──────────────────────────────────────────────────────────────────────────────

Each manual dimension (Storage, Control) is computed from a 0–100 point
penalty model rather than a simple slider override.  The assessor still has
a slider to make a final adjustment, but the *starting position* of that
slider is computed live from the form fields so that grades change
dynamically as fields are filled in.

Penalty tables are documented in full below so the model can be reproduced
in a research paper.

─── DIMENSION B: DATA DISCLOSURE (manual supplement on top of auto-grade) ───

The auto-grade from traffic covers remote-flow ratio, country count, and
tracker detection.  The manual supplement adds penalties for:

  [B1] Sensitive data types leaving the device
       Medical, Audio, Video are treated as HIGH-SENSITIVITY types.
       Baseline score starts at the auto-grade numeric value.
       If any HIGH-SENSITIVITY type is collected AND data leaves the premises:
         penalty +2 (moves two grades toward G)

  [B2] Third-party sharing
       "None"                       →  0 penalty
       "Cloud vendors" only         → +1
       "Partners" or "Advertisers"  → +2  (amplified by sensitive data × 1.5)
       "Government" or "Data brokers" → +3 (amplified by sensitive data × 2)

  [B3] Non-EU jurisdictional routing
       All traffic stays within EU  →  0 penalty
       USA routing present          → +1
       China or Russia routing      → +2
       (amplified ×1.5 for sensitive data)

  [B4] Missing encryption in transit
       Yes  → 0 | Partially → +1 | No → +3 | Unknown → +1

─── DIMENSION C: DATA STORAGE ───────────────────────────────────────────────

Starting score = 0 (grade A).  Penalties accumulate:

  [C1] Local-only storage
       "Yes" (local only) → +1  (minor: data at least stays on device)
       "No local storage" combined with remote → no extra penalty (handled below)

  [C2] Remote / cloud storage
       "No"      → 0
       "Unknown" → +1
       "Partially" (local + cloud) → +2
       "Yes" (cloud-primary) → +3
       Amplification: if sensitive data types (Medical/Audio/Video) → ×1.5

  [C3] Retention duration
       "Session only"   → 0
       "Up to 30 days"  → +1
       "Up to 2 years"  → +2
       "> 2 years"      → +3
       "Indefinite"     → +4
       "Undisclosed"    → +2  (unknown = assumed risky)

  [C4] Stored data exposure
       "Encrypted at rest"                     → 0
       "Anonymised"                            → 0
       "Unknown"                               → +1
       "Publicly accessible after X years"     → base +3
         + if sensitive data (Medical/Audio/Video): additional +2

  [C5] Storage jurisdiction
       EU only       → 0
       USA present   → +1
       China/Russia  → +2
       Undisclosed   → +2
       Amplification: if sensitive data types → ×1.5 for non-EU penalties

─── DIMENSION D: CONTROL & TRANSPARENCY ────────────────────────────────────

Starting score = 0 (grade A).  Penalties accumulate:

  [D1] User access to stored data
       "Yes"      → 0
       "Partially" → +1
       "Unknown"  → +2
       "No"       → +3

  [D2] User can stop data transfers
       "Yes"      → 0
       "Partially" → +1
       "Unknown"  → +2
       "No"       → +3

  [D3] User can delete personal data
       Evaluated only when remote storage is "Yes" or "Partially".
       If no remote storage → treated as "Yes" (nothing to delete remotely).
       "Yes"      → 0
       "Partially" → +1
       "Unknown"  → +2
       "No"       → +3

  [D4] Transparency reports
       "Yes"    → 0
       "No"     → +2
       "Unknown" → +1

  [D5] Legal commitments
       Each commitment reduces the score (i.e. is a bonus):
         GDPR              → −3  (strongest EU data protection standard)
         CCPA              → −1
         PIPA              → −1
         FCC Cyber Trust Mark → −1
         Singapore CLS     → −1
         NIST IR 8425      → −1
       Score cannot go below 0 from bonuses alone.

Score → grade mapping (shared by Storage and Control):
  0–1  → A
  2–3  → B
  4–5  → C
  6–8  → D
  9–11 → E
  12–14 → F
  ≥15  → G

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

# Data types considered high-sensitivity (see scoring model in module docstring)
HIGH_SENSITIVITY_TYPES = {"Medical", "Audio", "Video"}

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
                last_flow_ts      INTEGER DEFAULT 0,
                updated_at        INTEGER DEFAULT 0
            )
        """)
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
            last_flow_ts=0, updated_at=0,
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
        last_flow_ts     = row["last_flow_ts"] or 0,
        updated_at       = row["updated_at"]   or 0,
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
        last_flow_ts     = max_ts,
        updated_at       = now,
    )

    with rwlock:
        db_conn.execute("""
            INSERT INTO privacy_stats
                (mac_address, flow_count, remote_flows, local_flows,
                 upload_bytes, download_bytes,
                 unique_countries, unique_domains, tracker_domains,
                 last_flow_ts, updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(mac_address) DO UPDATE SET
                flow_count       = excluded.flow_count,
                remote_flows     = excluded.remote_flows,
                local_flows      = excluded.local_flows,
                upload_bytes     = excluded.upload_bytes,
                download_bytes   = excluded.download_bytes,
                unique_countries = excluded.unique_countries,
                unique_domains   = excluded.unique_domains,
                tracker_domains  = excluded.tracker_domains,
                last_flow_ts     = excluded.last_flow_ts,
                updated_at       = excluded.updated_at
        """, (
            mac,
            merged["flow_count"], merged["remote_flows"], merged["local_flows"],
            merged["upload_bytes"], merged["download_bytes"],
            json.dumps(merged["unique_countries"]),
            json.dumps(merged["unique_domains"]),
            json.dumps(merged["tracker_domains"]),
            merged["last_flow_ts"], merged["updated_at"],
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

def auto_grade_awareness(stats: dict) -> tuple[str, list[str]]:
    """
    Data Awareness — scored from three observable traffic proxies:
      • Upload volume (all-time bytes sent by device)
      • Domain diversity (distinct remote hostnames ever contacted)
      • Flow frequency (total flow count as a beaconing proxy)
    Score 0–6 maps directly to grades A–G.
    """
    score   = 0
    reasons = []

    upload_mb = stats["upload_bytes"] / 1_000_000
    if upload_mb > 100:
        score += 3
        reasons.append(f"Very high all-time upload ({upload_mb:.1f} MB) — continuous collection likely")
    elif upload_mb > 20:
        score += 2
        reasons.append(f"High all-time upload ({upload_mb:.1f} MB)")
    elif upload_mb > 2:
        score += 1
        reasons.append(f"Moderate all-time upload ({upload_mb:.1f} MB)")
    else:
        reasons.append(f"Low all-time upload ({upload_mb:.1f} MB) ✓")

    n_domains = len(stats["unique_domains"])
    if n_domains > 30:
        score += 2
        reasons.append(f"Contacted {n_domains} distinct domains — very broad surface")
    elif n_domains > 10:
        score += 1
        reasons.append(f"Contacted {n_domains} distinct domains")
    else:
        reasons.append(f"Contacted {n_domains} distinct domains ✓")

    if stats["flow_count"] > 500:
        score += 1
        reasons.append(f"High total flow count ({stats['flow_count']:,}) — frequent beaconing")
    elif stats["flow_count"] > 100:
        reasons.append(f"Moderate total flow count ({stats['flow_count']:,})")
    else:
        reasons.append(f"Low total flow count ({stats['flow_count']:,}) ✓")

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
    if n_trackers >= 3:
        score += 2
        reasons.append(
            f"{n_trackers} tracker/ad domains: "
            f"{', '.join(stats['tracker_domains'][:3])}{'…' if n_trackers > 3 else ''}"
        )
    elif n_trackers >= 1:
        score += 1
        reasons.append(f"{n_trackers} tracker domain(s): {', '.join(stats['tracker_domains'])}")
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
    remote_flows_exist: bool,
    auto_disclosure_grade: str,
) -> tuple[str, list[str]]:
    """
    Supplement the traffic-derived Disclosure grade with policy-level penalties.

    Starts from the numeric value of the auto-grade and adds:
      [B1] Sensitive data types (Medical / Audio / Video) leaving the device
      [B2] Third-party sharing breadth (amplified for sensitive data)
      [B3] Non-EU jurisdictional routing (amplified for sensitive data)
      [B4] Missing encryption in transit

    Returns (grade, [reason strings]).

    Reference: scoring model documented in module docstring section B.
    """
    reasons  = []
    score    = GRADE_TO_NUM.get(auto_disclosure_grade, 3)  # start from auto-grade
    is_sensitive = bool(HIGH_SENSITIVITY_TYPES & set(data_types))
    sensitivity_label = " (sensitive data type amplification ×1.5–×2)" if is_sensitive else ""

    # [B1] Sensitive data leaving the premises
    if is_sensitive and remote_flows_exist:
        score += 2
        types_str = ", ".join(HIGH_SENSITIVITY_TYPES & set(data_types))
        reasons.append(
            f"[B1] Sensitive data types ({types_str}) are transmitted off-device — "
            f"elevated disclosure risk (+2)"
        )
    elif is_sensitive:
        reasons.append(
            f"[B1] Sensitive data types detected but no remote flows observed ✓"
        )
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
            f"(+{penalty}{sensitivity_label})"
        )
    elif {"Partners", "Advertisers"} & tp_set:
        base = 2
        multiplier = 1.5 if is_sensitive else 1.0
        penalty = round(base * multiplier)
        score += penalty
        reasons.append(
            f"[B2] Data shared with Partners or Advertisers (+{penalty}{sensitivity_label})"
        )
    elif "Cloud vendors" in tp_set and len(tp_set) == 1:
        score += 1
        reasons.append("[B2] Data shared with cloud vendor infrastructure only (+1)")
    elif "None" in tp_set or not tp_set:
        reasons.append("[B2] No third-party sharing declared ✓")
    else:
        score += 1
        reasons.append(f"[B2] Third-party sharing present: {', '.join(tp_set)} (+1)")

    # [B3] Non-EU jurisdictions
    non_eu = [j for j in jurisdictions if j != "EU"]
    high_risk_jurisdictions = {"China", "Russia"}
    if high_risk_jurisdictions & set(non_eu):
        base = 2
        multiplier = 1.5 if is_sensitive else 1.0
        penalty = round(base * multiplier)
        score += penalty
        reasons.append(
            f"[B3] Data routed to high-risk jurisdictions "
            f"({', '.join(high_risk_jurisdictions & set(non_eu))}) "
            f"(+{penalty}{sensitivity_label})"
        )
    elif non_eu:
        base = 1
        multiplier = 1.5 if is_sensitive else 1.0
        penalty = round(base * multiplier)
        score += penalty
        reasons.append(
            f"[B3] Data leaves EU jurisdiction ({', '.join(non_eu)}) "
            f"(+{penalty}{sensitivity_label})"
        )
    elif "EU" in jurisdictions:
        reasons.append("[B3] Data routing confined to EU jurisdiction ✓")
    else:
        score += 1
        reasons.append("[B3] Jurisdictions undeclared — assumed non-EU risk (+1)")

    # [B4] Encryption in transit
    enc_penalties = {"Yes": 0, "Partially": 1, "No": 3, "Unknown": 1}
    enc_penalty = enc_penalties.get(encryption_transit, 1)
    if enc_penalty > 0:
        score += enc_penalty
        reasons.append(
            f"[B4] Encryption in transit: {encryption_transit} — "
            f"data may be readable in transit (+{enc_penalty})"
        )
    else:
        reasons.append("[B4] Encrypted in transit ✓")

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
    sensitivity_label = " (sensitive data amplification ×1.5)" if is_sensitive else ""

    # [C1] Local-only storage
    if local_storage == "Yes" and remote_storage == "No":
        score += 1
        reasons.append(
            "[C1] Data stored locally only — on-device risk; no cloud exposure, "
            "but physical access is a concern (+1)"
        )
    elif local_storage == "No" and remote_storage in ("No", "Unknown"):
        reasons.append("[C1] No local storage declared ✓")
    else:
        reasons.append("[C1] Mixed or undetermined local storage arrangement")

    # [C2] Remote / cloud storage
    remote_penalties = {"No": 0, "Unknown": 1, "Partially": 2, "Yes": 3}
    base_c2 = remote_penalties.get(remote_storage, 1)
    if base_c2 > 0:
        multiplier = 1.5 if is_sensitive else 1.0
        penalty = round(base_c2 * multiplier)
        score += penalty
        label = {
            1: "Unknown cloud storage — assumed remote risk",
            2: "Partial cloud storage present",
            3: "Cloud-primary storage",
        }.get(base_c2, "Remote storage present")
        reasons.append(
            f"[C2] {label}: remote_storage={remote_storage} "
            f"(+{penalty}{sensitivity_label})"
        )
    else:
        reasons.append("[C2] No remote / cloud storage declared ✓")

    # [C3] Retention duration
    retention_map = {
        "Session only":   0,
        "Up to 30 days":  1,
        "Up to 2 years":  2,
        "> 2 years":      3,
        "Indefinite":     4,
        "Undisclosed":    2,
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
    if stored_exposure == "Publicly accessible after X years":
        base_c4 = 3
        extra   = 2 if is_sensitive else 0
        penalty = base_c4 + extra
        score  += penalty
        reasons.append(
            f"[C4] Data becomes publicly accessible — very high re-identification risk "
            f"(+{penalty}{'; sensitive data extra +2' if extra else ''})"
        )
    elif stored_exposure == "Unknown":
        score += 1
        reasons.append("[C4] Stored exposure policy unknown (+1)")
    else:
        reasons.append(f"[C4] Stored exposure: {stored_exposure} ✓")

    # [C5] Storage jurisdiction
    non_eu_storage = [j for j in storage_jurisdiction if j not in ("EU", "Undisclosed")]
    undisclosed    = "Undisclosed" in storage_jurisdiction

    if {"China", "Russia"} & set(non_eu_storage):
        base = 2
        multiplier = 1.5 if is_sensitive else 1.0
        penalty = round(base * multiplier)
        score += penalty
        reasons.append(
            f"[C5] Data stored in high-risk jurisdiction "
            f"({', '.join({'China','Russia'} & set(non_eu_storage))}) "
            f"(+{penalty}{sensitivity_label})"
        )
    elif non_eu_storage:
        base = 1
        multiplier = 1.5 if is_sensitive else 1.0
        penalty = round(base * multiplier)
        score += penalty
        reasons.append(
            f"[C5] Data stored outside EU ({', '.join(non_eu_storage)}) "
            f"(+{penalty}{sensitivity_label})"
        )
    elif undisclosed:
        score += 2
        reasons.append("[C5] Storage jurisdiction undisclosed — assumed non-EU risk (+2)")
    else:
        reasons.append("[C5] Data stored within EU jurisdiction ✓")

    return _penalty_to_grade(score), reasons


def manual_grade_control(
    remote_storage: str,
    user_access_data: str,
    user_stop_transfer: str,
    user_delete: str,
    transparency_reports: str,
    legal_commitments: list[str],
) -> tuple[str, list[str]]:
    """
    Control & Transparency — full penalty-based grade.

    Penalties accumulate from:
      [D1] User access to stored data
      [D2] User ability to stop data transfers
      [D3] User ability to delete personal data (disabled when no remote storage)
      [D4] Transparency report publication
      [D5] Legal commitments (negative penalties = bonuses, capped at 0)

    Returns (grade, [reason strings]).

    Reference: scoring model documented in module docstring section D.
    """
    reasons = []
    score   = 0

    # [D1] User access to stored data
    access_map = {"Yes": 0, "Partially": 1, "Unknown": 2, "No": 3}
    d1 = access_map.get(user_access_data, 2)
    if d1 > 0:
        score += d1
        reasons.append(
            f"[D1] User access to stored data: '{user_access_data}' — "
            f"limited verifiability of data holdings (+{d1})"
        )
    else:
        reasons.append("[D1] User has full access to stored data ✓")

    # [D2] User can stop data transfers
    stop_map = {"Yes": 0, "Partially": 1, "Unknown": 2, "No": 3}
    d2 = stop_map.get(user_stop_transfer, 2)
    if d2 > 0:
        score += d2
        reasons.append(
            f"[D2] User cannot stop data transfers ('{user_stop_transfer}') — "
            f"no meaningful consent mechanism (+{d2})"
        )
    else:
        reasons.append("[D2] User can stop data transfers at will ✓")

    # [D3] User can delete personal data
    # If no remote storage, deletion is irrelevant (local data can be wiped
    # by resetting/removing the device — treated as "Yes" automatically).
    no_remote_storage = remote_storage in ("No",)
    if no_remote_storage:
        reasons.append(
            "[D3] No remote storage — deletion right not applicable "
            "(local data can be removed with the device) ✓"
        )
    else:
        delete_map = {"Yes": 0, "Partially": 1, "Unknown": 2, "No": 3}
        d3 = delete_map.get(user_delete, 2)
        if d3 > 0:
            score += d3
            reasons.append(
                f"[D3] User cannot delete personal data from remote storage "
                f"('{user_delete}') — violates GDPR Art. 17 right to erasure (+{d3})"
            )
        else:
            reasons.append("[D3] User can delete personal data from remote storage ✓")

    # [D4] Transparency reports
    transp_map = {"Yes": 0, "No": 2, "Unknown": 1}
    d4 = transp_map.get(transparency_reports, 1)
    if d4 > 0:
        score += d4
        reasons.append(
            f"[D4] Transparency reports: '{transparency_reports}' — "
            f"reduced accountability (+{d4})"
        )
    else:
        reasons.append("[D4] Transparency reports published ✓")

    # [D5] Legal commitments (bonuses — reduce penalty score)
    # GDPR carries the highest weight as it enforces the strongest set of
    # data-subject rights and mandates data minimisation, purpose limitation,
    # and breach notification.
    legal_bonus_map = {
        "GDPR":               3,
        "CCPA":               1,
        "PIPA":               1,
        "FCC Cyber Trust Mark": 1,
        "Singapore CLS":      1,
        "NIST IR 8425":       1,
    }
    total_bonus = sum(
        legal_bonus_map.get(c, 0)
        for c in legal_commitments
        if c != "None"
    )
    if total_bonus > 0:
        score = max(0, score - total_bonus)
        reasons.append(
            f"[D5] Legal commitments ({', '.join(c for c in legal_commitments if c != 'None')}) "
            f"reduce penalty by {total_bonus} ✓"
        )
    else:
        reasons.append("[D5] No legal commitments declared — no accountability bonus")

    return _penalty_to_grade(score), reasons


def compute_auto_grades(stats: dict) -> dict:
    ag, ar = auto_grade_awareness(stats)
    dg, dr = auto_grade_disclosure(stats)
    return dict(
        awareness_grade=ag,  awareness_reasons=ar,
        disclosure_grade=dg, disclosure_reasons=dr,
    )


def compute_manual_grades(
    stats: dict,
    data_types: list[str],
    third_party: list[str],
    jurisdictions: list[str],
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
    auto_disclosure_grade: str,
) -> dict:
    """
    Compute live penalty-based grades for Disclosure (supplement),
    Storage, and Control from the current form-field values.

    Called every time a widget changes so the label updates dynamically.
    """
    dg_sup, dr_sup = manual_grade_disclosure_supplement(
        data_types=data_types,
        third_party=third_party,
        jurisdictions=jurisdictions,
        encryption_transit=encryption_transit,
        remote_flows_exist=stats["remote_flows"] > 0,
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
        remote_storage=remote_storage,
        user_access_data=user_access_data,
        user_stop_transfer=user_stop_transfer,
        user_delete=user_delete,
        transparency_reports=transparency_reports,
        legal_commitments=legal_commitments,
    )
    return dict(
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

        # Disclosure: use supplemented grade if saved, else traffic-only
        if saved:
            manual = compute_manual_grades(
                stats=stats,
                data_types=saved.get("data_types", []),
                third_party=saved.get("third_party", []),
                jurisdictions=saved.get("jurisdictions", []),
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
                auto_disclosure_grade=auto["disclosure_grade"],
            )
            dg = manual["disclosure_supplement_grade"]
            sg = manual["storage_grade"]
            cg = manual["control_grade"]
        else:
            dg = auto["disclosure_grade"]
            sg = DEFAULT_MANUAL_GRADE
            cg = DEFAULT_MANUAL_GRADE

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
                ["Indefinite", "> 2 years", "Up to 2 years", "Up to 30 days",
                 "Session only", "Undisclosed"],
                index=[
                    "Indefinite", "> 2 years", "Up to 2 years",
                    "Up to 30 days", "Session only", "Undisclosed",
                ].index(assessment.get("retention", "Undisclosed")),
                key=f"ret_{mac}",
                help="Indefinite retention scores +4; session-only scores 0.",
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
            third_party=third_party,
            jurisdictions=jurisdictions,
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
            auto_disclosure_grade=auto["disclosure_grade"],
        )

        dg_live = manual["disclosure_supplement_grade"]
        sg_live = manual["storage_grade"]
        cg_live = manual["control_grade"]
        overall_live = avg_grade(awareness_grade, dg_live, sg_live, cg_live)

        st.markdown("---")
        st.markdown("**Live grade preview** *(unsaved)*")
        prev_cols = st.columns(5)
        for col, label, g in zip(
            prev_cols,
            ["Awareness", "Disclosure", "Storage", "Control", "Overall"],
            [awareness_grade, dg_live, sg_live, cg_live, overall_live],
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
                third_party=saved.get("third_party", []),
                jurisdictions=saved.get("jurisdictions", []),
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
