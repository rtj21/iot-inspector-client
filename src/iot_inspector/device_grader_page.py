"""
Device Grader Page — IoT Inspector

Displays all discovered (non-gateway) devices with a communication-behaviour grade
derived from five weighted criteria:

  1. Ad / tracker avoidance  (30%) — penalises contact with known ad/tracker domains
  2. Vendor identification   (20%) — unknown vendors score poorly
  3. Traffic volume          (15%) — high sustained traffic may indicate data leakage
  4. Hostname diversity      (20%) — too many distinct remote hosts is a warning sign
  5. Encryption estimate     (15%) — inferred from device category and behaviour

Data sources
------------
- SQLite ``devices`` table  → mac_address, ip_address, metadata_json
- SQLite ``network_flows``  → per-device remote hostnames (via common.get_remote_hostnames)
- config.json               → custom device name, device_details API output, tracked flag
- http://159.65.184.153:8080/predict — Device-ID API (called by the background thread;
  results are read from config here, not called directly)
"""

import json
import logging
import time

import streamlit as st

import common
import privacy_labels_page
from libinspector.privacy import is_ad_tracked
from privacy_scoring import encryption_breakdown, unnamed_ips

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Grading constants
# ---------------------------------------------------------------------------

WEIGHTS = {
    "ad_tracking":        0.30,
    "vendor_id":          0.20,
    "hostname_diversity": 0.20,
    "traffic_volume":     0.15,
    "encryption_est":     0.15,
}

# Maximum number of distinct hostnames before the score bottoms out
_MAX_HOSTNAMES = 15

# Average bytes/s threshold above which traffic_volume starts to drop
_TRAFFIC_HIGH_THRESHOLD = 50_000  # bytes per second (rough heuristic)

# Grade boundaries (inclusive lower bound)
_GRADE_THRESHOLDS = [
    (85, "A"),
    (70, "B"),
    (55, "C"),
    (40, "D"),
    ( 0, "F"),
]

_GRADE_COLORS = {
    "A": ("green",  ":green-badge[A]"),
    "B": ("blue",   ":blue-badge[B]"),
    "C": ("orange", ":orange-badge[C]"),
    "D": ("red",    ":red-badge[D]"),
    "F": ("red",    ":red-badge[F]"),
}

# ---------------------------------------------------------------------------
# Scoring helpers
# ---------------------------------------------------------------------------

def _score_ad_tracking(hostnames: list[str], n_unnamed: int = 0) -> tuple[int, str]:
    """Return (0-100, note). Lower score = more ad/tracker contact."""
    if not hostnames and n_unnamed:
        # Destinations hidden (no DNS/SNI): absence of trackers is unverifiable, not clean.
        return 50, f"{n_unnamed} remote IP(s) never named by DNS/SNI — tracker contact cannot be checked."
    if not hostnames:
        return 80, "No outbound hostnames recorded yet."
    ad_hosts = [h for h in hostnames if is_ad_tracked(h)]
    ratio = len(ad_hosts) / len(hostnames)
    score = max(0, round(100 - ratio * 200))
    note = (
        f"{len(ad_hosts)} of {len(hostnames)} hostnames are ad/tracker domains."
        if ad_hosts
        else f"None of the {len(hostnames)} hostnames are ad/tracker domains."
    )
    return score, note


def _score_vendor_id(meta: dict, api_output: dict) -> tuple[int, str]:
    """Return (0-100, note). Unknown vendor = low confidence."""
    oui = meta.get("oui_vendor", "").strip()
    api_vendor = api_output.get("Vendor", "").strip() if api_output else ""

    if api_vendor and api_vendor.upper() not in ("", "UNKNOWN"):
        return 95, f"Device ID API identified vendor as: {api_vendor}"
    if oui:
        return 75, f"OUI database matched vendor: {oui}"
    return 20, "Vendor is unknown — device could not be identified."


def _score_hostname_diversity(hostnames: list[str], n_unnamed: int = 0) -> tuple[int, str]:
    """Return (0-100, note). Too many distinct hosts (named or unnamed IPs) lowers the score."""
    nh = len(set(hostnames))
    n = nh + n_unnamed
    score = max(0, round(100 - (n / _MAX_HOSTNAMES) * 100))
    return score, f"{n} distinct remote destination(s): {nh} hostname(s) + {n_unnamed} unnamed IP(s)."


def _score_traffic_volume(mac_address: str) -> tuple[int, str]:
    """
    Estimate average bits-per-second over the last 60 s from the bar-graph
    data (reusing the cached query already used by the Device List page).
    """
    try:
        df_upload, df_download = common.bar_graph_data_frame(int(time.time()))
        up = df_upload[df_upload["mac_address"] == mac_address]["Bits"].mean()
        dn = df_download[df_download["mac_address"] == mac_address]["Bits"].mean()
        avg_bps = (up + dn) / 2
        if avg_bps != avg_bps:   # NaN guard
            avg_bps = 0
        score = max(0, round(100 - (avg_bps / (_TRAFFIC_HIGH_THRESHOLD * 8)) * 100))
        note = f"Average traffic: {avg_bps:,.0f} bits/s over the last 60 s."
    except Exception:
        score = 50
        note = "Traffic data unavailable."
    return score, note


def _score_encryption(meta: dict, hostnames: list[str], stats: dict = None) -> tuple[int, str]:
    """
    Measured share of remote bytes on TLS ports when traffic exists; otherwise
    the old heuristic from hostname patterns and device category (from metadata).
    """
    e = encryption_breakdown(stats or {})
    if e["total"]:
        note = f"Measured: {e['pct_encrypted']}% of remote bytes on TLS ports"
        if e["plaintext_ports"]:
            note += f"; plaintext on {', '.join(e['plaintext_ports'])}"
        return e["pct_encrypted"], note + "."
    dhcp_hostname = meta.get("dhcp_hostname", "").lower()
    # Categories known to use TLS well
    tls_friendly_keywords = ["google", "amazon", "apple", "roku", "philips", "lifx", "tp-link", "nest"]
    vendor = meta.get("oui_vendor", "").lower()
    is_known = any(k in vendor for k in tls_friendly_keywords)

    ad_count = sum(1 for h in hostnames if is_ad_tracked(h))
    if is_known and ad_count == 0:
        return 90, "Known vendor with no ad-tracker contact — likely uses TLS correctly."
    if is_known:
        return 65, "Known vendor, but some ad/tracker contact detected."
    if not hostnames:
        return 50, "No hostname data — encryption posture unknown."
    return 35, "Unknown vendor; encryption posture cannot be verified."


def _numeric_grade(total: int) -> str:
    for threshold, grade in _GRADE_THRESHOLDS:
        if total >= threshold:
            return grade
    return "F"


def _grade_device(device_dict: dict) -> dict:
    """
    Compute all sub-scores and the overall grade for one device.
    Returns a flat dict with keys: scores, total, grade, hostnames, api_output, meta.
    """
    mac = device_dict["mac_address"]
    meta = json.loads(device_dict.get("metadata_json") or "{}")
    hostnames_str = common.get_remote_hostnames(mac)
    hostnames = [h for h in hostnames_str.split("+") if h] if hostnames_str else []
    api_output = common.config_get(f"device_details@{mac}", default={})
    stats = privacy_labels_page.get_traffic_stats(mac)   # all-time, shared with Privacy Labels
    n_unnamed = len(unnamed_ips(stats))

    ad_score,  ad_note  = _score_ad_tracking(hostnames, n_unnamed)
    vid_score, vid_note = _score_vendor_id(meta, api_output)
    hd_score,  hd_note  = _score_hostname_diversity(hostnames, n_unnamed)
    tv_score,  tv_note  = _score_traffic_volume(mac)
    enc_score, enc_note = _score_encryption(meta, hostnames, stats)

    scores = {
        "ad_tracking":        (ad_score,  ad_note),
        "vendor_id":          (vid_score, vid_note),
        "hostname_diversity": (hd_score,  hd_note),
        "traffic_volume":     (tv_score,  tv_note),
        "encryption_est":     (enc_score, enc_note),
    }

    total = round(
        sum(WEIGHTS[k] * scores[k][0] for k in WEIGHTS)
    )
    grade = _numeric_grade(total)

    return {
        "mac":        mac,
        "ip":         device_dict.get("ip_address", "—"),
        "name":       common.get_device_custom_name(mac),
        "meta":       meta,
        "hostnames":  hostnames,
        "stats":      stats,
        "api_output": api_output,
        "scores":     scores,
        "total":      total,
        "grade":      grade,
    }


# ---------------------------------------------------------------------------
# UI helpers
# ---------------------------------------------------------------------------

_CRITERIA_LABELS = {
    "ad_tracking":        "Ad / tracker avoidance",
    "vendor_id":          "Vendor identification",
    "hostname_diversity": "Hostname diversity",
    "traffic_volume":     "Traffic volume",
    "encryption_est":     "Encryption estimate",
}

_CRITERIA_HELP = {
    "ad_tracking":        "Penalised when the device contacts known advertising or tracking domains.",
    "vendor_id":          "Confidence that the device belongs to a legitimate, identifiable vendor.",
    "hostname_diversity": "Too many distinct remote hosts can indicate noisy or leaky behaviour.",
    "traffic_volume":     "High sustained traffic may indicate unexpected data exfiltration.",
    "encryption_est":     "Estimated TLS/HTTPS posture based on vendor and observed behaviour.",
}


def _score_color(score: int) -> str:
    if score >= 85:
        return "green"
    if score >= 70:
        return "blue"
    if score >= 55:
        return "orange"
    return "red"


def _render_score_bar(label: str, score: int, note: str, weight: float):
    col_label, col_bar, col_pct = st.columns([3, 5, 1])
    color = _score_color(score)
    with col_label:
        st.markdown(
            f"**{label}** <span style='color:grey;font-size:11px'>({int(weight*100)}%)</span>",
            unsafe_allow_html=True,
        )
        st.caption(note)
    with col_bar:
        st.progress(score / 100)
    with col_pct:
        st.markdown(
            f"<span style='color:var(--{color})'><b>{score}</b></span>",
            unsafe_allow_html=True,
        )


def _render_device_detail(graded: dict):
    """Expandable detail panel shown beneath the summary row."""
    meta      = graded["meta"]
    hostnames = graded["hostnames"]
    scores    = graded["scores"]
    api_out   = graded["api_output"]

    # ---- Criteria breakdown ----
    st.markdown("##### Criteria breakdown")
    for key, (score, note) in scores.items():
        _render_score_bar(_CRITERIA_LABELS[key], score, note, WEIGHTS[key])

    st.divider()

    # ---- Device metadata ----
    col_meta, col_hosts = st.columns(2)
    with col_meta:
        st.markdown("##### Device metadata")
        rows = {
            "OUI Vendor":     meta.get("oui_vendor", "—"),
            "DHCP Hostname":  meta.get("dhcp_hostname", "—"),
            "SSDP":           "Yes" if meta.get("ssdp_json") else "No",
            "mDNS":           "Yes" if meta.get("mdns_json") else "No",
        }
        if api_out:
            rows["API Vendor"]      = api_out.get("Vendor", "—")
            rows["API Explanation"] = api_out.get("explanation", "—")
        for k, v in rows.items():
            st.markdown(f"**{k}:** {v}")

    with col_hosts:
        st.markdown(f"##### Remote hostnames ({len(hostnames)} total)")
        if hostnames:
            for h in hostnames:
                if is_ad_tracked(h):
                    st.markdown(
                        f"<span style='color:red'>⚠ {h}</span>",
                        unsafe_allow_html=True,
                    )
                else:
                    st.markdown(f"✓ {h}")
        else:
            st.caption("No hostnames recorded yet.")

    # ---- All-time traffic evidence (same accumulator as Privacy Labels) ----
    stats = graded["stats"]
    st.divider()
    st.markdown("##### All-time traffic evidence")
    fmt = privacy_labels_page._fmt_bytes
    t1, t2, t3, t4, t5 = st.columns(5)
    t1.metric("Connections", f"{stats['flow_count']:,}",
              help=f"{stats['remote_flows']:,} remote · {stats['local_flows']:,} local")
    t2.metric("Upload", fmt(stats["upload_bytes"]))
    t3.metric("Download", fmt(stats["download_bytes"]))
    t4.metric("Domains", len(stats["unique_domains"]))
    t5.metric("Unnamed remote IPs", len(unnamed_ips(stats)),
              help="Remote IPs never named by DNS or TLS SNI.")
    privacy_labels_page.render_measured_evidence(graded["mac"], stats)
    if stats["unique_countries"]:
        st.markdown("**Countries:** " + ", ".join(stats["unique_countries"]))
    providers = privacy_labels_page.hosting_providers(stats)
    if providers:
        st.markdown("**Hosting providers of unnamed IPs** (reverse DNS): "
                    + ", ".join(f"{p} ({n} IPs)" for p, n in providers.items()))
        st.caption("Unnamed IPs: " + ", ".join(unnamed_ips(stats)))


# ---------------------------------------------------------------------------
# Main page entry point
# ---------------------------------------------------------------------------

def show():
    """
    Render the Device Grader page inside the IoT Inspector Streamlit app.

    Called by page_manager.py via ``get_page()``.
    """
    st.caption(
        "Devices are graded on five weighted communication-behaviour criteria. "
        "Click any row to expand the full breakdown."
    )

    # ---- Refresh controls ----
    col_refresh, col_filter, col_search = st.columns([1, 2, 3])
    with col_refresh:
        auto_refresh = st.toggle("Auto-refresh", value=False)
    with col_filter:
        grade_filter = st.selectbox(
            "Filter by grade",
            options=["All", "A", "B", "C", "D", "F"],
            index=0,
            label_visibility="collapsed",
        )
    with col_search:
        search_query = st.text_input(
            "Search",
            placeholder="Search device name, IP, or MAC…",
            label_visibility="collapsed",
        )

    if auto_refresh:
        st.write("")   # triggers periodic rerun via Streamlit fragment below

    # ---- Load & grade all non-gateway devices ----
    all_devices = common.get_all_devices()
    if not all_devices:
        st.warning(
            "No devices discovered yet. "
            "IoT Inspector is still scanning — this page will update automatically."
        )
        if auto_refresh:
            time.sleep(3)
            st.rerun()
        return

    graded_devices: list[dict] = []
    with st.spinner("Grading devices…"):
        for dev in all_devices:
            try:
                graded_devices.append(_grade_device(dev))
            except Exception as exc:
                logger.exception(
                    "Failed to grade device %s: %s", dev.get("mac_address"), exc
                )

    # ---- Apply filters ----
    if grade_filter != "All":
        graded_devices = [d for d in graded_devices if d["grade"] == grade_filter]

    if search_query:
        q = search_query.lower()
        graded_devices = [
            d for d in graded_devices
            if q in d["name"].lower()
            or q in d["ip"].lower()
            or q in d["mac"].lower()
        ]

    # Sort: worst grade first (F → A) so problem devices surface at the top
    _grade_order = {"F": 0, "D": 1, "C": 2, "B": 3, "A": 4}
    graded_devices.sort(key=lambda d: _grade_order.get(d["grade"], 5))

    # ---- Summary metrics ----
    total_count = len(graded_devices)
    healthy     = sum(1 for d in graded_devices if d["grade"] in ("A", "B"))
    needs_review = sum(1 for d in graded_devices if d["grade"] in ("C", "D"))
    at_risk     = sum(1 for d in graded_devices if d["grade"] == "F")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Devices shown", total_count)
    m2.metric("Healthy (A/B)", healthy)
    m3.metric("Needs review (C/D)", needs_review)
    m4.metric("At risk (F)", at_risk)

    st.divider()

    if not graded_devices:
        st.info("No devices match the current filter.")
        return

    # ---- Per-device rows ----
    for graded in graded_devices:
        grade   = graded["grade"]
        _, badge = _GRADE_COLORS.get(grade, ("grey", grade))
        col_name, col_ip, col_grade, col_score, col_tracked = st.columns(
            [4, 2, 1, 3, 2]
        )

        with col_name:
            st.markdown(f"**{graded['name']}**")
            st.caption(graded["mac"])
        with col_ip:
            st.markdown(graded["ip"])
        with col_grade:
            st.markdown(badge)
        with col_score:
            color = _score_color(graded["total"])
            st.markdown(
                f"<span style='color:var(--{color})'><b>{graded['total']}/100</b></span>",
                unsafe_allow_html=True,
            )
            st.progress(graded["total"] / 100)
        with col_tracked:
            tracked = common.config_get(f"tracked@{graded['mac']}", default=False)
            if tracked:
                st.markdown(":red[⚠ Ad tracker]")
            else:
                st.markdown(":green[✓ Clean]")

        with st.expander(f"View full breakdown → {graded['name']}", expanded=False):
            _render_device_detail(graded)

        st.divider()

    # ---- Legend ----
    with st.expander("Grading criteria explained"):
        st.markdown(
            """
| Criterion | Weight | What it measures |
|---|---|---|
| Ad / tracker avoidance | 30% | Fraction of remote hostnames that are known ad or tracking domains |
| Vendor identification | 20% | Whether the device's manufacturer can be confirmed via OUI or the Device ID API |
| Hostname diversity | 20% | Number of distinct remote hosts contacted — more is riskier |
| Traffic volume | 15% | Average bits/s over the last 60 s — sustained high traffic is a warning sign |
| Encryption estimate | 15% | Inferred TLS/HTTPS posture based on vendor and observed behaviour |

**Grade scale:** A ≥ 85 · B ≥ 70 · C ≥ 55 · D ≥ 40 · F < 40
            """
        )

    # Auto-refresh loop
    if auto_refresh:
        time.sleep(5)
        st.rerun()
