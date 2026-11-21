"""
Privacy label scoring — pure functions, no Streamlit / DB imports.

Implements the rubric of "From Observation to Label: Automating Privacy
Assessment of IoT Devices Using Packet Sniffing" (Ticu-Jianu & Boja,
ConferenceIE 2026), section 4.2.  Every dimension accumulates penalty points
and maps to a letter through ONE table:

    0–1 → A | 2–3 → B | 4–5 → C | 6–8 → D | 9–11 → E | 12–14 → F | ≥15 → G

Overall = simple average of the four letters, rounded half-up.
"Sensitive" data = Medical, Audio, Video, Location; sensitive amplification
is ×2 wherever the paper says "doubled".

Interpretations where the paper is silent or ambiguous (approved by author):
  (a) remote-flow bands read as >90 % +3, >60 % +2, >20 % +1
  (b) encryption: Partially +1, Unknown +3 (opacity = risk)
  (c) sensitive data off-device: +2 (remote-ratio bullet) AND +2 per type
  (d) declared routing jurisdictions pre-filled from observed countries
  (e) Partners / Advertisers sharing +2 (×2 sensitive); Cloud vendors only +1
  (f) legal commitments + certifications: −1 each, capped at −3, floor 0
  (h) trackers scored under Disclosure (Table 1)
  (i) undisclosed retention +3 kept as published
Undisclosed storage jurisdiction +2 and undisclosed declared routing +1 are
carried over from the conference implementation.

"Flows" are connections: rows of network_flows sharing the same
(endpoint pair, protocol) count once until the pair is idle > 60 s
(see privacy_labels_page.merge_flow_rows).
"""

GRADES = ["A", "B", "C", "D", "E", "F", "G"]
GRADE_TO_NUM = {g: i for i, g in enumerate(GRADES)}
DIMENSIONS = ("awareness", "disclosure", "storage", "control")

SENSITIVE_TYPES = {"Medical", "Audio", "Video", "Location"}

_GRADE_THRESHOLDS = [(1, "A"), (3, "B"), (5, "C"), (8, "D"), (11, "E"), (14, "F")]

RETENTION_OPTIONS = [
    "Session only", "Up to 30 days", "30–180 days", "6 months – 1 year",
    "1–3 years", "3+ years", "Undisclosed",
]
_RETENTION_PENALTY = dict(zip(RETENTION_OPTIONS, [0, 1, 2, 2, 4, 5, 3]))
# Option labels used by the conference build, mapped onto the paper's buckets.
_LEGACY_RETENTION = {
    "Up to 6 months": "30–180 days",
    "Up to 1 year":   "6 months – 1 year",
    "Up to 3 years":  "1–3 years",
    "10+ years":      "3+ years",
}

EU_COUNTRIES = {
    "Austria", "Belgium", "Bulgaria", "Croatia", "Cyprus", "Czechia",
    "Denmark", "Estonia", "Finland", "France", "Germany", "Greece", "Hungary",
    "Ireland", "Italy", "Latvia", "Lithuania", "Luxembourg", "Malta",
    "Netherlands", "Poland", "Portugal", "Romania", "Slovakia", "Slovenia",
    "Spain", "Sweden",
}
_COUNTRY_TO_JURISDICTION = {
    "United States": "USA", "China": "China", "Russia": "Russia",
    "Australia": "Australia",
}


def countries_to_jurisdictions(countries) -> list[str]:
    """Map GeoLite country names onto the form's jurisdiction options."""
    out = set()
    for c in countries:
        out.add("EU" if c in EU_COUNTRIES else _COUNTRY_TO_JURISDICTION.get(c, "Other"))
    return sorted(out)


# ponytail: port-based classification; a proprietary protocol on an unlisted port
# lands in "other". Extend the sets as devices show up.
TLS_PORTS = {443, 8443, 853, 8883, 8886, 5228, 5223, 993, 995, 465}
PLAINTEXT_PORTS = {80, 8080, 1883, 21, 23, 25, 110, 143}
PUBLIC_DNS_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
                  "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15"}


def encryption_breakdown(stats: dict) -> dict:
    """Remote bytes by port class, from stats['port_bytes'] = {'tcp/443': bytes}."""
    enc = plain = other = 0
    plain_ports = set()
    for key, n in stats.get("port_bytes", {}).items():
        port = int(key.split("/")[1]) if key.split("/")[1].isdigit() else -1
        if port in TLS_PORTS:
            enc += n
        elif port in PLAINTEXT_PORTS:
            plain += n
            plain_ports.add(key)
        else:
            other += n
    total = enc + plain + other
    return dict(enc=enc, plain=plain, other=other, total=total,
                pct_encrypted=round(100 * enc / total) if total else None,
                plaintext_ports=sorted(plain_ports))


def measured_encryption(stats: dict) -> str:
    """B4 value suggested by traffic: Yes / Partially / No / Unknown."""
    e = encryption_breakdown(stats)
    if not e["total"]:
        return "Unknown"
    if e["plain"] == 0 and e["other"] / e["total"] < 0.1:
        return "Yes"
    return "No" if e["plain"] / e["total"] > 0.5 else "Partially"


def hidden_share(stats: dict) -> float | None:
    """Fraction of remote IPs never named by DNS/SNI (None if no remote IPs)."""
    ips = stats.get("remote_ips", {})
    return len(unnamed_ips(stats)) / len(ips) if ips else None


def grade_convergence(snaps: list[dict], key: str = "overall") -> dict:
    """
    For one device's snapshots (sorted by ts): when did *key* reach its final
    value for good?  hours_to_stable is measured from the first snapshot;
    stable_for_hours says how long it has held since (the evidence margin).
    """
    if not snaps:
        return {}
    final, t_stable = snaps[-1][key], snaps[-1]["ts"]
    for s in reversed(snaps):
        if s[key] != final:
            break
        t_stable = s["ts"]
    return dict(final=final, n_snapshots=len(snaps),
                changes=sum(a[key] != b[key] for a, b in zip(snaps, snaps[1:])),
                hours_to_stable=round((t_stable - snaps[0]["ts"]) / 3600, 2),
                stable_for_hours=round((snaps[-1]["ts"] - t_stable) / 3600, 2))


def default_fields(stats: dict) -> dict:
    """Conservative 'undisclosed' defaults used until an auditor saves fields.
    Encryption in transit defaults to what the traffic shows, when it shows anything."""
    return dict(
        data_types=["Network"],
        collection_freq="Unknown",
        granularity="Unknown",
        access_ctrl="Unknown",
        purpose=["Unknown"],
        third_party=["Cloud vendors"],
        jurisdictions=countries_to_jurisdictions(stats["unique_countries"]),
        cloud_routing="Yes" if stats["remote_flows"] > 0 else "Unknown",
        encryption_transit=measured_encryption(stats),
        local_storage="Unknown",
        remote_storage="Unknown",
        retention="Undisclosed",
        stored_exposure="Unknown",
        storage_jurisdiction=["Undisclosed"],
        user_access_data="Unknown",
        user_stop_transfer="Unknown",
        user_delete="Unknown",
        transparency_reports="Unknown",
        legal_commitments=["None"],
        certifications=["None"],
    )


def merged_fields(stats: dict, saved: dict) -> dict:
    """Saved assessment over defaults, with legacy option labels upgraded."""
    f = default_fields(stats)
    f.update({k: v for k, v in saved.items() if k in f})
    f["retention"] = _LEGACY_RETENTION.get(f["retention"], f["retention"])
    return f


def penalty_to_grade(score: int) -> str:
    for upper, letter in _GRADE_THRESHOLDS:
        if score <= upper:
            return letter
    return "G"


def avg_grade(*grades: str) -> str:
    nums = [GRADE_TO_NUM[g] for g in grades if g in GRADE_TO_NUM]
    if not nums:
        return "G"
    # Half-up, not Python's banker's rounding (2.5 → D, not C).
    return GRADES[min(6, int(sum(nums) / len(nums) + 0.5))]


def _is_sensitive(f: dict) -> bool:
    return bool(SENSITIVE_TYPES & set(f["data_types"]))


def connections_per_hour(stats: dict) -> tuple[float, float]:
    first, last = stats.get("first_flow_ts", 0), stats.get("last_flow_ts", 0)
    hours = max(1.0, (last - first) / 3600) if first > 0 else 1.0
    return stats["flow_count"] / hours, hours


# ──────────────────────────────────────────────────────────────────────────
# A · Data Awareness
# ──────────────────────────────────────────────────────────────────────────

def unnamed_ips(stats: dict) -> list[str]:
    """Remote IPs for which no DNS/SNI hostname was ever observed."""
    return sorted(ip for ip, host in stats.get("remote_ips", {}).items() if not host)


def score_awareness(stats: dict, f: dict) -> tuple[int, list[str]]:
    score, r = 0, []

    mb = stats["upload_bytes"] / 1_000_000
    p = 3 if mb > 100 else 2 if mb > 10 else 1 if mb > 1 else 0
    score += p
    r.append(f"Upload volume {mb:.2f} MB (+{p})")

    # Devices that skip DNS/SNI (e.g. Tuya) expose no hostnames, so remote IPs
    # never named count as destinations too, or they would look falsely quiet.
    nd, nu = len(stats["unique_domains"]), len(unnamed_ips(stats))
    n = nd + nu
    p = 2 if n > 10 else 1 if n > 3 else 0
    score += p
    r.append(f"{n} distinct destinations contacted ({nd} domains + {nu} unnamed IPs) (+{p})")

    p = 1 if stats["flow_count"] > 500 else 0
    score += p
    r.append(f"{stats['flow_count']:,} connections observed (+{p}, beacon if > 500)")

    freq = f["collection_freq"]
    p = {"Continuous": 3, "Periodic": 1, "On-demand": 0}.get(freq, 1)
    score += p
    r.append(f"[A1] Declared collection frequency '{freq}' (+{p})")

    rate, hours = connections_per_hour(stats)
    if (freq == "On-demand" and rate > 10) or (freq == "Periodic" and rate > 60):
        score += 2
        r.append(f"[A1-X] {rate:.1f} connections/hour over {hours:.1f} h "
                 f"contradicts '{freq}' (+2)")

    gran = f["granularity"]
    p = {"Raw (high detail)": 2, "Fine": 1, "Coarse": 0, "Anonymous": 0}.get(gran, 1)
    score += p
    r.append(f"[A2] Data granularity '{gran}' (+{p})")
    return score, r


# ──────────────────────────────────────────────────────────────────────────
# B · Data Disclosure
# ──────────────────────────────────────────────────────────────────────────

def score_disclosure_traffic(stats: dict) -> tuple[int, list[str]]:
    score, r = 0, []

    ratio = stats["remote_flows"] / max(1, stats["flow_count"])
    p = 3 if ratio > 0.9 else 2 if ratio > 0.6 else 1 if ratio > 0.2 else 0
    score += p
    r.append(f"{ratio:.0%} of connections are remote (+{p})")

    n = len(stats["unique_countries"])
    p = 2 if n >= 5 else 1 if n >= 2 else 0
    score += p
    r.append(f"{n} destination countries"
             f"{': ' + ', '.join(stats['unique_countries']) if n else ''} (+{p})")

    t = stats["tracker_domains"]
    p = 2 if len(t) > 1 else 1 if t else 0
    score += p
    r.append(f"{len(t)} tracker domains{': ' + ', '.join(t) if t else ''} (+{p})")
    return score, r


def score_disclosure_manual(stats: dict, f: dict) -> tuple[int, list[str]]:
    score, r = 0, []
    sens = _is_sensitive(f)
    mult = 2 if sens else 1
    sens_types = sorted(SENSITIVE_TYPES & set(f["data_types"]))

    if sens and stats["remote_flows"] > 0:
        p = 2 + 2 * len(sens_types)
        score += p
        r.append(f"[B1] Sensitive data ({', '.join(sens_types)}) leaves the LAN: "
                 f"+2 remote, +2 per type (+{p})")

    tp = set(f["third_party"])
    if tp & {"Government", "Data brokers"}:
        p = 3 * mult
    elif tp & {"Partners", "Advertisers"}:
        p = 2 * mult
    elif tp == {"Cloud vendors"}:
        p = 1
    else:
        p = 0
    score += p
    r.append(f"[B2] Third-party sharing: {', '.join(sorted(tp)) or 'None'} (+{p})")

    jur = list(f["jurisdictions"])
    p = max(0, len(jur) - 1) if jur else 1
    score += p
    r.append(f"[B3] Routing jurisdictions: {', '.join(jur) or 'undeclared'} (+{p})")

    enc = f["encryption_transit"]
    p = {"Yes": 0, "Partially": 1, "No": 10 if sens else 3}.get(enc, 3)
    score += p
    r.append(f"[B4] Encryption in transit '{enc}' (+{p})")
    m = measured_encryption(stats)
    if m != "Unknown" and m != enc:
        e = encryption_breakdown(stats)
        r.append(f"[B4-X] Declared '{enc}' but traffic measures '{m}' "
                 f"({e['pct_encrypted']}% of remote bytes on TLS ports"
                 f"{'; plaintext: ' + ', '.join(e['plaintext_ports']) if e['plaintext_ports'] else ''}) (no penalty)")

    p = 0 if f["cloud_routing"] == "No" else 1
    score += p
    r.append(f"[B5] Cloud routing for local actions '{f['cloud_routing']}' (+{p})")

    purpose = set(f["purpose"])
    p = (3 * mult if "Marketing" in purpose else 0) \
        + (2 * mult if "Behavioural Profiling" in purpose else 0) \
        + (2 if "Unknown" in purpose else 0)
    score += p
    r.append(f"[B6] Purpose: {', '.join(sorted(purpose)) or 'none declared'} (+{p})")

    if f["granularity"] == "Raw (high detail)":
        score += 1
        r.append("[B7] Raw-granularity data transmitted (+1)")
    return score, r


# ──────────────────────────────────────────────────────────────────────────
# C · Data Storage
# ──────────────────────────────────────────────────────────────────────────

def score_storage(f: dict) -> tuple[int, list[str]]:
    score, r = 0, []
    sens = _is_sensitive(f)

    rs = f["remote_storage"]
    p = {"Yes": 5 if sens else 3, "Partially": 2, "No": 0}.get(rs, 1)
    score += p
    r.append(f"[C2] Remote/cloud storage '{rs}' (+{p})")

    ret = f["retention"]
    p = _RETENTION_PENALTY.get(ret, 3)
    score += p
    r.append(f"[C3] Retention '{ret}' (+{p})")

    exp = f["stored_exposure"]
    if exp == "Publicly accessible after X years":
        p = 10 if sens else 1
    else:
        p = 2 if exp == "Unknown" else 0
    score += p
    r.append(f"[C4] Stored data exposure '{exp}' (+{p})")

    sj = [j for j in f["storage_jurisdiction"] if j != "Undisclosed"]
    p = len(sj) - 1 if sj else 2
    score += p
    r.append(f"[C5] Storage jurisdiction: {', '.join(sj) or 'undisclosed'} (+{p})")
    return score, r


# ──────────────────────────────────────────────────────────────────────────
# D · User Control & Transparency
# ──────────────────────────────────────────────────────────────────────────

def score_control(f: dict) -> tuple[int, list[str]]:
    score, r = 0, []
    mult = 2 if _is_sensitive(f) else 1
    yes_no = {"Yes": 0, "Partially": 1, "No": 3}

    p = {"Granular permissions": 0, "Monolithic opt-out": 1, "No choice": 3}.get(
        f["access_ctrl"], 3) * mult
    score += p
    r.append(f"[D0] Access customisation '{f['access_ctrl']}' (+{p})")

    for tag, key, label in (("D1", "user_access_data", "User access to stored data"),
                            ("D2", "user_stop_transfer", "User can stop transfers")):
        p = yes_no.get(f[key], 3) * mult
        score += p
        r.append(f"[{tag}] {label} '{f[key]}' (+{p})")

    if f["remote_storage"] == "No":
        r.append("[D3] No remote storage — deletion right not applicable (+0)")
    else:
        p = yes_no.get(f["user_delete"], 3) * mult
        score += p
        r.append(f"[D3] User can delete data '{f['user_delete']}' (+{p})")

    p = {"Yes": 0, "No": 2}.get(f["transparency_reports"], 1)
    score += p
    r.append(f"[D4] Transparency reports '{f['transparency_reports']}' (+{p})")

    active = [c for c in f["legal_commitments"] + f["certifications"] if c != "None"]
    bonus = min(len(active), 3)
    if bonus:
        r.append(f"[D5] Legal commitments / certifications: {', '.join(active)} "
                 f"(−{bonus}, capped at −3)")
    return max(0, score - bonus), r


# ──────────────────────────────────────────────────────────────────────────
# Whole-device grading — the single entry point for every view
# ──────────────────────────────────────────────────────────────────────────

_UNDISCLOSED = {"Unknown", "Undisclosed"}
_STORAGE_CONTROL_FIELDS = (
    "local_storage", "remote_storage", "retention", "stored_exposure",
    "storage_jurisdiction", "access_ctrl", "user_access_data",
    "user_stop_transfer", "user_delete", "transparency_reports",
)


def missing_evidence(f: dict) -> list[str]:
    """Storage / Control fields still undisclosed (assessment incomplete)."""
    out = []
    for k in _STORAGE_CONTROL_FIELDS:
        if k == "user_delete" and f["remote_storage"] == "No":
            continue
        v = f[k]
        if set(v) <= _UNDISCLOSED if isinstance(v, list) else v in _UNDISCLOSED:
            out.append(k)
    return out


def grade_device(stats: dict, saved: dict) -> dict:
    """
    Grade one device from accumulated traffic stats and a saved assessment
    (``{}`` when none).  ``saved["overrides"]`` may map a dimension to a
    letter chosen by the auditor; computed grades are always reported too.
    """
    f = merged_fields(stats, saved)
    a_s, a_r = score_awareness(stats, f)
    dt_s, dt_r = score_disclosure_traffic(stats)
    dm_s, dm_r = score_disclosure_manual(stats, f)
    s_s, s_r = score_storage(f)
    c_s, c_r = score_control(f)

    scores = dict(awareness=a_s, disclosure=dt_s + dm_s, storage=s_s, control=c_s)
    computed = {d: penalty_to_grade(s) for d, s in scores.items()}
    overrides = {d: g for d, g in (saved.get("overrides") or {}).items()
                 if d in computed and g in GRADE_TO_NUM}
    final = {**computed, **overrides}
    return dict(
        fields=f,
        scores=scores,
        computed=computed,
        overrides=overrides,
        final=final,
        overall=avg_grade(*final.values()),
        reasons=dict(awareness=a_r, disclosure=dt_r + dm_r, storage=s_r, control=c_r),
        traffic_only=dict(
            awareness_score=a_s, disclosure_score=dt_s,
            disclosure_grade=penalty_to_grade(dt_s), disclosure_reasons=dt_r,
        ),
        missing=missing_evidence(f),
    )
