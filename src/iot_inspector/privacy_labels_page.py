"""
Privacy Labels Page — IoT Inspector
====================================
Grades each monitored device with the privacy labelling methodology of
Ticu-Jianu & Boja ("Tracing the Invisible", RoEduNet 2025) as automated in
"From Observation to Label" (ConferenceIE 2026).

The rubric itself lives in ``privacy_scoring`` (pure, unit-tested).  This
module accumulates traffic statistics and renders the UI.

──────────────────────────────────────────────────────────────────────────────
PERSISTENCE / MEASUREMENT
──────────────────────────────────────────────────────────────────────────────
Traffic statistics are accumulated into a ``privacy_stats`` table in the
IoT Inspector SQLite database (file-backed, see page_manager).  Each page load
merges only network_flows rows older than SETTLE_SECONDS, so that
  • the per-second byte counters of a row are final, and
  • libinspector's hostname back-fill (every 120 s) has already run.
Each row is therefore read exactly once, complete.

network_flows stores one row per (second, 5-tuple).  A *connection* is counted
once per (endpoint pair, protocol) until that pair is idle > FLOW_IDLE_SECONDS
(NetFlow-style inactive timeout).  flow_count / remote_flows / local_flows are
connection counts; open_flows holds the pairs still within the timeout.

Schema (privacy_stats):
    mac_address       TEXT  PRIMARY KEY
    flow_count, remote_flows, local_flows   INTEGER  (connections)
    upload_bytes, download_bytes            INTEGER
    unique_countries, unique_domains, tracker_domains   TEXT (JSON list)
    open_flows        TEXT  (JSON {pair_key: last_seen_ts})
    remote_ips        TEXT  (JSON {ip: hostname or ""})  -- "" = never named
                            by DNS/SNI; reverse DNS for those goes to ptr_names
    port_bytes        TEXT  (JSON {"tcp/443": bytes})  -- remote traffic by peer port

dns_queries (mac_address, resolver_ip, n, first_ts, last_ts): plain DNS queries
per resolver, from a packet callback (libinspector keeps DNS out of network_flows).
    first_flow_ts     REAL  -- earliest merged row
    last_flow_ts      REAL  -- upper bound already merged (observation end)
    updated_at        INTEGER
"""

import csv
import io
import ipaddress
import json
import logging
import socket
import time
import zipfile

import scapy.all as sc
import streamlit as st

import common
import libinspector.global_state
from libinspector.privacy import get_country_from_ip_addr, is_ad_tracked
from privacy_scoring import (
    DIMENSIONS, GRADES, PUBLIC_DNS_IPS, RETENTION_OPTIONS, encryption_breakdown,
    grade_convergence, grade_device, hidden_share, measured_encryption, unnamed_ips,
)

logger = logging.getLogger(__name__)

GRADE_COLORS = {
    "A": "#2e7d32",
    "B": "#558b2f",
    "C": "#f9a825",
    "D": "#ef6c00",
    "E": "#c62828",
    "F": "#6a1b9a",
    "G": "#1a1a1a",
}

CONFIG_PREFIX = "privacy_label@"

# ponytail: fixed lag; raise if libinspector's hostname loop gets slower than 120 s.
SETTLE_SECONDS    = 180
FLOW_IDLE_SECONDS = 60
SNAPSHOT_SECONDS  = 3600   # privacy_snapshots cadence (background thread)

_SNAPSHOT_STAT_COLS = ("flow_count", "remote_flows", "local_flows", "upload_bytes",
                       "download_bytes", "n_domains", "n_countries", "n_trackers",
                       "n_unnamed_ips", "n_remote_ips", "pct_encrypted", "n_public_resolvers")


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "kB", "MB"):
        if n < 1000:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.2f} GB"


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
                open_flows        TEXT    DEFAULT '{}',
                first_flow_ts     REAL    DEFAULT 0.0,
                last_flow_ts      REAL    DEFAULT 0.0,
                updated_at        INTEGER DEFAULT 0
            )
        """)
        cols = {r["name"] for r in db_conn.execute("PRAGMA table_info(privacy_stats)")}
        if "open_flows" not in cols:
            # Pre-v4 rows counted per-second rows as flows and never filled
            # countries: the table is a pure cache, so rebuild it.
            if "first_flow_ts" not in cols:
                db_conn.execute("ALTER TABLE privacy_stats ADD COLUMN first_flow_ts REAL DEFAULT 0.0")
            db_conn.execute("ALTER TABLE privacy_stats ADD COLUMN open_flows TEXT DEFAULT '{}'")
            db_conn.execute("DELETE FROM privacy_stats")
            logger.warning("[privacy_labels] privacy_stats migrated to v4 — rebuilding from network_flows.")
        if "remote_ips" not in cols:
            db_conn.execute("ALTER TABLE privacy_stats ADD COLUMN remote_ips TEXT DEFAULT '{}'")
            db_conn.execute("DELETE FROM privacy_stats")
            logger.warning("[privacy_labels] privacy_stats migrated to v5 — rebuilding from network_flows.")
        if "port_bytes" not in cols:
            db_conn.execute("ALTER TABLE privacy_stats ADD COLUMN port_bytes TEXT DEFAULT '{}'")
            db_conn.execute("DELETE FROM privacy_stats")
            logger.warning("[privacy_labels] privacy_stats migrated to v6 — rebuilding from network_flows.")
        db_conn.execute("""
            CREATE TABLE IF NOT EXISTS dns_queries (
                mac_address TEXT, resolver_ip TEXT, n INTEGER, first_ts INTEGER, last_ts INTEGER,
                PRIMARY KEY (mac_address, resolver_ip)
            )
        """)
        db_conn.execute(f"""
            CREATE TABLE IF NOT EXISTS privacy_snapshots (
                ts INTEGER, mac_address TEXT, period TEXT,
                {', '.join(f'{c} INTEGER' for c in _SNAPSHOT_STAT_COLS)},
                {', '.join(f'{d}_score INTEGER, {d}_grade TEXT, {d}_final TEXT' for d in DIMENSIONS)},
                overall TEXT, missing_fields INTEGER,
                PRIMARY KEY (ts, mac_address)
            )
        """)
        snap_cols = {r["name"] for r in db_conn.execute("PRAGMA table_info(privacy_snapshots)")}
        for c in _SNAPSHOT_STAT_COLS:
            if c not in snap_cols:
                db_conn.execute(f"ALTER TABLE privacy_snapshots ADD COLUMN {c} INTEGER")
        db_conn.execute("""
            CREATE TABLE IF NOT EXISTS ptr_names (
                ip_address TEXT PRIMARY KEY, ptr TEXT, updated_ts INTEGER
            )
        """)
        db_conn.execute("""
            CREATE TABLE IF NOT EXISTS privacy_markers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER, kind TEXT, label TEXT, mac_address TEXT, note TEXT
            )
        """)
        db_conn.commit()
    _SCHEMA_CREATED = True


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
            open_flows={}, remote_ips={}, port_bytes={}, first_flow_ts=0.0, last_flow_ts=0.0, updated_at=0,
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
        open_flows       = json.loads(row["open_flows"]       or "{}"),
        remote_ips       = json.loads(row["remote_ips"]       or "{}"),
        port_bytes       = json.loads(row["port_bytes"]       or "{}"),
        first_flow_ts    = float(row["first_flow_ts"] or 0.0),
        last_flow_ts     = float(row["last_flow_ts"]  or 0.0),
        updated_at       = row["updated_at"] or 0,
    )


def merge_flow_rows(acc: dict, rows, mac: str, lan_macs: set, upper_ts: float,
                    country_of=get_country_from_ip_addr, is_tracker=is_ad_tracked) -> dict:
    """
    Fold timestamp-ordered network_flows rows into the accumulator *acc*.

    Local vs remote: libinspector ARP-spoofs, so internet-bound rows carry the
    gateway MAC.  A connection is LOCAL only when the peer MAC is a known LAN
    device, the peer IP is private and no DNS hostname was resolved for it;
    everything else is REMOTE.  Country is looked up for remote peers only.
    """
    acc = dict(acc)
    open_flows = dict(acc["open_flows"])
    remote_ips = dict(acc.get("remote_ips", {}))
    port_bytes = dict(acc.get("port_bytes", {}))
    countries, domains, trackers = (set(acc[k]) for k in
                                    ("unique_countries", "unique_domains", "tracker_domains"))
    first_ts = acc["first_flow_ts"]

    for row in rows:
        ts = float(row["timestamp"] or 0)
        outbound = row["src_mac_address"] == mac
        nbytes = row["byte_count"] or 0
        if outbound:
            acc["upload_bytes"] += nbytes
        else:
            acc["download_bytes"] += nbytes

        peer = "dest" if outbound else "src"
        peer_mac = row[f"{peer}_mac_address"] or ""
        peer_ip = row[f"{peer}_ip_address"] or ""
        peer_host = row[f"{peer}_hostname"] or ""
        is_local = peer_mac in lan_macs and not peer_host and _is_private_ip(peer_ip)

        # Direction-insensitive key so request and response are one connection.
        ends = sorted([f"{row['src_ip_address']}:{row['src_port']}",
                       f"{row['dest_ip_address']}:{row['dest_port']}"])
        key = f"{ends[0]}|{ends[1]}|{row['protocol']}"
        last_seen = open_flows.get(key)
        if last_seen is None or ts - last_seen > FLOW_IDLE_SECONDS:
            acc["flow_count"] += 1
            acc["local_flows" if is_local else "remote_flows"] += 1
        open_flows[key] = ts

        if not is_local:
            country = country_of(peer_ip) if peer_ip else ""
            if country and country != "(local network)":
                countries.add(country)
            if peer_ip:
                remote_ips[peer_ip] = peer_host or remote_ips.get(peer_ip, "")
            pk = f"{row['protocol']}/{row[f'{peer}_port']}"
            port_bytes[pk] = port_bytes.get(pk, 0) + nbytes
        if peer_host:
            domains.add(peer_host)
            if is_tracker(peer_host):
                trackers.add(peer_host)
        if ts > 0 and (first_ts == 0 or ts < first_ts):
            first_ts = ts

    acc.update(
        unique_countries=sorted(countries),
        unique_domains=sorted(domains),
        tracker_domains=sorted(trackers),
        open_flows={k: t for k, t in open_flows.items()
                    if t >= upper_ts - FLOW_IDLE_SECONDS},
        remote_ips=remote_ips,
        port_bytes=port_bytes,
        first_flow_ts=first_ts,
        last_flow_ts=max(acc["last_flow_ts"], upper_ts),
    )
    return acc


def _update_accumulated_stats(mac: str):
    """Merge settled network_flows rows (older than SETTLE_SECONDS) into privacy_stats."""
    _ensure_schema()
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    acc = _load_accumulated_stats(mac, db_conn, rwlock)
    upper_ts = float(int(time.time()) - SETTLE_SECONDS)
    if upper_ts <= acc["last_flow_ts"]:
        return

    with rwlock:
        lan_macs = {r["mac_address"] for r in
                    db_conn.execute("SELECT mac_address FROM devices") if r["mac_address"]}
        rows = db_conn.execute("""
            SELECT timestamp, src_mac_address, dest_mac_address,
                   src_ip_address, dest_ip_address, src_hostname, dest_hostname,
                   src_port, dest_port, protocol, byte_count
            FROM network_flows
            WHERE (src_mac_address = ? OR dest_mac_address = ?)
              AND timestamp > ? AND timestamp <= ?
            ORDER BY timestamp
        """, (mac, mac, acc["last_flow_ts"], upper_ts)).fetchall()

    merged = merge_flow_rows(acc, rows, mac, lan_macs, upper_ts)
    merged["updated_at"] = int(time.time())

    cols = ("flow_count", "remote_flows", "local_flows", "upload_bytes", "download_bytes",
            "unique_countries", "unique_domains", "tracker_domains", "open_flows",
            "remote_ips", "port_bytes", "first_flow_ts", "last_flow_ts", "updated_at")
    values = [json.dumps(merged[c]) if isinstance(merged[c], (list, dict)) else merged[c]
              for c in cols]
    with rwlock:
        db_conn.execute(
            f"INSERT OR REPLACE INTO privacy_stats (mac_address, {', '.join(cols)}) "
            f"VALUES (?{', ?' * len(cols)})",
            [mac, *values],
        )
        db_conn.commit()
    if rows:
        logger.info("[privacy_labels] %s — merged %d rows (total %d connections, %d domains, %d countries)",
                    mac, len(rows), merged["flow_count"], len(merged["unique_domains"]),
                    len(merged["unique_countries"]))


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
# Reverse DNS for unnamed remote IPs  (kept out of libinspector's hostnames
# table, so PTR names never count as contacted domains)
# ──────────────────────────────────────────────────────────────────────────────

_SECOND_LEVEL = {"co", "com", "net", "org", "ac", "gov", "edu"}


def ptr_provider(ptr: str) -> str:
    """'ec2-3-64-85-28.eu-central-1.compute.amazonaws.com' → 'amazonaws.com'."""
    # ponytail: last-2/3-labels heuristic; use tldextract if odd ccTLDs show up.
    labels = ptr.lower().rstrip(".").split(".")
    n = 3 if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2 else 2
    return ".".join(labels[-n:])


def resolve_ptr_names(batch: int = 50):
    """Background thread body: reverse-resolve unnamed remote IPs not yet looked up."""
    _ensure_schema()
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    with rwlock:
        done = {r["ip_address"] for r in db_conn.execute("SELECT ip_address FROM ptr_names")}
        todo = {ip for r in db_conn.execute("SELECT remote_ips FROM privacy_stats")
                for ip, host in json.loads(r["remote_ips"] or "{}").items()
                if not host and ip not in done}
    for ip in sorted(todo)[:batch]:
        try:
            ptr = socket.gethostbyaddr(ip)[0]
        except OSError:
            ptr = ""   # no PTR record: remember the miss, don't retry
        with rwlock:
            db_conn.execute("INSERT OR REPLACE INTO ptr_names VALUES (?, ?, ?)",
                            (ip, ptr, int(time.time())))


def record_dns_query(pkt):
    """Packet callback: count plain DNS queries per (device, resolver)."""
    l4 = pkt[sc.UDP] if sc.UDP in pkt else pkt[sc.TCP] if sc.TCP in pkt else None
    if l4 is None or l4.dport != 53 or sc.IP not in pkt or sc.Ether not in pkt \
            or not pkt.haslayer(sc.DNS) or pkt[sc.DNS].qr != 0:
        return
    mac = pkt[sc.Ether].src
    if mac == libinspector.global_state.host_mac_addr:
        return   # the spoofing host re-forwarding a device's query
    _ensure_schema()
    now = int(time.time())
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    with rwlock:
        db_conn.execute(
            "INSERT INTO dns_queries VALUES (?, ?, 1, ?, ?) ON CONFLICT(mac_address, resolver_ip) "
            "DO UPDATE SET n = n + 1, last_ts = excluded.last_ts",
            (mac, pkt[sc.IP].dst, now, now))


def dns_evidence(mac: str, stats: dict) -> dict:
    """Resolvers used: local (gateway / hotspot) vs public ones that bypass the
    network's DNS, plus DoT/DoH (flows to well-known public resolvers)."""
    _ensure_schema()
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    with rwlock:
        resolvers = {r["resolver_ip"]: r["n"] for r in db_conn.execute(
            "SELECT resolver_ip, n FROM dns_queries WHERE mac_address = ? ORDER BY n DESC", (mac,))}
    public = {ip: n for ip, n in resolvers.items() if not _is_private_ip(ip)}
    encrypted = sorted(ip for ip in stats.get("remote_ips", {}) if ip in PUBLIC_DNS_IPS)
    return dict(resolvers=resolvers, public=public, encrypted_dns=encrypted,
                n_public_resolvers=len(set(public) | set(encrypted)))


def measured_evidence(mac: str, stats: dict) -> dict:
    """Traffic-derived evidence shown next to the label; does not change the grade
    except encryption, which is the B4 default when the auditor left it unset."""
    e = encryption_breakdown(stats)
    hs = hidden_share(stats)
    return dict(encryption=e, measured_encryption=measured_encryption(stats),
                hidden_share=hs, n_remote_ips=len(stats.get("remote_ips", {})),
                dns=dns_evidence(mac, stats))


def render_measured_evidence(mac: str, stats: dict):
    ev = measured_evidence(mac, stats)
    e, dns = ev["encryption"], ev["dns"]
    c1, c2, c3 = st.columns(3)
    c1.metric("Encrypted remote bytes", f"{e['pct_encrypted']}%" if e["total"] else "—",
              help=f"Measured B4: {ev['measured_encryption']}. TLS ports {_fmt_bytes(e['enc'])}, "
                   f"plaintext {_fmt_bytes(e['plain'])}, other ports {_fmt_bytes(e['other'])}.")
    c2.metric("Hidden destinations", f"{ev['hidden_share']:.0%}" if ev["hidden_share"] is not None else "—",
              help=f"{len(unnamed_ips(stats))} of {ev['n_remote_ips']} remote IPs never named by DNS/SNI.")
    c3.metric("Public DNS resolvers", dns["n_public_resolvers"],
              help="Resolvers outside the LAN bypass the network's own DNS (and any filtering on it).")
    if e["plaintext_ports"]:
        st.warning("Plaintext remote traffic on: " + ", ".join(e["plaintext_ports"]), icon="🔓")
    lines = []
    if dns["resolvers"]:
        lines.append("DNS queries per resolver: " + ", ".join(
            f"{ip}{' (public)' if ip in dns['public'] else ''} ×{n}" for ip, n in dns["resolvers"].items()))
    if dns["encrypted_dns"]:
        lines.append("Encrypted DNS (DoT/DoH) to: " + ", ".join(dns["encrypted_dns"]))
    for line in lines:
        st.caption(line)


def hosting_providers(stats: dict) -> dict:
    """{provider: n_ips} over this device's unnamed IPs, from reverse DNS."""
    ips = unnamed_ips(stats)
    if not ips:
        return {}
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    with rwlock:
        ptrs = dict(db_conn.execute(
            f"SELECT ip_address, ptr FROM ptr_names WHERE ip_address IN ({','.join('?' * len(ips))})",
            ips).fetchall())
    out = {}
    for ip in ips:
        p = ptr_provider(ptrs[ip]) if ptrs.get(ip) else ("(no PTR)" if ip in ptrs else "(pending)")
        out[p] = out.get(p, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


# ──────────────────────────────────────────────────────────────────────────────
# Experiment markers, hourly snapshots, dataset export
# ──────────────────────────────────────────────────────────────────────────────

def add_marker(kind: str, label: str, mac: str = "", note: str = ""):
    """kind = 'period' (lasts until the next period) or 'event' (instant)."""
    _ensure_schema()
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    with rwlock:
        db_conn.execute(
            "INSERT INTO privacy_markers (ts, kind, label, mac_address, note) VALUES (?,?,?,?,?)",
            (int(time.time()), kind, label.strip(), mac, note.strip()),
        )
        db_conn.commit()


def get_markers(limit: int = 20) -> list[dict]:
    _ensure_schema()
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    with rwlock:
        return [dict(r) for r in db_conn.execute(
            "SELECT * FROM privacy_markers ORDER BY ts DESC, id DESC LIMIT ?", (limit,))]


def current_period() -> str:
    _ensure_schema()
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    with rwlock:
        row = db_conn.execute("SELECT label FROM privacy_markers WHERE kind = 'period' "
                              "ORDER BY ts DESC, id DESC LIMIT 1").fetchone()
    return row["label"] if row else ""


def _snapshot_row(ts: int, mac: str, period: str, stats: dict, g: dict) -> dict:
    row = dict(ts=ts, mac_address=mac, period=period,
               flow_count=stats["flow_count"], remote_flows=stats["remote_flows"],
               local_flows=stats["local_flows"], upload_bytes=stats["upload_bytes"],
               download_bytes=stats["download_bytes"],
               n_domains=len(stats["unique_domains"]),
               n_countries=len(stats["unique_countries"]),
               n_trackers=len(stats["tracker_domains"]),
               n_unnamed_ips=len(unnamed_ips(stats)),
               n_remote_ips=len(stats.get("remote_ips", {})),
               pct_encrypted=encryption_breakdown(stats)["pct_encrypted"],
               n_public_resolvers=dns_evidence(mac, stats)["n_public_resolvers"],
               overall=g["overall"], missing_fields=len(g["missing"]))
    for d in DIMENSIONS:
        row.update({f"{d}_score": g["scores"][d], f"{d}_grade": g["computed"][d],
                    f"{d}_final": g["final"][d]})
    return row


def snapshot_all():
    """Background thread body: record one graded snapshot per device."""
    _ensure_schema()
    ts, period = int(time.time()), current_period()
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    with rwlock:
        last = db_conn.execute("SELECT MAX(ts) FROM privacy_snapshots").fetchone()[0] or 0
    if ts - last < SNAPSHOT_SECONDS // 2:
        return  # another snapshot thread (e.g. after a Streamlit module reload) just ran
    rows = [_snapshot_row(ts, d["mac_address"], period, stats, grade_device(stats, saved))
            for d in common.get_all_devices()
            for stats, saved in [(get_traffic_stats(d["mac_address"]),
                                  load_assessment(d["mac_address"]))]]
    if not rows:
        return
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    cols = list(rows[0])
    with rwlock:
        db_conn.executemany(
            f"INSERT OR REPLACE INTO privacy_snapshots ({', '.join(cols)}) "
            f"VALUES ({', '.join('?' * len(cols))})",
            [[r[c] for c in cols] for r in rows],
        )
        db_conn.commit()
    logger.info("[privacy_labels] Snapshot of %d devices (period '%s')", len(rows), period)


def _csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    if rows:
        w = csv.DictWriter(buf, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return buf.getvalue()


def build_dataset_zip() -> bytes:
    """snapshots / markers / labels_current / traffic_per_minute CSVs, zipped."""
    _ensure_schema()
    db_conn, rwlock = libinspector.global_state.db_conn_and_lock
    with rwlock:
        snapshots = [dict(r) for r in db_conn.execute(
            "SELECT * FROM privacy_snapshots ORDER BY ts, mac_address")]
        markers = [dict(r) for r in db_conn.execute("SELECT * FROM privacy_markers ORDER BY ts, id")]
        devices = [dict(r) for r in db_conn.execute(
            "SELECT mac_address, ip_address FROM devices WHERE is_gateway = 0")]
    macs = {d["mac_address"] for d in devices}
    with rwlock:
        # Per-minute activity from raw flows; rows are per (second, 5-tuple).
        per_minute = [dict(r) for r in db_conn.execute("""
            SELECT mac_address, (timestamp / 60) * 60 AS minute_ts,
                   SUM(up) AS upload_bytes, SUM(down) AS download_bytes,
                   COUNT(*) AS flow_rows
            FROM (
                SELECT src_mac_address AS mac_address, timestamp, byte_count AS up, 0 AS down
                FROM network_flows
                UNION ALL
                SELECT dest_mac_address, timestamp, 0, byte_count FROM network_flows
            )
            GROUP BY mac_address, minute_ts
            ORDER BY minute_ts, mac_address
        """) if r["mac_address"] in macs]

    now = int(time.time())
    labels = []
    for d in devices:
        mac = d["mac_address"]
        stats, saved = get_traffic_stats(mac), load_assessment(mac)
        g = grade_device(stats, saved)
        row = _snapshot_row(now, mac, current_period(), stats, g)
        row.update(
            name=common.get_device_custom_name(mac), ip_address=d["ip_address"],
            first_flow_ts=stats["first_flow_ts"], last_flow_ts=stats["last_flow_ts"],
            countries=";".join(stats["unique_countries"]),
            trackers=";".join(stats["tracker_domains"]),
            domains=";".join(stats["unique_domains"]),
            unnamed_ips=";".join(unnamed_ips(stats)),
            hosting_providers_ptr=";".join(f"{p}={n}" for p, n in hosting_providers(stats).items()),
            measured_encryption=measured_encryption(stats),
            plaintext_ports=";".join(encryption_breakdown(stats)["plaintext_ports"]),
            port_bytes=json.dumps(stats.get("port_bytes", {})),
            hidden_share=hidden_share(stats),
            dns_resolvers=";".join(f"{ip}={n}" for ip, n in dns_evidence(mac, stats)["resolvers"].items()),
            encrypted_dns=";".join(dns_evidence(mac, stats)["encrypted_dns"]),
            overrides=json.dumps(g["overrides"]),
            missing=";".join(g["missing"]),
            **{f"field_{k}": ";".join(v) if isinstance(v, list) else v
               for k, v in g["fields"].items()},
            **{f"{dim}_reasons": " | ".join(g["reasons"][dim]) for dim in DIMENSIONS},
        )
        labels.append(row)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("snapshots.csv", _csv(snapshots))
        z.writestr("markers.csv", _csv(markers))
        z.writestr("labels_current.csv", _csv(labels))
        z.writestr("traffic_per_minute.csv", _csv(per_minute))
        z.writestr("convergence.csv", _csv(convergence_rows(snapshots)))
    return buf.getvalue()


def convergence_rows(snapshots: list[dict]) -> list[dict]:
    """One row per (device, grade column): hours until it settled on its final value."""
    by_mac = {}
    for s in sorted(snapshots, key=lambda s: s["ts"]):
        by_mac.setdefault(s["mac_address"], []).append(s)
    out = []
    for mac, snaps in by_mac.items():
        for key in ("overall", *(f"{d}_grade" for d in DIMENSIONS)):
            out.append(dict(mac_address=mac, name=common.get_device_custom_name(mac),
                            grade=key, **grade_convergence(snaps, key)))
    return out


# ──────────────────────────────────────────────────────────────────────────────
# UI helpers
# ──────────────────────────────────────────────────────────────────────────────

DIM_LABELS = {
    "awareness":  ("🔍", "Awareness"),
    "disclosure": ("📤", "Disclosure"),
    "storage":    ("🗄️", "Storage"),
    "control":    ("🔒", "Control & Transparency"),
}


def _reasons_expander(title: str, reasons: list[str], grade: str, icon: str = "ℹ️"):
    with st.expander(f"{icon} Why {grade}? — {title}"):
        for r in reasons:
            st.markdown(f"- {r}")


def _select(label, options, value, key, **kw):
    return st.selectbox(label, options,
                        index=options.index(value) if value in options else len(options) - 1,
                        key=key, **kw)


def _missing_note(g: dict):
    if g["missing"]:
        st.warning(
            f"**Assessment incomplete** — {len(g['missing'])} Storage/Control field(s) "
            f"still undisclosed and scored with conservative defaults: "
            f"{', '.join(g['missing'])}.",
            icon="🧩",
        )


# ──────────────────────────────────────────────────────────────────────────────
# Dashboard
# ──────────────────────────────────────────────────────────────────────────────

def _render_dashboard(devices: list[dict]):
    st.caption(
        "Grades reflect the **entire capture history**. "
        "✏️ = saved assessment · 🤖 = traffic + conservative defaults · "
        "🧩 = evidence missing · ✋ = auditor override · ⚠️ = overall D or worse."
    )

    header_cols = st.columns([2.5, 1, 1, 1, 1, 1.2])
    for col, h in zip(header_cols, ["Device", "Awareness", "Disclosure", "Storage", "Control", "Overall"]):
        col.markdown(f"**{h}**")
    st.divider()

    for d in devices:
        mac   = d["mac_address"]
        name  = common.get_device_custom_name(mac)
        stats = get_traffic_stats(mac)
        saved = load_assessment(mac)
        g     = grade_device(stats, saved)

        marks = (" ⚠️" if g["overall"] in ("D", "E", "F", "G") else "") \
            + (" ✏️" if saved else " 🤖") \
            + (" 🧩" if g["missing"] else "") \
            + (" ✋" if g["overrides"] else "")
        updated = (time.strftime("%Y-%m-%d %H:%M", time.localtime(stats["updated_at"]))
                   if stats["updated_at"] else "never")

        row_cols = st.columns([2.5, 1, 1, 1, 1, 1.2])
        row_cols[0].markdown(
            f"**{name}**{marks}  \n"
            f"`{mac}` &nbsp; `{d['ip_address']}`  \n"
            f"<span style='font-size:11px;color:grey;'>"
            f"{stats['flow_count']:,} connections · {_fmt_bytes(stats['upload_bytes'])} ↑ · "
            f"last updated {updated}</span>",
            unsafe_allow_html=True,
        )
        for col, grade in zip(row_cols[1:], [*(g["final"][k] for k in DIMENSIONS), g["overall"]]):
            col.markdown(grade_badge(grade, 22), unsafe_allow_html=True)
        st.divider()


# ──────────────────────────────────────────────────────────────────────────────
# Label editor
# ──────────────────────────────────────────────────────────────────────────────

def _render_assessment_tab(mac: str, stats: dict, saved: dict):
    f0 = grade_device(stats, saved)["fields"]

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("#### 🔍 A. Data Awareness")
        st.caption("Traffic proxies (upload, domains, connections) plus the declared fields below.")
        data_types = st.multiselect(
            "Data types collected",
            ["Audio", "Video", "Medical", "Location", "Environmental",
             "Behavioural", "Network", "Unknown"],
            default=f0["data_types"], key=f"dt_{mac}",
            help="Medical, Audio, Video and Location are sensitive — they double "
                 "penalties in Disclosure, Storage and Control.",
        )
        collection_freq = _select("Collection frequency",
                                  ["Continuous", "Periodic", "On-demand", "Unknown"],
                                  f0["collection_freq"], f"freq_{mac}")
        granularity = _select("Data granularity",
                              ["Raw (high detail)", "Fine", "Coarse", "Anonymous", "Unknown"],
                              f0["granularity"], f"gran_{mac}")

    with c2:
        st.markdown("#### 📤 B. Data Disclosure")
        st.caption("Traffic score (remote ratio, countries, trackers) plus the declared fields below.")
        purpose = st.multiselect(
            "Purpose of transmitted data",
            ["Functional", "Analytics", "Behavioural Profiling", "Marketing", "Unknown"],
            default=f0["purpose"], key=f"purpose_{mac}",
        )
        third_party = st.multiselect(
            "Third-party sharing",
            ["Cloud vendors", "Partners", "Advertisers", "Government", "Data brokers", "None"],
            default=f0["third_party"], key=f"tp_{mac}",
        )
        jurisdictions = st.multiselect(
            "Jurisdictional data routing",
            ["EU", "USA", "China", "Russia", "Australia", "Other"],
            default=f0["jurisdictions"], key=f"jur_{mac}",
            help="Pre-filled from observed destination countries. +1 per jurisdiction beyond the first.",
        )
        cloud_routing = _select("Cloud routing for local actions", ["Yes", "No", "Unknown"],
                                f0["cloud_routing"], f"cloud_{mac}")
        encryption_transit = _select("Data encryption in transit",
                                     ["Yes", "Partially", "No", "Unknown"],
                                     f0["encryption_transit"], f"enc_{mac}",
                                     help="No → +3 (+10 with sensitive data); Unknown → +3.")

    c3, c4 = st.columns(2)
    with c3:
        st.markdown("#### 🗄️ C. Data Storage")
        st.caption("Fill in from the vendor's privacy policy.")
        local_storage = _select("Local storage", ["Yes", "Partially", "No", "Unknown"],
                                f0["local_storage"], f"ls_{mac}")
        remote_storage = _select("Remote / cloud storage", ["Yes", "Partially", "No", "Unknown"],
                                 f0["remote_storage"], f"rs_{mac}")
        retention = _select("Data retention duration", RETENTION_OPTIONS,
                            f0["retention"], f"ret_{mac}")
        storage_jurisdiction = st.multiselect(
            "Jurisdiction of storage",
            ["EU", "USA", "China", "Russia", "Australia", "Undisclosed"],
            default=f0["storage_jurisdiction"], key=f"sj_{mac}",
        )
        stored_exposure = _select("Stored data exposure",
                                  ["Encrypted at rest", "Anonymised",
                                   "Publicly accessible after X years", "Unknown"],
                                  f0["stored_exposure"], f"sexp_{mac}")

    with c4:
        st.markdown("#### 🔒 D. Control & Transparency")
        st.caption("Fill in from vendor documentation / GDPR commitments.")
        access_ctrl = _select("Access customisation",
                              ["Granular permissions", "Monolithic opt-out", "No choice", "Unknown"],
                              f0["access_ctrl"], f"access_{mac}")
        user_access_data = _select("User access to stored data", ["Yes", "Partially", "No", "Unknown"],
                                   f0["user_access_data"], f"uad_{mac}")
        user_stop_transfer = _select("User can stop data transfers", ["Yes", "Partially", "No", "Unknown"],
                                     f0["user_stop_transfer"], f"ust_{mac}")
        if remote_storage == "No":
            st.selectbox("User can delete personal data", ["N/A — no remote storage"],
                         key=f"udel_na_{mac}", disabled=True)
            user_delete = "Yes"
        else:
            user_delete = _select("User can delete personal data", ["Yes", "Partially", "No", "Unknown"],
                                  f0["user_delete"], f"udel_{mac}")
        transparency_reports = _select("Transparency reports published", ["Yes", "No", "Unknown"],
                                       f0["transparency_reports"], f"tr_{mac}")
        certifications = st.multiselect(
            "Certifications / audits",
            ["ISO/IEC 27701", "ISO 27001", "ETSI EN 303 645", "SOC 2", "None"],
            default=f0["certifications"], key=f"cert_{mac}",
        )
        legal_commitments = st.multiselect(
            "Legal commitments",
            ["GDPR", "CCPA", "PIPA", "FCC Cyber Trust Mark", "Singapore CLS", "NIST IR 8425", "None"],
            default=f0["legal_commitments"], key=f"legal_{mac}",
            help="Each commitment or certification subtracts 1 point from Control (capped at −3).",
        )

    notes = st.text_area("Additional notes", value=saved.get("notes", ""), key=f"notes_{mac}",
                         placeholder="e.g. Tuya cloud, AWS eu-central-1, MQTT over TLS…")

    fields = dict(
        data_types=data_types, collection_freq=collection_freq, granularity=granularity,
        access_ctrl=access_ctrl, purpose=purpose, third_party=third_party,
        jurisdictions=jurisdictions, cloud_routing=cloud_routing,
        encryption_transit=encryption_transit, local_storage=local_storage,
        remote_storage=remote_storage, retention=retention,
        storage_jurisdiction=storage_jurisdiction, stored_exposure=stored_exposure,
        user_access_data=user_access_data, user_stop_transfer=user_stop_transfer,
        user_delete=user_delete, transparency_reports=transparency_reports,
        certifications=certifications, legal_commitments=legal_commitments,
    )
    computed = grade_device(stats, fields)["computed"]

    st.markdown("---")
    st.markdown("**Auditor overrides** — leave on *Auto* to keep the computed grade.")
    saved_over = saved.get("overrides") or {}
    overrides = {}
    for col, dim in zip(st.columns(4), DIMENSIONS):
        icon, label = DIM_LABELS[dim]
        choice = col.selectbox(f"{icon} {label} (computed {computed[dim]})",
                               ["Auto", *GRADES],
                               index=(["Auto", *GRADES].index(saved_over[dim])
                                      if saved_over.get(dim) in GRADES else 0),
                               key=f"ovr_{dim}_{mac}")
        if choice != "Auto" and choice != computed[dim]:
            overrides[dim] = choice

    live = grade_device(stats, {**fields, "overrides": overrides})
    st.markdown("**Live grade preview** *(unsaved)*")
    for col, (label, grade) in zip(st.columns(5), [
        *((DIM_LABELS[d][1].split(" ")[0], live["final"][d]) for d in DIMENSIONS),
        ("Overall", live["overall"]),
    ]):
        col.markdown(f"<div style='text-align:center'><div style='font-size:11px;"
                     f"color:grey'>{label}</div>{grade_badge(grade, 28)}</div>",
                     unsafe_allow_html=True)
    _missing_note(live)
    for dim in DIMENSIONS:
        icon, label = DIM_LABELS[dim]
        _reasons_expander(f"{label} (score {live['scores'][dim]})",
                          live["reasons"][dim], live["computed"][dim], icon)

    col_save, col_reset = st.columns([3, 1])
    with col_save:
        if st.button("💾  Save Assessment", key=f"save_{mac}", type="primary"):
            save_assessment(mac, {**fields, "overrides": overrides,
                                  "notes": notes, "saved_at": time.time()})
            common.get_device_custom_name.cache_clear()
            st.success("Assessment saved!", icon="✅")
            st.rerun()
    with col_reset:
        if st.button("🔄 Reset traffic stats", key=f"reset_{mac}",
                     help="Wipe accumulated traffic stats; rebuild from all stored flows on next load"):
            reset_traffic_stats(mac)
            st.success("Stats reset — reload to rebuild.", icon="✅")
            st.rerun()


def _detail_block(icon, title, grade, items, overridden=False):
    color = GRADE_COLORS.get(grade, "#555")
    note = " <span style='font-size:10px;color:#888;'>(auditor override)</span>" if overridden else ""
    rows_html = "".join(f"<li style='font-size:12px;margin:2px 0;'>{i}</li>" for i in items)
    return (
        f'<div style="border:1.5px solid {color};border-radius:6px;padding:12px;margin-bottom:10px;">'
        f'<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">'
        f'<span style="font-weight:700;font-size:14px;">{icon} {title}{note}</span>'
        f'{grade_badge(grade, 22)}</div>'
        f'<ul style="padding-left:16px;margin:0;">{rows_html}</ul></div>'
    )


def _render_label_tab(mac: str, name: str, stats: dict, saved: dict):
    g = grade_device(stats, saved)
    f, final = g["fields"], g["final"]
    st.caption("Showing: " + ("saved assessment" if saved else
                              "traffic + conservative defaults (fill in the Assessment tab)"))
    _missing_note(g)

    st.markdown("#### Summary Label")
    bar_html = "".join(
        f'<span style="background:{GRADE_COLORS[x]};color:#fff;font-weight:700;'
        f'font-size:{"20" if x == g["overall"] else "13"}px;'
        f'padding:{"5px 9px" if x == g["overall"] else "3px 6px"};'
        f'border-radius:3px;margin-right:3px;">{x}</span>'
        for x in GRADES
    )
    vendor_str = common.config_get(f"device_details@{mac}", default={}).get("Vendor") \
        or common.config_get(f"oui@{mac}", default="Unknown")
    badges = "".join(
        f'<div style="text-align:center;"><div style="font-size:10px;color:#555;">'
        f'{DIM_LABELS[d][1].split(" ")[0]}</div>{grade_badge(final[d], 26)}</div>'
        for d in DIMENSIONS
    )
    st.markdown(f"""
<div style="border:2px solid #ccc;border-radius:8px;padding:16px;max-width:440px;
            font-family:sans-serif;background:#fafafa;">
  <div style="display:flex;align-items:center;gap:8px;margin-bottom:10px;">
    <span style="font-size:20px;">🔒</span>
    <span style="font-size:16px;font-weight:700;letter-spacing:1px;">PRIVACY</span>
  </div>
  <div style="font-size:11px;color:#555;margin-bottom:6px;">
    <b>Device:</b> {name} &nbsp;|&nbsp; <b>MAC:</b> {mac} &nbsp;|&nbsp; <b>Vendor:</b> {vendor_str}
  </div>
  <hr style="margin:6px 0;">
  <div style="margin-bottom:10px;">{bar_html}</div>
  <div style="display:flex;gap:14px;margin-top:8px;">{badges}</div>
</div>""", unsafe_allow_html=True)
    st.markdown("---")
    st.markdown("#### Detailed Label")

    ov = g["overrides"]
    col1, col2 = st.columns(2)
    with col1:
        st.markdown(_detail_block("🔍", "Awareness", final["awareness"], [
            f"Data Collected: {', '.join(f['data_types'])}",
            f"Collection Frequency: {f['collection_freq']}",
            f"Granularity: {f['granularity']}",
            f"Upload (all-time): {_fmt_bytes(stats['upload_bytes'])}",
            f"Distinct domains (all-time): {len(stats['unique_domains'])}"
            f" + {len(unnamed_ips(stats))} unnamed IPs",
            f"Connections (all-time): {stats['flow_count']:,}",
        ], "awareness" in ov), unsafe_allow_html=True)
        st.markdown(_detail_block("🗄️", "Storage", final["storage"], [
            f"Local Storage: {f['local_storage']}",
            f"Remote Storage: {f['remote_storage']}",
            f"Retention Duration: {f['retention']}",
            f"Stored Data Exposure: {f['stored_exposure']}",
            f"Storage Jurisdiction: {', '.join(f['storage_jurisdiction'])}",
        ], "storage" in ov), unsafe_allow_html=True)
    with col2:
        st.markdown(_detail_block("📤", "Disclosure", final["disclosure"], [
            f"Data Leaves Premises: {'Yes' if stats['remote_flows'] > 0 else 'No'}",
            f"Purpose: {', '.join(f['purpose'])}",
            f"Third-Party Sharing: {', '.join(f['third_party'])}",
            f"Jurisdictions: {', '.join(f['jurisdictions']) or 'Unknown'}",
            f"Countries observed: {', '.join(stats['unique_countries']) or 'None'}",
            f"Cloud Routing: {f['cloud_routing']}",
            f"Encryption in Transit: {f['encryption_transit']}",
            f"Trackers detected: {', '.join(stats['tracker_domains']) or 'None ✓'}",
        ], "disclosure" in ov), unsafe_allow_html=True)
        st.markdown(_detail_block("🔒", "Control & Transparency", final["control"], [
            f"Access Customisation: {f['access_ctrl']}",
            f"User Access to Data: {f['user_access_data']}",
            f"User Can Stop Transfers: {f['user_stop_transfer']}",
            f"User Can Delete Data: {f['user_delete']}",
            f"Transparency Reports: {f['transparency_reports']}",
            f"Certifications: {', '.join(f['certifications'])}",
            f"Legal Commitments: {', '.join(f['legal_commitments'])}",
        ], "control" in ov), unsafe_allow_html=True)

    if saved.get("notes"):
        st.caption(f"📝 Notes: {saved['notes']}")


def _render_traffic_tab(mac: str, stats: dict, saved: dict):
    st.markdown("#### All-time Traffic Metrics")
    st.caption(f"Accumulated across **all** capture sessions. Flows newer than "
               f"{SETTLE_SECONDS} s are merged on a later load, once settled.")
    if stats["updated_at"]:
        st.info(
            f"Last updated: **{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(stats['updated_at']))}** · "
            f"observed {time.strftime('%Y-%m-%d %H:%M', time.localtime(stats['first_flow_ts'] or stats['last_flow_ts']))}"
            f" → {time.strftime('%Y-%m-%d %H:%M', time.localtime(stats['last_flow_ts']))}",
            icon="🕒",
        )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Connections", f"{stats['flow_count']:,}")
    m2.metric("Remote connections", f"{stats['remote_flows']:,}",
              delta=f"{stats['remote_flows'] / max(1, stats['flow_count']):.0%} of total",
              delta_color="inverse")
    m3.metric("Countries", len(stats["unique_countries"]))
    m4.metric("Tracker domains", len(stats["tracker_domains"]))
    m5, m6, m7, m8 = st.columns(4)
    m5.metric("Upload (all-time)", _fmt_bytes(stats['upload_bytes']))
    m6.metric("Download (all-time)", _fmt_bytes(stats['download_bytes']))
    m7.metric("Unique Domains", len(stats["unique_domains"]))
    m8.metric("Unnamed remote IPs", len(unnamed_ips(stats)),
              help="Remote IPs never named by DNS or TLS SNI (device skipped DNS). "
                   "Counted as destinations in Awareness.")

    st.markdown("---")
    g = grade_device(stats, saved)
    t = g["traffic_only"]
    with st.expander(f"📤 Disclosure — traffic component (score {t['disclosure_score']} → "
                     f"{t['disclosure_grade']})"):
        for r in t["disclosure_reasons"]:
            st.markdown(f"- {r}")
    with st.expander(f"🔍 Awareness (score {g['scores']['awareness']} → {g['computed']['awareness']})"):
        for r in g["reasons"]["awareness"]:
            st.markdown(f"- {r}")

    if stats["unique_countries"]:
        st.markdown("**Countries contacted:** " + ", ".join(stats["unique_countries"]))
    if stats["tracker_domains"]:
        st.markdown("**Tracker domains:** " + ", ".join(stats["tracker_domains"]))
    if stats["unique_domains"]:
        with st.expander(f"All domains ({len(stats['unique_domains'])})"):
            st.write(", ".join(stats["unique_domains"]))
    st.markdown("**Measured evidence**")
    render_measured_evidence(mac, stats)
    providers = hosting_providers(stats)
    if providers:
        st.markdown("**Hosting providers of unnamed IPs** (reverse DNS, not what the device asked for): "
                    + ", ".join(f"{p} ({n} IPs)" for p, n in providers.items()))
        with st.expander(f"Unnamed IPs ({len(unnamed_ips(stats))})"):
            st.write(", ".join(unnamed_ips(stats)))


def _render_experiment_log(devices: list[dict]):
    st.markdown("### 🧪 Experiment Log")
    period = current_period()
    st.caption(f"Current period: **{period or '— none —'}** · graded snapshots every "
               f"{SNAPSHOT_SECONDS // 60} min are tagged with it.")

    c_period, c_event = st.columns(2)
    with c_period:
        with st.form("period_form", clear_on_submit=True):
            label = st.selectbox("Start a new period", ["idle", "active", "custom…"])
            custom = st.text_input("Custom period label", placeholder="e.g. firmware update")
            if st.form_submit_button("▶️ Start period"):
                add_marker("period", custom if label == "custom…" else label)
                st.rerun()
    with c_event:
        with st.form("event_form", clear_on_submit=True):
            names = {"(all devices)": ""} | {
                f"{common.get_device_custom_name(d['mac_address'])} | {d['mac_address']}":
                    d["mac_address"] for d in devices}
            event = st.text_input("Log an event", placeholder="e.g. bulb turned on via app")
            dev = st.selectbox("Device", list(names))
            note = st.text_input("Note (optional)")
            if st.form_submit_button("📌 Log event") and event.strip():
                add_marker("event", event, names[dev], note)
                st.rerun()

    markers = get_markers()
    if markers:
        with st.expander(f"Recent markers ({len(markers)})"):
            for m in markers:
                when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(m["ts"]))
                st.markdown(f"- `{when}` **{m['kind']}** — {m['label']}"
                            f"{' · ' + m['mac_address'] if m['mac_address'] else ''}"
                            f"{' · ' + m['note'] if m['note'] else ''}")

    with st.expander("📈 Grade convergence (from hourly snapshots)"):
        _ensure_schema()
        db_conn, rwlock = libinspector.global_state.db_conn_and_lock
        with rwlock:
            snaps = [dict(r) for r in db_conn.execute("SELECT * FROM privacy_snapshots")]
        rows = [r for r in convergence_rows(snaps) if r["grade"] == "overall"]
        if rows:
            st.caption("hours_to_stable: capture time before the overall grade reached its current value "
                       "for good · stable_for_hours: how long it has held since (the evidence margin).")
            st.dataframe(rows, hide_index=True, use_container_width=True)
        else:
            st.caption("No snapshots yet — the first is taken at app start, then hourly.")

    if st.button("📦 Prepare dataset export"):
        st.download_button("⬇️ Download dataset (zip of CSVs)", build_dataset_zip(),
                           file_name=f"privacy_dataset_{time.strftime('%Y%m%d_%H%M')}.zip",
                           mime="application/zip")


def _render_label_editor(device: dict):
    mac   = device["mac_address"]
    name  = common.get_device_custom_name(mac)
    stats = get_traffic_stats(mac)
    saved = load_assessment(mac)

    st.markdown(f"### 🏷️ Privacy Label — *{name}*")
    tab_assess, tab_label, tab_traffic = st.tabs(
        ["📝 Assessment & Grading", "🔖 Label Preview", "📡 Observed Traffic"]
    )
    with tab_assess:
        _render_assessment_tab(mac, stats, saved)
    with tab_label:
        _render_label_tab(mac, name, stats, saved)
    with tab_traffic:
        _render_traffic_tab(mac, stats, saved)


# ──────────────────────────────────────────────────────────────────────────────
# Main page entry point  (called by page_manager via get_page)
# ──────────────────────────────────────────────────────────────────────────────

def show():
    st.caption(
        "Grades reflect the **entire capture history**. Every dimension uses the same "
        "penalty → grade table; undisclosed fields are scored conservatively and flagged."
    )
    _ensure_schema()

    devices = common.get_all_devices()
    if not devices:
        st.info("No devices discovered yet. IoT Inspector is still scanning — "
                "this page will update automatically.", icon="📡")
        return

    _render_dashboard(devices)
    _render_experiment_log(devices)

    st.markdown("---")
    st.markdown("### 🖊️ Review / Edit Device Assessment")
    device_options = {
        f"{common.get_device_custom_name(d['mac_address'])} "
        f"| {d['ip_address']} | {d['mac_address']}": d
        for d in devices
    }
    selected = device_options[
        st.selectbox("Select a device", list(device_options.keys()), label_visibility="hidden")
    ]
    _render_label_editor(selected)
