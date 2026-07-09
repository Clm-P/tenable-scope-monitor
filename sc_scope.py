#!/usr/bin/env python3
"""
Tenable.sc — Scan coverage of configured scope  (3-layer model, OTM edition)

Question answered: of the address space you CONFIGURED your scanners to cover,
how much does a scan job actually TARGET, and how much of that actually RESPONDS?

  CONFIGURED  ⊇  TARGETED  ⊇  REACHED
  ----------     --------     -------
  zone ipList    scan ipList  hosts seen ≤FRESH_DAYS
  [/zone]        [/scan]      [/analysis sumip]

Two gaps, two different fixes:
  * BLIND subnet = configured but NO scan targets it        -> build/extend a scan
  * DARK  subnet = targeted but nothing responds            -> network / scanner / empty

Asset-list-based scans are kept SEPARATE (they only re-scan already-found hosts,
so they don't extend swept address space) — listed, never counted as "targeted".

Method (scales to hundreds of zones/subnets):
  * Parse zone + scan ipLists into IP intervals; set-algebra is prefix-agnostic
    (/24 … /32, ranges) and address-weighted — a dark /28 counts as 16, not "1".
  * Pull all recently-seen host IPs in a few large pages (O(hosts), not O(subnets)).
  * Sweep-line match hosts into subnets → reached count per subnet/zone.

Headline = "scan coverage of configured space" (TARGETED / CONFIGURED, address %).
Alerts on SCAN COVERAGE drop, subnets that BECAME BLIND or WENT DARK vs last run,
OUT-OF-SCOPE hosts, and space SCANNED OFF-ZONE.

Env (see config.env.example for the full list):
  SC_HOST  SC_ADMIN_ACCESS/SECRET  SC_ORG_ACCESS/SECRET  SC_STATE_DIR
  SC_HTML_OUT  SC_WEBHOOK_URL  SC_WEBHOOK_KIND  SC_ORG_NAME
  SC_FRESH_DAYS(30)  SC_PAGE(10000)  SC_DARK_SHOW(60)
  Paths default to THIS script's folder (SC_STATE_DIR=./snapshots, SC_HTML_OUT=./sc_scope.html).
  Export: SC_EXPORT_DIR or the --export[=DIR] flag -> CSV tables (zone / blind / dark).
  TLS:  SC_CA_BUNDLE(path to CA)  SC_INSECURE(1 disables verification — lab only)
  Ops:  SC_KEEP_SNAPSHOTS(120)  SC_HTTP_RETRIES(3)  SC_TIMEOUT(120)

Exit codes: 0 = ok · 1 = config error · 2 = collection/API failure.
Pure Python 3.6+ standard library — no third-party dependencies.

READ-ONLY — NO ACTIONS ARE ORCHESTRATED ON TENABLE.SC.
The API keys are used only to READ. The script never launches or stops scans,
never edits or deletes any object, and changes no configuration. The complete
set of Tenable.sc calls is: GET /zone, GET /scan, and POST /analysis (SC's
analysis API is a query — the POST body carries the query, not a mutation).
The only things written are local files (snapshot / dashboard / CSV) and, if
configured, an outbound POST to your own Slack/Teams webhook.
"""
import json, os, re, ssl, sys, csv, time, glob, html, bisect, ipaddress, urllib.request, urllib.error
from datetime import datetime, timezone

# All default output/state paths are anchored to THIS script's folder, so the whole
# tool is self-contained — copy the folder anywhere (e.g. ~/tsc-scope) and run it.
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

HOST = os.environ.get("SC_HOST", "").rstrip("/")
STATE_DIR = os.environ.get("SC_STATE_DIR") or os.path.join(SCRIPT_DIR, "snapshots")
HTML_OUT = os.environ.get("SC_HTML_OUT") or os.path.join(SCRIPT_DIR, "sc_scope.html")
EXPORT_DIR = os.environ.get("SC_EXPORT_DIR", "")     # if set (or --export), write CSV tables here
WEBHOOK = os.environ.get("SC_WEBHOOK_URL", "")
WEBHOOK_KIND = os.environ.get("SC_WEBHOOK_KIND", "slack").lower()
ORG_NAME = os.environ.get("SC_ORG_NAME", "OTM")
FRESH_DAYS = int(os.environ.get("SC_FRESH_DAYS", "30"))
PAGE = int(os.environ.get("SC_PAGE", "10000"))
DARK_SHOW = int(os.environ.get("SC_DARK_SHOW", "60"))
KEEP_SNAPSHOTS = int(os.environ.get("SC_KEEP_SNAPSHOTS", "120"))
HTTP_RETRIES = int(os.environ.get("SC_HTTP_RETRIES", "3"))
TIMEOUT = int(os.environ.get("SC_TIMEOUT", "120"))


def _build_ctx():
    """TLS context. Verifies by default; honors a custom CA bundle; SC_INSECURE for labs."""
    if os.environ.get("SC_INSECURE", "").lower() in ("1", "true", "yes"):
        c = ssl.create_default_context()
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        return c
    ca = os.environ.get("SC_CA_BUNDLE")
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()

_ctx = _build_ctx()


def api(access, secret, path, body=None):
    """One SC REST call with bounded retries on transient network/5xx errors."""
    data = json.dumps(body).encode() if body else None
    last = None
    for attempt in range(1, HTTP_RETRIES + 1):
        req = urllib.request.Request(HOST + "/rest" + path, data=data,
                                     method="POST" if body else "GET")
        req.add_header("x-apikey", f"accesskey={access}; secretkey={secret}")
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, context=_ctx, timeout=TIMEOUT) as r:
                return json.load(r)["response"]
        except urllib.error.HTTPError as e:
            last = e
            if e.code < 500 or attempt == HTTP_RETRIES:   # 4xx = won't fix on retry
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last = e
            if attempt == HTTP_RETRIES:
                raise
        time.sleep(min(2 ** attempt, 10))
    raise last


def sc_list(resp):
    """Normalize an SC list response to a flat list of objects.

    Many SC endpoints (/scan, /asset, …) return {"usable": [...], "manageable": [...]}
    instead of a plain list. Which array an object lands in depends on the user's
    ownership/permissions — e.g. scans a user *owns* appear under "manageable" and may
    NOT appear under "usable". We merge BOTH and dedupe by id so no object is missed
    regardless of how the org user is permissioned. Plain-list responses pass through.
    """
    if isinstance(resp, dict):
        seen = {}
        for arr in (resp.get("usable") or [], resp.get("manageable") or []):
            for o in arr:
                seen[o.get("id", id(o))] = o
        return list(seen.values())
    return resp or []


def parse_iplist(s):
    """ipList text -> list of (start_int, end_int, label). Handles CIDR / range / single IP.
    SC separates entries with commas, newlines, carriage returns, or spaces — split on all."""
    out = []
    for tok in re.split(r"[,\s\r\n]+", (s or "").strip()):
        if not tok:
            continue
        try:
            if "/" in tok:
                net = ipaddress.ip_network(tok, strict=False)
                out.append((int(net.network_address), int(net.broadcast_address), tok))
            elif "-" in tok:
                lo, hi = tok.split("-", 1)
                a, b = int(ipaddress.ip_address(lo)), int(ipaddress.ip_address(hi))
                out.append((min(a, b), max(a, b), tok))
            else:
                a = int(ipaddress.ip_address(tok))
                out.append((a, a, tok))
        except ValueError:
            continue
    return out


# --- IP-interval set algebra (prefix-agnostic: works on /24, /28, ranges, /32 alike) ---
def iv_union(ivs):
    """List of (start,end) -> merged, sorted, non-overlapping intervals."""
    ivs = sorted((s, e) for s, e in ivs)
    out = []
    for s, e in ivs:
        if out and s <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return out

def iv_size(u):
    return sum(e - s + 1 for s, e in u)

def iv_inter(a, b):
    """Intersection of two unioned interval lists."""
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if lo <= hi:
            out.append([lo, hi])
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out

def iv_diff(a, b):
    """a minus b (both unioned interval lists)."""
    out = []
    for s, e in a:
        cur = [(s, e)]
        for bs, be in b:
            nxt = []
            for cs, ce in cur:
                if be < cs or bs > ce:
                    nxt.append((cs, ce)); continue
                if cs < bs:
                    nxt.append((cs, bs - 1))
                if be < ce:
                    nxt.append((be + 1, ce))
            cur = nxt
        out += [[s2, e2] for s2, e2 in cur]
    return out


def collect():
    a_acc, a_sec = os.environ["SC_ADMIN_ACCESS"], os.environ["SC_ADMIN_SECRET"]
    o_acc, o_sec = os.environ["SC_ORG_ACCESS"], os.environ["SC_ORG_SECRET"]
    now = int(time.time())
    snap = {"collected_at": now, "fresh_days": FRESH_DAYS}

    # ── LAYER 1: CONFIGURED — scan-zone subnets ────────────────────────────────
    subnets = []   # [start, end, label, zone, reached_count, targeted_ips]
    zones = {}
    for z in sc_list(api(a_acc, a_sec, "/zone?fields=id,name,ipList")):
        nm = z["name"]
        parsed = parse_iplist(z.get("ipList"))
        zones[nm] = {"name": nm, "subnets": len(parsed),
                     "configured_ips": sum(e - s + 1 for s, e, _ in parsed),
                     "targeted_ips": 0, "reachable": 0, "blind": 0, "dark": 0}
        for s, e, lbl in parsed:
            subnets.append([s, e, lbl, nm, 0, 0])
    subnets.sort(key=lambda x: x[0])
    C_union = iv_union([(s, e) for s, e, *_ in subnets])

    # ── LAYER 2: TARGETED — what scan jobs actually aim at ──────────────────────
    # Discovery (ipList) scans define swept address space. Asset-list scans are
    # kept SEPARATE (they only re-scan already-found hosts) — listed, not counted.
    T_ivs, asset_scans, ip_scans = [], [], 0
    scans_resp = api(o_acc, o_sec, "/scan?fields=id,name,ipList,assets,schedule")
    for s in sc_list(scans_resp):        # merges usable + manageable (see sc_list)
        sched = s.get("schedule") or {}
        if str(sched.get("enabled", "true")).lower() == "false":
            continue                                   # disabled scan targets nothing
        ivs = parse_iplist(s.get("ipList"))
        if ivs:
            T_ivs += [(a, b) for a, b, _ in ivs]; ip_scans += 1
        elif s.get("assets"):
            asset_scans.append({"name": s.get("name"),
                                "assets": [a.get("name") for a in s["assets"]]})
    T_union = iv_union(T_ivs)

    # ── LAYER 3: REACHED — hosts with data seen within FRESH_DAYS ───────────────
    host_ints = []
    off = 0
    while True:
        q = {"type": "vuln", "sourceType": "cumulative",
             "query": {"type": "vuln", "tool": "sumip", "startOffset": off, "endOffset": off + PAGE,
                       "filters": [{"filterName": "lastSeen", "operator": "=", "value": f"0:{FRESH_DAYS}"}]}}
        res = api(o_acc, o_sec, "/analysis", q)["results"]
        if not res:
            break
        for h in res:
            try:
                host_ints.append(int(ipaddress.ip_address(h["ip"])))
            except (ValueError, KeyError):
                pass
        if len(res) < PAGE:
            break
        off += PAGE

    # sweep-line: reached-host count per subnet (O(hosts+subnets))
    out_of_scope = 0
    host_ints.sort()
    active, ptr = [], 0
    for ip in host_ints:
        while ptr < len(subnets) and subnets[ptr][0] <= ip:
            active.append(ptr); ptr += 1
        active = [i for i in active if subnets[i][1] >= ip]
        if active:
            for i in active:
                subnets[i][4] += 1
        else:
            out_of_scope += 1

    # ── classify each configured subnet: BLIND (no scan) / DARK (scan, 0 reached) / COVERED
    blind, dark = [], []
    for sub in subnets:
        s, e, lbl, zn, cnt, _ = sub
        tsz = iv_size(iv_inter([[s, e]], T_union))     # targeted portion of this subnet
        sub[5] = tsz
        size = e - s + 1
        zones[zn]["targeted_ips"] += tsz
        zones[zn]["reachable"] += cnt
        if tsz == 0:
            zones[zn]["blind"] += 1
            blind.append({"subnet": lbl, "zone": zn, "size": size})
        elif cnt == 0:
            zones[zn]["dark"] += 1
            dark.append({"subnet": lbl, "zone": zn, "size": size, "targeted": tsz})

    # ── address-weighted headline metrics (the right unit when subnets are mixed /24../28)
    configured_ips = iv_size(C_union)
    targeted_ips = iv_size(iv_inter(C_union, T_union))          # targeted within configured
    blind_ips = configured_ips - targeted_ips                  # configured, no scan
    extra_ips = iv_size(iv_diff(T_union, C_union))             # scanned outside every zone
    dark_ips = sum(d["size"] for d in dark)                    # targeted subnets, 0 reached
    targeted_pct = round(targeted_ips / configured_ips * 100, 1) if configured_ips else 0.0
    live_ips = max(targeted_ips - dark_ips, 0)                 # targeted AND has reached hosts
    live_pct = round(live_ips / configured_ips * 100, 1) if configured_ips else 0.0

    snap["zones"] = list(zones.values())
    snap["metrics"] = {
        "targeted_pct": targeted_pct, "live_pct": live_pct,
        "configured_ips": configured_ips, "targeted_ips": targeted_ips, "live_ips": live_ips,
        "blind_ips": blind_ips, "dark_ips": dark_ips, "extra_ips": extra_ips,
        "subnets_total": len(subnets), "subnets_blind": len(blind), "subnets_dark": len(dark),
        "reachable_hosts": len(host_ints) - out_of_scope, "out_of_scope": out_of_scope,
        "zones_total": len(zones), "ip_scans": ip_scans, "asset_scans": len(asset_scans),
    }
    blind_sorted = sorted(blind, key=lambda d: -d["size"])
    dark_sorted = sorted(dark, key=lambda d: -d["size"])
    snap["_blind"] = blind_sorted[:DARK_SHOW]          # capped, for the dashboard
    snap["_blind_all"] = blind_sorted                  # full, for CSV export (not persisted)
    snap["_blind_total"] = len(blind)
    snap["_blind_keys"] = sorted(f"{d['zone']}|{d['subnet']}" for d in blind)
    snap["_dark"] = dark_sorted[:DARK_SHOW]
    snap["_dark_all"] = dark_sorted
    snap["_dark_total"] = len(dark)
    snap["_dark_keys"] = sorted(f"{d['zone']}|{d['subnet']}" for d in dark)
    snap["_asset_scans"] = asset_scans
    return snap


def prev_snap():
    fs = sorted(glob.glob(os.path.join(STATE_DIR, "snapshot_*.json")))
    return json.load(open(fs[-1])) if fs else None

def history():
    hist = []
    for f in sorted(glob.glob(os.path.join(STATE_DIR, "snapshot_*.json"))):
        try:
            d = json.load(open(f)); hist.append((d["collected_at"], d.get("metrics", {})))
        except Exception:
            pass
    return hist


def alerts(prev, c):
    out = []; m = c["metrics"]

    def newly(prev_key, now_key, tag, kind, verb):
        was, now = set(prev.get(prev_key, [])), set(c[now_key])
        gained = sorted(now - was)
        if gained:
            sample = ", ".join(k.split("|", 1)[1] for k in gained[:5])
            out.append((kind, tag, f"{len(gained)} configured subnet(s) {verb} since last run (e.g. {sample}…)."))

    if prev:
        pm = prev.get("metrics", {})
        d = round(m["targeted_pct"] - pm.get("targeted_pct", m["targeted_pct"]), 1)
        if d <= -1:
            out.append(("down", "SCAN COVERAGE",
                        f"{pm.get('targeted_pct')}% → {m['targeted_pct']}% ({d:+.1f} pts) of configured IP space is targeted by a scan."))
        # became BLIND (config space that lost its scan) and WENT DARK (targeted but 0 reached)
        newly("_blind_keys", "_blind_keys", "BECAME BLIND", "down", "no longer targeted by any scan")
        newly("_dark_keys", "_dark_keys", "WENT DARK", "down", "targeted but stopped responding")

    if not prev:
        if m["subnets_blind"]:
            out.append(("down", "BLIND SPACE", f"{m['subnets_blind']} subnet(s) / {fmt_ips(m['blind_ips'])} IPs configured but targeted by NO scan."))
        if m["subnets_dark"]:
            out.append(("warn", "DARK SPACE", f"{m['subnets_dark']} subnet(s) / {fmt_ips(m['dark_ips'])} IPs targeted but returning nothing."))

    if m["out_of_scope"]:
        out.append(("warn", "OUT OF SCOPE", f"{m['out_of_scope']} reachable host(s) sit outside all configured scan-zone subnets."))
    if m["extra_ips"]:
        out.append(("warn", "SCANNED OFF-ZONE", f"{fmt_ips(m['extra_ips'])} IPs targeted by scans but in no configured zone."))
    return out


def notify(alist, c):
    if not WEBHOOK:
        return
    m = c["metrics"]; nows = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    head = (f"🟢 Tenable.sc {ORG_NAME} scan coverage {m['targeted_pct']}% — all clear ({nows})" if not alist
            else f"🔴 Tenable.sc {ORG_NAME} coverage — {len(alist)} issue(s), scan coverage {m['targeted_pct']}% ({nows})")
    lines = [f"[{t}] {msg}" for _, t, msg in alist] or ["No issues."]
    payload = ({"@type": "MessageCard", "@context": "http://schema.org/extensions", "summary": head,
                "themeColor": "2a6fd6" if not alist else "d03b3b", "title": head, "text": "  \n".join(lines)}
               if WEBHOOK_KIND == "teams" else {"text": head + "\n" + "\n".join(f"• {l}" for l in lines)})
    req = urllib.request.Request(WEBHOOK, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                                 headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, context=_ctx, timeout=20); print(f"[notify] posted to {WEBHOOK_KIND}")
    except Exception as e:
        print(f"[notify] webhook failed: {e}", file=sys.stderr)


def sparkline(vals, color, w=150, h=34):
    vals = [v for v in vals if v is not None]
    if len(vals) < 2:
        return '<span class="spark-empty">— building history —</span>'
    lo, hi = min(vals), max(vals); rng = (hi - lo) or 1
    pts = [(w * i / (len(vals) - 1), h - 4 - (v - lo) / rng * (h - 8)) for i, v in enumerate(vals)]
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    ex, ey = pts[-1]
    return (f'<svg class="spark" viewBox="0 0 {w} {h}" width="{w}" height="{h}" preserveAspectRatio="none">'
            f'<polygon points="0,{h} {line} {w},{h}" fill="{color}" opacity="0.12"/>'
            f'<polyline points="{line}" fill="none" stroke="{color}" stroke-width="2" stroke-linejoin="round"/>'
            f'<circle cx="{ex:.1f}" cy="{ey:.1f}" r="3" fill="{color}"/></svg>')

def fmt_ips(n):
    return f"{n/1e6:.1f}M" if n >= 1e6 else (f"{n/1e3:.1f}k" if n >= 1000 else str(n))


def render(c, alist, hist):
    nows = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    m = c["metrics"]; pm = hist[-2][1] if len(hist) >= 2 else {}
    series = lambda k: [h[1].get(k) for h in hist]
    attn = len(alist)
    chip = ('<span class="dot ok"></span>All clear' if attn == 0
            else f'<span class="dot attn"></span>{attn} issue{"s" if attn != 1 else ""}')

    def delta(cur, prv, good_up=True, unit="pts"):
        if prv is None or cur is None:
            return '<span class="delta flat">— no baseline</span>'
        d = round(cur - prv, 1)
        if d == 0:
            return '<span class="delta flat">▬ no change</span>'
        good = (d > 0) if good_up else (d < 0)
        return f'<span class="delta {"good" if good else "bad"}">{"▲" if d>0 else "▼"} {d:+.1f} {unit}</span>'

    heroes = (
        f'<div class="hero"><div class="k">Scan coverage of configured space</div>'
        f'<div class="v">{m["targeted_pct"]:.1f}<small>%</small></div>'
        f'<div class="metarow">{delta(m["targeted_pct"], pm.get("targeted_pct"))}'
        f'<span class="sub">{fmt_ips(m["targeted_ips"])}/{fmt_ips(m["configured_ips"])} IPs targeted</span></div>'
        f'<div class="sparkwrap">{sparkline(series("targeted_pct"), "var(--accent)")}</div></div>'
        f'<div class="hero"><div class="k">Blind IP space</div><div class="v">{fmt_ips(m["blind_ips"])}</div>'
        f'<div class="metarow">{delta(m["blind_ips"], pm.get("blind_ips"), good_up=False, unit="")}'
        f'<span class="sub">configured, no scan targets it</span></div>'
        f'<div class="sparkwrap">{sparkline(series("blind_ips"), "var(--down)")}</div></div>'
        f'<div class="hero"><div class="k">Dark IP space</div><div class="v">{fmt_ips(m["dark_ips"])}</div>'
        f'<div class="metarow">{delta(m["dark_ips"], pm.get("dark_ips"), good_up=False, unit="")}'
        f'<span class="sub">scanned, nothing responds</span></div>'
        f'<div class="sparkwrap">{sparkline(series("dark_ips"), "var(--warn)")}</div></div>'
        f'<div class="hero"><div class="k">Out-of-scope hosts</div><div class="v">{m["out_of_scope"]}</div>'
        f'<div class="metarow">{delta(m["out_of_scope"], pm.get("out_of_scope"), good_up=False, unit="")}'
        f'<span class="sub">reachable, unconfigured</span></div>'
        f'<div class="sparkwrap">{sparkline(series("out_of_scope"), "var(--teal)")}</div></div>')

    # coverage funnel: Configured -> Targeted -> Live (targeted & responding)
    conf = m["configured_ips"] or 1
    seg = lambda ips, cls, lab: (
        f'<div class="fseg"><div class="fbar"><i class="{cls}" style="width:{max(1,round(ips/conf*100))}%"></i></div>'
        f'<div class="flab"><span>{lab}</span><span class="fval">{fmt_ips(ips)} · {round(ips/conf*100,1)}%</span></div></div>')
    funnel = (seg(m["configured_ips"], "f-conf", "Configured (scan-zone subnets)")
              + seg(m["targeted_ips"], "f-targ", "Targeted by a scan job")
              + seg(m["live_ips"], "f-live", "Live (targeted &amp; responding)"))

    wrong = ""
    for kind, tag, msg in alist:
        cls = "down" if kind == "down" else "warn"
        wrong += (f'<div class="wrow {cls}"><span class="stripe"></span><span class="tag">{html.escape(tag)}</span>'
                  f'<span class="msg">{html.escape(msg)}</span></div>')
    if not wrong:
        wrong = ('<div class="wrow ok"><span class="stripe"></span><span class="tag">OK</span>'
                 '<span class="msg">All configured space is targeted by a scan and responding.</span></div>')

    # zone table (worst coverage first)
    zrows = ""
    for z in sorted(c["zones"], key=lambda z: (z["targeted_ips"] / z["configured_ips"]) if z["configured_ips"] else 1):
        tp = round(z["targeted_ips"] / z["configured_ips"] * 100, 1) if z["configured_ips"] else 0
        cls = "down" if tp < 60 else ("stale" if tp < 99 else "up")
        zrows += (f'<tr><td><b>{html.escape(z["name"])}</b></td><td class="n">{z["subnets"]}</td>'
                  f'<td class="n">{fmt_ips(z["configured_ips"])}</td>'
                  f'<td class="n">{z["blind"]}</td><td class="n">{z["dark"]}</td>'
                  f'<td class="n">{z["reachable"]:,}</td>'
                  f'<td class="n"><span class="pill {cls}">{tp}%</span></td></tr>')

    def exc_table(rows, total, shown, tag_cls, tag):
        out = ""
        for d in rows:
            out += (f'<tr><td class="os">{html.escape(d["subnet"])}</td><td>{html.escape(d["zone"])}</td>'
                    f'<td class="n">{fmt_ips(d["size"])}</td><td><span class="pill {tag_cls}">{tag}</span></td></tr>')
        if total > shown:
            out += f'<tr><td colspan="4" class="os" style="text-align:center">+ {total-shown} more…</td></tr>'
        return out or '<tr><td colspan="4" class="os" style="text-align:center">None. ✓</td></tr>'

    brows = exc_table(c["_blind"], c["_blind_total"], len(c["_blind"]), "down", "BLIND")
    drows = exc_table(c["_dark"], c["_dark_total"], len(c["_dark"]), "stale", "DARK")

    asset_note = ""
    if c.get("_asset_scans"):
        names = ", ".join(html.escape(a["name"]) for a in c["_asset_scans"][:8])
        asset_note = (f'<p class="lead" style="margin-top:12px">{len(c["_asset_scans"])} asset-list-based scan(s) '
                      f'are tracked separately (they re-scan already-found hosts, so they don\'t extend swept space): '
                      f'<span class="m">{names}</span>.</p>')

    return TEMPLATE.format(org=html.escape(ORG_NAME), now=nows, src=HOST.replace("https://", ""),
        chip=chip, fresh=c["fresh_days"], heroes=heroes, funnel=funnel, wrong=wrong,
        zrows=zrows, brows=brows, drows=drows, asset_note=asset_note,
        ip_scans=m["ip_scans"], asset_scans=m["asset_scans"], runs=len(hist))


def prune_snapshots():
    fs = sorted(glob.glob(os.path.join(STATE_DIR, "snapshot_*.json")))
    for f in fs[:-KEEP_SNAPSHOTS] if KEEP_SNAPSHOTS > 0 else []:
        try:
            os.remove(f)
        except OSError:
            pass


def export_csv(c, outdir):
    """Write the three tables as CSV: coverage-by-zone, blind subnets, dark subnets.
    Full (uncapped) subnet lists — this is the machine-readable export of the dashboard."""
    os.makedirs(outdir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    written = []

    def write(name, header, rows):
        path = os.path.join(outdir, name)
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(header)
            w.writerows(rows)
        written.append(path)

    zrows = []
    for z in sorted(c["zones"], key=lambda z: (z["targeted_ips"] / z["configured_ips"]) if z["configured_ips"] else 1):
        tp = round(z["targeted_ips"] / z["configured_ips"] * 100, 1) if z["configured_ips"] else 0
        zrows.append([z["name"], z["subnets"], z["configured_ips"], z["targeted_ips"], tp,
                      z["blind"], z["dark"], z["reachable"]])
    write(f"coverage_by_zone_{stamp}.csv",
          ["zone", "subnets", "configured_ips", "targeted_ips", "scan_coverage_pct",
           "blind_subnets", "dark_subnets", "reached_hosts"], zrows)

    write(f"blind_subnets_{stamp}.csv", ["subnet", "zone", "size_ips"],
          [[d["subnet"], d["zone"], d["size"]] for d in c["_blind_all"]])

    write(f"dark_subnets_{stamp}.csv", ["subnet", "zone", "size_ips", "targeted_ips"],
          [[d["subnet"], d["zone"], d["size"], d.get("targeted", d["size"])] for d in c["_dark_all"]])
    return written


def run():
    missing = [k for k in ("SC_ADMIN_ACCESS", "SC_ADMIN_SECRET", "SC_ORG_ACCESS", "SC_ORG_SECRET")
               if not os.environ.get(k)]
    if not HOST:
        print("[config] SC_HOST is not set.", file=sys.stderr); return 1
    if missing:
        print(f"[config] Missing env var(s): {', '.join(missing)}", file=sys.stderr); return 1
    os.makedirs(STATE_DIR, exist_ok=True)

    prev = prev_snap()
    try:
        c = collect()
    except Exception as e:                       # network/API failure -> exit 2 so cron notices
        print(f"[error] collection failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    a = alerts(prev, c)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    # keep metrics + *_keys/_total (needed for next-run diffs); drop bulky display/export lists
    save = {k: v for k, v in c.items()
            if k not in ("_dark", "_dark_all", "_blind", "_blind_all", "_asset_scans")}
    tmp = os.path.join(STATE_DIR, f".snapshot_{stamp}.tmp")
    with open(tmp, "w") as f:
        json.dump(save, f, indent=2)
    os.replace(tmp, os.path.join(STATE_DIR, f"snapshot_{stamp}.json"))   # atomic
    prune_snapshots()

    hist = history()
    tmp_html = HTML_OUT + ".tmp"
    with open(tmp_html, "w") as f:
        f.write(render(c, a, hist))
    os.replace(tmp_html, HTML_OUT)               # atomic swap so a served page is never half-written

    if EXPORT_DIR:
        files = export_csv(c, EXPORT_DIR)
        print(f"[export] wrote {len(files)} CSV(s) to {EXPORT_DIR}")

    m = c["metrics"]
    print(f"=== Tenable.sc {ORG_NAME} scan coverage @ {stamp} UTC ===")
    print(f"Configured (zones)   : {fmt_ips(m['configured_ips'])} IPs across {m['subnets_total']} subnets, {m['zones_total']} zones")
    print(f"Scan coverage        : {m['targeted_pct']}%  ({fmt_ips(m['targeted_ips'])} targeted by {m['ip_scans']} ipList scan(s))")
    print(f"  Blind (no scan)    : {fmt_ips(m['blind_ips'])} IPs / {m['subnets_blind']} subnets")
    print(f"  Dark (no response) : {fmt_ips(m['dark_ips'])} IPs / {m['subnets_dark']} subnets")
    print(f"  Off-zone scanned   : {fmt_ips(m['extra_ips'])} IPs   · asset-list scans (separate): {m['asset_scans']}")
    print(f"Reached hosts        : {m['reachable_hosts']}  · out-of-scope: {m['out_of_scope']}")
    print(f"\n--- WHAT'S WRONG ({len(a)}) ---")
    print("\n".join(f"  !! [{t}] {msg}" for _, t, msg in a) if a
          else ("  Nothing — full configured scope is targeted and responding." if prev else "  (first run — baseline set)"))
    print(f"\nDashboard: {HTML_OUT}")
    notify(a, c)
    return 0


def parse_args(argv):
    """--export[=DIR] enables CSV export (DIR defaults to SC_EXPORT_DIR, else the script folder)."""
    global EXPORT_DIR
    for a in argv:
        if a == "--export":
            EXPORT_DIR = EXPORT_DIR or SCRIPT_DIR
        elif a.startswith("--export="):
            EXPORT_DIR = a.split("=", 1)[1]
        elif a in ("-h", "--help"):
            print("usage: sc_scope.py [--export[=DIR]]\n"
                  "  --export[=DIR]   also write coverage_by_zone / blind_subnets / dark_subnets CSVs\n"
                  "  (all behaviour is configured via SC_* environment variables; see config.env.example)")
            sys.exit(0)


def main():
    parse_args(sys.argv[1:])
    # single-instance run lock so overlapping cron/timer firings can't collide
    lock_path = os.path.join(STATE_DIR if os.path.isdir(STATE_DIR) else ".", ".sc_scope.lock")
    os.makedirs(os.path.dirname(lock_path) or ".", exist_ok=True)
    try:
        import fcntl
        lock_fh = open(lock_path, "w")
        try:
            fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[lock] another run is in progress — exiting.", file=sys.stderr)
            return 0
    except ImportError:
        pass   # non-POSIX; skip locking
    return run()


TEMPLATE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tenable.sc {org} — Scope Reachability</title><style>
:root{{--plane:#f6f8fa;--surface:#fff;--surface-2:#fbfcfd;--ink:#14171c;--ink-2:#565c66;--muted:#878d97;
--grid:#e6e9ee;--border:rgba(20,23,28,.1);--track:#eef1f5;--accent:#2a6fd6;--teal:#0f9b8e;--good:#0ca30c;--warn:#e0a020;--down:#d03b3b;
--mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace;--sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}}
@media(prefers-color-scheme:dark){{:root{{--plane:#0c0e11;--surface:#16191e;--surface-2:#1a1e24;--ink:#f2f4f7;--ink-2:#b6bcc6;--muted:#7e848e;--grid:#262b32;--border:rgba(255,255,255,.1);--track:#242a31;--accent:#3987e5;--teal:#22b3a4;--good:#17b417;--warn:#e6b53c;--down:#e35b5b}}}}
:root[data-theme="light"]{{--plane:#f6f8fa;--surface:#fff;--surface-2:#fbfcfd;--ink:#14171c;--ink-2:#565c66;--muted:#878d97;--grid:#e6e9ee;--border:rgba(20,23,28,.1);--track:#eef1f5;--accent:#2a6fd6;--teal:#0f9b8e;--good:#0ca30c;--warn:#e0a020;--down:#d03b3b}}
:root[data-theme="dark"]{{--plane:#0c0e11;--surface:#16191e;--surface-2:#1a1e24;--ink:#f2f4f7;--ink-2:#b6bcc6;--muted:#7e848e;--grid:#262b32;--border:rgba(255,255,255,.1);--track:#242a31;--accent:#3987e5;--teal:#22b3a4;--good:#17b417;--warn:#e6b53c;--down:#e35b5b}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--plane);color:var(--ink);font-family:var(--sans);line-height:1.5;-webkit-font-smoothing:antialiased}}
.wrap{{max-width:1080px;margin:0 auto;padding:28px 22px 64px}}
header.top{{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:16px;padding-bottom:20px;border-bottom:1px solid var(--border)}}
.brand h1{{font-size:20px;font-weight:640;margin:0;letter-spacing:-.01em}}.brand .sub{{color:var(--ink-2);font-size:13px;margin-top:5px}}.brand .sub .m{{font-family:var(--mono);color:var(--muted)}}
.statuschip{{display:inline-flex;align-items:center;gap:8px;padding:7px 13px;border-radius:999px;font-size:12.5px;font-weight:600;border:1px solid var(--border);background:var(--surface)}}
.dot{{width:9px;height:9px;border-radius:50%;flex:none}}.dot.attn{{background:var(--down);box-shadow:0 0 0 3px color-mix(in srgb,var(--down) 20%,transparent)}}.dot.ok{{background:var(--good);box-shadow:0 0 0 3px color-mix(in srgb,var(--good) 20%,transparent)}}
h2.section{{font-size:11px;font-weight:680;letter-spacing:.09em;text-transform:uppercase;color:var(--muted);margin:34px 0 12px}}
.lead{{font-size:13px;color:var(--ink-2);margin:18px 0 0;max-width:70ch}}
.heroes{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-top:16px}}
.hero{{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:17px 18px;display:flex;flex-direction:column;gap:5px}}
.hero .k{{font-size:12px;color:var(--muted);font-weight:560}}.hero .v{{font-family:var(--mono);font-variant-numeric:tabular-nums;font-size:36px;font-weight:640;letter-spacing:-.02em;line-height:1}}
.hero .v small{{font-size:16px;color:var(--muted);font-weight:500}}.metarow{{display:flex;align-items:center;gap:9px;flex-wrap:wrap}}.hero .sub{{font-size:11.5px;color:var(--ink-2);font-family:var(--mono)}}
.delta{{font-family:var(--mono);font-size:11.5px;font-weight:700;padding:2px 7px;border-radius:6px}}
.delta.good{{color:var(--good);background:color-mix(in srgb,var(--good) 13%,transparent)}}.delta.bad{{color:var(--down);background:color-mix(in srgb,var(--down) 13%,transparent)}}.delta.flat{{color:var(--muted);background:var(--track)}}
.sparkwrap{{margin-top:6px}}.spark{{display:block;width:100%;height:34px}}.spark-empty{{font-size:11px;color:var(--muted);font-family:var(--mono)}}
.wlist{{display:flex;flex-direction:column;gap:8px}}
.wrow{{display:flex;align-items:center;gap:12px;padding:11px 14px;border-radius:10px;background:var(--surface);border:1px solid var(--border);font-size:13.5px}}
.wrow .stripe{{width:3px;align-self:stretch;border-radius:3px;flex:none}}.wrow .msg{{color:var(--ink-2)}}
.wrow .tag{{font-family:var(--mono);font-size:10.5px;font-weight:700;letter-spacing:.04em;padding:3px 7px;border-radius:5px;flex:none;text-transform:uppercase}}
.wrow.down .tag{{background:color-mix(in srgb,var(--down) 15%,transparent);color:var(--down)}}.wrow.down .stripe{{background:var(--down)}}
.wrow.warn .tag{{background:color-mix(in srgb,var(--warn) 16%,transparent);color:var(--warn)}}.wrow.warn .stripe{{background:var(--warn)}}
.wrow.ok .tag{{background:color-mix(in srgb,var(--good) 15%,transparent);color:var(--good)}}.wrow.ok .stripe{{background:var(--good)}}
.tblwrap{{overflow-x:auto;border:1px solid var(--border);border-radius:14px;background:var(--surface)}}
table{{border-collapse:collapse;width:100%;font-size:13px;min-width:520px}}
thead th{{text-align:left;font-size:11px;font-weight:640;letter-spacing:.05em;text-transform:uppercase;color:var(--muted);padding:12px 14px;border-bottom:1px solid var(--border);white-space:nowrap}}
tbody td{{padding:11px 14px;border-bottom:1px solid var(--grid);vertical-align:middle}}tbody tr:last-child td{{border-bottom:0}}tbody tr:hover{{background:var(--surface-2)}}
td.n{{font-family:var(--mono);font-variant-numeric:tabular-nums;text-align:right}}td .os,td.os{{color:var(--muted);font-size:12px;font-family:var(--mono)}}
.pill{{display:inline-flex;align-items:center;font-size:11px;font-weight:660;padding:3px 9px;border-radius:999px}}
.pill.up{{color:var(--good);background:color-mix(in srgb,var(--good) 13%,transparent)}}.pill.down{{color:var(--down);background:color-mix(in srgb,var(--down) 14%,transparent)}}.pill.stale{{color:var(--warn);background:color-mix(in srgb,var(--warn) 15%,transparent)}}
.foot-note{{margin-top:34px;padding-top:16px;border-top:1px solid var(--border);color:var(--muted);font-size:12px;display:flex;flex-wrap:wrap;gap:6px 18px}}.foot-note code{{font-family:var(--mono);color:var(--ink-2)}}
.funnel{{display:flex;flex-direction:column;gap:12px;background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:20px 20px 22px;margin-top:16px}}
.fseg .fbar{{height:16px;border-radius:5px;background:var(--track);overflow:hidden}}
.fseg .fbar > i{{display:block;height:100%;border-radius:5px}}
.fbar > i.f-conf{{background:var(--accent)}}.fbar > i.f-targ{{background:var(--teal)}}.fbar > i.f-live{{background:var(--good)}}
.fseg .flab{{display:flex;justify-content:space-between;font-size:12px;color:var(--ink-2);margin-top:5px}}
.fseg .fval{{font-family:var(--mono);font-variant-numeric:tabular-nums;color:var(--ink)}}
@media(max-width:640px){{.heroes{{grid-template-columns:1fr 1fr}}}}
</style></head><body><div class="wrap">
<header class="top"><div class="brand"><h1>Scan Coverage of Configured Scope — Tenable.sc</h1>
<div class="sub">Org <b>{org}</b> · snapshot <span class="m">{now}</span> · source <span class="m">{src}</span> · <span class="m">{runs} run(s)</span></div></div>
<div class="statuschip">{chip}</div></header>
<p class="lead">Three layers: <b>Configured</b> (scan-zone subnets) ⊇ <b>Targeted</b> (address space a scan job aims at) ⊇ <b>Reached</b> (hosts seen ≤{fresh}d). A <b>blind</b> subnet is configured but no scan targets it (build a scan). A <b>dark</b> subnet is scanned but nothing responds (network / scanner / empty). Counted from {ip_scans} ipList scan(s); {asset_scans} asset-list scan(s) tracked separately.</p>

<h2 class="section">Coverage funnel — configured → targeted → live</h2>
<div class="funnel">{funnel}</div>

<h2 class="section">Level &amp; direction</h2>
<div class="heroes">{heroes}</div>

<h2 class="section">What's wrong</h2>
<div class="wlist">{wrong}</div>
{asset_note}

<h2 class="section">By scan zone (worst coverage first)</h2>
<div class="tblwrap"><table><thead><tr><th>Scan zone</th><th style="text-align:right">Subnets</th><th style="text-align:right">Configured IPs</th><th style="text-align:right">Blind</th><th style="text-align:right">Dark</th><th style="text-align:right">Reached hosts</th><th style="text-align:right">Scan cov</th></tr></thead><tbody>{zrows}</tbody></table></div>

<h2 class="section">Blind subnets — configured, no scan targets them (build a scan)</h2>
<div class="tblwrap"><table><thead><tr><th>Subnet</th><th>Scan zone</th><th style="text-align:right">Size</th><th>State</th></tr></thead><tbody>{brows}</tbody></table></div>

<h2 class="section">Dark subnets — targeted, but nothing responds (check network / scanner)</h2>
<div class="tblwrap"><table><thead><tr><th>Subnet</th><th>Scan zone</th><th style="text-align:right">Size</th><th>State</th></tr></thead><tbody>{drows}</tbody></table></div>

<div class="foot-note"><span>Generated live by <code>sc_scope.py</code> at {now}.</span>
<span>IP-interval set algebra — prefix-agnostic (/24…/32, ranges), address-weighted.</span></div>
</div></body></html>"""

if __name__ == "__main__":
    sys.exit(main())
