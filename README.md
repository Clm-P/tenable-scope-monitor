# Tenable.sc — Scan Coverage of Configured Scope

A small, dependency-free Python script that answers one question:
**of the address space you configured your scanners to cover, how much is
actually scanned — and responding?**

It compares three layers and reports the gaps:

```
CONFIGURED   ⊇   TARGETED   ⊇   REACHED
zone ipList      scan ipList     hosts seen ≤ SC_FRESH_DAYS
```

- **Blind subnet** — configured in a scan zone, but **no scan targets it** → *build a scan.*
- **Dark subnet** — a scan targets it, but **nothing responds** → *check network / scanner (or it's empty).*

Coverage is measured in **IP address space** (a `/28` counts as 16, a `/24` as
256), so mixed prefix lengths are weighted honestly. Asset-list-based scans are
listed **separately** (they only re-scan already-found hosts).

## Read-only — no actions on Tenable.sc

The Admin and Org API keys are used **only to read**. The script **never launches
or stops scans, never edits or deletes any object, and changes no configuration**
on Tenable.sc. Its entire footprint on SC is three read calls: `GET /zone`,
`GET /scan`, and `POST /analysis` (SC's analysis API is a *query* — the POST body
carries the query, not a change). The only things it writes are **local files**
(snapshot / dashboard / CSV) and, if you configure one, an **outbound webhook** to
your own Slack/Teams channel.

## What each run produces

1. **A snapshot** (`snapshots/snapshot_*.json`, ~1 KB) — the trend history, used to
   detect subnets that **became blind** or **went dark** since the previous run.
2. **A self-contained HTML dashboard** (`sc_scope.html`) — coverage funnel, per-zone
   table, blind/dark subnet lists. Open it in a browser or serve the folder.
3. **CSV tables** (with `--export`): `coverage_by_zone`, `blind_subnets`, `dark_subnets`.
4. **A Slack/Teams digest** (if a webhook is configured) — the alert list.

Everything defaults to the **script's own folder**, so you can drop it anywhere
(e.g. `~/tsc-scope/`) and run it — it's fully self-contained.

## Quick start

```bash
cp config.env.example config.env
chmod 600 config.env          # it holds API keys
$EDITOR config.env            # set SC_HOST, the two API key pairs, SC_FRESH_DAYS

./run.sh                      # run once
./run.sh --export             # also write the CSV tables
```

Requires **Python 3.6+** (standard library only — no `pip install`).

## API keys

| Key | Role | Reads |
|-----|------|-------|
| `SC_ADMIN_*` | System Administrator | scan zones |
| `SC_ORG_*`   | Organizational — an **Auditor** (read-only) user | scan definitions + host data |

The Auditor role can read but cannot launch scans or change config — the right
footprint for an unattended job.

## Key settings (full list in `config.env.example`)

| Variable | Meaning |
|----------|---------|
| `SC_FRESH_DAYS` | "Reached" = a host seen within this many days. **Must be ≤ your SC data retention** (7 in your case) — a larger value has no effect. |
| `SC_STATE_DIR` / `SC_HTML_OUT` | Default to the script folder; override only to relocate. |
| `SC_EXPORT_DIR` | Directory for CSVs (or use `--export`). |
| `SC_KEEP_SNAPSHOTS` | How many daily snapshots to retain (our history, independent of SC). |
| `SC_CA_BUNDLE` / `SC_INSECURE` | TLS: verify with a private CA, or (lab only) disable verification. |
| `SC_WEBHOOK_URL` / `SC_WEBHOOK_KIND` | Optional Slack/Teams digest. |

## Scheduling (cron)

Run it once a day from your crontab (`crontab -e`):

```cron
30 6 * * *  cd ~/tsc-scope && ./run.sh --export >> run.log 2>&1
```

Because "became dark" / "became blind" compare against the **previous run**, keep a
steady daily cadence. A run-lock prevents overlapping runs, and snapshot/dashboard
writes are atomic, so a cron firing while a previous one is still going is safe.

Exit codes: **0** ok · **1** config error · **2** API/collection failure — cron will
surface a non-zero exit if you have `MAILTO` set.

## Alerts

| Alert | Meaning |
|-------|---------|
| `SCAN COVERAGE` | % of configured IP space targeted by a scan dropped vs last run |
| `BECAME BLIND` | subnet(s) a scan targeted last run, now targeted by none |
| `WENT DARK` | subnet(s) still targeted, but responses stopped |
| `OUT OF SCOPE` | reachable hosts in no configured subnet (rogue / mis-assigned) |
| `SCANNED OFF-ZONE` | address space a scan targets that is in no configured zone |
