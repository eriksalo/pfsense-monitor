# CLAUDE.md — pfsense-monitor

Project-specific guidance for Claude Code working on this repo. The README covers user-facing setup; this file covers things you need to know to make changes safely.

## What this is

One FastAPI app (`app.py`) that does two things in one process:
1. Background thread polls pfSense over SSH every `POLL_INTERVAL_SECONDS`.
2. HTTP server serves the dashboard (`/`) and JSON state (`/api/state`).

Deployment target is a Docker container in a Proxmox LXC. The LXC is at **10.0.0.78**; the dashboard is at **http://10.0.0.78:8080**. pfSense is at **10.0.0.1**.

## Files

- `app.py` — everything: config, SSH/parse helpers, poller thread, FastAPI routes, embedded HTML/CSS/JS dashboard
- `Dockerfile` — `python:3.11-slim` + `openssh-client` + pip deps
- `docker-compose.yml` — mounts `./data` (state) and `./ssh` (read-only SSH keys)
- `.env.example` — config template; real `.env` is gitignored
- `data/`, `ssh/` — runtime state and SSH keys, both gitignored

## Architecture decisions to respect

- **Single file, single process.** The app is small; resist the urge to split into packages, add a separate poller daemon, or introduce a queue/db. JSON file + thread is the right size for this.
- **Inline HTML/CSS/JS in `app.py`.** No template engine, no static directory, no frontend build. Keeping it one file is a feature.
- **System `ssh` over paramiko.** Mount the key, shell out to `ssh`. Avoids paramiko quirks and key-format issues.
- **State is a single JSON file.** Atomic writes via `tmp + replace`. No SQLite, no migrations.
- **Poll loop runs in a daemon thread started from FastAPI's `lifespan`.** Don't move it to a separate process — the in-memory `STATE` dict guarded by `STATE_LOCK` is what the HTTP handlers read.

## Conventions

- Python 3.11+, type hints everywhere, snake_case, f-strings, `loguru` for logging (per Erik's global preferences).
- All times stored as UTC ISO-8601 with seconds precision: `datetime.now(timezone.utc).isoformat(timespec="seconds")`.
- MACs are always stored lowercase. Normalize on parse.
- Config comes from environment variables only; CLI flags exist only for `--once` and `--seed`.

## State file shape (`/data/state.json`)

```json
{
  "known_devices": {
    "aa:bb:cc:dd:ee:ff": {
      "ip": "10.0.0.50",
      "iface": "igb1",
      "hostname": "laptop-01",
      "first_seen": "2026-04-25T14:25:00+00:00",
      "last_seen":  "2026-04-25T14:30:00+00:00"
    }
  },
  "events": [
    {"ts": "...", "kind": "new_device", "mac": "...", "ip": "...", "hostname": "..."}
  ],
  "active_macs": ["aa:bb:cc:dd:ee:ff", ...],
  "last_poll": {"ts": "...", "ok": true, "error": null, "current_count": 38}
}
```

`events` is capped at `EVENT_LIMIT` (500). Don't grow this without considering memory and JSON write cost — the whole file is rewritten every poll.

## pfSense gotchas

- pfSense is FreeBSD. `arp -an` output looks like:
  ```
  ? (10.0.0.50) at aa:bb:cc:dd:ee:ff on igb1 expires in 1180 seconds [ethernet]
  ```
  The interface name is the real one (`igb1`, `em0`, `ix0`), **not** the friendly name (`LAN`).
- `dhcpd.leases` lives at `/var/dhcpd/var/db/dhcpd.leases`. It's readable by root. Hostnames come from `client-hostname "..."` lines; many leases don't have one — that's fine, store `None`.
- The `admin` user lands in the pfSense menu on SSH. Use `root` (or another user with shell access configured) so non-interactive SSH commands work.

## Testing changes

There's no test suite yet. Manual loop:

```bash
docker compose build
docker compose run --rm pfsense-monitor --once    # quick poll
cat data/state.json                                # verify shape
docker compose up -d && curl -s localhost:8080/api/state | jq
```

If you add tests, prefer `pytest` and put them in `tests/`. Don't mock SSH — extract `parse_arp` / `parse_dhcp_leases` / event-diff logic and test those with fixture strings (which is already how they're shaped).

## Things not to do

- Don't add a database, message queue, or worker pool.
- Don't add Slack/email/webhook notifiers — they were intentionally removed in favor of the dashboard. If a notifier comes back, it should be additive and opt-in via env var.
- Don't add a frontend build step (React, Vite, Tailwind via npm). Inline CSS/JS stays.
- Don't change the on-disk state schema without a migration path — Erik's deployment has real history.
- Don't introduce vendor OUI lookup that requires a network call at runtime. If vendor info is added later, ship the database in the image.
