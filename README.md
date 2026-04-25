# pfsense-monitor

A small self-hosted dashboard that watches a pfSense router's ARP table and tells you when a new wired device plugs into the LAN.

It SSHes into pfSense, scrapes `arp -an` and `dhcpd.leases`, diffs the MAC set against a known-devices file, and exposes a single web page showing currently-active devices and a live event log of new arrivals.

## Why

Catch devices the moment they appear on your LAN — useful for noticing rogue plug-ins, confirming a new piece of hardware came online, or just keeping an eye on what's connected. No SaaS, no agent on each device, just one container that polls the router.

## Features

- Single-page dashboard at `http://<host>:8080` — dark theme, auto-refreshes every 15s
- Detects new MAC addresses on a chosen pfSense interface (e.g. `igb1`, `em0`)
- Resolves hostnames from pfSense's `dhcpd.leases`
- Persists state across restarts (`/data/state.json`)
- `/healthz` endpoint for monitoring
- One container, ~600 lines of Python

## Architecture

```
┌─────────────────┐         ssh         ┌──────────────┐
│  pfsense-monitor │ ───── arp -an ────▶ │   pfSense    │
│   (FastAPI +    │ ◀── dhcpd.leases ── │  10.0.0.1    │
│  poller thread) │                     └──────────────┘
└────────┬────────┘
         │ HTTP :8080
         ▼
   ┌──────────┐
   │ Browser  │
   └──────────┘
```

A background thread polls every `POLL_INTERVAL_SECONDS`. New MACs are appended to an event log; the dashboard reads JSON from `/api/state`.

## Quick start

### 1. SSH access to pfSense

Generate a keypair (or reuse one), then add the public key in pfSense at **System → User Manager → root → Authorized SSH keys**. Make sure SSH is enabled in **System → Advanced → Admin Access**.

Drop the private key into `./ssh/` next to the compose file:

```
ssh/
├── id_ed25519
└── id_ed25519.pub
```

The key is mounted read-only into the container at `/root/.ssh`.

### 2. Configure

```bash
cp .env.example .env
```

Edit `.env` and set `LAN_INTERFACE` to the actual interface name as it appears in `arp -an`. To find it:

```bash
ssh root@10.0.0.1 'ifconfig | grep -B1 "inet 10.0.0.1"'
```

### 3. Smoke test

```bash
docker compose run --rm pfsense-monitor --once
```

This runs a single poll and exits. Check `data/state.json` to confirm devices were captured.

### 4. Seed (optional but recommended)

To avoid the first run flagging every device as "new":

```bash
docker compose run --rm pfsense-monitor --seed
```

### 5. Run

```bash
docker compose up -d
```

Open `http://<host>:8080`.

## Configuration

All settings come from environment variables (see `.env.example`):

| Variable | Default | Description |
| --- | --- | --- |
| `PFSENSE_HOST` | `10.0.0.1` | pfSense address |
| `PFSENSE_USER` | `root` | SSH user |
| `SSH_KEY` | `/root/.ssh/id_ed25519` | Path to private key inside the container |
| `LAN_INTERFACE` | `igb1` | Interface to watch (must match `arp -an` output) |
| `POLL_INTERVAL_SECONDS` | `60` | How often to poll |
| `STATE_FILE` | `/data/state.json` | Persisted state path |
| `LISTEN_HOST` | `0.0.0.0` | Bind address |
| `LISTEN_PORT` | `8080` | Bind port |

## Endpoints

- `GET /` — dashboard
- `GET /api/state` — JSON state snapshot (devices, events, last poll status)
- `GET /healthz` — `200 {"ok": true}` when the last poll succeeded, `503` otherwise

## CLI flags

```bash
python app.py --once    # single poll, no web server
python app.py --seed    # mark current devices known and exit
python app.py           # run web server + background poller
```

## Deployment notes

- Runs cleanly in a Proxmox LXC created via the [community-scripts Docker LXC helper](https://community-scripts.github.io/ProxmoxVE/scripts?id=docker). Default specs (2 vCPU, 2 GB RAM, 4 GB disk, Debian 13) are more than enough.
- Container needs network reach to pfSense and HTTP exposure on whatever interface you want to view from.
- State lives in `./data` on the host — back it up if you care about device history.

## Caveats

- ARP-based detection only sees devices that have actually transmitted. A passive plugged-in device won't appear until it ARPs or DHCPs (usually within seconds for anything modern).
- Wi-Fi APs in bridge mode pass wireless client MACs through to the LAN interface — those will appear as "wired" here. Filter by AP MAC if that matters.
- Polling cadence (default 60s) means a device that plugs in and unplugs faster could be missed. For sub-second detection use syslog streaming instead.

## License

MIT
