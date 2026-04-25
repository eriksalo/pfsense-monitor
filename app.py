#!/usr/bin/env python3
"""pfSense LAN monitor — background poller + web dashboard."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import uvicorn
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from loguru import logger

PFSENSE_HOST = os.environ.get("PFSENSE_HOST", "10.0.0.1")
PFSENSE_USER = os.environ.get("PFSENSE_USER", "root")
SSH_KEY = os.environ.get("SSH_KEY", "/root/.ssh/id_ed25519")
LAN_INTERFACE = os.environ.get("LAN_INTERFACE", "igb1")
STATE_FILE = Path(os.environ.get("STATE_FILE", "/data/state.json"))
POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL_SECONDS", "60"))
LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8080"))
EVENT_LIMIT = 500

ARP_LINE_RE = re.compile(
    r"\((?P<ip>\d{1,3}(?:\.\d{1,3}){3})\) at (?P<mac>[0-9a-fA-F:]{17}) on (?P<iface>\S+)"
)

STATE_LOCK = threading.Lock()
POLL_LOCK = threading.Lock()
STATE: dict = {
    "known_devices": {},
    "events": [],
    "active_macs": [],
    "last_poll": {"ts": None, "ok": False, "error": None, "current_count": 0},
}


def load_state() -> None:
    global STATE
    if not STATE_FILE.exists():
        return
    try:
        loaded = json.loads(STATE_FILE.read_text())
        STATE.update({
            "known_devices": loaded.get("known_devices", {}),
            "events": loaded.get("events", []),
            "active_macs": loaded.get("active_macs", []),
            "last_poll": loaded.get("last_poll", STATE["last_poll"]),
        })
        logger.info(f"loaded {len(STATE['known_devices'])} known devices, {len(STATE['events'])} events")
    except Exception as e:
        logger.error(f"failed to load state, starting fresh: {e}")


def save_state() -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(STATE_FILE.suffix + ".tmp")
    tmp.write_text(json.dumps(STATE, indent=2, sort_keys=True))
    tmp.replace(STATE_FILE)


def ssh_run(remote_cmd: str) -> str:
    cmd = [
        "ssh",
        "-i", SSH_KEY,
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        f"{PFSENSE_USER}@{PFSENSE_HOST}",
        remote_cmd,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or f"ssh exit {r.returncode}")
    return r.stdout


def parse_arp(output: str) -> dict[str, dict[str, str]]:
    devices: dict[str, dict[str, str]] = {}
    for line in output.splitlines():
        m = ARP_LINE_RE.search(line)
        if not m or m.group("iface") != LAN_INTERFACE:
            continue
        mac = m.group("mac").lower()
        if mac == "ff:ff:ff:ff:ff:ff":
            continue
        devices[mac] = {"ip": m.group("ip"), "iface": m.group("iface")}
    return devices


def parse_dhcp_leases(text: str) -> dict[str, str]:
    leases: dict[str, str] = {}
    cur_mac: str | None = None
    cur_host: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("lease "):
            cur_mac, cur_host = None, None
        elif line.startswith("hardware ethernet"):
            cur_mac = line.split()[-1].rstrip(";").lower()
        elif line.startswith("client-hostname") and '"' in line:
            cur_host = line.split('"')[1]
        elif line == "}" and cur_mac:
            if cur_host:
                leases[cur_mac] = cur_host
            cur_mac, cur_host = None, None
    return leases


def poll_once() -> None:
    with POLL_LOCK:
        _poll_once_locked()


def _poll_once_locked() -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        arp = ssh_run("/usr/sbin/arp -an")
        leases_text = ssh_run("cat /var/dhcpd/var/db/dhcpd.leases 2>/dev/null || true")
    except Exception as e:
        with STATE_LOCK:
            STATE["last_poll"] = {"ts": now, "ok": False, "error": str(e), "current_count": 0}
            STATE["active_macs"] = []
            save_state()
        logger.error(f"poll failed: {e}")
        return

    current = parse_arp(arp)
    leases = parse_dhcp_leases(leases_text)

    with STATE_LOCK:
        known = STATE["known_devices"]
        new_macs = sorted(set(current) - set(known))
        for mac in new_macs:
            info = current[mac]
            hostname = leases.get(mac)
            known[mac] = {
                "ip": info["ip"],
                "iface": info["iface"],
                "hostname": hostname,
                "first_seen": now,
                "last_seen": now,
            }
            STATE["events"].append({
                "ts": now,
                "kind": "new_device",
                "mac": mac,
                "ip": info["ip"],
                "hostname": hostname,
            })
            logger.info(f"new device mac={mac} ip={info['ip']} hostname={hostname}")
        for mac, info in current.items():
            entry = known.get(mac)
            if entry is None:
                continue
            entry["last_seen"] = now
            if entry.get("ip") != info["ip"]:
                entry["ip"] = info["ip"]
            if not entry.get("hostname") and leases.get(mac):
                entry["hostname"] = leases[mac]
        if len(STATE["events"]) > EVENT_LIMIT:
            STATE["events"] = STATE["events"][-EVENT_LIMIT:]
        STATE["active_macs"] = sorted(current.keys())
        STATE["last_poll"] = {"ts": now, "ok": True, "error": None, "current_count": len(current)}
        save_state()


def poll_loop(stop_event: threading.Event) -> None:
    while not stop_event.is_set():
        poll_once()
        stop_event.wait(POLL_INTERVAL)


@asynccontextmanager
async def lifespan(app: FastAPI):
    load_state()
    stop = threading.Event()
    t = threading.Thread(target=poll_loop, args=(stop,), daemon=True)
    t.start()
    logger.info(
        f"started: pfsense={PFSENSE_HOST} iface={LAN_INTERFACE} "
        f"interval={POLL_INTERVAL}s listen={LISTEN_HOST}:{LISTEN_PORT}"
    )
    try:
        yield
    finally:
        stop.set()


app = FastAPI(lifespan=lifespan)


@app.post("/api/poll")
def api_poll() -> JSONResponse:
    poll_once()
    return api_state()


@app.get("/api/state")
def api_state() -> JSONResponse:
    with STATE_LOCK:
        active = set(STATE["active_macs"])
        devices = []
        for mac, info in STATE["known_devices"].items():
            devices.append({
                "mac": mac,
                "ip": info.get("ip"),
                "hostname": info.get("hostname"),
                "first_seen": info.get("first_seen"),
                "last_seen": info.get("last_seen"),
                "active": mac in active,
            })
        devices.sort(key=lambda d: d["first_seen"] or "", reverse=True)
        devices.sort(key=lambda d: 0 if d["active"] else 1)
        events = list(reversed(STATE["events"]))[:200]
        payload = {
            "pfsense_host": PFSENSE_HOST,
            "interface": LAN_INTERFACE,
            "poll_interval": POLL_INTERVAL,
            "last_poll": STATE["last_poll"],
            "devices": devices,
            "events": events,
        }
    return JSONResponse(payload)


INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>pfSense LAN Monitor</title>
<meta name="viewport" content="width=device-width,initial-scale=1" />
<style>
  :root {
    --bg: #0f1419; --panel: #1a2029; --panel2: #131a22;
    --border: #2a3440; --text: #d4d4d4; --muted: #8a96a3;
    --ok: #4ec9b0; --err: #e06c75; --new: #61afef; --inactive: #555;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body {
    background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
    font-size: 14px; padding: 24px; max-width: 1200px; margin: 0 auto;
  }
  h1 { margin: 0; font-size: 22px; font-weight: 600; }
  .header-row { display: flex; align-items: center; justify-content: space-between;
                gap: 12px; margin-bottom: 16px; }
  button.refresh {
    background: var(--panel); color: var(--text);
    border: 1px solid var(--border); border-radius: 6px;
    padding: 8px 14px; font: inherit; font-size: 13px; font-weight: 500;
    cursor: pointer; transition: background 0.15s, border-color 0.15s;
    display: inline-flex; align-items: center; gap: 6px;
  }
  button.refresh:hover:not(:disabled) { background: var(--panel2); border-color: var(--ok); }
  button.refresh:active:not(:disabled) { background: #0a0e13; }
  button.refresh:disabled { opacity: 0.6; cursor: wait; }
  button.refresh .spin { display: inline-block; }
  button.refresh.loading .spin { animation: spin 0.8s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
  h2 { margin: 28px 0 10px; font-size: 12px; font-weight: 600;
       color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; }
  .status {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 1px; background: var(--border);
    border: 1px solid var(--border); border-radius: 8px; overflow: hidden;
  }
  .status .item { padding: 12px 16px; background: var(--panel); }
  .status .label { font-size: 10px; color: var(--muted);
                   text-transform: uppercase; letter-spacing: 0.08em; }
  .status .value { font-size: 15px; font-weight: 500; margin-top: 4px;
                   font-variant-numeric: tabular-nums; }
  .status .value.mono { font-family: "SF Mono", Menlo, Consolas, monospace; font-size: 14px; }
  table { width: 100%; border-collapse: collapse; background: var(--panel);
          border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
  th, td { padding: 9px 14px; text-align: left; border-bottom: 1px solid var(--border); }
  th { background: var(--panel2); font-weight: 600; font-size: 11px;
       text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  tr:last-child td { border-bottom: none; }
  td.mono { font-family: "SF Mono", Menlo, Consolas, monospace; font-size: 13px; }
  .ok { color: var(--ok); }
  .err { color: var(--err); }
  .dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; }
  .dot.active { background: var(--ok); box-shadow: 0 0 6px var(--ok); }
  .dot.inactive { background: var(--inactive); }
  .badge {
    display: inline-block; padding: 2px 7px; border-radius: 3px;
    background: var(--new); color: #0a0e13;
    font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em;
  }
  .empty { color: var(--muted); padding: 18px; text-align: center; font-style: italic; }
  .footer { margin-top: 24px; color: var(--muted); font-size: 12px; text-align: right; }
  .rel { color: var(--muted); font-size: 12px; margin-left: 6px; }
</style>
</head>
<body>
<div class="header-row">
  <h1>pfSense LAN Monitor</h1>
  <button id="refresh-btn" class="refresh" type="button" title="Refresh now">
    <span class="spin">&#x21bb;</span><span>Refresh</span>
  </button>
</div>
<div class="status">
  <div class="item"><div class="label">pfSense</div><div class="value mono" id="host">—</div></div>
  <div class="item"><div class="label">Interface</div><div class="value mono" id="iface">—</div></div>
  <div class="item"><div class="label">Active now</div><div class="value" id="active-count">—</div></div>
  <div class="item"><div class="label">Total known</div><div class="value" id="known-count">—</div></div>
  <div class="item"><div class="label">Last poll</div><div class="value" id="last-poll">—</div></div>
  <div class="item"><div class="label">Status</div><div class="value" id="poll-status">—</div></div>
</div>

<h2>Recent events</h2>
<table>
  <thead><tr>
    <th style="width:200px">When</th>
    <th style="width:70px">Kind</th>
    <th style="width:170px">MAC</th>
    <th style="width:130px">IP</th>
    <th>Hostname</th>
  </tr></thead>
  <tbody id="events"></tbody>
</table>

<h2>Devices</h2>
<table>
  <thead><tr>
    <th style="width:32px"></th>
    <th style="width:170px">MAC</th>
    <th style="width:130px">IP</th>
    <th>Hostname</th>
    <th style="width:200px">First seen</th>
    <th style="width:200px">Last seen</th>
  </tr></thead>
  <tbody id="devices"></tbody>
</table>

<div class="footer">Auto-refresh every <span id="refresh-secs">15</span>s · last refresh <span id="refresh-ts">—</span></div>

<script>
const REFRESH_MS = 15000;
function fmtTs(s) {
  if (!s) return "—";
  const d = new Date(s);
  if (isNaN(d)) return s;
  const pad = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
function relTs(s) {
  if (!s) return "";
  const d = new Date(s);
  if (isNaN(d)) return "";
  const sec = Math.floor((Date.now() - d) / 1000);
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec/60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec/3600)}h ago`;
  return `${Math.floor(sec/86400)}d ago`;
}
function esc(s) {
  if (s == null) return "—";
  return String(s).replace(/[&<>"']/g, c => ({
    "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"
  }[c]));
}
let refreshing = false;
async function refresh(force = false) {
  if (refreshing) return;
  refreshing = true;
  const btn = document.getElementById("refresh-btn");
  btn.disabled = true;
  btn.classList.add("loading");
  try {
    const url = force ? "/api/poll" : "/api/state";
    const opts = force ? { method: "POST", cache: "no-store" } : { cache: "no-store" };
    const r = await fetch(url, opts);
    const d = await r.json();
    document.getElementById("host").textContent = d.pfsense_host;
    document.getElementById("iface").textContent = d.interface;
    document.getElementById("active-count").textContent = d.last_poll.current_count ?? "—";
    document.getElementById("known-count").textContent = d.devices.length;
    document.getElementById("last-poll").innerHTML =
      `${fmtTs(d.last_poll.ts)}<span class="rel">${relTs(d.last_poll.ts)}</span>`;
    const status = document.getElementById("poll-status");
    if (d.last_poll.ok) {
      status.textContent = "OK"; status.className = "value ok";
    } else if (d.last_poll.error) {
      status.textContent = d.last_poll.error; status.className = "value err";
    } else {
      status.textContent = "—"; status.className = "value";
    }

    const ev = document.getElementById("events");
    if (!d.events.length) {
      ev.innerHTML = '<tr><td colspan="5" class="empty">No events yet — waiting for a new device.</td></tr>';
    } else {
      ev.innerHTML = d.events.map(e => `
        <tr>
          <td>${fmtTs(e.ts)}<span class="rel">${relTs(e.ts)}</span></td>
          <td><span class="badge">NEW</span></td>
          <td class="mono">${esc(e.mac)}</td>
          <td class="mono">${esc(e.ip)}</td>
          <td>${esc(e.hostname)}</td>
        </tr>`).join("");
    }

    const dv = document.getElementById("devices");
    if (!d.devices.length) {
      dv.innerHTML = '<tr><td colspan="6" class="empty">No devices known yet.</td></tr>';
    } else {
      dv.innerHTML = d.devices.map(x => `
        <tr>
          <td><span class="dot ${x.active ? 'active' : 'inactive'}" title="${x.active ? 'Active' : 'Inactive'}"></span></td>
          <td class="mono">${esc(x.mac)}</td>
          <td class="mono">${esc(x.ip)}</td>
          <td>${esc(x.hostname)}</td>
          <td>${fmtTs(x.first_seen)}<span class="rel">${relTs(x.first_seen)}</span></td>
          <td>${fmtTs(x.last_seen)}<span class="rel">${relTs(x.last_seen)}</span></td>
        </tr>`).join("");
    }
    document.getElementById("refresh-ts").textContent = fmtTs(new Date().toISOString());
    document.getElementById("refresh-secs").textContent = Math.round(REFRESH_MS / 1000);
  } catch (e) {
    console.error("refresh failed", e);
  } finally {
    refreshing = false;
    btn.disabled = false;
    btn.classList.remove("loading");
  }
}
document.getElementById("refresh-btn").addEventListener("click", () => refresh(true));
refresh();
setInterval(() => refresh(false), REFRESH_MS);
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    return HTMLResponse(INDEX_HTML)


@app.get("/healthz")
def healthz() -> JSONResponse:
    with STATE_LOCK:
        last = STATE["last_poll"]
    ok = bool(last.get("ok"))
    return JSONResponse({"ok": ok, "last_poll": last}, status_code=200 if ok else 503)


def cli_seed() -> int:
    load_state()
    try:
        arp = ssh_run("/usr/sbin/arp -an")
        leases_text = ssh_run("cat /var/dhcpd/var/db/dhcpd.leases 2>/dev/null || true")
    except Exception as e:
        logger.error(f"seed failed: {e}")
        return 1
    current = parse_arp(arp)
    leases = parse_dhcp_leases(leases_text)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    added = 0
    for mac, info in current.items():
        if mac in STATE["known_devices"]:
            continue
        STATE["known_devices"][mac] = {
            "ip": info["ip"],
            "iface": info["iface"],
            "hostname": leases.get(mac),
            "first_seen": now,
            "last_seen": now,
        }
        added += 1
    STATE["active_macs"] = sorted(current.keys())
    STATE["last_poll"] = {"ts": now, "ok": True, "error": None, "current_count": len(current)}
    save_state()
    logger.info(f"seeded {added} new entries; total known = {len(STATE['known_devices'])}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--seed", action="store_true", help="record current devices as known and exit")
    p.add_argument("--once", action="store_true", help="run a single poll and exit (no web UI)")
    args = p.parse_args()

    if args.seed:
        return cli_seed()
    if args.once:
        load_state()
        poll_once()
        return 0

    uvicorn.run(app, host=LISTEN_HOST, port=LISTEN_PORT, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
